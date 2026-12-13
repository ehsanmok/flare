"""Lazy idle-timer re-arm: the deadline decision and its wheel glue.

``IdleDeadline`` decides, per step and per timer fire, whether the wheel
has to be touched. The glue in ``flare.http._reactor.idle_rearm`` applies
that to the loop's ``TimerWheel`` / ``timers`` bookkeeping. These tests pin
both: a keep-alive step keeps the timer it has, an early fire is re-armed
for the remainder, and the connections reaped in each poll are exactly the
ones an eager cancel-and-schedule per step would reap. (The wire-level
behaviour is in ``test_keepalive_idle_deadline``.)
"""

from std.collections import Dict
from std.testing import assert_equal, assert_false, assert_true, TestSuite

from flare.http._reactor.conn_handle import ConnHandle
from flare.http._reactor.fd_map import FdMap
from flare.http._reactor.idle_deadline import IdleDeadline
from flare.http._reactor.idle_rearm import (
    _rearm_unexpired,
    _set_idle_timer,
    _settle_idle_timer,
)
from flare.http._reactor.keepalive_scan import StepResult
from flare.http._reactor.lifecycle import (
    _apply_step,
    _arm_accept_timer,
    _collect_fired_timers,
    _conn_alloc_addr,
    _conn_free_addr,
    _conn_ptr_from_int,
    _expired_idle_conns,
    _h1_addr,
)
from flare.net import SocketAddr
from flare.runtime import Reactor, TimerWheel
from flare.tcp import TcpListener, TcpStream


# ── The decision ────────────────────────────────────────────────────────────


def test_first_extend_asks_for_a_timer() raises:
    var d = IdleDeadline()
    assert_true(d.extend(UInt64(1000), 500))
    assert_equal(d.deadline_ms, UInt64(1500))
    assert_equal(d.armed_ms, UInt64(1500))


def test_later_deadline_keeps_the_armed_timer() raises:
    var d = IdleDeadline()
    _ = d.extend(UInt64(1000), 500)
    assert_false(d.extend(UInt64(1200), 500))
    assert_equal(d.deadline_ms, UInt64(1700))
    assert_equal(d.armed_ms, UInt64(1500))
    # The same deadline again is not earlier either.
    assert_false(d.extend(UInt64(1200), 500))
    assert_false(d.extend(UInt64(1200), 300))
    assert_equal(d.deadline_ms, UInt64(1500))


def test_earlier_deadline_asks_for_a_new_timer() raises:
    """A write timeout shorter than the idle timeout must not wait for the
    idle timer."""
    var d = IdleDeadline()
    _ = d.extend(UInt64(1000), 5000)
    assert_true(d.extend(UInt64(1100), 400))
    assert_equal(d.deadline_ms, UInt64(1500))
    assert_equal(d.armed_ms, UInt64(1500))


def test_clear_forgets_the_timer() raises:
    var d = IdleDeadline()
    _ = d.extend(UInt64(1000), 500)
    d.clear()
    assert_equal(d.deadline_ms, UInt64(0))
    assert_equal(d.armed_ms, UInt64(0))
    assert_true(d.extend(UInt64(1100), 500))


def test_fire_before_the_deadline_returns_the_remainder() raises:
    var d = IdleDeadline()
    _ = d.extend(UInt64(1000), 500)
    _ = d.extend(UInt64(1300), 500)
    assert_equal(d.on_fire(UInt64(1500)), 300)
    # The re-armed timer is due on the deadline itself.
    assert_equal(d.armed_ms, UInt64(1800))
    assert_equal(d.on_fire(UInt64(1800)), 0)
    assert_equal(d.armed_ms, UInt64(0))


def test_fire_at_or_after_the_deadline_expires() raises:
    var d = IdleDeadline()
    _ = d.extend(UInt64(1000), 500)
    assert_equal(d.on_fire(UInt64(1500)), 0)
    assert_equal(d.armed_ms, UInt64(0))
    var late = IdleDeadline()
    _ = late.extend(UInt64(1000), 500)
    assert_equal(late.on_fire(UInt64(1900)), 0)


def test_fire_with_no_tracked_timer_expires() raises:
    """The accept timer of a connection that never completed a step."""
    var d = IdleDeadline()
    assert_equal(d.on_fire(UInt64(1500)), 0)


def test_settle_returns_the_remainder_once() raises:
    var d = IdleDeadline()
    _ = d.extend(UInt64(1000), 500)
    assert_equal(d.settle(UInt64(1000)), 0)  # armed on the deadline
    _ = d.extend(UInt64(1000), 500)
    _ = d.extend(UInt64(1300), 500)
    assert_equal(d.settle(UInt64(1400)), 400)
    assert_equal(d.armed_ms, UInt64(0))
    assert_equal(d.settle(UInt64(1400)), 0)


def _next(mut seed: UInt64) -> Int:
    seed = seed * 6364136223846793005 + 1442695040888963407
    return Int((seed >> 33) & 0x7FFFFFFF)


def test_decision_matches_an_eager_deadline_on_a_random_trace() raises:
    """Against a model that re-arms on every step: the lazy timer is never
    after the deadline, and it expires at the same fire as the eager one."""
    var seed = UInt64(0x1D1E)
    for _ in range(200):
        var d = IdleDeadline()
        var now = UInt64(1 + _next(seed) % 1000)
        var eager = UInt64(0)  # the deadline; 0 = no timer
        var timer = UInt64(0)  # fire time of the lazy side's timer
        for _ in range(60):
            now += UInt64(_next(seed) % 300)
            # Fire what is due, lazy side first re-arming for the remainder.
            if timer != 0 and timer <= now:
                var left = d.on_fire(now)
                timer = now + UInt64(left) if left > 0 else UInt64(0)
                assert_equal(left == 0, eager <= now, "expiry differs")
                if left == 0:
                    eager = 0
            assert_equal(timer == 0, eager == 0)
            var pick = _next(seed) % 8
            if pick == 0:
                d.clear()
                timer = 0
                eager = 0
            elif pick < 6:
                var ms = [500, 500, 500, 120, 900][pick - 1]
                if d.extend(now, ms):
                    timer = now + UInt64(ms)
                eager = now + UInt64(ms)
            if eager != 0:
                assert_true(timer != 0 and timer <= eager, "timer too late")
                assert_equal(d.deadline_ms, eager)


# ── The wheel glue ──────────────────────────────────────────────────────────


struct _Loop(Movable):
    """What a reactor loop holds for a few real HTTP/1.1 connections, with
    the wheel clock driven by hand."""

    var listener: TcpListener
    var clients: List[TcpStream]
    var reactor: Reactor
    var wheel: TimerWheel
    var conns: FdMap[Int]
    var timers: FdMap[UInt64]
    var fds: List[Int]
    var fired_fds: List[Int]
    var fired_ids: List[UInt64]

    def __init__(out self, n: Int = 1, idle_ms: Int = 500) raises:
        self.listener = TcpListener.bind(SocketAddr.localhost(0))
        self.clients = List[TcpStream]()
        self.reactor = Reactor()
        self.wheel = TimerWheel(now_ms=UInt64(1000))
        self.conns = FdMap[Int]()
        self.timers = FdMap[UInt64]()
        self.fds = List[Int]()
        self.fired_fds = List[Int]()
        self.fired_ids = List[UInt64]()
        for _ in range(n):
            self.clients.append(TcpStream.connect(self.listener.local_addr()))
            var s = self.listener.accept()
            var fd = Int(s._socket.fd)
            self.conns[fd] = _conn_alloc_addr(s^)
            self.fds.append(fd)
            _arm_accept_timer(fd, self.wheel, self.timers, idle_ms)

    def close(mut self):
        for fd in self.fds:
            try:
                _conn_free_addr(self.conns.pop(fd))
            except:
                pass

    def step(mut self, fd: Int, idle_ms: Int) raises:
        """Apply a keep-reading step that sets ``idle_ms``."""
        _apply_step(
            fd,
            StepResult(want_read=True, idle_timeout_ms=idle_ms),
            self.reactor,
            self.wheel,
            self.timers,
            _conn_ptr_from_int(self.conns[fd]),
        )

    def poll_at(mut self, now_ms: Int) raises:
        """The top of a loop iteration: advance, collect, re-arm."""
        self.fired_fds.clear()
        self.fired_ids.clear()
        _collect_fired_timers(
            UInt64(now_ms),
            self.wheel,
            self.timers,
            self.fired_fds,
            self.fired_ids,
        )
        _rearm_unexpired[_h1_addr](
            self.wheel, self.timers, self.conns, self.fired_fds, self.fired_ids
        )

    def expired(self) raises -> List[Int]:
        return _expired_idle_conns(
            self.fired_fds, self.fired_ids, self.conns, self.timers
        )

    def idle(self, fd: Int) raises -> IdleDeadline:
        return _conn_ptr_from_int(self.conns[fd])[].idle


def test_keepalive_steps_keep_one_timer() raises:
    """Regression: every step used to cancel the timer and schedule a new
    one, so ``timers[fd]`` changed on every request."""
    var l = _Loop()
    var fd = l.fds[0]
    l.step(fd, 500)
    var tid = l.timers[fd]
    for i in range(40):
        l.poll_at(1000 + 10 * (i + 1))
        assert_equal(len(l.fired_fds), 0)
        l.step(fd, 500)
        assert_equal(l.timers[fd], tid, "the timer was re-armed")
    assert_equal(l.wheel.active_count(), 1)
    assert_equal(l.idle(fd).deadline_ms, UInt64(1900))
    l.close()


def test_early_fire_is_rearmed_for_the_remainder() raises:
    var l = _Loop()
    var fd = l.fds[0]
    l.step(fd, 500)  # timer due at 1500
    l.poll_at(1300)
    l.step(fd, 500)  # deadline 1800, timer untouched
    var tid = l.timers[fd]
    l.poll_at(1500)
    assert_equal(len(l.fired_fds), 0, "an active connection was a candidate")
    assert_equal(len(l.fired_ids), 0)
    assert_true(l.timers[fd] != tid, "no timer for the remainder")
    assert_equal(l.wheel.active_count(), 1)
    l.poll_at(1799)
    assert_equal(len(l.expired()), 0)
    l.poll_at(1800)
    var out = l.expired()
    assert_equal(len(out), 1, "not reaped on its deadline")
    assert_equal(out[0], fd)
    l.close()


def test_fire_on_the_deadline_stays_a_candidate_and_a_step_spares_it() raises:
    var l = _Loop()
    var fd = l.fds[0]
    l.step(fd, 500)
    l.poll_at(1500)
    assert_equal(len(l.fired_fds), 1)
    assert_equal(len(l.expired()), 1)
    # A request that was waiting is served in the same batch.
    l.step(fd, 500)
    assert_equal(len(l.expired()), 0)
    l.poll_at(1999)
    assert_equal(len(l.expired()), 0)
    l.poll_at(2000)
    assert_equal(len(l.expired()), 1)
    l.close()


def test_earlier_deadline_replaces_the_timer() raises:
    var l = _Loop()
    var fd = l.fds[0]
    l.step(fd, 5000)
    var tid = l.timers[fd]
    l.step(fd, 400)
    assert_true(l.timers[fd] != tid, "the long timer was kept")
    assert_equal(l.wheel.active_count(), 1)
    l.poll_at(1399)
    assert_equal(len(l.expired()), 0)
    l.poll_at(1400)
    assert_equal(len(l.expired()), 1)
    l.close()


def test_clearing_step_drops_timer_and_deadline() raises:
    var l = _Loop()
    var fd = l.fds[0]
    l.step(fd, 500)
    l.poll_at(1200)
    l.step(fd, 500)
    l.step(fd, 0)
    assert_false(fd in l.timers)
    assert_equal(l.wheel.active_count(), 0)
    assert_equal(l.idle(fd).armed_ms, UInt64(0))
    # The next timeout arms a timer again; nothing fires for the old one.
    l.step(fd, 500)
    assert_equal(l.wheel.active_count(), 1)
    l.poll_at(1699)
    assert_equal(len(l.fired_fds), 0)
    l.poll_at(1700)
    assert_equal(len(l.expired()), 1)
    l.close()


def test_accept_timer_expires_a_silent_connection() raises:
    """No step ever ran: the accept timer is exact and is not re-armed."""
    var l = _Loop()
    l.poll_at(1499)
    assert_equal(len(l.expired()), 0)
    l.poll_at(1500)
    assert_equal(len(l.expired()), 1)
    l.close()


def test_only_unexpired_connections_leave_the_fired_lists() raises:
    var l = _Loop(n=3)
    for fd in l.fds:
        l.step(fd, 500)
    l.poll_at(1300)
    l.step(l.fds[1], 500)  # only the middle one stays active
    var kept0 = l.timers[l.fds[0]]
    var kept2 = l.timers[l.fds[2]]
    l.poll_at(1500)
    assert_equal(len(l.fired_fds), 2)
    assert_equal(len(l.fired_ids), 2)
    var out = l.expired()
    assert_equal(len(out), 2)
    for i in range(2):
        assert_true(out[i] != l.fds[1], "the active connection was reaped")
        var want = kept0 if l.fired_fds[i] == l.fds[0] else kept2
        assert_equal(l.fired_ids[i], want, "ids no longer line up with fds")
    l.close()


def _not_h1(value: Int) -> Int:
    return 0


def test_other_connection_kinds_are_never_rearmed() raises:
    var l = _Loop()
    var fd = l.fds[0]
    l.step(fd, 500)
    l.poll_at(1300)
    l.step(fd, 500)
    l.fired_fds.clear()
    l.fired_ids.clear()
    _collect_fired_timers(
        UInt64(1500), l.wheel, l.timers, l.fired_fds, l.fired_ids
    )
    _rearm_unexpired[_not_h1](
        l.wheel, l.timers, l.conns, l.fired_fds, l.fired_ids
    )
    assert_equal(len(l.fired_fds), 1)
    assert_equal(l.wheel.active_count(), 0)
    l.close()


def test_settle_makes_the_timer_exact() raises:
    """Before a protocol upgrade hands ``timers[fd]`` to another handle."""
    var l = _Loop()
    var fd = l.fds[0]
    l.step(fd, 500)
    l.poll_at(1300)
    l.step(fd, 500)  # timer at 1500, deadline 1800
    var tid = l.timers[fd]
    _settle_idle_timer(fd, l.wheel, l.timers, _conn_ptr_from_int(l.conns[fd]))
    assert_true(l.timers[fd] != tid)
    assert_equal(l.wheel.active_count(), 1)
    assert_equal(l.idle(fd).armed_ms, UInt64(0))
    # Settling an exact timer changes nothing.
    tid = l.timers[fd]
    _settle_idle_timer(fd, l.wheel, l.timers, _conn_ptr_from_int(l.conns[fd]))
    assert_equal(l.timers[fd], tid)
    var fired = List[UInt64]()
    l.wheel.advance(UInt64(1799), fired)
    assert_equal(len(fired), 0, "the early timer survived")
    l.wheel.advance(UInt64(1800), fired)
    assert_equal(len(fired), 1)
    l.close()


def test_reaps_match_eager_rearming_on_a_random_trace() raises:
    """The whole path on a real wheel, against a second wheel where every
    step cancels and schedules: each poll reaps the same connections."""
    var seed = UInt64(0xF1A2E)
    var l = _Loop(n=4)
    var eager_wheel = TimerWheel(now_ms=UInt64(1000))
    var eager_timers = FdMap[UInt64]()
    for fd in l.fds:
        eager_timers[fd] = eager_wheel.schedule(500, UInt64(fd))
    var now = 1000
    var reaps = 0
    for _ in range(3000):
        now += 1 + _next(seed) % 220
        l.poll_at(now)
        var e_fds = List[Int]()
        var e_ids = List[UInt64]()
        _collect_fired_timers(
            UInt64(now), eager_wheel, eager_timers, e_fds, e_ids
        )
        # This poll's events.
        for fd in l.fds:
            var pick = _next(seed) % 10
            if pick >= 6:
                continue
            var ms = [500, 500, 500, 90, 1200, 0][pick]
            l.step(fd, ms)
            if fd in eager_timers:
                _ = eager_wheel.cancel(eager_timers[fd])
                _ = eager_timers.pop(fd)
            if ms > 0:
                eager_timers[fd] = eager_wheel.schedule(ms, UInt64(fd))
        var got = l.expired()
        var want = _expired_idle_conns(e_fds, e_ids, l.conns, eager_timers)
        assert_equal(len(got), len(want), "reaped a different set")
        for fd in want:
            assert_true(fd in got, "eager reaps a connection lazy keeps")
            reaps += 1
            # Close and accept again on the same fd number: the timers are
            # cancelled and a fresh handle tracks nothing.
            _ = l.wheel.cancel(l.timers.pop(fd))
            _ = eager_wheel.cancel(eager_timers.pop(fd))
            _conn_ptr_from_int(l.conns[fd])[].idle = IdleDeadline()
            _arm_accept_timer(fd, l.wheel, l.timers, 500)
            eager_timers[fd] = eager_wheel.schedule(500, UInt64(fd))
        assert_true(l.wheel.active_count() <= 4, "more than a timer each")
    assert_true(reaps > 50, "the trace never let a connection expire")
    l.close()


def main() raises:
    print("=" * 60)
    print("test_idle_deadline.mojo - lazy idle-timer re-arm")
    print("=" * 60)
    TestSuite.discover_tests[__functions_in_module()]().run()
