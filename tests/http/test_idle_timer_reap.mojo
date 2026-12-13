"""Deferred idle-timer reaping for the reactor loops.

A loop advances its timer wheel right after ``poll`` but reaps the
connections whose timers fired only after it has handled that poll's
events. These tests pin the decision made in between: a fired connection is
reaped only if nothing re-armed, cleared or replaced its timer since it
fired. (The wire-level behaviour is covered by
``test_server_lifecycle.test_waiting_request_is_served_even_if_its_idle_timer_expired_meanwhile``.)
"""

from std.collections import Dict
from std.ffi import c_int, external_call
from std.memory import stack_allocation
from std.testing import assert_equal, assert_true, TestSuite

from flare.http._reactor.fd_map import FdMap
from flare.http._reactor.lifecycle import (
    _DEFAULT_MAX_EVENTS,
    _collect_fired_timers,
    _expired_idle_conns,
    _spare_waiting_requests,
)
from flare.runtime import TimerWheel


struct _Fixture(Movable):
    """A wheel plus the loop's ``conns`` / ``timers`` bookkeeping for a few
    fake connections, each with an idle timer due at ``after_ms``."""

    var wheel: TimerWheel
    var conns: FdMap[Int]
    var timers: FdMap[UInt64]

    def __init__(out self):
        self.wheel = TimerWheel(now_ms=UInt64(1000))
        self.conns = FdMap[Int]()
        self.timers = FdMap[UInt64]()

    def add(mut self, fd: Int, after_ms: Int) raises:
        self.conns[fd] = fd * 10
        self.timers[fd] = self.wheel.schedule(after_ms, UInt64(fd))

    def rearm(mut self, fd: Int, after_ms: Int) raises:
        """What ``_apply_step`` does on a step that sets a new idle timeout."""
        _ = self.wheel.cancel(self.timers[fd])
        self.timers[fd] = self.wheel.schedule(after_ms, UInt64(fd))

    def advance_to(
        mut self, now_ms: Int, mut fds: List[Int], mut ids: List[UInt64]
    ) raises:
        _collect_fired_timers(UInt64(now_ms), self.wheel, self.timers, fds, ids)

    def expired(self, fds: List[Int], ids: List[UInt64]) raises -> List[Int]:
        return _expired_idle_conns(fds, ids, self.conns, self.timers)


def test_collecting_fired_timers_closes_nothing() raises:
    var f = _Fixture()
    f.add(7, 500)
    f.add(8, 900)
    var fds = List[Int]()
    var ids = List[UInt64]()
    f.advance_to(2000, fds, ids)
    assert_equal(len(fds), 2)
    assert_true(7 in f.conns and 8 in f.conns, "collect must not reap")


def test_unchanged_connection_is_reaped() raises:
    var f = _Fixture()
    f.add(7, 500)
    var fds = List[Int]()
    var ids = List[UInt64]()
    f.advance_to(1600, fds, ids)
    var out = f.expired(fds, ids)
    assert_equal(len(out), 1)
    assert_equal(out[0], 7)


def test_only_the_timers_that_fired_are_candidates() raises:
    var f = _Fixture()
    f.add(7, 500)
    f.add(8, 5000)
    var fds = List[Int]()
    var ids = List[UInt64]()
    f.advance_to(1600, fds, ids)
    var out = f.expired(fds, ids)
    assert_equal(len(out), 1)
    assert_equal(out[0], 7)


def test_rearmed_connection_is_spared() raises:
    """The request waiting behind the busy handler was served, which re-armed
    the connection's idle timer."""
    var f = _Fixture()
    f.add(7, 500)
    var fds = List[Int]()
    var ids = List[UInt64]()
    f.advance_to(1600, fds, ids)
    f.rearm(7, 500)
    assert_equal(len(f.expired(fds, ids)), 0)


def test_connection_whose_timer_was_cleared_is_spared() raises:
    """A step with ``idle_timeout_ms == 0`` (response in flight) drops the
    timer entry; the connection is active, not idle."""
    var f = _Fixture()
    f.add(7, 500)
    var fds = List[Int]()
    var ids = List[UInt64]()
    f.advance_to(1600, fds, ids)
    _ = f.timers.pop(7)
    assert_equal(len(f.expired(fds, ids)), 0)


def test_connection_closed_meanwhile_is_not_reaped_twice() raises:
    var f = _Fixture()
    f.add(7, 500)
    var fds = List[Int]()
    var ids = List[UInt64]()
    f.advance_to(1600, fds, ids)
    _ = f.conns.pop(7)
    _ = f.timers.pop(7)
    assert_equal(len(f.expired(fds, ids)), 0)


def test_reused_fd_number_is_never_reaped_by_the_old_timer() raises:
    """The old connection closed and the kernel handed its fd number to a
    new one, which has its own, later timer. The expired timer must not close
    the new connection."""
    var f = _Fixture()
    f.add(7, 500)
    var fds = List[Int]()
    var ids = List[UInt64]()
    f.advance_to(1600, fds, ids)
    _ = f.conns.pop(7)
    _ = f.timers.pop(7)
    f.add(7, 500)
    assert_equal(len(f.expired(fds, ids)), 0)


def test_connection_without_a_timer_entry_is_reaped_if_untouched() raises:
    """A fired timer that ``timers`` never tracked keeps the previous
    behaviour: the connection is reaped unless something gave it a timer."""
    var f = _Fixture()
    f.conns[9] = 90
    var fds: List[Int] = [9]
    var ids: List[UInt64] = [UInt64(0)]
    var out = f.expired(fds, ids)
    assert_equal(len(out), 1)
    f.timers[9] = f.wheel.schedule(500, UInt64(9))
    assert_equal(len(f.expired(fds, ids)), 0)


# ── After a full poll: a connection with a request waiting is not idle ─────


def _socketpair() raises -> Tuple[Int, Int]:
    var sv = stack_allocation[2, c_int]()
    # AF_UNIX = 1, SOCK_STREAM = 1 on Linux and macOS.
    if (
        external_call["socketpair", c_int](c_int(1), c_int(1), c_int(0), sv)
        != 0
    ):
        raise Error("socketpair failed")
    return (Int(sv[unsafe_offset=0]), Int(sv[unsafe_offset=1]))


def _send_byte(fd: Int):
    var b = stack_allocation[1, UInt8]()
    b[unsafe_offset=0] = UInt8(71)
    _ = external_call["write", Int](c_int(fd), b, UInt(1))


def _close_pair(p: Tuple[Int, Int]):
    _ = external_call["close", c_int](c_int(p[0]))
    _ = external_call["close", c_int](c_int(p[1]))


def _fired(mut f: _Fixture, fd: Int) raises -> List[Int]:
    f.add(fd, 500)
    var fds = List[Int]()
    var ids = List[UInt64]()
    f.advance_to(1600, fds, ids)
    return f.expired(fds, ids)


def _reading(conn: Int) -> Bool:
    return True


def _writing(conn: Int) -> Bool:
    return False


def test_full_poll_spares_a_connection_with_a_request_waiting() raises:
    """Its event was queued behind the full batch: it gets a fresh idle
    timer rather than being closed with the request unread."""
    var p = _socketpair()
    var f = _Fixture()
    var out = _fired(f, p[0])
    var fired_id = f.timers[p[0]]
    _send_byte(p[1])
    _spare_waiting_requests[_reading](
        out, f.conns, _DEFAULT_MAX_EVENTS, 500, f.wheel, f.timers
    )
    var rearmed = f.timers[p[0]]
    var fds = List[Int]()
    var ids = List[UInt64]()
    f.advance_to(2200, fds, ids)
    _close_pair(p)
    assert_equal(len(out), 0)
    assert_true(rearmed != fired_id, "the spared connection has no timer")
    assert_equal(len(fds), 1, "the fresh timer never fires")


def test_full_poll_still_reaps_a_silent_connection() raises:
    var p = _socketpair()
    var f = _Fixture()
    var out = _fired(f, p[0])
    _spare_waiting_requests[_reading](
        out, f.conns, _DEFAULT_MAX_EVENTS, 500, f.wheel, f.timers
    )
    _close_pair(p)
    assert_equal(len(out), 1)
    assert_equal(out[0], p[0])


def test_full_poll_still_reaps_a_connection_stalled_writing() raises:
    """A peer that stops reading its response cannot keep the write
    deadline off by sending a stray byte while polls stay full."""
    var p = _socketpair()
    var f = _Fixture()
    var out = _fired(f, p[0])
    _send_byte(p[1])
    _spare_waiting_requests[_writing](
        out, f.conns, _DEFAULT_MAX_EVENTS, 500, f.wheel, f.timers
    )
    _close_pair(p)
    assert_equal(len(out), 1)


def test_poll_that_was_not_full_reaps_even_with_input_waiting() raises:
    """Every readable connection was in that poll, so one it did not touch
    is not waiting to read and keeps its deadline."""
    var p = _socketpair()
    var f = _Fixture()
    var out = _fired(f, p[0])
    _send_byte(p[1])
    _spare_waiting_requests[_reading](
        out, f.conns, _DEFAULT_MAX_EVENTS - 1, 500, f.wheel, f.timers
    )
    _close_pair(p)
    assert_equal(len(out), 1)


def main() raises:
    print("=" * 60)
    print("test_idle_timer_reap.mojo - deferred idle-timer reaping")
    print("=" * 60)
    TestSuite.discover_tests[__functions_in_module()]().run()
