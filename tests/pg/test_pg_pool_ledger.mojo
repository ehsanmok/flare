"""``PgPoolLedger``: the cap, FIFO handoff, stale and expired waiters, the
waiter cap, reconnect backoff, broken connections, and exactly-once
accounting over many cancels."""

from std.testing import TestSuite, assert_equal, assert_false, assert_true

from flare.pg._pool_ledger import (
    ACQ_QUEUED,
    ACQ_REFUSED,
    OUT_FAILED,
    OUT_NONE,
    OUT_OK,
    PgPoolLedger,
)


def _inv(l: PgPoolLedger, what: String) raises:
    assert_equal(l.open, l.idle + l.leased, what + ": open == idle + leased")
    assert_equal(l.opened - l.closed, l.open, what + ": opened - closed")
    assert_true(l.open <= l.cap and l.peak_open <= l.cap, what + ": cap")
    assert_true(l.waiting() <= l.max_waiters, what + ": waiter cap")
    if l.waiting() > 0:
        assert_equal(l.idle, 0, what + ": idle while waiting")
        assert_equal(l.open, l.cap, what + ": free slot while waiting")
    assert_true(l.broken >= 0 and l.broken <= l.leased, what + ": broken")


def test_cap_and_reuse() raises:
    var l = PgPoolLedger(2, 8, 1000)
    var a = l.acquire(1, 0)
    var b = l.acquire(2, 0)
    assert_true(a >= 0 and b >= 0 and a != b)
    assert_false(l.lease_live(a), "a new slot has no connection yet")
    assert_equal(l.acquire(3, 0), ACQ_QUEUED)
    assert_equal(l.open, 2)
    assert_equal(l.opened, 2)
    _inv(l, "full")
    # a clean return with a waiter is a direct handoff: never idle
    assert_equal(l.finish(a, 1, True, OUT_OK), 3)
    assert_equal(l.granted(3), a)
    assert_true(l.lease_live(a), "the waiter inherits the connection")
    assert_equal(l.idle, 0)
    assert_equal(l.opened, 2, "reuse opens nothing")
    _inv(l, "handoff")
    assert_equal(l.finish(a, 3, True, OUT_OK), -1)
    assert_equal(l.idle, 1)
    var c = l.acquire(4, 0)
    assert_equal(c, a, "the idle connection is leased before a new one")
    assert_true(l.lease_live(c))
    assert_equal(l.calls_ok, 2)
    _inv(l, "reuse")


def test_fifo_and_stale_waiters() raises:
    var l = PgPoolLedger(1, 8, 1000)
    var s = l.acquire(1, 0)
    for c in [2, 3, 4, 5]:
        assert_equal(l.acquire(c, 0), ACQ_QUEUED)
    assert_true(l.leave(3), "a released waiter leaves the queue")
    assert_false(l.leave(3), "exactly once")
    assert_equal(l.waiting(), 3)
    assert_equal(l.finish(s, 1, True, OUT_OK), 2, "oldest first")
    assert_equal(
        l.finish(s, 2, True, OUT_OK), 4, "the one that left is skipped"
    )
    assert_equal(l.granted(3), -1, "a waiter that left never gets a lease")
    assert_equal(l.finish(s, 4, True, OUT_OK), 5)
    assert_equal(l.finish(s, 5, True, OUT_OK), -1)
    assert_equal(l.idle, 1)
    _inv(l, "drained")


def test_lease_ends_exactly_once() raises:
    var l = PgPoolLedger(1, 8, 1000)
    var s = l.acquire(1, 0)
    assert_equal(l.finish(s, 1, True, OUT_OK), -1)
    var before = l.calls_ok + l.calls_failed + l.closed + l.idle
    assert_equal(l.finish(s, 1, False, OUT_FAILED), -1, "second finish")
    assert_equal(l.finish(s, 99, False, OUT_FAILED), -1, "not the owner")
    assert_equal(l.finish(7, 1, False, OUT_FAILED), -1, "no such slot")
    assert_equal(l.finish(-1, 1, False, OUT_FAILED), -1)
    assert_equal(l.calls_ok + l.calls_failed + l.closed + l.idle, before)
    # the next owner of the same slot is not disturbed by the old one
    assert_equal(l.acquire(2, 0), s)
    assert_equal(l.finish(s, 1, False, OUT_FAILED), -1)
    assert_true(l.owns(s, 2))
    _inv(l, "once")


def test_close_frees_the_slot_for_the_oldest_waiter() raises:
    var l = PgPoolLedger(1, 8, 1000)
    var s = l.acquire(1, 0)
    assert_equal(l.acquire(2, 0), ACQ_QUEUED)
    assert_equal(l.finish(s, 1, False, OUT_FAILED), 2)
    assert_false(l.lease_live(s), "the waiter gets a slot, not the connection")
    assert_equal(l.closed, 1)
    assert_equal(l.opened, 2)
    assert_equal(l.open, 1)
    _inv(l, "close with waiter")
    assert_equal(l.finish(s, 2, False, OUT_FAILED), -1)
    assert_equal(l.open, 0)
    _inv(l, "empty")


def test_expiry_removes_only_waiters_past_their_deadline() raises:
    var l = PgPoolLedger(1, 8, 100)
    var s = l.acquire(1, 0)
    assert_equal(l.acquire(2, 10), ACQ_QUEUED)
    assert_equal(l.acquire(3, 50), ACQ_QUEUED)
    assert_equal(l.next_deadline(), 110)
    var out = List[Int]()
    l.expire(109, out)
    assert_equal(len(out), 0)
    l.expire(110, out)
    assert_equal(len(out), 1)
    assert_equal(out[0], 2)
    assert_false(l.is_waiting(2))
    assert_equal(l.granted(2), -1)
    assert_equal(l.next_deadline(), 150)
    assert_equal(l.calls_failed, 1)
    # an expired waiter never receives a lease
    assert_equal(l.finish(s, 1, True, OUT_OK), 3)
    assert_equal(l.granted(2), -1)
    l.expire(1_000_000, out)
    assert_equal(len(out), 1, "a call that holds a lease does not expire")
    assert_equal(l.next_deadline(), -1)
    _inv(l, "expiry")


def test_waiter_cap_and_zero_wait_refuse_at_once() raises:
    var l = PgPoolLedger(1, 2, 1000)
    _ = l.acquire(1, 0)
    assert_equal(l.acquire(2, 0), ACQ_QUEUED)
    assert_equal(l.acquire(3, 0), ACQ_QUEUED)
    assert_equal(l.acquire(4, 0), ACQ_REFUSED, "waiter max_waiters + 1")
    assert_equal(l.waiting(), 2)
    assert_false(l.is_waiting(4))
    assert_equal(l.calls_failed, 1)
    _inv(l, "waiter cap")
    var nowait = PgPoolLedger(1, 8, 0)
    _ = nowait.acquire(1, 0)
    assert_equal(nowait.acquire(2, 0), ACQ_REFUSED, "max_wait_ms == 0")
    var noqueue = PgPoolLedger(1, 0, 1000)
    _ = noqueue.acquire(1, 0)
    assert_equal(noqueue.acquire(2, 0), ACQ_REFUSED, "max_waiters == 0")


def test_backoff_blocks_new_connections_only() raises:
    var l = PgPoolLedger(2, 8, 1000)
    var s = l.acquire(1, 0)
    l.connect_failed(1000)
    assert_equal(l.finish(s, 1, False, OUT_FAILED), -1)
    assert_equal(l.retry_at, 1050)
    assert_false(l.may_connect(1049))
    var opened = l.opened
    assert_equal(l.acquire(2, 1049), ACQ_REFUSED, "inside the window")
    assert_equal(l.opened, opened, "no slot is reserved inside the window")
    assert_equal(l.waiting(), 0, "and nobody waits for one")
    var t = l.acquire(3, 1050)
    assert_true(t >= 0, "the window is over")
    # doubling, capped at one second
    var want = [100, 200, 400, 800, 1000, 1000]
    for i in range(len(want)):
        l.connect_failed(5000)
        assert_equal(l.retry_at, 5000 + want[i])
    l.connect_ok()
    assert_true(l.may_connect(0), "a successful setup resets the backoff")
    l.connect_failed(9000)
    assert_equal(l.retry_at, 9050)
    # an idle connection is still leased inside the window
    assert_equal(l.finish(t, 3, True, OUT_OK), -1)
    assert_equal(l.acquire(4, 9001), t)
    assert_true(l.lease_live(t))
    _inv(l, "backoff")


def test_broken_connection_is_never_returned() raises:
    var l = PgPoolLedger(1, 8, 1000)
    var s = l.acquire(1, 0)
    l.mark_broken(s, 1)
    l.mark_broken(s, 1)
    assert_equal(l.broken, 1, "marked once")
    l.mark_broken(s, 2)
    assert_equal(l.broken, 1, "only by its owner")
    _inv(l, "broken")
    # even a finish that claims clean closes it
    assert_equal(l.finish(s, 1, True, OUT_FAILED), -1)
    assert_equal(l.broken, 0)
    assert_equal(l.idle, 0)
    assert_equal(l.closed, 1)
    var t = l.acquire(2, 0)
    assert_false(l.lease_live(t), "the next lease opens a new connection")
    assert_equal(l.opened, 2)
    # a dead idle connection is replaced without ending the call
    assert_equal(l.finish(t, 2, True, OUT_OK), -1)
    var u = l.acquire(3, 0)
    assert_true(l.lease_live(u))
    l.mark_broken(u, 3)
    assert_equal(l.finish(u, 3, False, OUT_NONE), -1)
    assert_equal(l.calls_ok + l.calls_failed, 2, "OUT_NONE counts no call")
    assert_false(l.lease_live(l.acquire(3, 0)))
    _inv(l, "replaced")


def test_cancels_are_counted_exactly_once() raises:
    """N calls, each cancelled in one of the ways a request is released:
    while leased (closed), while queued (leaves), or after a handoff it
    never used (passed on). Every acquire ends once."""
    comptime CAP = 3
    comptime N = 600
    var l = PgPoolLedger(CAP, 16, 1_000_000)
    var slot_of = List[Int](length=N + 1, fill=-1)
    var active = List[Int]()  # calls holding a lease or waiting
    var refused = 0
    var x = UInt64(0x9E3779B97F4A7C15)
    for call in range(1, N + 1):
        var r = l.acquire(call, call)
        if r == ACQ_REFUSED:
            refused += 1
        else:
            slot_of[call] = r
            active.append(call)
        _inv(l, "acquire")
        x ^= x << 13
        x ^= x >> 7
        x ^= x << 17
        if len(active) > 0 and (x % 3) != 0:
            var c = active.pop(Int(x >> 8) % len(active))
            var held = l.granted(c)
            var woken = -1
            if held >= 0:
                # leased: mid-flight (close) or untouched (pass it on)
                var clean = l.lease_live(held) and (x & 16) != 0
                woken = l.finish(held, c, clean, OUT_FAILED)
                assert_equal(l.finish(held, c, clean, OUT_FAILED), -1)
            else:
                assert_true(l.leave(c), "a queued call leaves once")
                assert_false(l.leave(c))
            if woken >= 0:
                assert_true(l.granted(woken) >= 0, "the woken call has it")
            assert_true(l.peak_open <= CAP)
            _inv(l, "cancel")
    # release the rest cleanly
    while len(active) > 0:
        var c = active.pop(0)
        var held = l.granted(c)
        if held >= 0:
            _ = l.finish(held, c, True, OUT_OK)
        else:
            _ = l.leave(c)
        _inv(l, "drain")
    assert_equal(l.leased, 0)
    assert_equal(l.waiting(), 0)
    assert_equal(l.idle, l.open)
    assert_equal(l.calls_ok + l.calls_failed, N, "every acquire ended once")
    assert_true(refused > 0 and l.closed > 0 and l.calls_ok > 0)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
