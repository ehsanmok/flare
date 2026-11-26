"""Unit tests for the deferred-response accounting kernel
(``flare.http._park_ledger.ParkLedger``): limits, exactly-once terminals,
stale and coalesced wakes, connection close, drain, and the conservation
identity over seeded random event traces."""

from std.testing import TestSuite, assert_equal, assert_false, assert_true

from flare.http._park_ledger import (
    PARK_END_COMPLETED,
    PARK_END_ERROR,
    PARK_END_PEER,
    PARK_END_SHUTDOWN,
    PARK_END_TIMEOUT,
    PARK_REJECT,
    ParkLedger,
)


def _conserved(l: ParkLedger) -> Bool:
    return (
        l.admitted
        == l.completed
        + l.released_peer
        + l.released_timeout
        + l.released_shutdown
        + l.released_error
        + l.parked
    )


def _live_count(l: ParkLedger) -> Int:
    var n = 0
    for i in range(len(l.live)):
        if l.live[i]:
            n += 1
    return n


def test_admit_queues_the_first_poll() raises:
    var l = ParkLedger(4, 2)
    var s = l.admit(7)
    assert_true(s >= 0)
    assert_equal(l.parked, 1)
    assert_equal(l.admitted, 1)
    var slots = List[Int]()
    var gens = List[Int]()
    l.take_ready(slots, gens)
    assert_equal(len(slots), 1)
    assert_equal(slots[0], s)
    assert_true(l.begin_poll(slots[0], gens[0]))
    # Taken once: the same entry is not due twice.
    assert_false(l.begin_poll(slots[0], gens[0]))


def test_worker_limit_rejects_and_changes_nothing_else() raises:
    var l = ParkLedger(2, 2)
    _ = l.admit(1)
    _ = l.admit(2)
    assert_equal(l.admit(3), PARK_REJECT)
    assert_equal(l.rejected, 1)
    assert_equal(l.parked, 2)
    assert_equal(l.admitted, 2)
    assert_equal(len(l.live), 2)
    assert_true(_conserved(l))


def test_conn_limit_rejects_only_that_connection() raises:
    var l = ParkLedger(8, 2)
    _ = l.admit(5)
    _ = l.admit(5)
    assert_equal(l.admit(5), PARK_REJECT)
    assert_true(l.admit(6) >= 0)
    assert_equal(l.rejected, 1)
    assert_equal(l.parked, 3)


def test_finish_is_exactly_once() raises:
    var l = ParkLedger(4, 4)
    var s = l.admit(1)
    var g = l.gen[s]
    assert_true(l.finish(s, g, PARK_END_COMPLETED))
    assert_false(l.finish(s, g, PARK_END_COMPLETED))
    assert_false(l.finish(s, g, PARK_END_PEER))
    assert_equal(l.completed, 1)
    assert_equal(l.released_peer, 0)
    assert_equal(l.parked, 0)
    assert_true(_conserved(l))


def test_each_reason_has_its_counter() raises:
    var l = ParkLedger(8, 8)
    var reasons = [
        PARK_END_COMPLETED,
        PARK_END_PEER,
        PARK_END_TIMEOUT,
        PARK_END_SHUTDOWN,
        PARK_END_ERROR,
    ]
    for i in range(len(reasons)):
        var s = l.admit(i)
        assert_true(l.finish(s, l.gen[s], reasons[i]))
    assert_equal(l.completed, 1)
    assert_equal(l.released_peer, 1)
    assert_equal(l.released_timeout, 1)
    assert_equal(l.released_shutdown, 1)
    assert_equal(l.released_error, 1)
    assert_equal(l.parked, 0)
    assert_true(_conserved(l))


def test_stale_wake_is_counted_and_never_reaches_a_reused_slot() raises:
    var l = ParkLedger(1, 1)
    var s = l.admit(1)
    var g = l.gen[s]
    assert_true(l.finish(s, g, PARK_END_COMPLETED))
    # The slot is reused by another request.
    var s2 = l.admit(2)
    assert_equal(s2, s)
    assert_true(l.gen[s2] != g)
    var slots = List[Int]()
    var gens = List[Int]()
    l.take_ready(slots, gens)
    assert_true(l.begin_poll(s2, l.gen[s2]))
    # A wake carrying the old generation is a counted no-op.
    assert_false(l.wake(s, g))
    assert_equal(l.stale_wakes, 1)
    assert_false(l.queued[s2])
    assert_equal(len(l.ready), 0)
    assert_false(l.wake(99, 1))
    assert_false(l.wake(-1, 1))
    assert_equal(l.stale_wakes, 3)


def test_wakes_coalesce_until_the_poll() raises:
    var l = ParkLedger(4, 4)
    var s = l.admit(1)
    var g = l.gen[s]
    var slots = List[Int]()
    var gens = List[Int]()
    l.take_ready(slots, gens)
    assert_true(l.begin_poll(s, g))
    assert_true(l.wake(s, g))
    assert_true(l.wake(s, g))
    assert_true(l.wake(s, g))
    assert_equal(len(l.ready), 1)
    l.take_ready(slots, gens)
    assert_equal(len(slots), 1)
    assert_true(l.begin_poll(slots[0], gens[0]))
    # A wake during the poll queues the next one.
    assert_true(l.wake(s, g))
    assert_equal(len(l.ready), 1)
    assert_equal(l.stale_wakes, 0)


def test_a_queue_entry_of_an_ended_request_is_not_polled() raises:
    var l = ParkLedger(4, 4)
    var s = l.admit(1)
    var g = l.gen[s]
    # Ended (peer close) while its first poll is still queued, then the
    # slot is reused: the old entry must not poll the new tenant twice.
    assert_true(l.finish(s, g, PARK_END_PEER))
    var s2 = l.admit(2)
    assert_equal(s2, s)
    var slots = List[Int]()
    var gens = List[Int]()
    l.take_ready(slots, gens)
    var polls = 0
    for i in range(len(slots)):
        if l.begin_poll(slots[i], gens[i]):
            polls += 1
    assert_equal(polls, 1)


def test_close_conn_releases_all_of_that_connection_only() raises:
    var l = ParkLedger(8, 4)
    _ = l.admit(1)
    var other = l.admit(2)
    _ = l.admit(1)
    _ = l.admit(1)
    var gone = l.close_conn(1)
    assert_equal(len(gone), 3)
    assert_equal(l.released_peer, 3)
    assert_equal(l.parked, 1)
    assert_true(l.live[other])
    assert_equal(len(l.close_conn(1)), 0)
    assert_equal(len(l.close_conn(42)), 0)
    assert_equal(l.released_peer, 3)
    # The connection's count is back to zero: it can park again.
    assert_true(l.admit(1) >= 0)
    assert_true(_conserved(l))


def test_drain_deadline_releases_everything() raises:
    var l = ParkLedger(8, 8)
    for c in range(5):
        _ = l.admit(c)
    var s = l.admit(9)
    assert_true(l.finish(s, l.gen[s], PARK_END_COMPLETED))
    var gone = l.drain_deadline()
    assert_equal(len(gone), 5)
    assert_equal(l.released_shutdown, 5)
    assert_equal(l.parked, 0)
    assert_equal(_live_count(l), 0)
    assert_equal(len(l.drain_deadline()), 0)
    assert_true(_conserved(l))


def test_random_traces_keep_the_invariants() raises:
    """Seeded random events: after each one the gauge matches the live
    slots, both limits hold, and the conservation identity holds."""
    for seed in range(1, 41):
        var cap = 1 + seed % 7
        var per_conn = 1 + seed % 3
        var l = ParkLedger(cap, per_conn)
        var handles_slot = List[Int]()
        var handles_gen = List[Int]()
        var s = UInt64(seed) * 6364136223846793005 + 1442695040888963407
        for _ in range(400):
            s = s * 6364136223846793005 + 1442695040888963407
            var r = Int((s >> 33) % 100)
            var pick = Int((s >> 20) % 64)
            if r < 40:
                var slot = l.admit(pick % 5)
                if slot >= 0:
                    handles_slot.append(slot)
                    handles_gen.append(l.gen[slot])
            elif r < 70 and len(handles_slot) > 0:
                var i = pick % len(handles_slot)
                _ = l.finish(handles_slot[i], handles_gen[i], pick % 5)
            elif r < 85 and len(handles_slot) > 0:
                var i = pick % len(handles_slot)
                _ = l.wake(handles_slot[i], handles_gen[i])
            elif r < 93:
                _ = l.close_conn(pick % 5)
            elif r < 96:
                _ = l.drain_deadline()
            else:
                var slots = List[Int]()
                var gens = List[Int]()
                l.take_ready(slots, gens)
                for i in range(len(slots)):
                    _ = l.begin_poll(slots[i], gens[i])
            assert_true(_conserved(l), "conservation broken")
            assert_equal(l.parked, _live_count(l))
            assert_true(l.parked <= cap)
            var total = 0
            for kv in l.per_conn.items():
                assert_true(kv.value >= 1 and kv.value <= per_conn)
                total += kv.value
            assert_equal(total, l.parked)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
