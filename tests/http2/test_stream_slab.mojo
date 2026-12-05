"""Tests for :class:`flare.http2.stream_slab.StreamSlab`.

The slab stores the streams of :class:`flare.http2.state.Connection`
with ``Dict`` semantics. Ids go to a ring of ``FAST_CAPACITY`` tagged
slots; an id whose slot is held by another id goes to an overflow
Dict. The tests force that second tier with colliding ids
(``sid`` and ``sid + 2 * FAST_CAPACITY`` share a slot).

Test coverage:

- Empty-state contract (``len`` / ``__contains__`` / ``get``).
- Insert into the fast tier; read it back.
- Insert into the overflow tier through a slot collision; read it
  back.
- ``__setitem__`` overwrites without double-counting in both tiers.
- ``pop`` clears the slot and returns the value; second ``pop`` on
  the same id raises.
- ``items`` / ``ids`` return every entry across both tiers.
- A long run of sequential ids with a sliding window stays in the
  fast tier.
- An overflow entry whose slot later frees is still overwritten and
  popped in the overflow tier.
- Negative ids and odd/even ids sharing a slot stay distinct.

Uses a trivial value struct ``StreamLike`` to exercise the
parametric ``S`` boundary without depending on the heavy
``flare.http2.state.Stream`` shape.
"""

from std.testing import assert_equal, assert_raises, assert_true

from flare.http2.stream_slab import SlabEntry, StreamSlab, FAST_CAPACITY


struct StreamLike(Copyable, Defaultable, SlabEntry):
    """Minimal stand-in for ``Stream`` so the slab tests don't have
    to construct full ``HpackHeader`` lists or flow-control state.
    """

    var id: Int
    var payload: Int

    def __init__(out self):
        self.id = 0
        self.payload = 0

    def __init__(out self, id: Int, payload: Int):
        self.id = id
        self.payload = payload

    def slab_active(self) -> Bool:
        return self.payload % 2 == 1

    def slab_ready(self) -> Bool:
        return self.payload >= 10


def test_empty_slab_is_empty() raises:
    var slab = StreamSlab[StreamLike]()
    assert_equal(len(slab), 0)
    assert_true(not (0 in slab))
    assert_true(not (1 in slab))
    assert_true(not (1 + LAP in slab))
    assert_true(not Bool(slab.get(0)))
    assert_true(not Bool(slab.get(1 + LAP)))


def test_fast_tier_roundtrip() raises:
    var slab = StreamSlab[StreamLike]()
    slab[1] = StreamLike(id=1, payload=42)
    slab[3] = StreamLike(id=3, payload=43)
    slab[5] = StreamLike(id=5, payload=44)

    assert_equal(len(slab), 3)
    assert_true(1 in slab)
    assert_true(3 in slab)
    assert_true(5 in slab)
    assert_true(not (7 in slab))

    ref s1 = slab[1]
    assert_equal(s1.id, 1)
    assert_equal(s1.payload, 42)

    ref s3 = slab[3]
    assert_equal(s3.payload, 43)


comptime LAP = 2 * FAST_CAPACITY
"""Id distance at which two ids of the same parity share a slot."""


def test_overflow_tier_roundtrip() raises:
    var slab = StreamSlab[StreamLike]()
    var big = 101 + LAP
    slab[101] = StreamLike(id=101, payload=1)
    slab[big] = StreamLike(id=big, payload=99)

    assert_equal(len(slab), 2)
    assert_equal(slab.overflow_count, 1)
    assert_true(big in slab)
    assert_true(not (big - 2 in slab))
    assert_true(not (101 + 2 * LAP in slab))

    ref got = slab[big]
    assert_equal(got.id, big)
    assert_equal(got.payload, 99)
    ref owner = slab[101]
    assert_equal(owner.payload, 1)


def test_both_tiers_coexist() raises:
    var slab = StreamSlab[StreamLike]()
    slab[1] = StreamLike(id=1, payload=10)
    slab[1 + LAP] = StreamLike(id=1 + LAP, payload=20)

    assert_equal(len(slab), 2)
    assert_equal(slab.fast_count, 1)
    assert_equal(slab.overflow_count, 1)
    ref fast = slab[1]
    assert_equal(fast.payload, 10)
    ref slow = slab[1 + LAP]
    assert_equal(slow.payload, 20)


def test_overwrite_does_not_double_count() raises:
    var slab = StreamSlab[StreamLike]()
    slab[3] = StreamLike(id=3, payload=1)
    assert_equal(len(slab), 1)

    slab[3] = StreamLike(id=3, payload=2)
    assert_equal(len(slab), 1)
    ref got = slab[3]
    assert_equal(got.payload, 2)

    var big = 3 + LAP
    slab[big] = StreamLike(id=big, payload=10)
    assert_equal(len(slab), 2)
    slab[big] = StreamLike(id=big, payload=20)
    assert_equal(len(slab), 2)
    ref got_big = slab[big]
    assert_equal(got_big.payload, 20)


def test_getitem_on_missing_raises() raises:
    var slab = StreamSlab[StreamLike]()
    with assert_raises():
        _ = slab[1]
    with assert_raises():
        _ = slab[1 + LAP]


def test_get_returns_optional() raises:
    var slab = StreamSlab[StreamLike]()
    slab[1] = StreamLike(id=1, payload=99)

    var present = slab.get(1)
    assert_true(Bool(present))
    assert_equal(present.value().payload, 99)

    var missing = slab.get(2)
    assert_true(not Bool(missing))


def test_pop_clears_slot() raises:
    var slab = StreamSlab[StreamLike]()
    slab[1] = StreamLike(id=1, payload=42)
    slab[1 + LAP] = StreamLike(id=1 + LAP, payload=43)
    assert_equal(len(slab), 2)

    var popped = slab.pop(1)
    assert_equal(popped.payload, 42)
    assert_equal(len(slab), 1)
    assert_true(not (1 in slab))

    var popped_overflow = slab.pop(1 + LAP)
    assert_equal(popped_overflow.payload, 43)
    assert_equal(len(slab), 0)

    with assert_raises():
        _ = slab.pop(1)
    with assert_raises():
        _ = slab.pop(1 + LAP)


def test_items_lists_everything() raises:
    var slab = StreamSlab[StreamLike]()
    slab[1] = StreamLike(id=1, payload=1)
    slab[5] = StreamLike(id=5, payload=2)
    slab[1 + LAP] = StreamLike(id=1 + LAP, payload=3)
    slab[5 + LAP] = StreamLike(id=5 + LAP, payload=4)

    var pairs = slab.items()
    assert_equal(len(pairs), 4)
    var seen_payload_sum = 0
    for p in pairs:
        seen_payload_sum += p[1].payload
    assert_equal(seen_payload_sum, 10)


def test_ids_lists_both_tiers() raises:
    var slab = StreamSlab[StreamLike]()
    slab[5] = StreamLike(id=5, payload=0)
    slab[1] = StreamLike(id=1, payload=0)
    slab[1 + LAP] = StreamLike(id=1 + LAP, payload=0)
    _ = slab.pop(5)
    var ids = slab.ids()
    assert_equal(len(ids), 2)
    assert_equal(ids[0], 1)
    assert_equal(ids[1], 1 + LAP)


def test_stress_roundtrip() raises:
    # 200 consecutive ids of both parities: each odd id shares a slot
    # with its even neighbour, so half land in each tier. Insert and
    # then pop; the slab must return to empty without leaking the
    # internal counts.
    var slab = StreamSlab[StreamLike]()
    var n = 200
    for i in range(n):
        slab[i] = StreamLike(id=i, payload=i * 7)

    assert_equal(len(slab), n)
    for i in range(n):
        assert_true(i in slab)
        ref got = slab[i]
        assert_equal(got.payload, i * 7)

    assert_equal(slab.overflow_count, n // 2)
    for i in range(n):
        var popped = slab.pop(i)
        assert_equal(popped.payload, i * 7)
    assert_equal(len(slab), 0)
    assert_equal(slab.fast_count, 0)
    assert_equal(slab.overflow_count, 0)


def test_long_lived_window_stays_in_fast_tier() raises:
    """Sequential odd ids with a sliding window of 200 live entries,
    as on a long-lived connection, never spill to the overflow tier
    once ids pass the first lap of the ring."""
    var slab = StreamSlab[StreamLike]()
    var window = 200
    for k in range(5000):
        var sid = 2 * k + 1
        slab[sid] = StreamLike(id=sid, payload=k)
        if k >= window:
            var old = 2 * (k - window) + 1
            var popped = slab.pop(old)
            assert_equal(popped.id, old)
            assert_true(not (old in slab))
        ref got = slab[sid]
        assert_equal(got.payload, k)
        assert_equal(slab.overflow_count, 0)
    assert_equal(len(slab), window)
    assert_equal(slab.fast_count, window)


def test_spilled_entry_stays_in_overflow_after_slot_frees() raises:
    """An id that went to the overflow tier is overwritten and popped
    there even after the slot it collided on is released, so it is
    never present in both tiers."""
    var slab = StreamSlab[StreamLike]()
    var spilled = 1 + LAP
    slab[1] = StreamLike(id=1, payload=1)
    slab[spilled] = StreamLike(id=spilled, payload=2)
    _ = slab.pop(1)
    assert_equal(slab.fast_count, 0)
    assert_equal(slab.overflow_count, 1)

    slab[spilled] = StreamLike(id=spilled, payload=12)
    assert_equal(len(slab), 1)
    assert_equal(slab.fast_count, 0)
    ref got = slab[spilled]
    assert_equal(got.payload, 12)
    assert_equal(slab.ready_ids()[0], spilled)

    var popped = slab.pop(spilled)
    assert_equal(popped.payload, 12)
    assert_equal(len(slab), 0)
    assert_true(not (spilled in slab))
    assert_true(not Bool(slab.get(spilled)))
    assert_equal(len(slab.ids()), 0)
    assert_equal(len(slab.ready_ids()), 0)
    with assert_raises():
        _ = slab.pop(spilled)


def test_pop_leaves_no_old_value_in_the_slot() raises:
    """A popped slot holds a default value, so nothing of the old
    stream stays in memory for the next id that maps there."""
    var slab = StreamSlab[StreamLike]()
    slab[1] = StreamLike(id=1, payload=77)
    _ = slab.pop(1)
    assert_equal(slab.fast[0].id, 0)
    assert_equal(slab.fast[0].payload, 0)
    assert_equal(slab.fast_sid[0], -1)
    slab[1 + LAP] = StreamLike(id=1 + LAP, payload=5)
    assert_equal(slab.overflow_count, 0)
    ref got = slab[1 + LAP]
    assert_equal(got.payload, 5)
    assert_true(not (1 in slab))


def test_negative_id_is_never_in_an_empty_slot() raises:
    var slab = StreamSlab[StreamLike]()
    assert_true(not (-1 in slab))
    assert_true(not Bool(slab.get(-1)))
    with assert_raises():
        _ = slab[-1]
    slab[-1] = StreamLike(id=-1, payload=5)
    assert_true(-1 in slab)
    assert_equal(slab.fast_count, 0)
    assert_true(not (FAST_CAPACITY * 2 - 1 in slab))
    _ = slab.pop(-1)
    assert_equal(len(slab), 0)


def test_odd_and_even_ids_sharing_a_slot_stay_distinct() raises:
    var slab = StreamSlab[StreamLike]()
    slab[3] = StreamLike(id=3, payload=30)
    slab[2] = StreamLike(id=2, payload=20)
    assert_equal(len(slab), 2)
    ref odd = slab[3]
    assert_equal(odd.payload, 30)
    ref even = slab[2]
    assert_equal(even.payload, 20)
    _ = slab.pop(3)
    assert_true(not (3 in slab))
    assert_true(2 in slab)
    ref still = slab[2]
    assert_equal(still.payload, 20)


def test_active_and_ready_track_every_write() raises:
    """The tracked count and ready list equal a full recount after
    inserts, overwrites and pops in both tiers."""
    var slab = StreamSlab[StreamLike]()
    var ids = [3, 1, 3 + LAP, 7, 1 + LAP]
    for i in range(len(ids)):
        slab[ids[i]] = StreamLike(ids[i], 11)
    slab[7] = StreamLike(7, 2)
    slab[3 + LAP] = StreamLike(3 + LAP, 13)
    _ = slab.pop(3)
    _ = slab.pop(1 + LAP)
    var active = 0
    var ready = List[Int]()
    for entry in slab.items():
        if entry[1].slab_active():
            active += 1
        if entry[1].slab_ready():
            ready.append(entry[0])
    assert_equal(slab.active_count(), active)
    assert_equal(slab.active_count(), 2)
    var got = slab.ready_ids()
    assert_equal(len(got), len(ready))
    assert_equal(got[0], 1)
    assert_equal(got[1], 3 + LAP)


def _recount(slab: StreamSlab[StreamLike]) -> Tuple[Int, List[Int]]:
    var active = 0
    var ready = List[Int]()
    for entry in slab.items():
        if entry[1].slab_active():
            active += 1
        if entry[1].slab_ready():
            ready.append(entry[0])
    sort(ready)
    return (active, ready^)


def _assert_books(slab: StreamSlab[StreamLike]) raises:
    var want = _recount(slab)
    assert_equal(slab.active_count(), want[0])
    var got = slab.ready_ids()
    assert_equal(len(got), len(want[1]))
    for i in range(len(got)):
        assert_equal(got[i], want[1][i])


def test_edit_changes_the_value_in_place_in_both_tiers() raises:
    """``edit`` reaches the entry stored under the id, in the fast tier
    and in the overflow tier, and leaves the id sharing its slot alone."""
    var slab = StreamSlab[StreamLike]()
    slab[1] = StreamLike(1, 2)
    slab[1 + LAP] = StreamLike(1 + LAP, 4)
    ref a = slab.edit(1)
    a.payload = 11
    _assert_books(slab)
    ref b = slab.edit(1 + LAP)
    b.payload = 13
    _assert_books(slab)
    assert_equal(slab[1].payload, 11)
    assert_equal(slab[1].id, 1)
    assert_equal(slab[1 + LAP].payload, 13)
    assert_equal(slab[1 + LAP].id, 1 + LAP)
    assert_equal(slab.active_count(), 2)
    assert_equal(len(slab.ready_ids()), 2)


def test_edit_of_an_absent_id_raises_and_opens_nothing() raises:
    var slab = StreamSlab[StreamLike]()
    slab[3] = StreamLike(3, 1)
    with assert_raises(contains="unknown stream id"):
        _ = slab.edit(5)
    with assert_raises(contains="unknown stream id"):
        _ = slab.edit(3 + LAP)
    assert_equal(slab.edit_sid, -1)
    _assert_books(slab)


def test_an_open_edit_is_settled_by_every_write() raises:
    """The count and ready list match a recount while an edit is open,
    and after the next ``pop``, ``__setitem__`` or ``edit`` settles it."""
    var slab = StreamSlab[StreamLike]()
    slab[1] = StreamLike(1, 0)
    slab[3] = StreamLike(3, 0)
    slab[5] = StreamLike(5, 0)
    # Open an edit that makes 3 active and ready, then pop another id.
    ref e3 = slab.edit(3)
    e3.payload = 11
    _assert_books(slab)
    _ = slab.pop(5)
    assert_equal(slab.edit_sid, -1)
    _assert_books(slab)
    # An edit, then an overwrite of the same id.
    ref e1 = slab.edit(1)
    e1.payload = 13
    slab[1] = StreamLike(1, 2)
    _assert_books(slab)
    # An edit, then a pop of the edited id.
    ref e3b = slab.edit(3)
    e3b.payload = 0
    _assert_books(slab)
    _ = slab.pop(3)
    _assert_books(slab)
    # An edit followed by another edit.
    slab[7] = StreamLike(7, 0)
    ref e1b = slab.edit(1)
    e1b.payload = 15
    ref e7 = slab.edit(7)
    e7.payload = 1
    _assert_books(slab)
    assert_equal(slab.active_count(), 2)
    assert_equal(len(slab.ready_ids()), 1)
    assert_equal(slab.ready_ids()[0], 1)


def test_a_copied_slab_keeps_its_open_edit() raises:
    var slab = StreamSlab[StreamLike]()
    slab[1] = StreamLike(1, 0)
    ref e = slab.edit(1)
    e.payload = 11
    var copy = slab.copy()
    _assert_books(copy)
    _ = copy.pop(1)
    _assert_books(copy)
    assert_equal(copy.active_count(), 0)
    _assert_books(slab)
    assert_equal(slab.active_count(), 1)


def main() raises:
    test_edit_changes_the_value_in_place_in_both_tiers()
    test_edit_of_an_absent_id_raises_and_opens_nothing()
    test_an_open_edit_is_settled_by_every_write()
    test_a_copied_slab_keeps_its_open_edit()
    test_empty_slab_is_empty()
    test_fast_tier_roundtrip()
    test_overflow_tier_roundtrip()
    test_both_tiers_coexist()
    test_overwrite_does_not_double_count()
    test_getitem_on_missing_raises()
    test_get_returns_optional()
    test_pop_clears_slot()
    test_items_lists_everything()
    test_ids_lists_both_tiers()
    test_stress_roundtrip()
    test_active_and_ready_track_every_write()
    test_long_lived_window_stays_in_fast_tier()
    test_spilled_entry_stays_in_overflow_after_slot_frees()
    test_pop_leaves_no_old_value_in_the_slot()
    test_negative_id_is_never_in_an_empty_slot()
    test_odd_and_even_ids_sharing_a_slot_stay_distinct()
    print("test_stream_slab: 21 passed")
