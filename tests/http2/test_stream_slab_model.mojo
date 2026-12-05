"""Model check of :class:`flare.http2.stream_slab.StreamSlab` against a
plain ``Dict``.

Stream ids on a long-lived HTTP/2 connection only grow (RFC 9113
sec 5.1.1), so the table sees ids far past any fixed array size, and
ids that are equal modulo a power of two are live at the same time.
These tests drive the slab with ids chosen to collide modulo 256 and
512 (raw and halved) and check every observable result against a
``Dict[Int, Int]`` reference: membership, reads, ``get``, ``pop``,
``len``, the active count, the ascending ready list, and the sets
returned by ``ids()`` and ``items()``.
"""

from std.collections import Dict
from std.testing import assert_equal, assert_false, assert_raises, assert_true

from flare.http2.stream_slab import SlabEntry, StreamSlab


struct Entry(Copyable, Defaultable, SlabEntry):
    """Small slab value: ``tag`` is the id it was stored under, so a
    read that returns another id's entry is caught."""

    var tag: Int
    var payload: Int

    def __init__(out self):
        self.tag = -1
        self.payload = 0

    def __init__(out self, tag: Int, payload: Int):
        self.tag = tag
        self.payload = payload

    def slab_active(self) -> Bool:
        return self.payload % 3 != 0

    def slab_ready(self) -> Bool:
        return self.payload % 5 == 0


struct Lcg:
    var state: UInt64

    def __init__(out self, seed: UInt64):
        self.state = seed

    def next(mut self) -> Int:
        self.state = self.state * 6364136223846793005 + 1442695040888963407
        return Int((self.state >> 33) & 0x7FFFFFFF)


def _check_against(
    slab: StreamSlab[Entry], model: Dict[Int, Int], probes: List[Int]
) raises:
    assert_equal(len(slab), len(model))
    var active = 0
    var ready = List[Int]()
    for e in model.items():
        var p = e.value
        if p % 3 != 0:
            active += 1
        if p % 5 == 0:
            ready.append(e.key)
    assert_equal(slab.active_count(), active)

    var got_ready = slab.ready_ids()
    assert_equal(len(got_ready), len(ready))
    for i in range(len(got_ready)):
        if i > 0:
            assert_true(got_ready[i - 1] < got_ready[i])
        assert_true(got_ready[i] in model)
        assert_equal(model[got_ready[i]] % 5, 0)

    var ids = slab.ids()
    assert_equal(len(ids), len(model))
    var seen = Dict[Int, Bool]()
    for i in range(len(ids)):
        assert_true(ids[i] in model)
        assert_false(ids[i] in seen)
        seen[ids[i]] = True

    var items = slab.items()
    assert_equal(len(items), len(model))
    for i in range(len(items)):
        var sid = items[i][0]
        assert_true(sid in model)
        assert_equal(items[i][1].tag, sid)
        assert_equal(items[i][1].payload, model[sid])

    for i in range(len(probes)):
        var sid = probes[i]
        if sid in model:
            assert_true(sid in slab)
            ref v = slab[sid]
            assert_equal(v.tag, sid)
            assert_equal(v.payload, model[sid])
            var g = slab.get(sid)
            assert_true(Bool(g))
            assert_equal(g.value().tag, sid)
        else:
            assert_false(sid in slab)
            assert_false(Bool(slab.get(sid)))
            with assert_raises():
                _ = slab[sid]


def _colliding_id(mut rng: Lcg) -> Int:
    """An id from a small set of residues spread over many multiples of
    256, so most ids share a slot with others under any array index of
    up to 256 slots taken from the raw or the halved id."""
    var residue = rng.next() % 6
    var base = 0
    if residue == 1:
        base = 1
    elif residue == 2:
        base = 3
    elif residue == 3:
        base = 255
    elif residue == 4:
        base = 129
    elif residue == 5:
        base = 2
    return base + 256 * (rng.next() % 48)


def test_random_operations_with_colliding_ids_match_a_dict() raises:
    """Inserts, overwrites and pops on ids that collide modulo 256 and
    512 give the same results as a ``Dict``, at every step."""
    var rng = Lcg(0x5EED)
    var slab = StreamSlab[Entry]()
    var model = Dict[Int, Int]()
    for step in range(6000):
        var sid = _colliding_id(rng)
        var op = rng.next() % 10
        if op < 5:
            var payload = rng.next() % 1000
            slab[sid] = Entry(sid, payload)
            model[sid] = payload
        elif op < 8:
            if sid in model:
                var v = slab.pop(sid)
                assert_equal(v.tag, sid)
                assert_equal(v.payload, model.pop(sid))
            else:
                with assert_raises():
                    _ = slab.pop(sid)
        else:
            assert_equal(sid in slab, sid in model)
        if step % 97 == 0:
            var probes = List[Int]()
            for _ in range(64):
                probes.append(_colliding_id(rng))
            _check_against(slab, model, probes)
    var probes = List[Int]()
    for _ in range(256):
        probes.append(_colliding_id(rng))
    _check_against(slab, model, probes)


def _check_counts(slab: StreamSlab[Entry], model: Dict[Int, Int]) raises:
    var active = 0
    var ready = List[Int]()
    for e in model.items():
        if e.value % 3 != 0:
            active += 1
        if e.value % 5 == 0:
            ready.append(e.key)
    sort(ready)
    assert_equal(slab.active_count(), active)
    var got = slab.ready_ids()
    assert_equal(len(got), len(ready))
    for i in range(len(got)):
        assert_equal(got[i], ready[i])


def test_random_in_place_edits_keep_counts_exact() raises:
    """In-place edits mixed with inserts, overwrites and pops on
    colliding ids: the active count and ready list equal a recount
    after every step, whether or not an edit is still open."""
    var rng = Lcg(0xED17)
    var slab = StreamSlab[Entry]()
    var model = Dict[Int, Int]()
    for step in range(6000):
        var sid = _colliding_id(rng)
        var op = rng.next() % 10
        if op < 3:
            var payload = rng.next() % 1000
            slab[sid] = Entry(sid, payload)
            model[sid] = payload
        elif op < 5:
            if sid in model:
                var v = slab.pop(sid)
                assert_equal(v.tag, sid)
                assert_equal(v.payload, model.pop(sid))
            else:
                with assert_raises():
                    _ = slab.pop(sid)
        else:
            if sid in model:
                var payload = rng.next() % 1000
                ref e = slab.edit(sid)
                assert_equal(e.tag, sid)
                e.payload = payload
                model[sid] = payload
            else:
                with assert_raises():
                    _ = slab.edit(sid)
        _check_counts(slab, model)
        if step % 97 == 0:
            var probes = List[Int]()
            for _ in range(64):
                probes.append(_colliding_id(rng))
            _check_against(slab, model, probes)


def test_sliding_window_of_odd_ids_matches_a_dict() raises:
    """The shape of a long-lived server connection: odd ids opened in
    order, a window of them open at once, some retained after they
    finish, the rest popped. 5000 ids, checked against a ``Dict``."""
    var slab = StreamSlab[Entry]()
    var model = Dict[Int, Int]()
    var window = 200
    for i in range(5000):
        var sid = 2 * i + 1
        slab[sid] = Entry(sid, 1)
        model[sid] = 1
        if i >= window:
            var old = 2 * (i - window) + 1
            if old % 7 == 0:
                # Kept, but finished: no longer active, not ready.
                slab[old] = Entry(old, 3)
                model[old] = 3
            else:
                var v = slab.pop(old)
                assert_equal(v.tag, old)
                _ = model.pop(old)
        if i % 5 == 0:
            # A request that completed: ready.
            slab[sid] = Entry(sid, 10)
            model[sid] = 10
        if i % 499 == 0:
            var probes = List[Int]()
            for k in range(-2, 520):
                if sid - 2 * k > 0:
                    probes.append(sid - 2 * k)
                probes.append(sid + 2 * k + 2)
            _check_against(slab, model, probes)
    var probes = List[Int]()
    for k in range(10002):
        probes.append(k)
    _check_against(slab, model, probes)


def test_entries_sharing_a_slot_never_alias() raises:
    """Ids 1, 257, 513, 769, 1025 and 2049 are live together; each read,
    overwrite and pop touches only its own entry."""
    var sids: List[Int] = [1, 257, 513, 769, 1025, 2049, 3, 515, 4099]
    var slab = StreamSlab[Entry]()
    for i in range(len(sids)):
        slab[sids[i]] = Entry(sids[i], 100 + i)
    assert_equal(len(slab), len(sids))
    for i in range(len(sids)):
        ref v = slab[sids[i]]
        assert_equal(v.tag, sids[i])
        assert_equal(v.payload, 100 + i)

    slab[513] = Entry(513, 7)
    ref r1 = slab[1]
    assert_equal(r1.payload, 100)
    ref r1025 = slab[1025]
    assert_equal(r1025.payload, 104)
    ref r513 = slab[513]
    assert_equal(r513.payload, 7)

    var popped = slab.pop(1)
    assert_equal(popped.tag, 1)
    assert_false(1 in slab)
    assert_true(513 in slab)
    assert_true(257 in slab)
    assert_true(1025 in slab)
    with assert_raises():
        _ = slab.pop(1)

    # The freed slot is reused by a later id without reviving the old one.
    slab[4097] = Entry(4097, 55)
    assert_false(1 in slab)
    assert_false(Bool(slab.get(1)))
    ref r4097 = slab[4097]
    assert_equal(r4097.tag, 4097)
    assert_equal(len(slab), len(sids))

    for i in range(1, len(sids)):
        var v = slab.pop(sids[i])
        assert_equal(v.tag, sids[i])
    var last = slab.pop(4097)
    assert_equal(last.payload, 55)
    assert_equal(len(slab), 0)
    assert_equal(slab.active_count(), 0)
    assert_equal(len(slab.ready_ids()), 0)
    assert_equal(len(slab.ids()), 0)


def test_counts_follow_overwrites_across_colliding_ids() raises:
    """Changing an entry's active or ready flags through an overwrite
    updates the counts for that id only, whichever id holds the slot."""
    var slab = StreamSlab[Entry]()
    slab[1] = Entry(1, 1)  # active
    slab[513] = Entry(513, 1)  # active
    slab[257] = Entry(257, 10)  # active and ready
    assert_equal(slab.active_count(), 3)
    var r = slab.ready_ids()
    assert_equal(len(r), 1)
    assert_equal(r[0], 257)

    slab[513] = Entry(513, 15)  # ready, not active
    assert_equal(slab.active_count(), 2)
    r = slab.ready_ids()
    assert_equal(len(r), 2)
    assert_equal(r[0], 257)
    assert_equal(r[1], 513)

    slab[1] = Entry(1, 3)  # neither
    assert_equal(slab.active_count(), 1)
    _ = slab.pop(257)
    assert_equal(slab.active_count(), 0)
    r = slab.ready_ids()
    assert_equal(len(r), 1)
    assert_equal(r[0], 513)
    _ = slab.pop(513)
    assert_equal(len(slab.ready_ids()), 0)
    assert_equal(len(slab), 1)


def test_large_and_zero_ids() raises:
    """Id 0 and ids near the 31-bit maximum are stored and read like any
    other, alongside ids that share their low bits."""
    var top = 0x7FFFFFFF
    var slab = StreamSlab[Entry]()
    slab[0] = Entry(0, 1)
    slab[top] = Entry(top, 2)
    slab[top - 256] = Entry(top - 256, 4)
    slab[255] = Entry(255, 5)
    assert_equal(len(slab), 4)
    ref a = slab[top]
    assert_equal(a.payload, 2)
    ref b = slab[top - 256]
    assert_equal(b.payload, 4)
    ref c = slab[255]
    assert_equal(c.payload, 5)
    ref d = slab[0]
    assert_equal(d.payload, 1)
    assert_false(top - 512 in slab)
    assert_false(511 in slab)
    _ = slab.pop(top)
    assert_false(top in slab)
    assert_true(top - 256 in slab)
    assert_true(255 in slab)


def main() raises:
    from std.testing import TestSuite

    TestSuite.discover_tests[__functions_in_module()]().run()
