"""Edge cases of ``flare.runtime.SharedCache`` that the acceptance file
(``test_cross_worker_ttl_cache_acceptance.mojo``) leaves open: the key
length limit, the per-put value limit, tiny configurations, TTL
saturation, eviction order and the ``Span`` overload.
"""

from std.testing import assert_equal, assert_false, assert_true
from std.testing import TestSuite

from flare.runtime import MAX_KEY_BYTES, SharedCache


def _filled(n: Int, seed: Int) -> List[UInt8]:
    var out = List[UInt8](capacity=n)
    for i in range(n):
        out.append(UInt8((seed * 31 + i * 7) & 0xFF))
    return out^


def _key(n: Int) -> String:
    var s = String("")
    for _ in range(n):
        s += "k"
    return s


def test_key_over_limit_is_rejected() raises:
    """A key longer than ``MAX_KEY_BYTES`` is rejected and misses, so a
    peer-chosen key cannot pin memory outside the byte cap. A key of
    exactly the limit is stored."""
    var c = SharedCache(max_entries=64, max_bytes=4096)
    var out = List[UInt8]()
    var at_limit = _key(MAX_KEY_BYTES)
    assert_true(c.put(at_limit, _filled(3, 1), 60_000))
    assert_true(c.get(at_limit, out))
    assert_equal(len(out), 3)
    var over = _key(MAX_KEY_BYTES + 1)
    assert_false(c.put(over, _filled(3, 1), 60_000))
    assert_false(c.get(over, out))
    assert_false(c.invalidate(over))


def test_keys_sharing_a_prefix_are_distinct() raises:
    """Keys are compared by length and bytes, not by prefix."""
    var c = SharedCache(max_entries=64, max_bytes=4096)
    var out = List[UInt8]()
    assert_true(c.put("user:1", _filled(1, 1), 60_000))
    assert_true(c.put("user:10", _filled(2, 2), 60_000))
    assert_true(c.put("", _filled(3, 3), 60_000))
    assert_true(c.get("user:1", out))
    assert_equal(len(out), 1)
    assert_true(c.get("user:10", out))
    assert_equal(len(out), 2)
    assert_true(c.get("", out))
    assert_equal(len(out), 3)
    assert_false(c.get("user:", out))


def test_value_limit_is_max_value_bytes() raises:
    """The largest value one put accepts is ``max_value_bytes()``: at
    least ``max_bytes // 16``, and exactly at the limit is stored while
    one byte more is rejected."""
    var c = SharedCache(max_entries=1024, max_bytes=16_000)
    var limit = c.max_value_bytes()
    assert_true(limit >= 1000 and limit <= 16_000)
    var out = List[UInt8]()
    assert_true(c.put("fit", _filled(limit, 5), 60_000))
    assert_true(c.get("fit", out))
    assert_equal(len(out), limit)
    assert_false(c.put("fit", _filled(limit + 1, 5), 60_000))
    assert_false(c.get("fit", out), "rejected put must drop the old value")


def test_tiny_caps_hold() raises:
    """Caps below the shard count still hold exactly: a one-entry cache
    keeps only the newest entry, a one-byte cache only one-byte values."""
    var out = List[UInt8]()
    var one = SharedCache(max_entries=1, max_bytes=64)
    for i in range(20):
        assert_true(one.put(String("a", i), _filled(4, i), 60_000))
        assert_true(one.get(String("a", i), out))
    var hits = 0
    for i in range(20):
        if one.get(String("a", i), out):
            hits += 1
    assert_equal(hits, 1)

    var byte = SharedCache(max_entries=64, max_bytes=1)
    assert_equal(byte.max_value_bytes(), 1)
    assert_false(byte.put("two", _filled(2, 1), 60_000))
    assert_true(byte.put("x", _filled(1, 1), 60_000))
    assert_true(byte.put("y", _filled(1, 2), 60_000))
    assert_false(byte.get("x", out), "the byte cap evicts the older entry")
    assert_true(byte.get("y", out))


def test_eviction_is_oldest_written_first() raises:
    """With one shard (``max_entries < 16``), a full cache drops entries
    in write order, and re-putting a key makes it the newest."""
    var c = SharedCache(max_entries=4, max_bytes=4096)
    var out = List[UInt8]()
    for i in range(4):
        assert_true(c.put(String("e", i), _filled(8, i), 60_000))
    assert_true(c.put("e0", _filled(8, 9), 60_000))  # e0 is now newest
    assert_true(c.put("e4", _filled(8, 4), 60_000))  # evicts e1
    assert_false(c.get("e1", out))
    assert_true(c.get("e0", out))
    assert_true(c.get("e2", out))
    assert_true(c.get("e3", out))
    assert_true(c.get("e4", out))


def test_huge_ttl_saturates() raises:
    """A TTL near ``Int.MAX`` must not wrap the deadline into the past."""
    var c = SharedCache(max_entries=16, max_bytes=4096)
    var out = List[UInt8]()
    assert_true(c.put("forever", _filled(2, 1), Int.MAX))
    assert_true(c.get("forever", out))
    assert_true(c.put("almost", _filled(2, 1), Int.MAX - 1))
    assert_true(c.get("almost", out))


def test_invalidate_reports_removal() raises:
    """``invalidate`` returns whether it removed an entry."""
    var c = SharedCache(max_entries=16, max_bytes=4096)
    assert_false(c.invalidate("absent"))
    assert_true(c.put("k", _filled(2, 1), 60_000))
    assert_true(c.invalidate("k"))
    assert_false(c.invalidate("k"))


def test_put_from_span_copies_the_bytes() raises:
    """The ``Span`` overload copies in: mutating the source afterwards
    does not change the cached value."""
    var c = SharedCache(max_entries=16, max_bytes=4096)
    var src = _filled(16, 7)
    assert_true(c.put("s", Span[UInt8, _](src)[4:8], 60_000))
    for i in range(len(src)):
        src[i] = UInt8(0)
    var out = List[UInt8]()
    assert_true(c.get("s", out))
    assert_equal(len(out), 4)
    for i in range(4):
        assert_equal(out[i], UInt8((7 * 31 + (4 + i) * 7) & 0xFF))


def test_many_stores_and_copies_are_released() raises:
    """Creating, filling, copying and dropping many stores is clean
    under ``-D ASSERT=all`` (each store is freed once, by its last
    copy)."""
    for round in range(200):
        var a = SharedCache(max_entries=256, max_bytes=1 << 16)
        for i in range(64):
            _ = a.put(String("k", i), _filled(32, i), 60_000)
        var b = a.copy()
        var d = b.copy()
        _ = a^
        _ = b^
        var out = List[UInt8]()
        assert_true(d.get(String("k", round % 64), out))


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
