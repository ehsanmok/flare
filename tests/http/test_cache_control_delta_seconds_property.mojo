"""Property test for RFC 9111 §1.2.2 delta-seconds parsing in Cache-Control.

Numeric directives (``max-age``, ``s-maxage``, ``stale-while-revalidate``,
``stale-if-error``) must never wrap ``Int64`` negative or to a small
positive value on large digit strings (20+ digits). All-digit inputs
saturate at ``2^31 - 1`` (2_147_483_647); any non-digit byte causes the
directive to be dropped (``None``), even after saturation would occur.
"""

from std.collections import List, Optional
from std.testing import TestSuite, assert_equal, assert_false, assert_true

from flare.http import HeaderMap
from flare.http.cache import is_fresh, parse_cache_control


comptime _MAX_DELTA: Int = 2_147_483_647


struct Rng(Movable):
    var state: UInt64

    def __init__(out self, seed: UInt64):
        self.state = seed

    def next_u64(mut self) -> UInt64:
        var x = self.state
        x ^= x << 13
        x ^= x >> 7
        x ^= x << 17
        self.state = x
        return x

    def next_int(mut self, bound: Int) -> Int:
        return Int(self.next_u64() % UInt64(bound))


def _ref_delta_seconds(s: String) -> Optional[Int]:
    """Reference oracle for RFC 9111 §1.2.2 delta-seconds saturation."""
    var b = s.as_bytes()
    var n = len(b)
    if n == 0:
        return Optional[Int]()
    var acc = 0
    for i in range(n):
        var c = b[i]
        if c < UInt8(ord("0")) or c > UInt8(ord("9")):
            return Optional[Int]()
        var d = Int(c) - ord("0")
        if acc > (_MAX_DELTA - d) // 10:
            acc = _MAX_DELTA
        else:
            acc = acc * 10 + d
    return Optional[Int](acc)


def test_exact_boundary_and_overflow_saturation() raises:
    # Exact values around 2^31 - 1.
    var cc0 = parse_cache_control(String("max-age=0"))
    assert_equal(cc0.max_age.value(), 0)

    var cc_max = parse_cache_control(String("max-age=2147483647"))
    assert_equal(cc_max.max_age.value(), _MAX_DELTA)

    var cc_over = parse_cache_control(String("max-age=2147483648"))
    assert_equal(cc_over.max_age.value(), _MAX_DELTA)

    # 20-digit value that previously wrapped Int64 negative.
    var cc_wrap_neg = parse_cache_control(
        String("max-age=99999999999999999999")
    )
    assert_true(Bool(cc_wrap_neg.max_age))
    assert_equal(cc_wrap_neg.max_age.value(), _MAX_DELTA)

    # 30-digit value across all four numeric directives.
    var cc_all = parse_cache_control(
        String(
            "max-age=18446744073709551616,"
            " s-maxage=9223372036854775808,"
            " stale-while-revalidate=999999999999999999999999999999,"
            " stale-if-error=000000000000000000000000000042"
        )
    )
    assert_equal(cc_all.max_age.value(), _MAX_DELTA)
    assert_equal(cc_all.s_maxage.value(), _MAX_DELTA)
    assert_equal(cc_all.stale_while_revalidate.value(), _MAX_DELTA)
    assert_equal(cc_all.stale_if_error.value(), 42)

    # Trailing non-digit after overflow must still be rejected as invalid.
    var cc_bad = parse_cache_control(String("max-age=99999999999999999999abc"))
    assert_false(Bool(cc_bad.max_age))

    # Huge max-age remains fresh under is_fresh rather than turning negative.
    assert_true(
        is_fresh(
            cc_wrap_neg,
            Int64(0),
            Optional[Int64](),
            HeaderMap(),
            UInt64(3600_000),
        )
    )


def test_random_delta_seconds_match_reference() raises:
    var rng = Rng(UInt64(0xCAFE_BABE_1234_5678))
    var directives = List[String]()
    directives.append(String("max-age"))
    directives.append(String("s-maxage"))
    directives.append(String("stale-while-revalidate"))
    directives.append(String("stale-if-error"))

    for trial in range(600):
        var mode = rng.next_int(5)
        var val = String()
        if mode == 0:
            # 1..10 digits (around 32-bit boundary)
            var dlen = 1 + rng.next_int(10)
            for _ in range(dlen):
                val += chr(ord("0") + rng.next_int(10))
        elif mode == 1:
            # 18..40 digits (Int64 wrap zone)
            var dlen = 18 + rng.next_int(23)
            for _ in range(dlen):
                val += chr(ord("0") + rng.next_int(10))
        elif mode == 2:
            # Overflow digits + trailing junk
            var dlen = 12 + rng.next_int(15)
            for _ in range(dlen):
                val += chr(ord("0") + rng.next_int(10))
            val += "x"
        elif mode == 3:
            # Leading zeros + digits
            var zlen = 1 + rng.next_int(25)
            for _ in range(zlen):
                val += "0"
            var dlen = rng.next_int(12)
            for _ in range(dlen):
                val += chr(ord("0") + rng.next_int(10))
        else:
            # Negative or non-digit prefix
            val = "-" + String(rng.next_int(100_000))

        var expected = _ref_delta_seconds(val)
        var dname = directives[trial % 4]
        var hdr = dname + "=" + val
        var cc = parse_cache_control(hdr)
        var got: Optional[Int]
        var which = trial % 4
        if which == 0:
            got = cc.max_age
        elif which == 1:
            got = cc.s_maxage
        elif which == 2:
            got = cc.stale_while_revalidate
        else:
            got = cc.stale_if_error

        assert_equal(Bool(got), Bool(expected))
        if expected:
            assert_true(got.value() >= 0)
            assert_true(got.value() <= _MAX_DELTA)
            assert_equal(got.value(), expected.value())


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
