"""Property tests for QUIC 0-RTT ``EarlyDataReplayGuard`` and ``EarlyDataStrikeSet``.

Verifies:
1. ``accepted_bytes`` never wraps ``UInt64`` and never exceeds ``max_bytes``,
   even when ``max_bytes`` is near ``UInt64.MAX`` and large payloads arrive.
2. Sliding anti-replay window rejects every duplicate and every packet older
   than ``highest_pn - 63``, and admits fresh packets within budget.
3. Rejected packets never mutate ``accepted_bytes`` or the replay window.
4. ``EarlyDataStrikeSet.strike`` saturates expiry at ``UInt64.MAX`` so a large
   ``now_ms`` never wraps the strike into an already-expired timestamp.
"""

from std.collections import Dict, List
from std.testing import TestSuite, assert_equal, assert_false, assert_true

from flare.quic._server_0rtt import EarlyDataReplayGuard, EarlyDataStrikeSet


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


def test_admit_near_u64_max_never_wraps() raises:
    var max_b = UInt64.MAX - UInt64(10)
    var g = EarlyDataReplayGuard(max_bytes=max_b)
    # Force accepted_bytes close to max_b without waiting for billions of calls.
    g.accepted_bytes = max_b - UInt64(50)
    # 100 bytes exceeds the 50-byte remaining budget; previously
    # (UInt64.MAX - 60) + 100 wrapped to 39 <= max_b and was admitted!
    assert_false(g.admit(UInt64(1), 100))
    assert_equal(g.accepted_bytes, max_b - UInt64(50))
    assert_false(g.any_seen)

    # Exact remaining budget is admitted cleanly.
    assert_true(g.admit(UInt64(1), 50))
    assert_equal(g.accepted_bytes, max_b)
    # Even 1 extra byte is refused without wrapping.
    assert_false(g.admit(UInt64(2), 1))
    assert_equal(g.accepted_bytes, max_b)


def test_strike_expiry_saturates_near_u64_max() raises:
    var s = EarlyDataStrikeSet(window_ms=UInt64(10_000))
    var near_max = UInt64.MAX - UInt64(500)
    assert_true(s.strike(String("odcid_hi"), near_max))
    # Without saturation, near_max + 10_000 wrapped to 9499 <= near_max and
    # immediately allowed a replay at the exact same timestamp!
    assert_false(s.strike(String("odcid_hi"), near_max))
    assert_false(s.strike(String("odcid_hi"), UInt64.MAX - UInt64(1)))


def test_replay_guard_matches_reference_model() raises:
    var rng = Rng(UInt64(0xDEAD_BEEF_CAFE_0123))
    for trial in range(40):
        var budget = UInt64(100 + rng.next_int(5000))
        var g = EarlyDataReplayGuard(max_bytes=budget)
        var seen = Dict[UInt64, Bool]()
        var ref_accepted = UInt64(0)
        var ref_highest = UInt64(0)
        var ref_any = False

        for _ in range(120):
            var pn = UInt64(rng.next_int(200))
            var plen = rng.next_int(600) - 20  # include negative lengths
            var got = g.admit(pn, plen)

            var want = False
            if plen >= 0 and UInt64(plen) <= budget - ref_accepted:
                if not ref_any:
                    want = True
                elif pn > ref_highest:
                    want = True
                elif ref_highest - pn < UInt64(64) and not (pn in seen):
                    want = True

            assert_equal(got, want)
            if want:
                ref_accepted += UInt64(plen)
                seen[pn] = True
                if not ref_any or pn > ref_highest:
                    ref_highest = pn
                ref_any = True
            assert_equal(g.accepted_bytes, ref_accepted)
            assert_true(g.accepted_bytes <= budget)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
