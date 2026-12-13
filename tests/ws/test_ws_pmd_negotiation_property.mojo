"""Property tests for RFC 7692 §7.1 ``negotiate_permessage_deflate``.

Verifies:
1. ``server_max_window_bits < 15`` or malformed / valueless values decline the
   offer (never silently upgraded to 15).
2. ``client_max_window_bits`` in 8..15 is honoured (not overwritten to 15),
   while out-of-range / leading-zero / non-numeric values decline the offer.
3. Fallback across comma-separated offers picks the first valid offer when
   earlier offers violate window-bits or parameter rules.
4. Unknown or duplicate parameters and values on ``*_no_context_takeover``
   decline the offer.
"""

from std.collections import List
from std.testing import TestSuite, assert_equal, assert_false, assert_true

from flare.ws.extensions import negotiate_permessage_deflate, parse_extensions
from flare.ws.permessage_deflate import PermessageDeflateConfig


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


def _enabled_cfg() -> PermessageDeflateConfig:
    var cfg = PermessageDeflateConfig()
    cfg.enabled = True
    return cfg^


def test_declines_server_max_window_bits_below_15_and_invalid() raises:
    var cfg = _enabled_cfg()
    for bits in range(8, 15):
        var hdr = String(
            "permessage-deflate; server_max_window_bits="
        ) + String(bits)
        var got = negotiate_permessage_deflate(parse_extensions(hdr), cfg)
        assert_false(Bool(got), "must decline " + hdr)

    # Missing value, out of range, leading zero, non-numeric all decline.
    var bad = List[String]()
    bad.append(String("permessage-deflate; server_max_window_bits"))
    bad.append(String("permessage-deflate; server_max_window_bits=7"))
    bad.append(String("permessage-deflate; server_max_window_bits=16"))
    bad.append(String("permessage-deflate; server_max_window_bits=015"))
    bad.append(String("permessage-deflate; server_max_window_bits=abc"))
    bad.append(String("permessage-deflate; client_max_window_bits=7"))
    bad.append(String("permessage-deflate; client_max_window_bits=16"))
    bad.append(String("permessage-deflate; client_max_window_bits=08"))
    bad.append(String("permessage-deflate; client_max_window_bits=bad"))
    bad.append(String("permessage-deflate; server_no_context_takeover=1"))
    bad.append(String("permessage-deflate; client_no_context_takeover=1"))
    bad.append(String("permessage-deflate; unknown_param=1"))
    bad.append(
        String(
            "permessage-deflate; client_max_window_bits=12;"
            " client_max_window_bits=12"
        )
    )
    for i in range(len(bad)):
        var got = negotiate_permessage_deflate(parse_extensions(bad[i]), cfg)
        assert_false(Bool(got), "must decline " + bad[i])


def test_honours_client_max_window_bits_and_falls_back_to_second_offer() raises:
    var cfg = _enabled_cfg()
    for bits in range(8, 16):
        var hdr = String(
            "permessage-deflate; client_max_window_bits="
        ) + String(bits)
        var got = negotiate_permessage_deflate(parse_extensions(hdr), cfg)
        assert_true(Bool(got), "should accept " + hdr)
        var neg = got.value()[1].copy()
        assert_equal(neg.client_max_window_bits, bits)
        assert_equal(neg.server_max_window_bits, 15)

    # First offer asks server_max_window_bits=9 (declined), second is default.
    var fallback_hdr = String(
        "permessage-deflate; server_max_window_bits=9,"
        " permessage-deflate; client_max_window_bits=11"
    )
    var got = negotiate_permessage_deflate(parse_extensions(fallback_hdr), cfg)
    assert_true(Bool(got))
    var neg = got.value()[1].copy()
    assert_equal(neg.client_max_window_bits, 11)
    assert_equal(neg.server_max_window_bits, 15)


def test_random_offers_respect_window_bits_contract() raises:
    var rng = Rng(UInt64(0x9E37_79B9_7F4A_7C15))
    var cfg = _enabled_cfg()
    for _ in range(500):
        var smw = rng.next_int(20)  # 0..19
        var cmw = rng.next_int(20)  # 0..19
        var hdr = (
            String("permessage-deflate; server_max_window_bits=")
            + String(smw)
            + String("; client_max_window_bits=")
            + String(cmw)
        )
        var got = negotiate_permessage_deflate(parse_extensions(hdr), cfg)
        var should_accept = (smw == 15) and (cmw >= 8 and cmw <= 15)
        assert_equal(Bool(got), should_accept)
        if should_accept:
            var neg = got.value()[1].copy()
            assert_equal(neg.server_max_window_bits, 15)
            assert_equal(neg.client_max_window_bits, cmw)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
