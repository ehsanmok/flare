"""Deterministic property tests for HPACK and HTTP/2 header validation.

Covers five historical RFC 7541 / RFC 9113 defects:
  * HPACK-02 (937e9462): ``HpackDecoder.decode`` charges EVERY decoded
    field (including the final field of a block) against ``budget``.
  * HPACK-01 (c165c9a1 / 98b092d2): HPACK encoder/decoder round-trips
    arbitrary header lists with Huffman H=0 and H=1 without corruption.
  * HPACK-03 (0394449e): ``Http2Connection.with_config`` keeps decoder
    ``max_size == 4096`` until the peer's dynamic table size update while
    capping updates at ``settings_max_size``.
  * H2-10 (585cf26b): ``validate_request_fields`` rejects non-ASCII
    (>= 0x80), DEL (0x7f), controls (<= 0x20), uppercase, and embedded
    colons (``:`` at index > 0) in field names, as well as CR/LF/NUL and
    leading/trailing SP/HTAB in values.
  * H2-05 (6c062bde): ``Connection._declared_content_length`` rejects
    empty, non-digit, overflowing (> Int.MAX), and conflicting duplicate
    ``content-length`` headers with ``-2``.
"""

from std.testing import assert_equal, assert_false, assert_true

from flare.http.proto.h2_config import Http2Config
from flare.http2.hpack import (
    HPACK_BUDGET_ERROR,
    HpackDecoder,
    HpackEncoder,
    HpackHeader,
)
from flare.http2.server import Http2Connection
from flare.http2.state import Connection, validate_request_fields


def _valid_base_headers() -> List[HpackHeader]:
    var h = List[HpackHeader]()
    h.append(HpackHeader(":method", "GET"))
    h.append(HpackHeader(":scheme", "https"))
    h.append(HpackHeader(":path", "/"))
    h.append(HpackHeader(":authority", "example.com"))
    return h^


def test_hpack_budget_counts_last_field() raises:
    """HPACK-02: exact total passes, total-1 fails, including 1-field blocks."""
    var enc = HpackEncoder()
    for n_fields in range(1, 7):
        var hdrs = List[HpackHeader]()
        var total = 0
        for i in range(n_fields):
            var name = "x-hdr-" + String(i)
            var val = "v" * (10 + i * 7)
            total += name.byte_length() + val.byte_length() + 32
            hdrs.append(HpackHeader(name, val))
        var block = enc.encode(hdrs)

        # Exact budget must succeed.
        var dec_ok = HpackDecoder()
        var got = dec_ok.decode(Span[UInt8, _](block), budget=total)
        assert_equal(len(got), n_fields)

        # Budget == total - 1 MUST fail (even for 1-field blocks).
        var dec_fail = HpackDecoder()
        var failed = False
        try:
            _ = dec_fail.decode(Span[UInt8, _](block), budget=total - 1)
        except e:
            failed = HPACK_BUDGET_ERROR in String(e)
        assert_true(
            failed,
            "HPACK-02: expected HPACK_BUDGET_ERROR for n_fields="
            + String(n_fields)
            + " budget="
            + String(total - 1),
        )

        # Budget == 0 means unlimited.
        var dec_unlim = HpackDecoder()
        var got_u = dec_unlim.decode(Span[UInt8, _](block), budget=0)
        assert_equal(len(got_u), n_fields)


def test_hpack_roundtrip_huffman_and_plain() raises:
    """HPACK-01: encoder/decoder round-trip with both plain and Huffman."""
    var hdrs = _valid_base_headers()
    hdrs.append(HpackHeader("x-token", "abc123-XYZ_./=?&"))
    hdrs.append(HpackHeader("x-empty", ""))
    hdrs.append(HpackHeader("user-agent", "flare-prop/1.0 (Linux)"))

    for huff in range(2):
        var enc = HpackEncoder()
        enc.allow_huffman = huff == 1
        var block = enc.encode(hdrs)
        var dec = HpackDecoder()
        dec.allow_huffman = True
        var got = dec.decode(Span[UInt8, _](block))
        assert_equal(len(got), len(hdrs))
        for i in range(len(hdrs)):
            assert_equal(got[i].name, hdrs[i].name)
            assert_equal(got[i].value, hdrs[i].value)


def test_hpack_reduced_table_size_waits_for_peer_update() raises:
    """HPACK-03: decoder stays at 4096 until peer sends size update."""
    var cfg = Http2Config()
    cfg.header_table_size = 0
    var srv = Http2Connection.with_config(cfg^)
    assert_equal(srv.conn.hpack_decoder.max_size, 4096)
    assert_equal(srv.conn.hpack_decoder.settings_max_size, 0)

    # Peer size update to 0 succeeds; update above advertised 0 fails.
    var upd_zero = List[UInt8]()
    upd_zero.append(UInt8(0x20))  # 001_00000 -> size update 0
    _ = srv.conn.hpack_decoder.decode(Span[UInt8, _](upd_zero))
    assert_equal(srv.conn.hpack_decoder.max_size, 0)

    var upd_one = List[UInt8]()
    upd_one.append(
        UInt8(0x21)
    )  # 001_00001 -> size update 1 (> settings_max_size=0)
    var rejected = False
    try:
        _ = srv.conn.hpack_decoder.decode(Span[UInt8, _](upd_one))
    except:
        rejected = True
    assert_true(
        rejected, "HPACK-03: size update above settings_max_size must fail"
    )


def test_validate_request_fields_name_alphabet_exhaustive() raises:
    """H2-10: exhaustive single-byte check across all 256 octets in field names.
    """
    var m_at = -1
    var p_at = -1
    # Valid baseline passes.
    var base = _valid_base_headers()
    assert_true(validate_request_fields(base, False, False, m_at, p_at))

    # Every octet in a regular field name after prefix 'a' MUST follow RFC 9113 §8.2.1.
    for b in range(256):
        var raw = List[UInt8](capacity=2)
        raw.append(UInt8(ord("a")))
        raw.append(UInt8(b))
        var name = String(unsafe_from_utf8=Span[UInt8, _](raw))
        var hdrs = _valid_base_headers()
        hdrs.append(HpackHeader(name, "v"))
        var ok = validate_request_fields(hdrs, False, False, m_at, p_at)
        # RFC 9113 §8.2.1: field name octets (after optional leading ':')
        # are visible ASCII 0x21..0x7E excluding uppercase A-Z (0x41..0x5A)
        # and colon ':' (0x3A).
        var expect_ok = (
            b >= 0x21
            and b <= 0x7E
            and not (b >= 0x41 and b <= 0x5A)
            and b != 0x3A
        )
        if expect_ok:
            assert_true(ok, "expected valid name byte " + String(b))
        else:
            assert_false(
                ok,
                "H2-10: expected invalid name byte "
                + String(b)
                + " to be rejected",
            )


def test_declared_content_length_invariants() raises:
    """H2-05: absent -> -1, valid/matching -> value, malformed/overflow/conflict -> -2.
    """
    # Absent.
    var empty = _valid_base_headers()
    assert_equal(Connection._declared_content_length(empty), -1)

    # Single valid values.
    var h0 = _valid_base_headers()
    h0.append(HpackHeader("content-length", "0"))
    assert_equal(Connection._declared_content_length(h0), 0)

    var h42 = _valid_base_headers()
    h42.append(HpackHeader("content-length", "42"))
    assert_equal(Connection._declared_content_length(h42), 42)

    # Matching duplicate content-length is allowed.
    var h_dup_ok = _valid_base_headers()
    h_dup_ok.append(HpackHeader("content-length", "128"))
    h_dup_ok.append(HpackHeader("content-length", "128"))
    assert_equal(Connection._declared_content_length(h_dup_ok), 128)

    # Conflicting duplicates MUST return -2.
    var h_conflict = _valid_base_headers()
    h_conflict.append(HpackHeader("content-length", "5"))
    h_conflict.append(HpackHeader("content-length", "6"))
    assert_equal(Connection._declared_content_length(h_conflict), -2)

    # Overflow (> Int.MAX, including 2^64 + 5 which wraps to 5 under 64-bit wrap) -> -2.
    var bad_vals = List[String]()
    bad_vals.append("")
    bad_vals.append(" 5")
    bad_vals.append("5 ")
    bad_vals.append("+5")
    bad_vals.append("-1")
    bad_vals.append("12a")
    bad_vals.append("9223372036854775808")  # Int64.MAX + 1
    bad_vals.append("18446744073709551621")  # 2^64 + 5
    bad_vals.append("999999999999999999999999999999")
    for i in range(len(bad_vals)):
        var hb = _valid_base_headers()
        hb.append(HpackHeader("content-length", bad_vals[i]))
        assert_equal(
            Connection._declared_content_length(hb),
            -2,
            "H2-05: malformed content-length must return -2: " + bad_vals[i],
        )


def main() raises:
    test_hpack_budget_counts_last_field()
    test_hpack_roundtrip_huffman_and_plain()
    test_hpack_reduced_table_size_waits_for_peer_update()
    test_validate_request_fields_name_alphabet_exhaustive()
    test_declared_content_length_invariants()
    print("PASS: test_hpack_invariants_property")
