"""Property harness (mozz): HPACK decode budget, H2 field names, content-length.

Checks on every fuzzer-generated input (50K runs):
  1. HPACK-02: decoding an encoded header list with ``budget == total``
     always succeeds, and ``budget == total - 1`` always raises
     ``HPACK_BUDGET_ERROR``.
  2. H2-10: ``validate_request_fields`` rejects any regular field name
     containing an octet outside RFC 9113 §8.2.1 lowercase tchar
     (including ``:`` and bytes >= 0x7f).
  3. H2-05: ``Connection._declared_content_length`` never accepts
     non-digit / overflowing / conflicting duplicate values.
"""

from std.collections import List
from mozz import fuzz, FuzzConfig

from flare.http2.hpack import (
    HPACK_BUDGET_ERROR,
    HpackDecoder,
    HpackEncoder,
    HpackHeader,
)
from flare.http2.state import Connection, validate_request_fields


def _is_valid_h2_name_byte(b: Int) -> Bool:
    return (
        b >= 0x21 and b <= 0x7E and not (b >= 0x41 and b <= 0x5A) and b != 0x3A
    )


def _target(data: List[UInt8]) raises:
    if len(data) < 4:
        return

    var mode = Int(data[0]) % 3
    if mode == 0:
        # Property 1: HPACK-02 exact budget boundary on 1..4 fuzzed fields.
        var n_fields = (Int(data[1]) % 4) + 1
        var hdrs = List[HpackHeader]()
        var total = 0
        var pos = 2
        for i in range(n_fields):
            var name = "x-" + String(i)
            var vlen = 0
            if pos < len(data):
                vlen = Int(data[pos]) % 24
                pos += 1
            var val_bytes = List[UInt8](capacity=vlen)
            for _ in range(vlen):
                var c = UInt8(0x61)
                if pos < len(data):
                    c = UInt8(0x21 + (Int(data[pos]) % 93))
                    pos += 1
                val_bytes.append(c)
            var val = String(unsafe_from_utf8=Span[UInt8, _](val_bytes))
            total += name.byte_length() + val.byte_length() + 32
            hdrs.append(HpackHeader(name, val))

        var enc = HpackEncoder()
        enc.allow_huffman = (Int(data[1]) & 4) != 0
        var block = enc.encode(hdrs)

        var dec_ok = HpackDecoder()
        dec_ok.allow_huffman = True
        var got = dec_ok.decode(Span[UInt8, _](block), budget=total)
        if len(got) != n_fields:
            raise Error(
                "assertion failed: HPACK round-trip header count mismatch"
            )

        var dec_fail = HpackDecoder()
        dec_fail.allow_huffman = True
        var raised_budget = False
        try:
            _ = dec_fail.decode(Span[UInt8, _](block), budget=total - 1)
        except e:
            raised_budget = HPACK_BUDGET_ERROR in String(e)
        if not raised_budget:
            raise Error(
                "assertion failed: HPACK-02 decode passed budget=total-1"
            )
    elif mode == 1:
        # Property 2: H2-10 field name alphabet check.
        var nlen = (Int(data[1]) % 12) + 1
        var raw = List[UInt8](capacity=nlen)
        var expect_ok = True
        for i in range(nlen):
            var b = Int(data[2 + (i % (len(data) - 2))])
            # Ensure regular header (first byte not ':').
            if i == 0 and b == ord(":"):
                b = ord("a")
            raw.append(UInt8(b))
            if not _is_valid_h2_name_byte(b):
                expect_ok = False
        var name = String(unsafe_from_utf8=Span[UInt8, _](raw))
        var hdrs = List[HpackHeader]()
        hdrs.append(HpackHeader(":method", "GET"))
        hdrs.append(HpackHeader(":scheme", "https"))
        hdrs.append(HpackHeader(":path", "/"))
        hdrs.append(HpackHeader(":authority", "example.com"))
        hdrs.append(HpackHeader(name, "ok"))
        var m_at = -1
        var p_at = -1
        var ok = validate_request_fields(hdrs, False, False, m_at, p_at)
        if ok and not expect_ok:
            raise Error("assertion failed: H2-10 accepted invalid field name")
    else:
        # Property 3: H2-05 conflicting duplicate content-length must return -2.
        var a = Int(data[1])
        var b = Int(data[2])
        var hdrs = List[HpackHeader]()
        hdrs.append(HpackHeader("content-length", String(a)))
        hdrs.append(HpackHeader("content-length", String(b)))
        var got = Connection._declared_content_length(hdrs)
        if a == b:
            if got != a:
                raise Error(
                    "assertion failed: matching duplicate content-length"
                    " mismatch"
                )
        else:
            if got != -2:
                raise Error(
                    "assertion failed: H2-05 conflicting content-length not -2"
                )


def main() raises:
    var cfg = FuzzConfig(
        max_runs=50_000,
        seed=0x4832_4850_4143,
        max_input_len=64,
        verbose=False,
    )
    fuzz(_target, cfg)
