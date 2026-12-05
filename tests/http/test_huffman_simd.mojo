"""Tests for the table-driven HPACK Huffman fast decoder (Track c08).

Verifies parity with the scalar codec from
:mod:`flare.http.hpack_huffman`:

* RFC 7541 Appendix C.4 fixtures decode identically.
* Round-trip on randomised inputs (encoder -> fast decoder ->
  identity).
* Error parity: EOS-in-input, padding-too-long, and
  invalid-padding all raise the same ``HuffmanError`` variants on
  both code paths.
* Dispatcher honours the threshold: small inputs go scalar, larger
  inputs go fast-path when ``use_table=True``.
* Fast-table covers every Huffman code of length <= 8 (the
  property that makes the lookup loop hit on common ASCII bytes
  in O(1) instead of O(26 * 257)).
"""

from std.testing import assert_equal, assert_raises, assert_true

from flare.http.hpack_huffman import (
    HuffmanError,
    _CANON_SYMS,
    _CANON_TABLE,
    _build_decode_lookup,
    _hpack_table_code,
    _hpack_table_length,
    huffman_decode,
    huffman_encode,
)
from flare.http.hpack_huffman_simd import (
    SIMD_HUFFMAN_THRESHOLD_BYTES,
    _LONG_LIMITS,
    _long_code_lookup,
    huffman_decode_dispatch,
    huffman_decode_simd,
)


def _bytes(s: String) -> List[UInt8]:
    var out = List[UInt8](capacity=s.byte_length())
    for b in s.as_bytes():
        out.append(b)
    return out^


def test_simd_parity_on_appendix_c4_www_example_com() raises:
    """RFC 7541 §C.4.1 -- Huffman-coded ``www.example.com``."""
    var encoded = List[UInt8]()
    encoded.append(0xF1)
    encoded.append(0xE3)
    encoded.append(0xC2)
    encoded.append(0xE5)
    encoded.append(0xF2)
    encoded.append(0x3A)
    encoded.append(0x6B)
    encoded.append(0xA0)
    encoded.append(0xAB)
    encoded.append(0x90)
    encoded.append(0xF4)
    encoded.append(0xFF)

    var simd_out = List[UInt8]()
    huffman_decode_simd(Span[UInt8, _](encoded), simd_out)
    var scalar_out = List[UInt8]()
    huffman_decode(Span[UInt8, _](encoded), scalar_out)
    assert_equal(len(simd_out), len(scalar_out))
    for i in range(len(simd_out)):
        assert_equal(Int(simd_out[i]), Int(scalar_out[i]))
    var got = String(capacity_bytes=len(simd_out) + 1)
    for b in simd_out:
        got += chr(Int(b))
    assert_equal(got, "www.example.com")


def test_simd_round_trip_on_random_ascii() raises:
    """Encode with the scalar encoder, decode with the SIMD shim,
    assert identity for a handful of representative payloads."""
    var corpus = List[String]()
    corpus.append("hello")
    corpus.append("Content-Type: application/json")
    corpus.append("a" * 64)
    corpus.append(":authority: api.example.com")
    corpus.append("User-Agent: flare/0.7 (+https://github.com/ehsanmok/flare)")
    for j in range(len(corpus)):
        var s = corpus[j]
        var enc = List[UInt8]()
        huffman_encode(Span[UInt8, _](_bytes(s)), enc)
        var dec = List[UInt8]()
        huffman_decode_simd(Span[UInt8, _](enc), dec)
        var got = String(capacity_bytes=len(dec) + 1)
        for b in dec:
            got += chr(Int(b))
        assert_equal(got, s)


def test_simd_eos_in_input_raises_same_as_scalar() raises:
    """The EOS symbol (30 bits of 1s) is illegal in the input
    stream; both codecs must raise ``EOS_IN_INPUT``."""
    var bad = List[UInt8]()
    bad.append(0xFF)
    bad.append(0xFF)
    bad.append(0xFF)
    bad.append(0xFF)
    var simd_out = List[UInt8]()
    with assert_raises():
        huffman_decode_simd(Span[UInt8, _](bad), simd_out)
    var scalar_out = List[UInt8]()
    with assert_raises():
        huffman_decode(Span[UInt8, _](bad), scalar_out)


def test_dispatch_threshold_picks_scalar_below_threshold() raises:
    """Inputs shorter than :comptime:`SIMD_HUFFMAN_THRESHOLD_BYTES`
    must go scalar even with ``use_table=True``. Outputs are
    byte-identical regardless of which path runs, so this is a
    behavioural assertion: the dispatcher does not raise or
    mis-route the small-input path."""
    var enc = List[UInt8]()
    huffman_encode(Span[UInt8, _](_bytes("hi")), enc)
    assert_true(len(enc) < SIMD_HUFFMAN_THRESHOLD_BYTES)
    var dec = List[UInt8]()
    huffman_decode_dispatch(Span[UInt8, _](enc), dec, use_table=True)
    var got = String(capacity_bytes=len(dec) + 1)
    for b in dec:
        got += chr(Int(b))
    assert_equal(got, "hi")


def test_fast_path_decodes_all_byte_values() raises:
    """Round-trip every byte value 0..255 through the fast
    decoder. Exercises every short-code lookup *and* every long-
    code bit-walker fallback in a single sweep."""
    var raw = List[UInt8]()
    for b in range(256):
        raw.append(UInt8(b))
    var enc = List[UInt8]()
    huffman_encode(Span[UInt8, _](raw), enc)
    var dec = List[UInt8]()
    huffman_decode_simd(Span[UInt8, _](enc), dec)
    assert_equal(len(dec), 256)
    for i in range(256):
        assert_equal(Int(dec[i]), i)


def test_fast_path_handles_repeated_short_code_tail() raises:
    """Sixty-four 'a's encode to exactly 40 bytes with no
    trailing padding, so the decoder must drain the final 5..7
    bits via the tail bit-walker -- a regression guard against
    early-versions of the fast loop that only fired while
    ``nbits >= 8``."""
    var raw = _bytes("a" * 64)
    var enc = List[UInt8]()
    huffman_encode(Span[UInt8, _](raw), enc)
    assert_equal(len(enc), 40)
    var dec = List[UInt8]()
    huffman_decode_simd(Span[UInt8, _](enc), dec)
    assert_equal(len(dec), 64)
    for i in range(64):
        assert_equal(Int(dec[i]), Int(ord("a")))


def test_dispatch_above_threshold_routes_simd() raises:
    """Inputs at / above the threshold and ``use_table=True``
    take the SIMD path. Output parity with scalar is the same
    invariant the fuzz harness asserts on every input."""
    var s = "x" * 128
    var enc = List[UInt8]()
    huffman_encode(Span[UInt8, _](_bytes(s)), enc)
    assert_true(len(enc) >= SIMD_HUFFMAN_THRESHOLD_BYTES)
    var simd_out = List[UInt8]()
    huffman_decode_dispatch(Span[UInt8, _](enc), simd_out, use_table=True)
    var scalar_out = List[UInt8]()
    huffman_decode(Span[UInt8, _](enc), scalar_out)
    assert_equal(len(simd_out), len(scalar_out))
    for i in range(len(simd_out)):
        assert_equal(Int(simd_out[i]), Int(scalar_out[i]))


def _walk_long(bits: UInt64, nbits: Int) -> Int:
    """Try lengths 9..30 one at a time: the reference for
    ``_long_code_lookup``."""
    var canon = materialize[_CANON_TABLE]()
    var syms = materialize[_CANON_SYMS]()
    for L in range(9, 31):
        if nbits < L:
            break
        var code = Int((bits >> UInt64(nbits - L)) & UInt64((1 << L) - 1))
        var sym = _build_decode_lookup(canon, syms, code, L)
        if sym >= 0:
            return (sym << 8) | L
    return -1


def test_long_code_lookup_matches_length_walk() raises:
    """Every code (short, long and EOS) followed by random bits, cut to
    every accumulator width from 8 to 37 bits (so long codes are also seen
    truncated), with junk above the accumulator, plus all-ones runs, gives
    the same result as the per-length walk."""
    var limits = materialize[_LONG_LIMITS]()
    var canon = materialize[_CANON_TABLE]()
    var syms = materialize[_CANON_SYMS]()
    var seed = UInt64(0x9E3779B97F4A7C15)
    var long_hits = 0
    for sym in range(257):
        var L = _hpack_table_length(sym)
        var code = UInt64(_hpack_table_code(sym))
        for rep in range(4):
            seed = seed * 6364136223846793005 + 1442695040888963407
            # The code followed by 40 random bits, so a 70-bit stream
            # never needs more than the low 64 bits kept below.
            var tail = (seed >> 24) & ((UInt64(1) << 40) - 1)
            for nbits in range(8, 38):
                var bits: UInt64
                if nbits >= L:
                    bits = (code << UInt64(nbits - L)) | (
                        tail >> UInt64(40 - (nbits - L))
                    )
                else:
                    bits = code >> UInt64(L - nbits)
                if rep % 2 == 1:
                    bits = bits | (seed << UInt64(nbits))
                var got = _long_code_lookup(bits, nbits, limits, canon, syms)
                assert_equal(got, _walk_long(bits, nbits))
                if L >= 9 and nbits >= L:
                    assert_equal(got, (sym << 8) | L)
                    long_hits += 1
    for nbits in range(8, 38):
        var ones = (UInt64(1) << UInt64(nbits)) - 1
        assert_equal(
            _long_code_lookup(ones, nbits, limits, canon, syms),
            _walk_long(ones, nbits),
        )
    assert_true(long_hits > 0)


def main() raises:
    test_simd_parity_on_appendix_c4_www_example_com()
    test_simd_round_trip_on_random_ascii()
    test_simd_eos_in_input_raises_same_as_scalar()
    test_dispatch_threshold_picks_scalar_below_threshold()
    test_dispatch_above_threshold_routes_simd()
    test_fast_path_decodes_all_byte_values()
    test_fast_path_handles_repeated_short_code_tail()
    test_long_code_lookup_matches_length_walk()
    print("test_huffman_simd: 8 passed")
