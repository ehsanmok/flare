"""HPACK Huffman decoders checked against a bit-at-a-time reference.

The reference decoder below is built only from the public encoder: the
code and length of every symbol are read back out of
``huffman_encode([sym, '0'])``, and EOS is 30 one-bits (RFC 7541
Appendix B). It walks one bit at a time, emits a symbol as soon as the
accumulated bits form a code, and applies the RFC 7541 section 5.2
rules at the end of input: EOS anywhere is an error, more than 7
leftover bits is ``PADDING_TOO_LONG``, and leftover bits that are not
all ones are ``INVALID_PADDING``.

Every decode entry point (``huffman_decode``, ``huffman_decode_simd``
and ``huffman_decode_dispatch`` with and without the table) must match
it exactly: the same decoded bytes on success, the same
``HuffmanError`` variant on failure, and the bytes already in the
output list left untouched either way.
"""

from std.collections import Dict
from std.testing import assert_equal, assert_true, TestSuite

from flare.http.proto import (
    HuffmanError,
    SIMD_HUFFMAN_THRESHOLD_BYTES,
    huffman_decode,
    huffman_decode_dispatch,
    huffman_decode_simd,
    huffman_encode,
)


comptime _OK = 0
comptime _EOS = 256
comptime _NUM_DECODERS = 4


# ── Reference code table ────────────────────────────────────────────────────


struct _Table(Movable):
    """Code and length per symbol (0..255 plus EOS at 256), and a
    ``(length, code) -> symbol`` map for the reference decoder."""

    var codes: List[Int]
    var lens: List[Int]
    var by_code: Dict[Int, Int]

    def __init__(out self) raises:
        self.codes = List[Int]()
        self.lens = List[Int]()
        self.by_code = Dict[Int, Int]()
        for sym in range(256):
            var src = List[UInt8]()
            src.append(UInt8(sym))
            src.append(UInt8(48))  # '0': code 00000, 5 bits
            var enc = List[UInt8]()
            huffman_encode(Span[UInt8, _](src), enc)
            var total = len(enc) * 8
            var last_zero = -1
            for i in range(total):
                if _bit(enc, i) == 0:
                    last_zero = i
            # The '0' code ends at last_zero; everything before its five
            # bits is the code of ``sym``. The rest is 1-padding.
            var length = last_zero - 4
            var code = 0
            for i in range(length):
                code = code * 2 + _bit(enc, i)
            self.codes.append(code)
            self.lens.append(length)
        self.codes.append((1 << 30) - 1)
        self.lens.append(30)
        for sym in range(257):
            self.by_code[_key(self.lens[sym], self.codes[sym])] = sym


@always_inline
def _key(length: Int, code: Int) -> Int:
    return (length << 32) | code


@always_inline
def _bit(b: List[UInt8], i: Int) -> Int:
    return (Int(b[i // 8]) >> (7 - i % 8)) & 1


# ── Reference decoder ──────────────────────────────────────────────────────


struct _Outcome(Movable):
    var err: Int
    var out: List[UInt8]

    def __init__(out self, err: Int, var out: List[UInt8]):
        self.err = err
        self.out = out^


def _ref_decode(t: _Table, input: List[UInt8]) raises -> _Outcome:
    var out = List[UInt8]()
    var code = 0
    var length = 0
    for i in range(len(input) * 8):
        code = code * 2 + _bit(input, i)
        length += 1
        if length >= 5:
            var sym = t.by_code.get(_key(length, code), -1)
            if sym >= 0:
                if sym == _EOS:
                    return _Outcome(HuffmanError.EOS_IN_INPUT, List[UInt8]())
                out.append(UInt8(sym))
                code = 0
                length = 0
    if length > 7:
        return _Outcome(HuffmanError.PADDING_TOO_LONG, List[UInt8]())
    if length > 0 and code != (1 << length) - 1:
        return _Outcome(HuffmanError.INVALID_PADDING, List[UInt8]())
    return _Outcome(_OK, out^)


# ── Decoders under test ────────────────────────────────────────────────────


def _decoder_name(which: Int) -> String:
    if which == 0:
        return "huffman_decode"
    if which == 1:
        return "huffman_decode_simd"
    if which == 2:
        return "huffman_decode_dispatch(use_table=True)"
    return "huffman_decode_dispatch(use_table=False)"


def _decode_with(
    which: Int, input: List[UInt8], prefix: List[UInt8]
) raises -> _Outcome:
    """Decode ``input`` appending to a list that already holds
    ``prefix``; check the prefix survives, and return the verdict plus
    the newly appended bytes."""
    var out = prefix.copy()
    var err = _OK
    try:
        if which == 0:
            huffman_decode(Span[UInt8, _](input), out)
        elif which == 1:
            huffman_decode_simd(Span[UInt8, _](input), out)
        elif which == 2:
            huffman_decode_dispatch(Span[UInt8, _](input), out, use_table=True)
        else:
            huffman_decode_dispatch(Span[UInt8, _](input), out, use_table=False)
    except e:
        err = e.variant
    if len(out) < len(prefix):
        raise Error(_decoder_name(which) + ": bytes already in output lost")
    for i in range(len(prefix)):
        if out[i] != prefix[i]:
            raise Error(
                _decoder_name(which) + ": bytes already in output changed"
            )
    var fresh = List[UInt8]()
    if err == _OK:
        for i in range(len(prefix), len(out)):
            fresh.append(out[i])
    return _Outcome(err, fresh^)


def _hex(b: List[UInt8]) -> String:
    var s = String()
    comptime digits = "0123456789abcdef"
    for i in range(len(b)):
        s += digits[byte=Int(b[i]) >> 4]
        s += digits[byte=Int(b[i]) & 15]
    return s^


def _same_bytes(a: List[UInt8], b: List[UInt8]) -> Bool:
    if len(a) != len(b):
        return False
    for i in range(len(a)):
        if a[i] != b[i]:
            return False
    return True


def _check(t: _Table, input: List[UInt8]) raises -> Int:
    """Every decoder agrees with the reference on ``input``. Returns
    the verdict (``_OK`` or a ``HuffmanError`` variant)."""
    var want = _ref_decode(t, input)
    var prefix = List[UInt8]()
    if len(input) % 2 == 1:
        prefix.append(0xA5)
        prefix.append(0x00)
        prefix.append(0xFF)
    for which in range(_NUM_DECODERS):
        var got = _decode_with(which, input, prefix)
        if got.err != want.err or not _same_bytes(got.out, want.out):
            raise Error(
                _decoder_name(which)
                + " on "
                + _hex(input)
                + ": got verdict "
                + String(got.err)
                + " bytes "
                + _hex(got.out)
                + ", want verdict "
                + String(want.err)
                + " bytes "
                + _hex(want.out)
            )
    return want.err


def _check_round_trip(t: _Table, src: List[UInt8]) raises:
    var enc = List[UInt8]()
    huffman_encode(Span[UInt8, _](src), enc)
    assert_equal(_check(t, enc), _OK)
    for which in range(_NUM_DECODERS):
        var got = _decode_with(which, enc, List[UInt8]())
        if not _same_bytes(got.out, src):
            raise Error(
                _decoder_name(which) + ": round trip of " + _hex(src) + " lost"
            )


# ── Bit-level inputs ───────────────────────────────────────────────────────


struct _Bits(Movable):
    var bits: List[UInt8]

    def __init__(out self):
        self.bits = List[UInt8]()

    def sym(mut self, t: _Table, s: Int):
        var length = t.lens[s]
        for i in range(length):
            self.bits.append(UInt8((t.codes[s] >> (length - 1 - i)) & 1))

    def ones(mut self, n: Int):
        for _ in range(n):
            self.bits.append(1)

    def zero(mut self):
        self.bits.append(0)

    def pad_bits(self) -> Int:
        return (8 - len(self.bits) % 8) % 8

    def pack(self, pad_with_ones: Bool = True) -> List[UInt8]:
        var out = List[UInt8]()
        var acc = 0
        var n = 0
        for i in range(len(self.bits)):
            acc = acc * 2 + Int(self.bits[i])
            n += 1
            if n == 8:
                out.append(UInt8(acc))
                acc = 0
                n = 0
        if n > 0:
            var fill = ((1 << (8 - n)) - 1) if pad_with_ones else 0
            out.append(UInt8((acc << (8 - n)) | fill))
        return out^


struct _Rng(Movable):
    var s: UInt64

    def __init__(out self, seed: UInt64):
        self.s = seed

    def next(mut self) -> Int:
        self.s ^= self.s << 13
        self.s ^= self.s >> 7
        self.s ^= self.s << 17
        return Int(self.s >> 1)

    def below(mut self, n: Int) -> Int:
        return self.next() % n


# ── Tests ──────────────────────────────────────────────────────────────────


def test_reference_table_matches_rfc7541_appendix_b() raises:
    """The table read back out of the encoder has the RFC 7541
    Appendix B values for a sample of symbols and is a complete prefix
    code (Kraft sum exactly 1), so the reference decoder is sound."""
    var t = _Table()
    assert_equal(t.lens[48], 5)
    assert_equal(t.codes[48], 0x0)
    assert_equal(t.lens[97], 5)
    assert_equal(t.codes[97], 0x3)
    assert_equal(t.lens[32], 6)
    assert_equal(t.codes[32], 0x14)
    assert_equal(t.lens[38], 8)
    assert_equal(t.codes[38], 0xF8)
    assert_equal(t.lens[0], 13)
    assert_equal(t.codes[0], 0x1FF8)
    assert_equal(t.lens[255], 26)
    assert_equal(t.codes[255], 0x3FFFFEE)
    assert_equal(t.lens[10], 30)
    assert_equal(t.codes[10], 0x3FFFFFFC)
    assert_equal(t.lens[13], 30)
    assert_equal(t.codes[13], 0x3FFFFFFD)
    assert_equal(t.lens[22], 30)
    assert_equal(t.codes[22], 0x3FFFFFFE)
    var kraft = 0
    for s in range(257):
        assert_true(t.lens[s] >= 5 and t.lens[s] <= 30)
        kraft += 1 << (30 - t.lens[s])
    assert_equal(kraft, 1 << 30)
    assert_equal(len(t.by_code), 257)


def test_every_input_up_to_two_bytes_matches_reference() raises:
    """Exhaustive over the empty input and all 65 792 inputs of one or
    two bytes: same bytes or same error from every decoder."""
    var t = _Table()
    assert_equal(_check(t, List[UInt8]()), _OK)
    var counts = List[Int](length=4, fill=0)
    for a in range(256):
        var one = List[UInt8]()
        one.append(UInt8(a))
        _ = _check(t, one)
        for b in range(256):
            var two = List[UInt8]()
            two.append(UInt8(a))
            two.append(UInt8(b))
            counts[_check(t, two)] += 1
    # All three error kinds and successes occur in this space.
    assert_true(counts[_OK] > 0)
    assert_true(counts[HuffmanError.PADDING_TOO_LONG] > 0)
    assert_true(counts[HuffmanError.INVALID_PADDING] > 0)


def test_random_inputs_match_reference() raises:
    """Seeded arbitrary inputs (0..96 bytes): uniform bytes, 0xFF-heavy
    bytes that land in the long-code and EOS region, and valid
    encodings that are then truncated, bit-flipped or extended. No
    decoder may crash or disagree with the reference."""
    var t = _Table()
    var rng = _Rng(0x9E3779B97F4A7C15)
    var counts = List[Int](length=4, fill=0)
    for _ in range(30000):
        var mode = rng.below(4)
        var input = List[UInt8]()
        if mode == 0:
            for _ in range(rng.below(97)):
                input.append(UInt8(rng.below(256)))
        elif mode == 1:
            for _ in range(rng.below(97)):
                if rng.below(8) == 0:
                    input.append(UInt8(rng.below(256)))
                else:
                    input.append(0xFF)
        else:
            var src = List[UInt8]()
            for _ in range(rng.below(64)):
                src.append(UInt8(rng.below(256)))
            huffman_encode(Span[UInt8, _](src), input)
            if len(input) > 0 and mode == 2:
                var keep = rng.below(len(input) + 1)
                while len(input) > keep:
                    _ = input.pop()
            elif len(input) > 0:
                var at = rng.below(len(input))
                input[at] = input[at] ^ UInt8(1 << rng.below(8))
            if rng.below(4) == 0:
                for _ in range(1 + rng.below(4)):
                    input.append(0xFF)
        counts[_check(t, input)] += 1
    for v in range(4):
        assert_true(counts[v] > 0, "verdict never seen: " + String(v))


def test_every_symbol_pair_round_trips() raises:
    """All 65 536 two-symbol strings: every code-length transition and
    every final-byte alignment decodes back exactly."""
    var t = _Table()
    for a in range(256):
        for b in range(256):
            var src = List[UInt8]()
            src.append(UInt8(a))
            src.append(UInt8(b))
            _check_round_trip(t, src)


def test_truncated_long_codes_match_reference() raises:
    """Every symbol with a code of 9 bits or more, at all eight bit
    offsets, cut at every byte boundary and with trailing 0xFF bytes
    added. A decoder that looks ahead must not invent a symbol out of
    padding bits or report a different error."""
    var t = _Table()
    for s in range(256):
        if t.lens[s] < 9:
            continue
        for r in range(8):
            var b = _Bits()
            for _ in range(r):
                b.sym(t, 48)
            b.sym(t, s)
            b.sym(t, 97)
            var enc = b.pack()
            for cut in range(len(enc) + 1):
                var part = List[UInt8]()
                for i in range(cut):
                    part.append(enc[i])
                _ = _check(t, part)
                part.append(0xFF)
                _ = _check(t, part)
            var want = List[UInt8]()
            for _ in range(r):
                want.append(48)
            want.append(UInt8(s))
            want.append(97)
            for which in range(_NUM_DECODERS):
                var got = _decode_with(which, enc, List[UInt8]())
                assert_equal(got.err, _OK)
                assert_true(_same_bytes(got.out, want), _decoder_name(which))


def test_eos_is_rejected_at_every_alignment() raises:
    """The 30-bit EOS code inside the string is ``EOS_IN_INPUT`` at any
    bit offset, after a long code, and when more symbols follow it."""
    var t = _Table()
    for r in range(8):
        for lead in range(3):
            for tail in range(2):
                var b = _Bits()
                for _ in range(r):
                    b.sym(t, 48)
                if lead == 1:
                    b.sym(t, 255)
                elif lead == 2:
                    b.sym(t, 22)
                b.sym(t, _EOS)
                if tail == 1:
                    b.sym(t, 97)
                    b.sym(t, 0)
                assert_equal(_check(t, b.pack()), HuffmanError.EOS_IN_INPUT)


def test_trailing_ones_follow_padding_rules() raises:
    """After a valid prefix at each bit offset, a run of T trailing one
    bits is padding for T <= 7, ``PADDING_TOO_LONG`` for 8 <= T <= 29
    and EOS for T >= 30."""
    var t = _Table()
    for r in range(8):
        for k in range(36):
            var b = _Bits()
            for _ in range(r):
                b.sym(t, 48)
            b.ones(k)
            var trailing = k + b.pad_bits()
            var want: Int
            if trailing <= 7:
                want = _OK
            elif trailing <= 29:
                want = HuffmanError.PADDING_TOO_LONG
            else:
                want = HuffmanError.EOS_IN_INPUT
            assert_equal(_check(t, b.pack()), want)


def test_padding_with_a_zero_bit_is_invalid() raises:
    """Padding of 1..4 bits that is not all ones is
    ``INVALID_PADDING``, all-zero padding too; longer non-ones padding
    matches the reference."""
    var t = _Table()
    for r in range(1, 8):
        for zero_at in range(8):
            var b = _Bits()
            for _ in range(r):
                b.sym(t, 48)
            var pad = b.pad_bits()
            if pad == 0 or zero_at >= pad:
                continue
            for i in range(pad):
                if i == zero_at:
                    b.zero()
                else:
                    b.ones(1)
            # Five or more padding bits can themselves spell a code (for
            # example 1111011 is 7 bits long), so only the shorter
            # paddings have a fixed verdict; the rest must still match
            # the reference.
            var v = _check(t, b.pack())
            if pad <= 4:
                assert_equal(v, HuffmanError.INVALID_PADDING)
        var z = _Bits()
        for _ in range(r):
            z.sym(t, 48)
        var zv = _check(t, z.pack(pad_with_ones=False))
        if z.pad_bits() > 0 and z.pad_bits() <= 4:
            assert_equal(zv, HuffmanError.INVALID_PADDING)


def test_fixed_vectors() raises:
    """Hand-checked inputs around the EOS neighbours (bytes 10, 13 and
    22 share its 30-bit length) and the RFC 7541 C.4.1 string."""
    var t = _Table()

    def vec(*bs: Int) -> List[UInt8]:
        var out = List[UInt8]()
        for b in bs:
            out.append(UInt8(b))
        return out^

    assert_equal(_check(t, vec(0x80)), HuffmanError.INVALID_PADDING)
    assert_equal(_check(t, vec(0xFF)), HuffmanError.PADDING_TOO_LONG)
    assert_equal(
        _check(t, vec(0xFF, 0xFF, 0xFF)), HuffmanError.PADDING_TOO_LONG
    )
    assert_equal(
        _check(t, vec(0xFF, 0xFF, 0xFF, 0xFF)), HuffmanError.EOS_IN_INPUT
    )
    # 0x3FFFFFFC (byte 10) followed by "11": valid, decodes to [10].
    assert_equal(_check(t, vec(0xFF, 0xFF, 0xFF, 0xF3)), _OK)
    # Byte 10 followed by "00": invalid padding.
    assert_equal(
        _check(t, vec(0xFF, 0xFF, 0xFF, 0xF0)), HuffmanError.INVALID_PADDING
    )
    # Byte 22 (0x3FFFFFFE) followed by "11".
    assert_equal(_check(t, vec(0xFF, 0xFF, 0xFF, 0xFB)), _OK)
    for which in range(_NUM_DECODERS):
        var g10 = _decode_with(
            which, vec(0xFF, 0xFF, 0xFF, 0xF3), List[UInt8]()
        )
        assert_equal(len(g10.out), 1)
        assert_equal(Int(g10.out[0]), 10)
        var g22 = _decode_with(
            which, vec(0xFF, 0xFF, 0xFF, 0xFB), List[UInt8]()
        )
        assert_equal(len(g22.out), 1)
        assert_equal(Int(g22.out[0]), 22)
        # RFC 7541 C.4.1: "www.example.com".
        var c41 = _decode_with(
            which,
            vec(
                0xF1,
                0xE3,
                0xC2,
                0xE5,
                0xF2,
                0x3A,
                0x6B,
                0xA0,
                0xAB,
                0x90,
                0xF4,
                0xFF,
            ),
            List[UInt8](),
        )
        assert_equal(c41.err, _OK)
        assert_equal(String(unsafe_from_utf8=c41.out), "www.example.com")


def test_dispatch_threshold_boundary_lengths() raises:
    """Encoded lengths around the table-dispatch threshold decode the
    same on every entry point, for valid strings and for strings that
    end in EOS or bad padding."""
    var t = _Table()
    var rng = _Rng(0xD1B54A32D192ED03)
    var seen = List[Bool](length=3, fill=False)
    var tries = 0
    while not (seen[0] and seen[1] and seen[2]):
        tries += 1
        assert_true(tries < 100000)
        var src = List[UInt8]()
        for _ in range(10 + rng.below(40)):
            src.append(UInt8(rng.below(256)))
        var enc = List[UInt8]()
        huffman_encode(Span[UInt8, _](src), enc)
        var d = len(enc) - (SIMD_HUFFMAN_THRESHOLD_BYTES - 1)
        if d < 0 or d > 2:
            continue
        seen[d] = True
        _check_round_trip(t, src)
        var bad = enc.copy()
        bad[len(bad) - 1] = bad[len(bad) - 1] & 0x80
        _ = _check(t, bad)
        var eos = enc.copy()
        for _ in range(4):
            eos.append(0xFF)
        assert_equal(_check(t, eos), HuffmanError.EOS_IN_INPUT)


def test_reused_output_holds_only_new_bytes() raises:
    """A cleared output list that is decoded into again holds exactly
    the new string, never bytes of the earlier, longer one; an empty
    input appends nothing."""
    var long_src = List[UInt8]()
    for i in range(300):
        long_src.append(UInt8((i * 37 + 11) % 256))
    var short_src = List[UInt8]()
    for b in String("ok").as_bytes():
        short_src.append(b)
    var long_enc = List[UInt8]()
    huffman_encode(Span[UInt8, _](long_src), long_enc)
    var short_enc = List[UInt8]()
    huffman_encode(Span[UInt8, _](short_src), short_enc)
    for which in range(_NUM_DECODERS):
        var out = List[UInt8]()
        var empty = List[UInt8]()
        if which == 0:
            huffman_decode(Span[UInt8, _](long_enc), out)
            out.clear()
            huffman_decode(Span[UInt8, _](short_enc), out)
            huffman_decode(Span[UInt8, _](empty), out)
        elif which == 1:
            huffman_decode_simd(Span[UInt8, _](long_enc), out)
            out.clear()
            huffman_decode_simd(Span[UInt8, _](short_enc), out)
            huffman_decode_simd(Span[UInt8, _](empty), out)
        else:
            var tbl = which == 2
            huffman_decode_dispatch(Span[UInt8, _](long_enc), out, tbl)
            out.clear()
            huffman_decode_dispatch(Span[UInt8, _](short_enc), out, tbl)
            huffman_decode_dispatch(Span[UInt8, _](empty), out, tbl)
        assert_true(_same_bytes(out, short_src), _decoder_name(which))


def test_large_input_of_every_byte_value_round_trips() raises:
    """16 KiB of seeded bytes covering every symbol decodes back
    exactly through every entry point."""
    var t = _Table()
    var rng = _Rng(0xA0761D6478BD642F)
    var src = List[UInt8]()
    for i in range(16384):
        src.append(UInt8(i % 256) if i < 256 else UInt8(rng.below(256)))
    _check_round_trip(t, src)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
