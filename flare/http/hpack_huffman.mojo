"""HPACK Huffman codec — RFC 7541 Appendix B."""

from std.builtin.globals import global_constant


@fieldwise_init
struct HuffmanError(
    Copyable,
    Equatable,
    ImplicitlyCopyable,
    Writable,
):
    """RFC 7541 §5.2 / §C-conformant decode failures."""

    comptime EOS_IN_INPUT: Int = 1
    comptime PADDING_TOO_LONG: Int = 2
    comptime INVALID_PADDING: Int = 3

    var variant: Int

    def __eq__(self, other: HuffmanError) -> Bool:
        return self.variant == other.variant

    def __ne__(self, other: HuffmanError) -> Bool:
        return self.variant != other.variant

    def write_to[W: Writer](self, mut writer: W):
        if self.variant == HuffmanError.EOS_IN_INPUT:
            writer.write("HuffmanError(EOS_IN_INPUT)")
        elif self.variant == HuffmanError.PADDING_TOO_LONG:
            writer.write("HuffmanError(PADDING_TOO_LONG)")
        elif self.variant == HuffmanError.INVALID_PADDING:
            writer.write("HuffmanError(INVALID_PADDING)")
        else:
            writer.write("HuffmanError(unknown=")
            writer.write(self.variant)
            writer.write(")")


comptime _HUFF_CODES: Array[UInt32, 257] = [
    UInt32(0x1FF8),
    UInt32(0x7FFFD8),
    UInt32(0xFFFFFE2),
    UInt32(0xFFFFFE3),
    UInt32(0xFFFFFE4),
    UInt32(0xFFFFFE5),
    UInt32(0xFFFFFE6),
    UInt32(0xFFFFFE7),
    UInt32(0xFFFFFE8),
    UInt32(0xFFFFEA),
    UInt32(0x3FFFFFFC),
    UInt32(0xFFFFFE9),
    UInt32(0xFFFFFEA),
    UInt32(0x3FFFFFFD),
    UInt32(0xFFFFFEB),
    UInt32(0xFFFFFEC),
    UInt32(0xFFFFFED),
    UInt32(0xFFFFFEE),
    UInt32(0xFFFFFEF),
    UInt32(0xFFFFFF0),
    UInt32(0xFFFFFF1),
    UInt32(0xFFFFFF2),
    UInt32(0x3FFFFFFE),
    UInt32(0xFFFFFF3),
    UInt32(0xFFFFFF4),
    UInt32(0xFFFFFF5),
    UInt32(0xFFFFFF6),
    UInt32(0xFFFFFF7),
    UInt32(0xFFFFFF8),
    UInt32(0xFFFFFF9),
    UInt32(0xFFFFFFA),
    UInt32(0xFFFFFFB),
    UInt32(0x14),
    UInt32(0x3F8),
    UInt32(0x3F9),
    UInt32(0xFFA),
    UInt32(0x1FF9),
    UInt32(0x15),
    UInt32(0xF8),
    UInt32(0x7FA),
    UInt32(0x3FA),
    UInt32(0x3FB),
    UInt32(0xF9),
    UInt32(0x7FB),
    UInt32(0xFA),
    UInt32(0x16),
    UInt32(0x17),
    UInt32(0x18),
    UInt32(0x0),
    UInt32(0x1),
    UInt32(0x2),
    UInt32(0x19),
    UInt32(0x1A),
    UInt32(0x1B),
    UInt32(0x1C),
    UInt32(0x1D),
    UInt32(0x1E),
    UInt32(0x1F),
    UInt32(0x5C),
    UInt32(0xFB),
    UInt32(0x7FFC),
    UInt32(0x20),
    UInt32(0xFFB),
    UInt32(0x3FC),
    UInt32(0x1FFA),
    UInt32(0x21),
    UInt32(0x5D),
    UInt32(0x5E),
    UInt32(0x5F),
    UInt32(0x60),
    UInt32(0x61),
    UInt32(0x62),
    UInt32(0x63),
    UInt32(0x64),
    UInt32(0x65),
    UInt32(0x66),
    UInt32(0x67),
    UInt32(0x68),
    UInt32(0x69),
    UInt32(0x6A),
    UInt32(0x6B),
    UInt32(0x6C),
    UInt32(0x6D),
    UInt32(0x6E),
    UInt32(0x6F),
    UInt32(0x70),
    UInt32(0x71),
    UInt32(0x72),
    UInt32(0xFC),
    UInt32(0x73),
    UInt32(0xFD),
    UInt32(0x1FFB),
    UInt32(0x7FFF0),
    UInt32(0x1FFC),
    UInt32(0x3FFC),
    UInt32(0x22),
    UInt32(0x7FFD),
    UInt32(0x3),
    UInt32(0x23),
    UInt32(0x4),
    UInt32(0x24),
    UInt32(0x5),
    UInt32(0x25),
    UInt32(0x26),
    UInt32(0x27),
    UInt32(0x6),
    UInt32(0x74),
    UInt32(0x75),
    UInt32(0x28),
    UInt32(0x29),
    UInt32(0x2A),
    UInt32(0x7),
    UInt32(0x2B),
    UInt32(0x76),
    UInt32(0x2C),
    UInt32(0x8),
    UInt32(0x9),
    UInt32(0x2D),
    UInt32(0x77),
    UInt32(0x78),
    UInt32(0x79),
    UInt32(0x7A),
    UInt32(0x7B),
    UInt32(0x7FFE),
    UInt32(0x7FC),
    UInt32(0x3FFD),
    UInt32(0x1FFD),
    UInt32(0xFFFFFFC),
    UInt32(0xFFFE6),
    UInt32(0x3FFFD2),
    UInt32(0xFFFE7),
    UInt32(0xFFFE8),
    UInt32(0x3FFFD3),
    UInt32(0x3FFFD4),
    UInt32(0x3FFFD5),
    UInt32(0x7FFFD9),
    UInt32(0x3FFFD6),
    UInt32(0x7FFFDA),
    UInt32(0x7FFFDB),
    UInt32(0x7FFFDC),
    UInt32(0x7FFFDD),
    UInt32(0x7FFFDE),
    UInt32(0xFFFFEB),
    UInt32(0x7FFFDF),
    UInt32(0xFFFFEC),
    UInt32(0xFFFFED),
    UInt32(0x3FFFD7),
    UInt32(0x7FFFE0),
    UInt32(0xFFFFEE),
    UInt32(0x7FFFE1),
    UInt32(0x7FFFE2),
    UInt32(0x7FFFE3),
    UInt32(0x7FFFE4),
    UInt32(0x1FFFDC),
    UInt32(0x3FFFD8),
    UInt32(0x7FFFE5),
    UInt32(0x3FFFD9),
    UInt32(0x7FFFE6),
    UInt32(0x7FFFE7),
    UInt32(0xFFFFEF),
    UInt32(0x3FFFDA),
    UInt32(0x1FFFDD),
    UInt32(0xFFFE9),
    UInt32(0x3FFFDB),
    UInt32(0x3FFFDC),
    UInt32(0x7FFFE8),
    UInt32(0x7FFFE9),
    UInt32(0x1FFFDE),
    UInt32(0x7FFFEA),
    UInt32(0x3FFFDD),
    UInt32(0x3FFFDE),
    UInt32(0xFFFFF0),
    UInt32(0x1FFFDF),
    UInt32(0x3FFFDF),
    UInt32(0x7FFFEB),
    UInt32(0x7FFFEC),
    UInt32(0x1FFFE0),
    UInt32(0x1FFFE1),
    UInt32(0x3FFFE0),
    UInt32(0x1FFFE2),
    UInt32(0x7FFFED),
    UInt32(0x3FFFE1),
    UInt32(0x7FFFEE),
    UInt32(0x7FFFEF),
    UInt32(0xFFFEA),
    UInt32(0x3FFFE2),
    UInt32(0x3FFFE3),
    UInt32(0x3FFFE4),
    UInt32(0x7FFFF0),
    UInt32(0x3FFFE5),
    UInt32(0x3FFFE6),
    UInt32(0x7FFFF1),
    UInt32(0x3FFFFE0),
    UInt32(0x3FFFFE1),
    UInt32(0xFFFEB),
    UInt32(0x7FFF1),
    UInt32(0x3FFFE7),
    UInt32(0x7FFFF2),
    UInt32(0x3FFFE8),
    UInt32(0x1FFFFEC),
    UInt32(0x3FFFFE2),
    UInt32(0x3FFFFE3),
    UInt32(0x3FFFFE4),
    UInt32(0x7FFFFDE),
    UInt32(0x7FFFFDF),
    UInt32(0x3FFFFE5),
    UInt32(0xFFFFF1),
    UInt32(0x1FFFFED),
    UInt32(0x7FFF2),
    UInt32(0x1FFFE3),
    UInt32(0x3FFFFE6),
    UInt32(0x7FFFFE0),
    UInt32(0x7FFFFE1),
    UInt32(0x3FFFFE7),
    UInt32(0x7FFFFE2),
    UInt32(0xFFFFF2),
    UInt32(0x1FFFE4),
    UInt32(0x1FFFE5),
    UInt32(0x3FFFFE8),
    UInt32(0x3FFFFE9),
    UInt32(0xFFFFFFD),
    UInt32(0x7FFFFE3),
    UInt32(0x7FFFFE4),
    UInt32(0x7FFFFE5),
    UInt32(0xFFFEC),
    UInt32(0xFFFFF3),
    UInt32(0xFFFED),
    UInt32(0x1FFFE6),
    UInt32(0x3FFFE9),
    UInt32(0x1FFFE7),
    UInt32(0x1FFFE8),
    UInt32(0x7FFFF3),
    UInt32(0x3FFFEA),
    UInt32(0x3FFFEB),
    UInt32(0x1FFFFEE),
    UInt32(0x1FFFFEF),
    UInt32(0xFFFFF4),
    UInt32(0xFFFFF5),
    UInt32(0x3FFFFEA),
    UInt32(0x7FFFF4),
    UInt32(0x3FFFFEB),
    UInt32(0x7FFFFE6),
    UInt32(0x3FFFFEC),
    UInt32(0x3FFFFED),
    UInt32(0x7FFFFE7),
    UInt32(0x7FFFFE8),
    UInt32(0x7FFFFE9),
    UInt32(0x7FFFFEA),
    UInt32(0x7FFFFEB),
    UInt32(0xFFFFFFE),
    UInt32(0x7FFFFEC),
    UInt32(0x7FFFFED),
    UInt32(0x7FFFFEE),
    UInt32(0x7FFFFEF),
    UInt32(0x7FFFFF0),
    UInt32(0x3FFFFEE),
    UInt32(0x3FFFFFFF),
]

comptime _HUFF_LENS: Array[UInt8, 257] = [
    UInt8(13),
    UInt8(23),
    UInt8(28),
    UInt8(28),
    UInt8(28),
    UInt8(28),
    UInt8(28),
    UInt8(28),
    UInt8(28),
    UInt8(24),
    UInt8(30),
    UInt8(28),
    UInt8(28),
    UInt8(30),
    UInt8(28),
    UInt8(28),
    UInt8(28),
    UInt8(28),
    UInt8(28),
    UInt8(28),
    UInt8(28),
    UInt8(28),
    UInt8(30),
    UInt8(28),
    UInt8(28),
    UInt8(28),
    UInt8(28),
    UInt8(28),
    UInt8(28),
    UInt8(28),
    UInt8(28),
    UInt8(28),
    UInt8(6),
    UInt8(10),
    UInt8(10),
    UInt8(12),
    UInt8(13),
    UInt8(6),
    UInt8(8),
    UInt8(11),
    UInt8(10),
    UInt8(10),
    UInt8(8),
    UInt8(11),
    UInt8(8),
    UInt8(6),
    UInt8(6),
    UInt8(6),
    UInt8(5),
    UInt8(5),
    UInt8(5),
    UInt8(6),
    UInt8(6),
    UInt8(6),
    UInt8(6),
    UInt8(6),
    UInt8(6),
    UInt8(6),
    UInt8(7),
    UInt8(8),
    UInt8(15),
    UInt8(6),
    UInt8(12),
    UInt8(10),
    UInt8(13),
    UInt8(6),
    UInt8(7),
    UInt8(7),
    UInt8(7),
    UInt8(7),
    UInt8(7),
    UInt8(7),
    UInt8(7),
    UInt8(7),
    UInt8(7),
    UInt8(7),
    UInt8(7),
    UInt8(7),
    UInt8(7),
    UInt8(7),
    UInt8(7),
    UInt8(7),
    UInt8(7),
    UInt8(7),
    UInt8(7),
    UInt8(7),
    UInt8(7),
    UInt8(7),
    UInt8(8),
    UInt8(7),
    UInt8(8),
    UInt8(13),
    UInt8(19),
    UInt8(13),
    UInt8(14),
    UInt8(6),
    UInt8(15),
    UInt8(5),
    UInt8(6),
    UInt8(5),
    UInt8(6),
    UInt8(5),
    UInt8(6),
    UInt8(6),
    UInt8(6),
    UInt8(5),
    UInt8(7),
    UInt8(7),
    UInt8(6),
    UInt8(6),
    UInt8(6),
    UInt8(5),
    UInt8(6),
    UInt8(7),
    UInt8(6),
    UInt8(5),
    UInt8(5),
    UInt8(6),
    UInt8(7),
    UInt8(7),
    UInt8(7),
    UInt8(7),
    UInt8(7),
    UInt8(15),
    UInt8(11),
    UInt8(14),
    UInt8(13),
    UInt8(28),
    UInt8(20),
    UInt8(22),
    UInt8(20),
    UInt8(20),
    UInt8(22),
    UInt8(22),
    UInt8(22),
    UInt8(23),
    UInt8(22),
    UInt8(23),
    UInt8(23),
    UInt8(23),
    UInt8(23),
    UInt8(23),
    UInt8(24),
    UInt8(23),
    UInt8(24),
    UInt8(24),
    UInt8(22),
    UInt8(23),
    UInt8(24),
    UInt8(23),
    UInt8(23),
    UInt8(23),
    UInt8(23),
    UInt8(21),
    UInt8(22),
    UInt8(23),
    UInt8(22),
    UInt8(23),
    UInt8(23),
    UInt8(24),
    UInt8(22),
    UInt8(21),
    UInt8(20),
    UInt8(22),
    UInt8(22),
    UInt8(23),
    UInt8(23),
    UInt8(21),
    UInt8(23),
    UInt8(22),
    UInt8(22),
    UInt8(24),
    UInt8(21),
    UInt8(22),
    UInt8(23),
    UInt8(23),
    UInt8(21),
    UInt8(21),
    UInt8(22),
    UInt8(21),
    UInt8(23),
    UInt8(22),
    UInt8(23),
    UInt8(23),
    UInt8(20),
    UInt8(22),
    UInt8(22),
    UInt8(22),
    UInt8(23),
    UInt8(22),
    UInt8(22),
    UInt8(23),
    UInt8(26),
    UInt8(26),
    UInt8(20),
    UInt8(19),
    UInt8(22),
    UInt8(23),
    UInt8(22),
    UInt8(25),
    UInt8(26),
    UInt8(26),
    UInt8(26),
    UInt8(27),
    UInt8(27),
    UInt8(26),
    UInt8(24),
    UInt8(25),
    UInt8(19),
    UInt8(21),
    UInt8(26),
    UInt8(27),
    UInt8(27),
    UInt8(26),
    UInt8(27),
    UInt8(24),
    UInt8(21),
    UInt8(21),
    UInt8(26),
    UInt8(26),
    UInt8(28),
    UInt8(27),
    UInt8(27),
    UInt8(27),
    UInt8(20),
    UInt8(24),
    UInt8(20),
    UInt8(21),
    UInt8(22),
    UInt8(21),
    UInt8(21),
    UInt8(23),
    UInt8(22),
    UInt8(22),
    UInt8(25),
    UInt8(25),
    UInt8(24),
    UInt8(24),
    UInt8(26),
    UInt8(23),
    UInt8(26),
    UInt8(27),
    UInt8(26),
    UInt8(26),
    UInt8(27),
    UInt8(27),
    UInt8(27),
    UInt8(27),
    UInt8(27),
    UInt8(28),
    UInt8(27),
    UInt8(27),
    UInt8(27),
    UInt8(27),
    UInt8(27),
    UInt8(26),
    UInt8(30),
]


@always_inline
def _hpack_table_code(symbol: Int) -> Int:
    if symbol < 0 or symbol > 256:
        return 0x3FFFFFFF
    return Int(global_constant[_HUFF_CODES]()[symbol])


@always_inline
def _hpack_table_length(symbol: Int) -> Int:
    """Return the Huffman code length (in bits) for a symbol in [0, 256]. EOS is 30 bits.
    """
    if symbol < 0 or symbol > 256:
        return 30
    return Int(global_constant[_HUFF_LENS]()[symbol])


@always_inline
def _hex_digit_value(c: Int) -> Int:
    if c >= 48 and c <= 57:
        return c - 48
    if c >= 97 and c <= 102:
        return c - 97 + 10
    if c >= 65 and c <= 70:
        return c - 65 + 10
    return 0


def huffman_encoded_length(input: Span[UInt8, _]) -> Int:
    """Return the byte length of the Huffman-encoded form of ``input``."""
    var bits = 0
    for i in range(len(input)):
        bits += Int(global_constant[_HUFF_LENS]()[Int(input[i])])
    return (bits + 7) // 8


def huffman_encode(input: Span[UInt8, _], mut output: List[UInt8]):
    """Append the Huffman-encoded form of ``input`` to ``output``."""
    debug_assert[assert_mode="safe"](
        len(input) >= 0, "huffman_encode: input length must be non-negative"
    )
    output.reserve(len(output) + len(input))
    var bits = UInt64(0)
    var nbits = 0
    for i in range(len(input)):
        var sym = Int(input[i])
        var code = Int(global_constant[_HUFF_CODES]()[sym])
        var clen = Int(global_constant[_HUFF_LENS]()[sym])
        bits = (bits << UInt64(clen)) | UInt64(code)
        nbits += clen
        while nbits >= 8:
            nbits -= 8
            output.append(UInt8(Int((bits >> UInt64(nbits)) & UInt64(0xFF))))
    if nbits > 0:
        var pad_shift = 8 - nbits
        output.append(
            UInt8(
                Int(
                    ((bits << UInt64(pad_shift)) | UInt64((1 << pad_shift) - 1))
                    & UInt64(0xFF)
                )
            )
        )


@always_inline
def _make_canon_table() -> Array[Int32, 93]:
    var codes = materialize[_HUFF_CODES]()
    var lens = materialize[_HUFF_LENS]()
    var t = Array[Int32, 93](fill=Int32(0))
    var base = 0
    for L in range(31):
        var first = -1
        var count = 0
        for sym in range(257):
            if Int(lens[sym]) == L:
                var c = Int(codes[sym])
                if first < 0 or c < first:
                    first = c
                count += 1
        t[L] = Int32(first if first >= 0 else 0)
        t[31 + L] = Int32(count)
        t[62 + L] = Int32(base)
        base += count
    return t^


def _make_canon_syms() -> Array[Int16, 257]:
    var codes = materialize[_HUFF_CODES]()
    var lens = materialize[_HUFF_LENS]()
    var out = Array[Int16, 257](fill=Int16(-1))
    var t = _make_canon_table()
    for sym in range(257):
        var L = Int(lens[sym])
        var idx = Int(t[62 + L]) + (Int(codes[sym]) - Int(t[L]))
        out[idx] = Int16(sym)
    return out^


comptime _CANON_TABLE = _make_canon_table()
comptime _CANON_SYMS = _make_canon_syms()


@always_inline
def _build_decode_lookup(
    canon: Array[Int32, 93],
    syms: Array[Int16, 257],
    target_code: Int,
    target_len: Int,
) -> Int:
    if target_len < 5 or target_len > 30:
        return -1
    var first = Int(canon[target_len])
    var count = Int(canon[31 + target_len])
    var off = target_code - first
    if off < 0 or off >= count:
        return -1
    return Int(syms[Int(canon[62 + target_len]) + off])


@always_inline
def _decode_lookup_rodata(target_code: Int, target_len: Int) -> Int:
    if target_len < 5 or target_len > 30:
        return -1
    var first = Int(global_constant[_CANON_TABLE]()[target_len])
    var count = Int(global_constant[_CANON_TABLE]()[31 + target_len])
    var off = target_code - first
    if off < 0 or off >= count:
        return -1
    var base = Int(global_constant[_CANON_TABLE]()[62 + target_len])
    return Int(global_constant[_CANON_SYMS]()[base + off])


def huffman_decoded_length(input: Span[UInt8, _]) -> Int:
    """Return an upper bound on the decoded byte length."""
    return ((len(input) * 8) + 4) // 5


def huffman_decode(
    input: Span[UInt8, _], mut output: List[UInt8]
) raises HuffmanError:
    """Append the Huffman-decoded form of ``input`` to ``output``."""
    var bits = UInt64(0)
    var nbits = 0
    var i = 0
    var n = len(input)
    debug_assert[assert_mode="safe"](
        n >= 0, "huffman_decode: input length must be non-negative"
    )
    while i < n:
        bits = (bits << UInt64(8)) | UInt64(Int(input[i]))
        i += 1
        nbits += 8
        while True:
            var matched = False
            for clen in range(5, 31):
                if nbits < clen:
                    break
                var code = Int(
                    (bits >> UInt64(nbits - clen)) & UInt64((1 << clen) - 1)
                )
                var sym = _decode_lookup_rodata(code, clen)
                if sym >= 0:
                    if sym == 256:
                        raise HuffmanError(HuffmanError.EOS_IN_INPUT)
                    output.append(UInt8(sym))
                    nbits -= clen
                    bits = bits & UInt64(
                        (1 << nbits) - 1
                    ) if nbits > 0 else UInt64(0)
                    matched = True
                    break
            if not matched:
                break
    if nbits > 7:
        raise HuffmanError(HuffmanError.PADDING_TOO_LONG)
    if nbits > 0:
        var expected = UInt64((1 << nbits) - 1)
        if bits != expected:
            raise HuffmanError(HuffmanError.INVALID_PADDING)
