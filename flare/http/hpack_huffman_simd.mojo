"""HPACK Huffman fast decoder."""

from std.builtin.globals import global_constant

from .hpack_huffman import (
    HuffmanError,
    _CANON_SYMS,
    _CANON_TABLE,
    _HUFF_CODES,
    _HUFF_LENS,
    _build_decode_lookup,
    _decode_lookup_rodata,
    _make_canon_table,
    _hpack_table_code,
    _hpack_table_length,
    huffman_decode,
)


comptime SIMD_HUFFMAN_THRESHOLD_BYTES: Int = 32


@always_inline
def _build_fast_table() -> List[UInt16]:
    var table = List[UInt16](length=256, fill=UInt16(0))
    for sym in range(256):
        var clen = _hpack_table_length(sym)
        if clen <= 8:
            var code = _hpack_table_code(sym)
            var shift = 8 - clen
            var base = code << shift
            var fanout = 1 << shift
            for j in range(fanout):
                table[base + j] = UInt16((sym << 8) | clen)
    return table^


def _make_root_table() -> Array[UInt16, 256]:
    var codes = materialize[_HUFF_CODES]()
    var lens = materialize[_HUFF_LENS]()
    var table = Array[UInt16, 256](fill=UInt16(0))
    for sym in range(256):
        var clen = Int(lens[sym])
        if clen <= 8:
            var code = Int(codes[sym])
            var shift = 8 - clen
            var base = code << shift
            var fanout = 1 << shift
            for j in range(fanout):
                table[base + j] = UInt16((sym << 8) | clen)
    return table^


comptime _ROOT_TABLE = _make_root_table()


def _make_long_limits() -> Array[Int32, 31]:
    var canon = _make_canon_table()
    var t = Array[Int32, 31](fill=Int32(0))
    var limit = 0
    for L in range(31):
        var count = Int(canon[31 + L])
        if count > 0:
            limit = (Int(canon[L]) + count) << (30 - L)
        t[L] = Int32(limit)
    return t^


comptime _LONG_LIMITS = _make_long_limits()


@always_inline
def _long_code_lookup(bits: UInt64, nbits: Int) -> Int:
    var w: Int
    if nbits >= 30:
        w = Int((bits >> UInt64(nbits - 30)) & UInt64(0x3FFFFFFF))
    else:
        w = Int((bits << UInt64(30 - nbits)) & UInt64(0x3FFFFFFF))
    var L = 9
    while L < 30 and w >= Int(global_constant[_LONG_LIMITS]()[L]):
        L += 1
    if L > nbits:
        return -1
    var sym = _decode_lookup_rodata(w >> (30 - L), L)
    if sym < 0:
        return -1
    return (sym << 8) | L


def huffman_decode_simd(
    input: Span[UInt8, _], mut output: List[UInt8]
) raises HuffmanError:
    """Append the Huffman-decoded form of ``input`` to ``output``."""
    var n = len(input)
    if n == 0:
        return
    output.reserve(len(output) + ((n * 8) + 4) // 5)
    var bits = UInt64(0)
    var nbits = 0
    var i = 0
    var ptr = input.unsafe_ptr()
    while i < n:
        bits = (bits << UInt64(8)) | UInt64(Int(ptr[unsafe_offset=i]))
        i += 1
        nbits += 8
        while nbits >= 8:
            var top = Int((bits >> UInt64(nbits - 8)) & UInt64(0xFF))
            var entry = Int(global_constant[_ROOT_TABLE]()[top])
            var clen = entry & 0xFF
            if clen > 0:
                output.append(UInt8(entry >> 8))
                nbits -= clen
                bits = bits & (
                    (UInt64(1) << UInt64(nbits)) - UInt64(1)
                ) if nbits > 0 else UInt64(0)
                continue
            var hit = _long_code_lookup(bits, nbits)
            if hit < 0:
                break
            var sym = hit >> 8
            if sym == 256:
                raise HuffmanError(HuffmanError.EOS_IN_INPUT)
            output.append(UInt8(sym))
            nbits -= hit & 0xFF
            bits = bits & (
                (UInt64(1) << UInt64(nbits)) - UInt64(1)
            ) if nbits > 0 else UInt64(0)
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
                bits = bits & (
                    (UInt64(1) << UInt64(nbits)) - UInt64(1)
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


def huffman_decode_dispatch(
    input: Span[UInt8, _],
    mut output: List[UInt8],
    use_table: Bool = False,
) raises HuffmanError:
    """Pick fast-table vs scalar based on ``use_table`` and input length."""
    if use_table and len(input) >= SIMD_HUFFMAN_THRESHOLD_BYTES:
        huffman_decode_simd(input, output)
    else:
        huffman_decode(input, output)
