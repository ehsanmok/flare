"""HPACK Huffman fast decoder."""

from std.bit import byte_swap
from std.builtin.globals import global_constant
from std.memory import stack_allocation, unsafe_memcpy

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


def _make_root12_table() -> Array[UInt32, 4096]:
    """12-bit 1-or-2-symbol lookup table for RFC 7541 Appendix B Huffman codes.

    Entry encoding (``UInt32``):
      - ``0``: code length > 12 bits (fall back to canonical long lookup)
      - bits 0..4: total bits consumed (5..12)
      - bit 5 (0x20): 1 if two symbols decoded, 0 if one symbol
      - bits 8..15: first symbol
      - bits 16..23: second symbol (when bit 5 is set)
    """
    var codes = materialize[_HUFF_CODES]()
    var lens = materialize[_HUFF_LENS]()
    var table = Array[UInt32, 4096](fill=UInt32(0))
    for sym1 in range(256):
        var l1 = Int(lens[sym1])
        if l1 <= 12:
            var c1 = Int(codes[sym1])
            var s1 = 12 - l1
            var base1 = c1 << s1
            var fan1 = 1 << s1
            var e1 = UInt32((sym1 << 8) | l1)
            for j in range(fan1):
                table[base1 + j] = e1
    for sym1 in range(256):
        var l1 = Int(lens[sym1])
        if l1 <= 7:
            var c1 = Int(codes[sym1])
            for sym2 in range(256):
                var l2 = Int(lens[sym2])
                var tot = l1 + l2
                if tot <= 12:
                    var c12 = (c1 << l2) | Int(codes[sym2])
                    var s12 = 12 - tot
                    var base12 = c12 << s12
                    var fan12 = 1 << s12
                    var e12 = UInt32((sym2 << 16) | (sym1 << 8) | 0x20 | tot)
                    for j in range(fan12):
                        table[base12 + j] = e12
    return table^


comptime _ROOT12_TABLE = _make_root12_table()


@always_inline
def _copy_short[
    dst_o: MutOrigin
](dst: Pointer[UInt8, dst_o], src: Pointer[UInt8, _], n: Int):
    """Word-width copy for short buffers (avoids byte-loop fallback for <32 B).
    """
    if n <= 0:
        return
    if n >= 32:
        unsafe_memcpy(dest=dst, src=src, count=n)
        return
    if n >= 16:
        var a0 = src.unsafe_bitcast[UInt64]().unsafe_load[alignment=1]()
        var a1 = (
            src.unsafe_offset(8)
            .unsafe_bitcast[UInt64]()
            .unsafe_load[alignment=1]()
        )
        var b0 = (
            src.unsafe_offset(n - 16)
            .unsafe_bitcast[UInt64]()
            .unsafe_load[alignment=1]()
        )
        var b1 = (
            src.unsafe_offset(n - 8)
            .unsafe_bitcast[UInt64]()
            .unsafe_load[alignment=1]()
        )
        dst.unsafe_bitcast[UInt64]().unsafe_store[alignment=1](a0)
        dst.unsafe_offset(8).unsafe_bitcast[UInt64]().unsafe_store[alignment=1](
            a1
        )
        dst.unsafe_offset(n - 16).unsafe_bitcast[UInt64]().unsafe_store[
            alignment=1
        ](b0)
        dst.unsafe_offset(n - 8).unsafe_bitcast[UInt64]().unsafe_store[
            alignment=1
        ](b1)
        return
    if n >= 8:
        var a0 = src.unsafe_bitcast[UInt64]().unsafe_load[alignment=1]()
        var b0 = (
            src.unsafe_offset(n - 8)
            .unsafe_bitcast[UInt64]()
            .unsafe_load[alignment=1]()
        )
        dst.unsafe_bitcast[UInt64]().unsafe_store[alignment=1](a0)
        dst.unsafe_offset(n - 8).unsafe_bitcast[UInt64]().unsafe_store[
            alignment=1
        ](b0)
        return
    if n >= 4:
        var a0 = src.unsafe_bitcast[UInt32]().unsafe_load[alignment=1]()
        var b0 = (
            src.unsafe_offset(n - 4)
            .unsafe_bitcast[UInt32]()
            .unsafe_load[alignment=1]()
        )
        dst.unsafe_bitcast[UInt32]().unsafe_store[alignment=1](a0)
        dst.unsafe_offset(n - 4).unsafe_bitcast[UInt32]().unsafe_store[
            alignment=1
        ](b0)
        return
    if n >= 2:
        var a0 = src.unsafe_bitcast[UInt16]().unsafe_load[alignment=1]()
        var b0 = (
            src.unsafe_offset(n - 2)
            .unsafe_bitcast[UInt16]()
            .unsafe_load[alignment=1]()
        )
        dst.unsafe_bitcast[UInt16]().unsafe_store[alignment=1](a0)
        dst.unsafe_offset(n - 2).unsafe_bitcast[UInt16]().unsafe_store[
            alignment=1
        ](b0)
        return
    dst[unsafe_offset=0] = src[unsafe_offset=0]


def huffman_decode_fast(
    input: Span[UInt8, _], mut output: List[UInt8]
) raises HuffmanError:
    """Left-aligned 12-bit branchless 1-or-2-symbol RFC 7541 Huffman decoder."""
    var n = len(input)
    if n == 0:
        return
    var start_out = len(output)
    var max_out = start_out + ((n * 8) // 5) + 2
    output.resize(unsafe_uninit_length=max_out)
    var out_ptr = output.unsafe_ptr()
    var out_len = start_out
    var ptr = input.unsafe_ptr()
    ref t12 = global_constant[_ROOT12_TABLE]()
    ref t8 = global_constant[_ROOT_TABLE]()
    ref long_limits = global_constant[_LONG_LIMITS]()

    var bits = UInt64(0)
    var nbits = 0
    var i = 0

    while True:
        if nbits == 0 and i + 8 <= n:
            bits = byte_swap(
                ptr.unsafe_offset(i)
                .unsafe_bitcast[UInt64]()
                .unsafe_load[alignment=1]()
            )
            nbits = 64
            i += 8
        elif nbits <= 32 and i + 4 <= n:
            var w32 = UInt64(
                byte_swap(
                    ptr.unsafe_offset(i)
                    .unsafe_bitcast[UInt32]()
                    .unsafe_load[alignment=1]()
                )
            )
            bits |= w32 << UInt64(32 - nbits)
            nbits += 32
            i += 4
        while nbits <= 56 and i < n:
            bits |= UInt64(Int(ptr[unsafe_offset=i])) << UInt64(56 - nbits)
            nbits += 8
            i += 1

        var progressed = False
        while nbits >= 12:
            var entry = Int(t12[Int(bits >> UInt64(52))])
            if entry != 0:
                var clen = entry & 0x1F
                out_ptr[unsafe_offset=out_len] = UInt8((entry >> 8) & 0xFF)
                out_ptr[unsafe_offset=out_len + 1] = UInt8((entry >> 16) & 0xFF)
                out_len += 1 + ((entry >> 5) & 1)
                bits <<= UInt64(clen)
                nbits -= clen
                progressed = True
                continue
            if nbits < 30 and i < n:
                break
            var w = Int(bits >> UInt64(34))
            var L = 13
            while L < 30 and w >= Int(long_limits[L]):
                L += 1
            if L > nbits:
                break
            var sym = _decode_lookup_rodata(w >> (30 - L), L)
            if sym < 0:
                break
            if sym == 256:
                output.shrink(start_out)
                raise HuffmanError(HuffmanError.EOS_IN_INPUT)
            out_ptr[unsafe_offset=out_len] = UInt8(sym)
            out_len += 1
            bits <<= UInt64(L)
            nbits -= L
            progressed = True

        if i >= n and not progressed:
            break

    while nbits >= 5:
        var e8 = Int(t8[Int(bits >> UInt64(56))])
        var c8 = e8 & 0xFF
        if c8 > 0 and c8 <= nbits:
            out_ptr[unsafe_offset=out_len] = UInt8(e8 >> 8)
            out_len += 1
            bits <<= UInt64(c8)
            nbits -= c8
            continue
        if nbits < 9:
            break
        var w = Int(bits >> UInt64(34))
        var L = 9
        while L < 30 and w >= Int(long_limits[L]):
            L += 1
        if L > nbits:
            break
        var sym = _decode_lookup_rodata(w >> (30 - L), L)
        if sym < 0:
            break
        if sym == 256:
            output.shrink(start_out)
            raise HuffmanError(HuffmanError.EOS_IN_INPUT)
        out_ptr[unsafe_offset=out_len] = UInt8(sym)
        out_len += 1
        bits <<= UInt64(L)
        nbits -= L

    if nbits > 7:
        output.shrink(start_out)
        raise HuffmanError(HuffmanError.PADDING_TOO_LONG)
    if nbits > 0:
        var expected = ((UInt64(1) << UInt64(nbits)) - UInt64(1)) << UInt64(
            64 - nbits
        )
        if bits != expected:
            output.shrink(start_out)
            raise HuffmanError(HuffmanError.INVALID_PADDING)
    output.shrink(out_len)


def huffman_decode_fast_to_string(
    input: Span[UInt8, _], mut scratch: List[UInt8]
) raises HuffmanError -> String:
    """Decode RFC 7541 Huffman octets directly into a ``String``.

    Short inputs (``<= 150`` bytes, worst-case 240 decoded bytes) decode on the
    stack straight into the result ``String``, avoiding any touch of
    ``scratch`` or heap allocation for SSO strings.
    """
    var n = len(input)
    if n == 0:
        return String("")
    if n > 150:
        scratch.clear()
        huffman_decode_fast(input, scratch)
        var slen = len(scratch)
        var out = String(unsafe_uninit_length=slen)
        if slen > 0:
            unsafe_memcpy(
                dest=out.unsafe_ptr_mut(), src=scratch.unsafe_ptr(), count=slen
            )
        return out^

    var out_ptr = stack_allocation[256, UInt8]()
    var out_len = 0
    var ptr = input.unsafe_ptr()
    ref t12 = global_constant[_ROOT12_TABLE]()
    ref t8 = global_constant[_ROOT_TABLE]()
    ref long_limits = global_constant[_LONG_LIMITS]()

    var bits = UInt64(0)
    var nbits = 0
    var i = 0

    while True:
        if nbits == 0 and i + 8 <= n:
            bits = byte_swap(
                ptr.unsafe_offset(i)
                .unsafe_bitcast[UInt64]()
                .unsafe_load[alignment=1]()
            )
            nbits = 64
            i += 8
        elif nbits <= 32 and i + 4 <= n:
            var w32 = UInt64(
                byte_swap(
                    ptr.unsafe_offset(i)
                    .unsafe_bitcast[UInt32]()
                    .unsafe_load[alignment=1]()
                )
            )
            bits |= w32 << UInt64(32 - nbits)
            nbits += 32
            i += 4
        while nbits <= 56 and i < n:
            bits |= UInt64(Int(ptr[unsafe_offset=i])) << UInt64(56 - nbits)
            nbits += 8
            i += 1

        var progressed = False
        while nbits >= 12:
            var entry = Int(t12[Int(bits >> UInt64(52))])
            if entry != 0:
                var clen = entry & 0x1F
                out_ptr[unsafe_offset=out_len] = UInt8((entry >> 8) & 0xFF)
                out_ptr[unsafe_offset=out_len + 1] = UInt8((entry >> 16) & 0xFF)
                out_len += 1 + ((entry >> 5) & 1)
                bits <<= UInt64(clen)
                nbits -= clen
                progressed = True
                continue
            if nbits < 30 and i < n:
                break
            var w = Int(bits >> UInt64(34))
            var L = 13
            while L < 30 and w >= Int(long_limits[L]):
                L += 1
            if L > nbits:
                break
            var sym = _decode_lookup_rodata(w >> (30 - L), L)
            if sym < 0:
                break
            if sym == 256:
                raise HuffmanError(HuffmanError.EOS_IN_INPUT)
            out_ptr[unsafe_offset=out_len] = UInt8(sym)
            out_len += 1
            bits <<= UInt64(L)
            nbits -= L
            progressed = True

        if i >= n and not progressed:
            break

    while nbits >= 5:
        var e8 = Int(t8[Int(bits >> UInt64(56))])
        var c8 = e8 & 0xFF
        if c8 > 0 and c8 <= nbits:
            out_ptr[unsafe_offset=out_len] = UInt8(e8 >> 8)
            out_len += 1
            bits <<= UInt64(c8)
            nbits -= c8
            continue
        if nbits < 9:
            break
        var w = Int(bits >> UInt64(34))
        var L = 9
        while L < 30 and w >= Int(long_limits[L]):
            L += 1
        if L > nbits:
            break
        var sym = _decode_lookup_rodata(w >> (30 - L), L)
        if sym < 0:
            break
        if sym == 256:
            raise HuffmanError(HuffmanError.EOS_IN_INPUT)
        out_ptr[unsafe_offset=out_len] = UInt8(sym)
        out_len += 1
        bits <<= UInt64(L)
        nbits -= L

    if nbits > 7:
        raise HuffmanError(HuffmanError.PADDING_TOO_LONG)
    if nbits > 0:
        var expected = ((UInt64(1) << UInt64(nbits)) - UInt64(1)) << UInt64(
            64 - nbits
        )
        if bits != expected:
            raise HuffmanError(HuffmanError.INVALID_PADDING)
    if out_len == 0:
        return String("")
    var out = String(unsafe_uninit_length=out_len)
    _copy_short(out.unsafe_ptr_mut(), out_ptr, out_len)
    return out^
