"""HPACK Huffman fast decoder."""

from .hpack_huffman import (
    HuffmanError,
    _CANON_SYMS,
    _CANON_TABLE,
    _build_decode_lookup,
    _make_canon_table,
    _hpack_table_code,
    _hpack_table_length,
    huffman_decode,
)


comptime SIMD_HUFFMAN_THRESHOLD_BYTES: Int = 32
"""Below this byte count, :func:`huffman_decode_dispatch` uses the scalar codec."""


@always_inline
def _build_fast_table() -> List[UInt16]:
    """Construct the 256-entry 8-bit fast lookup."""
    var table = List[UInt16](capacity=256)
    for _ in range(256):
        table.append(UInt16(0))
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
    """Comptime-foldable twin of :func:`_build_fast_table`."""
    var table = Array[UInt16, 256](fill=UInt16(0))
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


comptime _ROOT_TABLE = _make_root_table()
"""The 256-entry 8-bit fast lookup, built once at compile time."""


def _make_long_limits() -> Array[Int32, 31]:
    """``[L]`` is one past the last code of length <= ``L``, left-aligned to 30 bits: ``(first + count) << (30 - L)`` of the longest non-empty
    """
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
"""Per-length code limits for :func:`_long_code_lookup`."""


@always_inline
def _long_code_lookup(
    bits: UInt64,
    nbits: Int,
    limits: Array[Int32, 31],
    canon: Array[Int32, 93],
    syms: Array[Int16, 257],
) -> Int:
    """Decode the code of 9..30 bits at the top of the ``nbits``-bit accumulator ``bits``.
    """
    var w: Int
    if nbits >= 30:
        w = Int((bits >> UInt64(nbits - 30)) & UInt64(0x3FFFFFFF))
    else:
        w = Int((bits << UInt64(30 - nbits)) & UInt64(0x3FFFFFFF))
    var L = 9
    while L < 30 and w >= Int(limits[L]):
        L += 1
    if L > nbits:
        return -1
    var sym = _build_decode_lookup(canon, syms, w >> (30 - L), L)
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
    # Pre-size the output buffer with the same upper bound the
    # scalar codec uses (one output byte costs >=5 input bits).
    output.reserve(len(output) + ((n * 8) + 4) // 5)
    # Materialize each table once per call: inside the loops every
    # read would copy the whole table.
    var root = materialize[_ROOT_TABLE]()
    var canon = materialize[_CANON_TABLE]()
    var syms = materialize[_CANON_SYMS]()
    var limits = materialize[_LONG_LIMITS]()
    var bits = UInt64(0)
    var nbits = 0
    var i = 0
    while i < n:
        bits = (bits << UInt64(8)) | UInt64(Int(input[i]))
        i += 1
        nbits += 8
        # Inner emit loop -- pull as many symbols as the
        # accumulator currently holds.
        while nbits >= 8:
            var top = Int((bits >> UInt64(nbits - 8)) & UInt64(0xFF))
            var entry = Int(root[top])
            var clen = entry & 0xFF
            if clen > 0:
                var sym = entry >> 8
                output.append(UInt8(sym))
                nbits -= clen
                if nbits > 0:
                    bits = bits & ((UInt64(1) << UInt64(nbits)) - UInt64(1))
                else:
                    bits = UInt64(0)
                continue
            # Code of 9..30 bits: one canonical lookup.
            var hit = _long_code_lookup(bits, nbits, limits, canon, syms)
            if hit < 0:
                # Need more input bytes to disambiguate.
                break
            var sym = hit >> 8
            if sym == 256:
                raise HuffmanError(HuffmanError.EOS_IN_INPUT)
            output.append(UInt8(sym))
            nbits -= hit & 0xFF
            if nbits > 0:
                bits = bits & ((UInt64(1) << UInt64(nbits)) - UInt64(1))
            else:
                bits = UInt64(0)
    # Tail bit-walker: drain any trailing short codes that the
    # fast-table inner loop couldn't see because it required
    # ``nbits >= 8``. The HPACK Huffman table has codes as short
    # as 5 bits, so up to 7 trailing bits after the final byte
    # load can still encode a valid symbol that the scalar codec
    # would emit. We walk in the same MSB-first order, trying
    # successively longer codes -- ``_build_decode_lookup``
    # returns the unique canonical-prefix match per (code, clen).
    while True:
        var matched = False
        for clen in range(5, 31):
            if nbits < clen:
                break
            var code = Int(
                (bits >> UInt64(nbits - clen)) & UInt64((1 << clen) - 1)
            )
            var sym = _build_decode_lookup(canon, syms, code, clen)
            if sym >= 0:
                if sym == 256:
                    raise HuffmanError(HuffmanError.EOS_IN_INPUT)
                output.append(UInt8(sym))
                nbits -= clen
                if nbits > 0:
                    bits = bits & ((UInt64(1) << UInt64(nbits)) - UInt64(1))
                else:
                    bits = UInt64(0)
                matched = True
                break
        if not matched:
            break
    # Padding rules -- identical to scalar codec.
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
