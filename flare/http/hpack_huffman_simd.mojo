"""HPACK Huffman fast decoder.

Drop-in replacement for
:func:`flare.http.hpack_huffman.huffman_decode`, used by both the
HPACK and the QPACK decoders. Despite the module name it uses no
SIMD intrinsics; it is table-driven:

* A **256-entry 8-bit root table** over the leading byte of the bit
  accumulator resolves every code of 8 bits or fewer in one lookup.
  Each slot covers the leading bits of at most one short code (the
  prefix property), stored as ``(symbol << 8) | code_len`` with
  ``code_len == 0`` meaning "no short code".
* A code of 9..30 bits is found by comparing the next 30 bits
  against per-length limits (:data:`_LONG_LIMITS`): the HPACK code
  is canonical, so only one length can match, and one canonical
  lookup decodes it.
* The few bits left after the last input byte go through the same
  per-length walk as the scalar codec.

All tables are compile-time constants, materialized once per call.

Correctness
-----------

Every error mode mirrors :func:`flare.http.hpack_huffman.huffman_decode`
exactly:

* ``HuffmanError(EOS_IN_INPUT)`` -- the EOS symbol (length 30,
  ``0x3FFFFFFF``) appears in the input.
* ``HuffmanError(PADDING_TOO_LONG)`` -- the trailing partial byte
  carries more than 7 bits.
* ``HuffmanError(INVALID_PADDING)`` -- the padding bits don't
  match the high bits of EOS (all 1s).

The fuzz harness in ``fuzz/fuzz_huffman_simd.mojo`` enforces
byte-for-byte parity with the scalar codec on every randomised
input; the unit test suite covers RFC 7541 Appendix C.4 fixtures
plus the three error variants, and checks :func:`_long_code_lookup`
against the per-length walk. The Lean model in
``formal/Flare/L1_Encoding/Huffman.lean`` proves the decoder equal to
the RFC 7541 decoding (``decodeSimdImpl_eq``) and the single lookup
equal to the walk (``longLookupImpl_eq``).
"""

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
"""Below this byte count, :func:`huffman_decode_dispatch` uses the
scalar codec. The HPACK and QPACK decoders call
:func:`huffman_decode_simd` directly for every length."""


@always_inline
def _build_fast_table() -> List[UInt16]:
    """Construct the 256-entry 8-bit fast lookup.

    Each entry is ``(symbol << 8) | code_len`` for the unique
    Huffman code whose top bits match the entry's index, OR
    ``0`` if no code of length <= 8 covers that index.

    Canonical-Huffman codes are prefix-free, so for every entry
    there is at most one short code matching that prefix; the
    explicit ``code_len == 0`` sentinel encodes "long code --
    use the bit-walker".

    The construction iterates the 256 symbols (0..255, excluding
    EOS at index 256); for each short code of length ``L`` it
    expands to ``2**(8 - L)`` adjacent entries.
    """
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
    """Comptime-foldable twin of :func:`_build_fast_table`.

    Returns the same 256-entry 8-bit fast lookup as an
    ``Array`` so it can be materialized once into the
    :data:`_ROOT_TABLE` alias at compile time -- the decoder then
    pays zero per-call table-build cost (the build was previously
    ~256 iterations of canonical-table accessors on every header
    string, which dominated QPACK decode under load).
    """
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
    """``[L]`` is one past the last code of length <= ``L``, left-aligned
    to 30 bits: ``(first + count) << (30 - L)`` of the longest non-empty
    length <= ``L``. The HPACK code is canonical, so left-aligned codes
    grow with their length and the limits are non-decreasing."""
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
    """Decode the code of 9..30 bits at the top of the ``nbits``-bit
    accumulator ``bits``.

    Returns ``(symbol << 8) | length``, or -1 when no code of 9..30 bits
    fits in ``nbits`` (more input is needed, or the bits start with a
    code of 8 bits or fewer). Same result as trying lengths 9..30 one at
    a time: the only length that can match is the first ``L`` whose
    limit exceeds the next 30 bits, and the canonical lookup's range
    check rejects everything else.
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
    """Append the Huffman-decoded form of ``input`` to ``output``.

    Table-driven fast-path drop-in for
    :func:`flare.http.hpack_huffman.huffman_decode`. Codes of
    length <= 8 bits resolve in a single 256-entry lookup; codes
    of length 9..30 bits in :func:`_long_code_lookup`.

    Args:
        input: The Huffman-encoded byte stream.
        output: The byte list to append the decoded form to.

    Raises:
        HuffmanError(EOS_IN_INPUT): The input contains the EOS
            symbol (length-30 code matching ``0x3FFFFFFF``).
        HuffmanError(PADDING_TOO_LONG): The partial-final-byte
            padding is longer than 7 bits.
        HuffmanError(INVALID_PADDING): The padding bits don't
            match the high bits of EOS (all 1s).
    """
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
    """Pick fast-table vs scalar based on ``use_table`` and input length.

    The "fast table" path is :func:`huffman_decode_simd`, a 256-entry
    lookup-table decoder; despite the historical module name, the
    implementation is scalar (no SIMD intrinsics). The flag selects
    table-driven dispatch above ``SIMD_HUFFMAN_THRESHOLD_BYTES``.

    Args:
        input: The Huffman-encoded byte stream.
        output: The byte list to append the decoded form to.
        use_table: When ``True`` and ``len(input) >=
            SIMD_HUFFMAN_THRESHOLD_BYTES``, dispatch to
            :func:`huffman_decode_simd`. Otherwise dispatch to
            the scalar codec.

    Raises:
        HuffmanError: Forwarded from the underlying decoder.
    """
    if use_table and len(input) >= SIMD_HUFFMAN_THRESHOLD_BYTES:
        huffman_decode_simd(input, output)
    else:
        huffman_decode(input, output)
