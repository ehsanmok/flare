"""SIMD-32 byte-scan primitives for the HTTP/1.1 parser hot path."""

from std.bit import count_trailing_zeros
from std.memory import pack_bits, unsafe_memcpy


comptime _W: Int = 32


@fieldwise_init
struct HttpParseError(
    Copyable,
    Equatable,
    ImplicitlyCopyable,
    Writable,
):
    """Typed error for byte-level parser primitives in this module."""

    comptime TRAILING_PERCENT: Int = 1
    comptime INVALID_HEX: Int = 2

    var variant: Int

    def __eq__(self, other: HttpParseError) -> Bool:
        return self.variant == other.variant

    def __ne__(self, other: HttpParseError) -> Bool:
        return self.variant != other.variant

    def write_to[W: Writer](self, mut writer: W):
        if self.variant == HttpParseError.TRAILING_PERCENT:
            writer.write("HttpParseError(TRAILING_PERCENT)")
        elif self.variant == HttpParseError.INVALID_HEX:
            writer.write("HttpParseError(INVALID_HEX)")
        else:
            writer.write("HttpParseError(unknown=")
            writer.write(self.variant)
            writer.write(")")


def simd_memmem(haystack: Span[UInt8, _], needle: Span[UInt8, _]) -> Int:
    """Return the byte-offset of the first occurrence of ``needle`` in ``haystack``, or -1 on no match.
    """
    var nh = len(haystack)
    var nn = len(needle)
    debug_assert[assert_mode="safe"](
        nh >= 0 and nn >= 0,
        "simd_memmem: span lengths must be non-negative",
    )
    if nn == 0:
        return 0
    if nn > nh:
        return -1
    var hp = haystack.unsafe_ptr()
    var np = needle.unsafe_ptr()
    var first = np[unsafe_offset=0]
    var last = np[unsafe_offset=nn - 1]
    var stop = nh - nn
    var i = 0
    if nn == 1:
        var vfirst = SIMD[DType.uint8, _W](first)
        while i + _W <= nh:
            var chunk = hp.unsafe_offset(i).unsafe_load[width=_W]()
            var eq = chunk.eq(vfirst)
            if eq.reduce_or():
                var bits = pack_bits[dtype=DType.uint32](eq)
                return i + Int(count_trailing_zeros(bits))
            i += _W
    else:
        var vfirst = SIMD[DType.uint8, _W](first)
        var vlast = SIMD[DType.uint8, _W](last)
        while i + _W <= stop + 1:
            var c0 = hp.unsafe_offset(i).unsafe_load[width=_W]()
            var c1 = hp.unsafe_offset(i + nn - 1).unsafe_load[width=_W]()
            var eq = c0.eq(vfirst) & c1.eq(vlast)
            if eq.reduce_or():
                var bits = pack_bits[dtype=DType.uint32](eq)
                while bits != 0:
                    var off = Int(count_trailing_zeros(bits))
                    var pos = i + off
                    var matched = True
                    for j in range(1, nn - 1):
                        if hp[unsafe_offset=pos + j] != np[unsafe_offset=j]:
                            matched = False
                            break
                    if matched:
                        return pos
                    bits &= bits - 1
            i += _W
    while i <= stop:
        if (
            hp[unsafe_offset=i] == first
            and hp[unsafe_offset=i + nn - 1] == last
        ):
            var matched = True
            for j in range(1, nn - 1):
                if hp[unsafe_offset=i + j] != np[unsafe_offset=j]:
                    matched = False
                    break
            if matched:
                return i
        i += 1
    return -1


@always_inline
def _hex_digit(b: UInt8) -> Int:
    if b >= UInt8(48) and b <= UInt8(57):
        return Int(b) - 48
    if b >= UInt8(97) and b <= UInt8(102):
        return Int(b) - 97 + 10
    if b >= UInt8(65) and b <= UInt8(70):
        return Int(b) - 65 + 10
    return -1


def simd_percent_decode(
    input: Span[UInt8, _], mut output: List[UInt8]
) raises HttpParseError:
    """Append the RFC 3986 §2.1 percent-decoded form of ``input`` to ``output``.
    """
    var n = len(input)
    debug_assert[assert_mode="safe"](
        n >= 0, "simd_percent_decode: input length must be non-negative"
    )
    if n == 0:
        return
    output.reserve(len(output) + n)
    var p = input.unsafe_ptr()
    var vpct = SIMD[DType.uint8, _W](37)
    var vplus = SIMD[DType.uint8, _W](43)
    var i = 0
    while i + _W <= n:
        var chunk = p.unsafe_offset(i).unsafe_load[width=_W]()
        var special = chunk.eq(vpct) | chunk.eq(vplus)
        if not special.reduce_or():
            var old = len(output)
            output.resize(unsafe_uninit_length=old + _W)
            output.unsafe_ptr().unsafe_offset(old).unsafe_store[width=_W](chunk)
            i += _W
            continue
        var bits = pack_bits[dtype=DType.uint32](special)
        var off = Int(count_trailing_zeros(bits))
        if off > 0:
            var old = len(output)
            output.resize(unsafe_uninit_length=old + off)
            unsafe_memcpy(
                dest=output.unsafe_ptr().unsafe_offset(old),
                src=p.unsafe_offset(i),
                count=off,
            )
            i += off
        var b = p[unsafe_offset=i]
        if b == UInt8(37):
            if i + 2 >= n:
                raise HttpParseError(HttpParseError.TRAILING_PERCENT)
            var hi = _hex_digit(p[unsafe_offset=i + 1])
            var lo = _hex_digit(p[unsafe_offset=i + 2])
            if hi < 0 or lo < 0:
                raise HttpParseError(HttpParseError.INVALID_HEX)
            output.append(UInt8(hi * 16 + lo))
            i += 3
        else:
            output.append(UInt8(32))
            i += 1
    while i < n:
        var b = p[unsafe_offset=i]
        if b == UInt8(37):
            if i + 2 >= n:
                raise HttpParseError(HttpParseError.TRAILING_PERCENT)
            var hi = _hex_digit(p[unsafe_offset=i + 1])
            var lo = _hex_digit(p[unsafe_offset=i + 2])
            if hi < 0 or lo < 0:
                raise HttpParseError(HttpParseError.INVALID_HEX)
            output.append(UInt8(hi * 16 + lo))
            i += 3
        elif b == UInt8(43):
            output.append(UInt8(32))
            i += 1
        else:
            output.append(b)
            i += 1


def simd_cookie_scan(input: Span[UInt8, _], mut offsets: List[Int]):
    """Append the byte offsets of every ``;`` in ``input`` to ``offsets``."""
    var n = len(input)
    debug_assert[assert_mode="safe"](
        n >= 0, "simd_cookie_scan: input length must be non-negative"
    )
    var p = input.unsafe_ptr()
    var vsemi = SIMD[DType.uint8, _W](59)
    var i = 0
    while i + _W <= n:
        var chunk = p.unsafe_offset(i).unsafe_load[width=_W]()
        var eq = chunk.eq(vsemi)
        if eq.reduce_or():
            var bits = pack_bits[dtype=DType.uint32](eq)
            while bits != 0:
                offsets.append(i + Int(count_trailing_zeros(bits)))
                bits &= bits - 1
        i += _W
    while i < n:
        if p[unsafe_offset=i] == UInt8(59):
            offsets.append(i)
        i += 1
