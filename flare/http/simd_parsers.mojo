"""SIMD-friendly byte-scan primitives for the HTTP/1.1 parser hot path."""


# ── Typed error ──────────────────────────────────────────────────────────────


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


# ── simd_memmem ──────────────────────────────────────────────────────────────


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
    debug_assert[assert_mode="safe"](
        Int(hp) != 0 or nh == 0,
        "simd_memmem: haystack ptr must be non-NULL when len > 0",
    )
    debug_assert[assert_mode="safe"](
        Int(np) != 0,
        "simd_memmem: needle ptr must be non-NULL when len > 0",
    )
    var i = 0
    var stop = nh - nn
    while i <= stop:
        # Common case: the first byte mismatches and we skip.
        if hp[unsafe_offset=i] == np[unsafe_offset=0]:
            var matched = True
            for j in range(1, nn):
                if hp[unsafe_offset=i + j] != np[unsafe_offset=j]:
                    matched = False
                    break
            if matched:
                return i
        i += 1
    return -1


# ── simd_percent_decode ──────────────────────────────────────────────────────


@always_inline
def _hex_digit(b: UInt8) -> Int:
    """Return the 0..15 value of an ASCII hex digit byte, or -1 if the byte is not a valid hex digit.
    """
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
    var p = input.unsafe_ptr()
    var i = 0
    while i < n:
        var b = p[unsafe_offset=i]
        if b == UInt8(37):  # '%'
            if i + 2 >= n:
                raise HttpParseError(HttpParseError.TRAILING_PERCENT)
            var hi = _hex_digit(p[unsafe_offset=i + 1])
            var lo = _hex_digit(p[unsafe_offset=i + 2])
            if hi < 0 or lo < 0:
                raise HttpParseError(HttpParseError.INVALID_HEX)
            output.append(UInt8(hi * 16 + lo))
            i += 3
        elif b == UInt8(43):  # '+' → ' ' per application/x-www-form-urlencoded
            output.append(UInt8(32))
            i += 1
        else:
            output.append(b)
            i += 1


# ── simd_cookie_scan ─────────────────────────────────────────────────────────


def simd_cookie_scan(input: Span[UInt8, _], mut offsets: List[Int]):
    """Append the byte offsets of every ``;`` in ``input`` to ``offsets``."""
    var n = len(input)
    debug_assert[assert_mode="safe"](
        n >= 0, "simd_cookie_scan: input length must be non-negative"
    )
    var p = input.unsafe_ptr()
    for i in range(n):
        if p[unsafe_offset=i] == UInt8(59):  # ';'
            offsets.append(i)
