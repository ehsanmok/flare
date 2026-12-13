"""``flare.http.proto.ascii`` -- zero-validation ASCII helpers."""

from std.memory import unsafe_memcpy


@always_inline
def ascii_unchecked_string(span: Span[UInt8, _]) -> String:
    """Construct a ``String`` from ASCII bytes without UTF-8 validation."""
    var n = len(span)
    if n == 0:
        return String("")
    var s = String(unsafe_uninit_length=n)
    unsafe_memcpy(dest=s.unsafe_ptr_mut(), src=span.unsafe_ptr(), count=n)
    return s^


@always_inline
def ascii_eq_ignore_case(s: String, lowercase_literal: StringSlice) -> Bool:
    """Case-insensitive ASCII equality against an already-lowercase literal."""
    var n = s.byte_length()
    if n != lowercase_literal.byte_length():
        return False
    var sp = s.unsafe_ptr()
    var lp = lowercase_literal.unsafe_ptr()
    for i in range(n):
        var c = sp[unsafe_offset=i]
        if c >= 65 and c <= 90:
            c += 32
        if c != lp[unsafe_offset=i]:
            return False
    return True


@always_inline
def ascii_lower(s: String) -> String:
    """Return an ASCII-lowercase copy of ``s``."""
    var n = s.byte_length()
    if n == 0:
        return String("")
    var src = s.unsafe_ptr()
    var has_upper = False
    for i in range(n):
        var c = src[unsafe_offset=i]
        if c >= 65 and c <= 90:
            has_upper = True
            break
    if not has_upper:
        return ascii_unchecked_string(s.as_bytes())
    var out = String(unsafe_uninit_length=n)
    var dst = out.unsafe_ptr_mut()
    for i in range(n):
        var c = src[unsafe_offset=i]
        if c >= 65 and c <= 90:
            dst[unsafe_offset=i] = c + 32
        else:
            dst[unsafe_offset=i] = c
    return out^
