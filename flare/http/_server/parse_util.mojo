"""Low-level HTTP/1.1 lexing helpers for ``flare.http._server.parse``."""

from std.builtin.globals import global_constant

from ..proto.ascii import ascii_unchecked_string


@always_inline
def _ascii_unchecked_string(span: Span[UInt8, _]) -> String:
    return ascii_unchecked_string(span)


@always_inline
def _ascii_safe(s: String) -> String:
    """Render ``s`` with every byte outside printable ASCII (0x20-0x7E) replaced by ``'?'``.
    """
    var n = s.byte_length()
    if n == 0:
        return String("")
    var p = s.unsafe_ptr()
    var out = String(capacity_bytes=n)
    for i in range(n):
        var c = p[unsafe_offset=i]
        if c >= 32 and c <= 126:
            out += chr(Int(c))
        else:
            out += "?"
    return out^


@always_inline
def _ascii_strip_slice(span: Span[UInt8, _]) -> String:
    """Return an owned ``String`` equal to ``span`` with ASCII whitespace (SPACE and HTAB) trimmed from both ends.
    """
    var n = len(span)
    var start = 0
    while start < n:
        var c = span[start]
        if c != 32 and c != 9:
            break
        start += 1
    var stop = n
    while stop > start:
        var c = span[stop - 1]
        if c != 32 and c != 9:
            break
        stop -= 1
    if stop <= start:
        return String("")
    return _ascii_unchecked_string(span[start:stop])


@always_inline
def _find_crlfcrlf(data: List[UInt8], start: Int) -> Int:
    from .._scan import find_crlfcrlf as _sc_find

    return _sc_find(data, start)


def _scan_content_length(data: Span[UInt8, _], header_end: Int) -> Int:
    from .._scan import scan_content_length as _sc_len

    return _sc_len(data, header_end)


@always_inline
def _is_token_char(c: UInt8) -> Bool:
    """Return True if ``c`` is a valid HTTP token character (RFC 7230 §3.2.6).
    """
    if c >= 65 and c <= 90:
        return True
    if c >= 97 and c <= 122:
        return True
    if c >= 48 and c <= 57:
        return True
    if c == 33 or c == 35 or c == 36 or c == 37 or c == 38:
        return True
    if c == 39 or c == 42 or c == 43 or c == 45 or c == 46:
        return True
    if c == 94 or c == 95 or c == 96 or c == 124 or c == 126:
        return True
    return False


@always_inline
def _is_field_value_char(c: UInt8) -> Bool:
    """Return True if ``c`` is valid in an HTTP header field value (RFC 7230 §3.2).
    """
    if c == 9 or c == 32:
        return True
    if c >= 33 and c <= 126:
        return True
    if c >= 128:
        return True
    return False


comptime _C_TCHAR: UInt8 = 1
comptime _C_VALUE: UInt8 = 2
comptime _C_OBS: UInt8 = 4
comptime _C_VISIBLE: UInt8 = 8
comptime _C_LOWER: UInt8 = 16


def _make_byte_class_table() -> Array[UInt8, 256]:
    var t = Array[UInt8, 256](fill=UInt8(0))
    for i in range(256):
        var c = UInt8(i)
        var bits = UInt8(0)
        if _is_token_char(c):
            bits |= _C_TCHAR
        if _is_field_value_char(c):
            bits |= _C_OBS if c >= 128 else _C_VALUE
        if c >= 33 and c <= 126:
            bits |= _C_VISIBLE
        if c >= 97 and c <= 122:
            bits |= _C_LOWER
        t[i] = bits
    return t^


comptime _BYTE_CLASS = _make_byte_class_table()


@always_inline
def _byte_class(c: UInt8) -> UInt8:
    """The ``_BYTE_CLASS`` bits of ``c``: one load from the read-only global, with no per-call copy of the table.
    """
    return global_constant[_BYTE_CLASS]()[Int(c)]


def _read_line_buf_lenient(
    data: Span[UInt8, _], mut pos: Int, allow_lf_only: Bool
) raises -> Int:
    var n = len(data)
    var start = pos
    var end = -1
    var i = start
    var saw_cr_before_lf = False
    while i < n:
        var c = data[i]
        if c == 10:
            end = i
            saw_cr_before_lf = i > start and data[i - 1] == 13
            break
        i += 1

    if end < 0:
        end = n

    if not allow_lf_only and end < n and end >= start and not saw_cr_before_lf:
        raise Error("bare LF line terminator (RFC 9112 §2.2 requires CRLF)")

    pos = end + 1 if end < n else end

    var stop = end
    if stop > start and data[stop - 1] == 13:
        stop -= 1
    return stop


def _read_line_buf(data: Span[UInt8, _], mut pos: Int) -> String:
    var n = len(data)
    var start = pos
    var end = -1
    var has_bad = False
    var i = start
    while i < n:
        var c = data[i]
        if c == 10:
            end = i
            break
        if c == 0 or c >= 128:
            has_bad = True
        i += 1

    if end < 0:
        # No terminator — consume everything that was available.
        end = n

    # Advance the caller's cursor past the LF (or to end-of-buffer).
    pos = end + 1 if end < n else end

    # Exclude trailing CR.
    var stop = end
    if stop > start and data[stop - 1] == 13:
        stop -= 1

    if stop <= start:
        return String("")

    if not has_bad:
        return _ascii_unchecked_string(data[start:stop])

    # Slow path: copy bytes, replacing bad ones with '?'.
    var out = String(capacity_bytes=stop - start)
    for k in range(start, stop):
        var c = data[k]
        if c == 0 or c >= 128:
            out += "?"
        else:
            out += chr(Int(c))
    return out^


def _parse_int_str(s: String) -> Int:
    var result = 0
    var trimmed = s.strip()
    for i in range(trimmed.byte_length()):
        var c = Int(trimmed.unsafe_ptr()[unsafe_offset=i])
        if c < 48 or c > 57:
            break
        result = result * 10 + (c - 48)
    return result


def _is_valid_http_version(v: String) raises -> Bool:
    if v.byte_length() != 8:
        return False
    var p = v.unsafe_ptr()
    if (
        p[unsafe_offset=0] != UInt8(ord("H"))
        or p[unsafe_offset=1] != UInt8(ord("T"))
        or p[unsafe_offset=2] != UInt8(ord("T"))
        or p[unsafe_offset=3] != UInt8(ord("P"))
        or p[unsafe_offset=4] != UInt8(ord("/"))
        or p[unsafe_offset=6] != UInt8(ord("."))
    ):
        return False
    if p[unsafe_offset=5] < UInt8(ord("0")) or p[unsafe_offset=5] > UInt8(
        ord("9")
    ):
        return False
    if p[unsafe_offset=7] < UInt8(ord("0")) or p[unsafe_offset=7] > UInt8(
        ord("9")
    ):
        return False
    return True
