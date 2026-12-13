"""Interned ``StaticString`` table for HTTP method names + common header values."""

from std.collections import Optional


# ── Method intern table ──────────────────────────────────────────────────────


struct MethodIntern:
    """Interned ``StaticString`` constants for the 9 RFC 7231 method names."""

    comptime GET: StaticString = "GET"
    comptime POST: StaticString = "POST"
    comptime PUT: StaticString = "PUT"
    comptime PATCH: StaticString = "PATCH"
    comptime DELETE: StaticString = "DELETE"
    comptime HEAD: StaticString = "HEAD"
    comptime OPTIONS: StaticString = "OPTIONS"
    comptime CONNECT: StaticString = "CONNECT"
    comptime TRACE: StaticString = "TRACE"


# ── Common value intern table ─────────────────────────────────────────────────


struct ValueIntern:
    """Interned ``StaticString`` constants for header values that show up on virtually every HTTP response.
    """

    comptime CONTENT_TYPE_TEXT_HTML: StaticString = "text/html"
    comptime CONTENT_TYPE_TEXT_PLAIN: StaticString = "text/plain"
    comptime CONTENT_TYPE_JSON: StaticString = "application/json"
    comptime CONTENT_TYPE_OCTET: StaticString = "application/octet-stream"

    comptime ENCODING_GZIP: StaticString = "gzip"
    comptime ENCODING_BR: StaticString = "br"
    comptime ENCODING_DEFLATE: StaticString = "deflate"
    comptime ENCODING_IDENTITY: StaticString = "identity"

    comptime CONNECTION_KEEP_ALIVE: StaticString = "keep-alive"
    comptime CONNECTION_CLOSE: StaticString = "close"

    comptime VERSION_1_0: StaticString = "HTTP/1.0"
    comptime VERSION_1_1: StaticString = "HTTP/1.1"


# ── Internal helpers ─────────────────────────────────────────────────────────


@always_inline
def _bytes_equal_static(slice: Span[UInt8, _], s: StaticString) -> Bool:
    """Return ``True`` iff ``slice`` is byte-identical to ``s``."""
    var n = s.byte_length()
    if len(slice) != n:
        return False
    var sp = slice.unsafe_ptr()
    var bp = s.unsafe_ptr()
    for i in range(n):
        if sp[unsafe_offset=i] != bp[unsafe_offset=i]:
            return False
    return True


@always_inline
def _string_from_static(s: StaticString) -> String:
    """Return a fresh ``String`` whose backing copies from a ``StaticString``.
    """
    return String(s)


# ── Public lookup API ────────────────────────────────────────────────────────


def intern_method_bytes(slice: Span[UInt8, _]) -> Optional[String]:
    """Return the interned method name as ``Optional[String]`` if ``slice`` exactly matches one of the 9 RFC 7231 methods,
    """
    var n = len(slice)
    if n == 3:
        if _bytes_equal_static(slice, MethodIntern.GET):
            return _string_from_static(MethodIntern.GET)
        if _bytes_equal_static(slice, MethodIntern.PUT):
            return _string_from_static(MethodIntern.PUT)
        return None
    if n == 4:
        if _bytes_equal_static(slice, MethodIntern.POST):
            return _string_from_static(MethodIntern.POST)
        if _bytes_equal_static(slice, MethodIntern.HEAD):
            return _string_from_static(MethodIntern.HEAD)
        return None
    if n == 5:
        if _bytes_equal_static(slice, MethodIntern.PATCH):
            return _string_from_static(MethodIntern.PATCH)
        if _bytes_equal_static(slice, MethodIntern.TRACE):
            return _string_from_static(MethodIntern.TRACE)
        return None
    if n == 6:
        if _bytes_equal_static(slice, MethodIntern.DELETE):
            return _string_from_static(MethodIntern.DELETE)
        return None
    if n == 7:
        if _bytes_equal_static(slice, MethodIntern.OPTIONS):
            return _string_from_static(MethodIntern.OPTIONS)
        if _bytes_equal_static(slice, MethodIntern.CONNECT):
            return _string_from_static(MethodIntern.CONNECT)
        return None
    return None


def intern_common_value(slice: Span[UInt8, _]) -> Optional[String]:
    """Return the interned header value as ``Optional[String]`` if ``slice`` matches one of the well-known content-type /
    """
    var n = len(slice)
    if n == 2:
        if _bytes_equal_static(slice, ValueIntern.ENCODING_BR):
            return _string_from_static(ValueIntern.ENCODING_BR)
        return None
    if n == 4:
        if _bytes_equal_static(slice, ValueIntern.ENCODING_GZIP):
            return _string_from_static(ValueIntern.ENCODING_GZIP)
        return None
    if n == 5:
        if _bytes_equal_static(slice, ValueIntern.CONNECTION_CLOSE):
            return _string_from_static(ValueIntern.CONNECTION_CLOSE)
        return None
    if n == 7:
        if _bytes_equal_static(slice, ValueIntern.ENCODING_DEFLATE):
            return _string_from_static(ValueIntern.ENCODING_DEFLATE)
        return None
    if n == 8:
        if _bytes_equal_static(slice, ValueIntern.ENCODING_IDENTITY):
            return _string_from_static(ValueIntern.ENCODING_IDENTITY)
        if _bytes_equal_static(slice, ValueIntern.VERSION_1_0):
            return _string_from_static(ValueIntern.VERSION_1_0)
        if _bytes_equal_static(slice, ValueIntern.VERSION_1_1):
            return _string_from_static(ValueIntern.VERSION_1_1)
        return None
    if n == 9:
        if _bytes_equal_static(slice, ValueIntern.CONTENT_TYPE_TEXT_HTML):
            return _string_from_static(ValueIntern.CONTENT_TYPE_TEXT_HTML)
        return None
    if n == 10:
        if _bytes_equal_static(slice, ValueIntern.CONTENT_TYPE_TEXT_PLAIN):
            return _string_from_static(ValueIntern.CONTENT_TYPE_TEXT_PLAIN)
        if _bytes_equal_static(slice, ValueIntern.CONNECTION_KEEP_ALIVE):
            return _string_from_static(ValueIntern.CONNECTION_KEEP_ALIVE)
        return None
    if n == 16:
        if _bytes_equal_static(slice, ValueIntern.CONTENT_TYPE_JSON):
            return _string_from_static(ValueIntern.CONTENT_TYPE_JSON)
        return None
    if n == 24:
        if _bytes_equal_static(slice, ValueIntern.CONTENT_TYPE_OCTET):
            return _string_from_static(ValueIntern.CONTENT_TYPE_OCTET)
        return None
    return None


def intern_method_string(s: String) -> Optional[String]:
    """``String``-typed convenience wrapper around :func:`intern_method_bytes`.
    """
    return intern_method_bytes(s.as_bytes())


def intern_common_value_string(s: String) -> Optional[String]:
    """``String``-typed convenience wrapper around :func:`intern_common_value`.
    """
    return intern_common_value(s.as_bytes())
