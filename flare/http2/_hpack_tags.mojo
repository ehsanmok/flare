"""Server-side RFC 9113 header classification tags for single-pass HPACK validation."""

from std.builtin.globals import global_constant


comptime HPACK_TAG_UNCHECKED: UInt8 = 0
comptime HPACK_TAG_METHOD_GET: UInt8 = 1
comptime HPACK_TAG_METHOD_POST: UInt8 = 2
comptime HPACK_TAG_METHOD_OTHER: UInt8 = 3
comptime HPACK_TAG_METHOD_CONNECT: UInt8 = 4
comptime HPACK_TAG_SCHEME: UInt8 = 5
comptime HPACK_TAG_PATH_SLASH: UInt8 = 6
comptime HPACK_TAG_PATH_OTHER: UInt8 = 7
comptime HPACK_TAG_AUTHORITY: UInt8 = 8
comptime HPACK_TAG_PROTOCOL: UInt8 = 9
comptime HPACK_TAG_REGULAR_CLEAN: UInt8 = 10
comptime HPACK_TAG_COOKIE: UInt8 = 11
comptime HPACK_TAG_HOST: UInt8 = 12
comptime HPACK_TAG_TE_TRAILERS: UInt8 = 13
comptime HPACK_TAG_CONTENT_LENGTH: UInt8 = 14
comptime HPACK_TAG_INVALID: UInt8 = 15


def _build_static_indexed_tags() -> Array[UInt8, 62]:
    """Precomputed server-request tags for RFC 7541 static table indices 1..61.
    """
    var t = Array[UInt8, 62](fill=HPACK_TAG_REGULAR_CLEAN)
    t[0] = HPACK_TAG_INVALID
    t[1] = HPACK_TAG_AUTHORITY
    t[2] = HPACK_TAG_METHOD_GET
    t[3] = HPACK_TAG_METHOD_POST
    t[4] = HPACK_TAG_PATH_SLASH
    t[5] = HPACK_TAG_PATH_SLASH
    t[6] = HPACK_TAG_SCHEME
    t[7] = HPACK_TAG_SCHEME
    # Indices 8..14 are :status (invalid in HTTP/2 requests).
    for i in range(8, 15):
        t[i] = HPACK_TAG_INVALID
    t[28] = HPACK_TAG_CONTENT_LENGTH
    t[32] = HPACK_TAG_COOKIE
    t[38] = HPACK_TAG_HOST
    t[57] = HPACK_TAG_INVALID  # transfer-encoding is forbidden in HTTP/2
    return t^


comptime _STATIC_INDEXED_TAGS: Array[UInt8, 62] = _build_static_indexed_tags()


@always_inline
def _hpack_valid_field_value(v: String) -> Bool:
    """SIMD-16 RFC 9113 §8.2.1 field value check."""
    var n = v.byte_length()
    if n == 0:
        return True
    var p = v.unsafe_ptr()
    var first = p[unsafe_offset=0]
    var last = p[unsafe_offset=n - 1]
    if first == 32 or first == 9 or last == 32 or last == 9:
        return False
    var i = 0
    while i + 16 <= n:
        var chunk = p.unsafe_load[width=16](i)
        var bad = chunk.eq(UInt8(0)) | chunk.eq(UInt8(10)) | chunk.eq(UInt8(13))
        if bad.reduce_or():
            return False
        i += 16
    while i < n:
        var c = p[unsafe_offset=i]
        if c == 0 or c == 10 or c == 13:
            return False
        i += 1
    return True


@always_inline
def _hpack_valid_regular_name(name: String) -> Bool:
    """SIMD-16 RFC 9113 §8.2.1 lowercase regular field-name check."""
    var p = name.unsafe_ptr()
    var n = name.byte_length()
    var i = 0
    while i + 16 <= n:
        var chunk = p.unsafe_load[width=16](i)
        var bad = (
            chunk.lt(UInt8(0x21))
            | chunk.gt(UInt8(0x7E))
            | (chunk.ge(UInt8(65)) & chunk.le(UInt8(90)))
            | chunk.eq(UInt8(58))
        )
        if bad.reduce_or():
            return False
        i += 16
    while i < n:
        var c = p[unsafe_offset=i]
        if c < 0x21 or c > 0x7E or (c >= 65 and c <= 90) or c == 58:
            return False
        i += 1
    return True


@always_inline
def static_indexed_tag(idx: Int) -> UInt8:
    """Return the precomputed server tag for static table index ``idx``."""
    return global_constant[_STATIC_INDEXED_TAGS]()[idx]


def classify_server_header(name: String, val: String) -> UInt8:
    """Validate and classify a decoded HTTP/2 request header pair once."""
    var nlen = name.byte_length()
    if nlen == 0 or not _hpack_valid_field_value(val):
        return HPACK_TAG_INVALID
    var np = name.unsafe_ptr()
    var b0 = np[unsafe_offset=0]
    if b0 == UInt8(58):  # ':'
        if nlen == 5 and name == ":path":
            var vlen = val.byte_length()
            if vlen == 0:
                return HPACK_TAG_INVALID
            if val.unsafe_ptr()[unsafe_offset=0] == UInt8(47):  # '/'
                return HPACK_TAG_PATH_SLASH
            return HPACK_TAG_PATH_OTHER
        if (
            nlen == 7
            and np[unsafe_offset=1] == UInt8(109)
            and name == ":method"
        ):
            if val.byte_length() == 7 and val == "CONNECT":
                return HPACK_TAG_METHOD_CONNECT
            if val.byte_length() == 3 and val == "GET":
                return HPACK_TAG_METHOD_GET
            if val.byte_length() == 4 and val == "POST":
                return HPACK_TAG_METHOD_POST
            return HPACK_TAG_METHOD_OTHER
        if (
            nlen == 7
            and np[unsafe_offset=1] == UInt8(115)
            and name == ":scheme"
        ):
            return HPACK_TAG_SCHEME
        if nlen == 10 and name == ":authority":
            return HPACK_TAG_AUTHORITY
        if nlen == 9 and name == ":protocol":
            return HPACK_TAG_PROTOCOL
        return HPACK_TAG_INVALID

    if not _hpack_valid_regular_name(name):
        return HPACK_TAG_INVALID
    if b0 == UInt8(99):  # 'c'
        if nlen == 10 and name == "connection":
            return HPACK_TAG_INVALID
        if nlen == 14 and name == "content-length":
            return HPACK_TAG_CONTENT_LENGTH
        if nlen == 6 and name == "cookie":
            return HPACK_TAG_COOKIE
    elif b0 == UInt8(104):  # 'h'
        if nlen == 4 and name == "host":
            return HPACK_TAG_HOST
    elif b0 == UInt8(116):  # 't'
        if nlen == 2 and name == "te":
            if val != "trailers":
                return HPACK_TAG_INVALID
            return HPACK_TAG_TE_TRAILERS
        if nlen == 17 and name == "transfer-encoding":
            return HPACK_TAG_INVALID
    elif b0 == UInt8(107):  # 'k'
        if nlen == 10 and name == "keep-alive":
            return HPACK_TAG_INVALID
    elif b0 == UInt8(112):  # 'p'
        if nlen == 16 and name == "proxy-connection":
            return HPACK_TAG_INVALID
    elif b0 == UInt8(117):  # 'u'
        if nlen == 7 and name == "upgrade":
            return HPACK_TAG_INVALID
    return HPACK_TAG_REGULAR_CLEAN


@always_inline
def classify_static_name_header(idx: Int, name: String, val: String) -> UInt8:
    """Fast-path classification when the header name came from static index ``idx``.
    """
    if not _hpack_valid_field_value(val):
        return HPACK_TAG_INVALID
    if idx == 4 or idx == 5:  # :path
        var vlen = val.byte_length()
        if vlen == 0:
            return HPACK_TAG_INVALID
        if val.unsafe_ptr()[unsafe_offset=0] == UInt8(47):  # '/'
            return HPACK_TAG_PATH_SLASH
        return HPACK_TAG_PATH_OTHER
    if idx == 1:  # :authority
        return HPACK_TAG_AUTHORITY
    if idx == 2 or idx == 3:  # :method
        if val.byte_length() == 7 and val == "CONNECT":
            return HPACK_TAG_METHOD_CONNECT
        if val.byte_length() == 3 and val == "GET":
            return HPACK_TAG_METHOD_GET
        if val.byte_length() == 4 and val == "POST":
            return HPACK_TAG_METHOD_POST
        return HPACK_TAG_METHOD_OTHER
    if idx == 6 or idx == 7:  # :scheme
        return HPACK_TAG_SCHEME
    if idx >= 8 and idx <= 14:  # :status
        return HPACK_TAG_INVALID
    if idx == 28:
        return HPACK_TAG_CONTENT_LENGTH
    if idx == 32:
        return HPACK_TAG_COOKIE
    if idx == 38:
        return HPACK_TAG_HOST
    if idx == 57:  # transfer-encoding
        return HPACK_TAG_INVALID
    return HPACK_TAG_REGULAR_CLEAN


@always_inline
def _eq_ascii_lower(a: Span[UInt8, _], b: StaticString) -> Bool:
    var bb = b.as_bytes()
    var n = len(bb)
    if len(a) != n:
        return False
    var ap = a.unsafe_ptr()
    var bp = bb.unsafe_ptr()
    for i in range(n):
        var c = ap[unsafe_offset=i]
        if c >= 65 and c <= 90:
            c += 32
        if c != bp[unsafe_offset=i]:
            return False
    return True


@always_inline
def _bytes_eq_static(a: Span[UInt8, _], b: StaticString) -> Bool:
    var bb = b.as_bytes()
    var n = len(bb)
    if len(a) != n:
        return False
    var ap = a.unsafe_ptr()
    var bp = bb.unsafe_ptr()
    for i in range(n):
        if ap[unsafe_offset=i] != bp[unsafe_offset=i]:
            return False
    return True


def is_hop_by_hop_lower(name: Span[UInt8, _]) -> Bool:
    """A connection-specific field HTTP/2 forbids (RFC 9113 sec 8.2.2); ``name`` is already lowercase.
    """
    return (
        _bytes_eq_static(name, "connection")
        or _bytes_eq_static(name, "transfer-encoding")
        or _bytes_eq_static(name, "keep-alive")
        or _bytes_eq_static(name, "proxy-connection")
        or _bytes_eq_static(name, "upgrade")
    )


@always_inline
def fast_static_response_header_idx(kb: Span[UInt8, _]) -> Int:
    """Case-insensitive match for hot RFC 7541 Appendix A response headers
    whose static-table entries have empty values (never hop-by-hop)."""
    var n = len(kb)
    if n == 12:
        if _eq_ascii_lower(kb, "content-type"):
            return 31
        return 0
    if n == 14:
        if _eq_ascii_lower(kb, "content-length"):
            return 28
        return 0
    if n == 13:
        var b0 = kb.unsafe_ptr()[unsafe_offset=0] | 0x20
        if b0 == UInt8(ord("l")) and _eq_ascii_lower(kb, "last-modified"):
            return 44
        if b0 == UInt8(ord("a")) and _eq_ascii_lower(kb, "accept-ranges"):
            return 18
        if b0 == UInt8(ord("c")):
            if _eq_ascii_lower(kb, "cache-control"):
                return 24
            if _eq_ascii_lower(kb, "content-range"):
                return 30
        return 0
    if n == 16:
        if _eq_ascii_lower(kb, "content-encoding"):
            return 26
        return 0
    if n == 4:
        var b0 = kb.unsafe_ptr()[unsafe_offset=0] | 0x20
        if b0 == UInt8(ord("e")) and _eq_ascii_lower(kb, "etag"):
            return 34
        if b0 == UInt8(ord("v")) and _eq_ascii_lower(kb, "vary"):
            return 59
        if b0 == UInt8(ord("d")) and _eq_ascii_lower(kb, "date"):
            return 33
        return 0
    if n == 6:
        if _eq_ascii_lower(kb, "server"):
            return 54
    return 0
