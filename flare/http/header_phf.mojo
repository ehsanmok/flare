"""Comptime perfect-hash dispatch for ~70 standard HTTP header names."""

from std.builtin.globals import global_constant


struct StandardHeader:
    """Stable comptime indices for the 70 standard HTTP header names."""

    comptime HOST: Int = 0
    comptime CONNECTION: Int = 1
    comptime KEEP_ALIVE: Int = 2
    comptime TRANSFER_ENCODING: Int = 3
    comptime TRAILER: Int = 4
    comptime UPGRADE: Int = 5
    comptime CONTENT_LENGTH: Int = 6
    comptime CONTENT_TYPE: Int = 7
    comptime DATE: Int = 8
    comptime VIA: Int = 9
    comptime ETAG: Int = 10
    comptime IF_MATCH: Int = 11
    comptime IF_NONE_MATCH: Int = 12
    comptime IF_MODIFIED_SINCE: Int = 13
    comptime IF_UNMODIFIED_SINCE: Int = 14
    comptime LAST_MODIFIED: Int = 15
    comptime ACCEPT_RANGES: Int = 16
    comptime RANGE: Int = 17
    comptime IF_RANGE: Int = 18
    comptime CONTENT_RANGE: Int = 19
    comptime CACHE_CONTROL: Int = 20
    comptime AGE: Int = 21
    comptime EXPIRES: Int = 22
    comptime PRAGMA: Int = 23
    comptime WARNING: Int = 24
    comptime AUTHORIZATION: Int = 25
    comptime WWW_AUTHENTICATE: Int = 26
    comptime PROXY_AUTHENTICATE: Int = 27
    comptime PROXY_AUTHORIZATION: Int = 28
    comptime ACCEPT: Int = 29
    comptime ACCEPT_ENCODING: Int = 30
    comptime ACCEPT_LANGUAGE: Int = 31
    comptime ACCEPT_CHARSET: Int = 32
    comptime ALLOW: Int = 33
    comptime CONTENT_ENCODING: Int = 34
    comptime CONTENT_LANGUAGE: Int = 35
    comptime CONTENT_LOCATION: Int = 36
    comptime CONTENT_DISPOSITION: Int = 37
    comptime VARY: Int = 38
    comptime FROM: Int = 39
    comptime REFERER: Int = 40
    comptime USER_AGENT: Int = 41
    comptime SERVER: Int = 42
    comptime LOCATION: Int = 43
    comptime RETRY_AFTER: Int = 44
    comptime COOKIE: Int = 45
    comptime SET_COOKIE: Int = 46
    comptime ORIGIN: Int = 47
    comptime ACCESS_CONTROL_ALLOW_ORIGIN: Int = 48
    comptime ACCESS_CONTROL_ALLOW_METHODS: Int = 49
    comptime ACCESS_CONTROL_ALLOW_HEADERS: Int = 50
    comptime ACCESS_CONTROL_ALLOW_CREDENTIALS: Int = 51
    comptime ACCESS_CONTROL_EXPOSE_HEADERS: Int = 52
    comptime ACCESS_CONTROL_MAX_AGE: Int = 53
    comptime ACCESS_CONTROL_REQUEST_METHOD: Int = 54
    comptime ACCESS_CONTROL_REQUEST_HEADERS: Int = 55
    comptime FORWARDED: Int = 56
    comptime X_FORWARDED_FOR: Int = 57
    comptime X_FORWARDED_PROTO: Int = 58
    comptime X_FORWARDED_HOST: Int = 59
    comptime X_REAL_IP: Int = 60
    comptime SEC_WEBSOCKET_KEY: Int = 61
    comptime SEC_WEBSOCKET_VERSION: Int = 62
    comptime SEC_WEBSOCKET_ACCEPT: Int = 63
    comptime SEC_WEBSOCKET_PROTOCOL: Int = 64
    comptime SEC_WEBSOCKET_EXTENSIONS: Int = 65
    comptime EXPECT: Int = 66
    comptime REFRESH: Int = 67
    comptime X_REQUEST_ID: Int = 68
    comptime STRICT_TRANSPORT_SECURITY: Int = 69


comptime _STANDARD_HEADER_COUNT: Int = 70

comptime _NAMES: Array[StaticString, 70] = [
    "host",
    "connection",
    "keep-alive",
    "transfer-encoding",
    "trailer",
    "upgrade",
    "content-length",
    "content-type",
    "date",
    "via",
    "etag",
    "if-match",
    "if-none-match",
    "if-modified-since",
    "if-unmodified-since",
    "last-modified",
    "accept-ranges",
    "range",
    "if-range",
    "content-range",
    "cache-control",
    "age",
    "expires",
    "pragma",
    "warning",
    "authorization",
    "www-authenticate",
    "proxy-authenticate",
    "proxy-authorization",
    "accept",
    "accept-encoding",
    "accept-language",
    "accept-charset",
    "allow",
    "content-encoding",
    "content-language",
    "content-location",
    "content-disposition",
    "vary",
    "from",
    "referer",
    "user-agent",
    "server",
    "location",
    "retry-after",
    "cookie",
    "set-cookie",
    "origin",
    "access-control-allow-origin",
    "access-control-allow-methods",
    "access-control-allow-headers",
    "access-control-allow-credentials",
    "access-control-expose-headers",
    "access-control-max-age",
    "access-control-request-method",
    "access-control-request-headers",
    "forwarded",
    "x-forwarded-for",
    "x-forwarded-proto",
    "x-forwarded-host",
    "x-real-ip",
    "sec-websocket-key",
    "sec-websocket-version",
    "sec-websocket-accept",
    "sec-websocket-protocol",
    "sec-websocket-extensions",
    "expect",
    "refresh",
    "x-request-id",
    "strict-transport-security",
]

comptime _MAX_STD_LEN: Int = 32


def _build_len_offsets() -> Array[UInt8, 34]:
    var counts = Array[UInt8, 34](fill=0)
    var names = materialize[_NAMES]()
    for i in range(_STANDARD_HEADER_COUNT):
        counts[names[i].byte_length() + 1] += 1
    for n in range(1, 34):
        counts[n] += counts[n - 1]
    return counts^


def _build_by_len_ids() -> Array[UInt8, 70]:
    var offsets = _build_len_offsets()
    var out = Array[UInt8, 70](fill=0)
    var cur = offsets.copy()
    var names = materialize[_NAMES]()
    for i in range(_STANDARD_HEADER_COUNT):
        var l = names[i].byte_length()
        out[Int(cur[l])] = UInt8(i)
        cur[l] += 1
    return out^


comptime _LEN_OFFSETS: Array[UInt8, 34] = _build_len_offsets()
comptime _BY_LEN_IDS: Array[UInt8, 70] = _build_by_len_ids()


@always_inline
def standard_header_count() -> Int:
    """Return the number of standard headers in the lookup table."""
    return _STANDARD_HEADER_COUNT


@always_inline
def standard_header_name(index: Int) -> StaticString:
    """Return the canonical lowercase name for a standard header index, or an empty ``StaticString`` for out-of-range.
    """
    if index < 0 or index >= _STANDARD_HEADER_COUNT:
        return ""
    return global_constant[_NAMES]()[index]


@always_inline
def _ascii_lower(b: UInt8) -> UInt8:
    if b >= UInt8(65) and b <= UInt8(90):
        return b | UInt8(0x20)
    return b


@always_inline
def _ieq_static(slice: Span[UInt8, _], s: StaticString) -> Bool:
    var n = s.byte_length()
    if len(slice) != n:
        return False
    var sp = slice.unsafe_ptr()
    var bp = s.unsafe_ptr()
    for i in range(n):
        if _ascii_lower(sp[unsafe_offset=i]) != bp[unsafe_offset=i]:
            return False
    return True


def lookup_standard_header_bytes(slice: Span[UInt8, _]) -> Int:
    """Return the standard-header index (0..N-1) if ``slice`` case-insensitively matches a known standard header, else -1.
    """
    var n = len(slice)
    if n < 3 or n > _MAX_STD_LEN:
        return -1
    var start = Int(global_constant[_LEN_OFFSETS]()[n])
    var end = Int(global_constant[_LEN_OFFSETS]()[n + 1])
    if start == end:
        return -1
    var first = _ascii_lower(slice.unsafe_ptr()[unsafe_offset=0])
    for k in range(start, end):
        var idx = Int(global_constant[_BY_LEN_IDS]()[k])
        var cand = global_constant[_NAMES]()[idx]
        if cand.unsafe_ptr()[unsafe_offset=0] == first and _ieq_static(
            slice, cand
        ):
            return idx
    return -1


def lookup_standard_header_string(name: String) -> Int:
    """``String``-typed convenience wrapper around :func:`lookup_standard_header_bytes`.
    """
    return lookup_standard_header_bytes(name.as_bytes())


def is_standard_header(slice: Span[UInt8, _]) -> Bool:
    """Boolean shorthand: ``True`` iff the slice case-insensitively matches a standard header name.
    """
    return lookup_standard_header_bytes(slice) >= 0
