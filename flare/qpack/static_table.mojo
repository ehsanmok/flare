"""QPACK static table (RFC 9204 Appendix A).

The table holds 99 entries (indices 0..98) covering the most
common HTTP/3 header field shapes (``:authority``, ``:method``,
``:path``, ``:scheme``, ``:status`` plus a curated set of
request/response headers with their canonical values). The table
is read-only at compile time; the encoder picks the lowest-index
match, and the decoder maps a static index back to the
``(name, value)`` pair via ``static_table_lookup``.

Sans-I/O: pure data + pure functions.
"""

from std.collections import List

from flare.http2.hpack import HpackHeader as QpackHeader


comptime _NAMES: Array[StaticString, 99] = [
    ":authority",
    ":path",
    "age",
    "content-disposition",
    "content-length",
    "cookie",
    "date",
    "etag",
    "if-modified-since",
    "if-none-match",
    "last-modified",
    "link",
    "location",
    "referer",
    "set-cookie",
    ":method",
    ":method",
    ":method",
    ":method",
    ":method",
    ":method",
    ":method",
    ":scheme",
    ":scheme",
    ":status",
    ":status",
    ":status",
    ":status",
    ":status",
    "accept",
    "accept",
    "accept-encoding",
    "accept-ranges",
    "access-control-allow-headers",
    "access-control-allow-headers",
    "access-control-allow-origin",
    "cache-control",
    "cache-control",
    "cache-control",
    "cache-control",
    "cache-control",
    "cache-control",
    "content-encoding",
    "content-encoding",
    "content-type",
    "content-type",
    "content-type",
    "content-type",
    "content-type",
    "content-type",
    "content-type",
    "content-type",
    "content-type",
    "content-type",
    "content-type",
    "range",
    "strict-transport-security",
    "strict-transport-security",
    "strict-transport-security",
    "vary",
    "vary",
    "x-content-type-options",
    "x-xss-protection",
    ":status",
    ":status",
    ":status",
    ":status",
    ":status",
    ":status",
    ":status",
    ":status",
    ":status",
    "accept-language",
    "access-control-allow-credentials",
    "access-control-allow-credentials",
    "access-control-allow-headers",
    "access-control-allow-methods",
    "access-control-allow-methods",
    "access-control-allow-methods",
    "access-control-expose-headers",
    "access-control-request-headers",
    "access-control-request-method",
    "access-control-request-method",
    "alt-svc",
    "authorization",
    "content-security-policy",
    "early-data",
    "expect-ct",
    "forwarded",
    "if-range",
    "origin",
    "purpose",
    "server",
    "timing-allow-origin",
    "upgrade-insecure-requests",
    "user-agent",
    "x-forwarded-for",
    "x-frame-options",
    "x-frame-options",
]
"""Field names of RFC 9204 Appendix A, by static index 0..98."""

comptime _VALUES: Array[StaticString, 99] = [
    "",
    "/",
    "0",
    "",
    "0",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "CONNECT",
    "DELETE",
    "GET",
    "HEAD",
    "OPTIONS",
    "POST",
    "PUT",
    "http",
    "https",
    "103",
    "200",
    "304",
    "404",
    "503",
    "*/*",
    "application/dns-message",
    "gzip, deflate, br",
    "bytes",
    "cache-control",
    "content-type",
    "*",
    "max-age=0",
    "max-age=2592000",
    "max-age=604800",
    "no-cache",
    "no-store",
    "public, max-age=31536000",
    "br",
    "gzip",
    "application/dns-message",
    "application/javascript",
    "application/json",
    "application/x-www-form-urlencoded",
    "image/gif",
    "image/jpeg",
    "image/png",
    "text/css",
    "text/html; charset=utf-8",
    "text/plain",
    "text/plain;charset=utf-8",
    "bytes=0-",
    "max-age=31536000",
    "max-age=31536000; includesubdomains",
    "max-age=31536000; includesubdomains; preload",
    "accept-encoding",
    "origin",
    "nosniff",
    "1; mode=block",
    "100",
    "204",
    "206",
    "302",
    "400",
    "403",
    "421",
    "425",
    "500",
    "",
    "FALSE",
    "TRUE",
    "*",
    "get",
    "get, post, options",
    "options",
    "content-length",
    "content-type",
    "get",
    "post",
    "clear",
    "",
    "script-src 'none'; object-src 'none'; base-uri 'none'",
    "1",
    "",
    "",
    "",
    "",
    "prefetch",
    "",
    "*",
    "1",
    "",
    "",
    "deny",
    "sameorigin",
]
"""Field values of RFC 9204 Appendix A, parallel to :data:`_NAMES`."""


comptime QPACK_STATIC_TABLE_SIZE: Int = 99
"""Number of entries in the RFC 9204 Appendix A static table.

Lookups are comptime-unrolled over the literal table, so neither
side builds the table at run time.
"""


def static_name(index: Int) -> StaticString:
    """Name at ``index``; the caller has range-checked it. A comptime
    switch over the table, so no table is built per call."""
    comptime for i in range(QPACK_STATIC_TABLE_SIZE):
        if index == i:
            comptime n = _NAMES[i]
            return n
    return ""


def static_value(index: Int) -> StaticString:
    """Value at ``index``; the caller has range-checked it."""
    comptime for i in range(QPACK_STATIC_TABLE_SIZE):
        if index == i:
            comptime v = _VALUES[i]
            return v
    return ""


def static_table_lookup(index: Int) raises -> QpackHeader:
    """Return the ``(name, value)`` pair at ``index`` in the
    RFC 9204 Appendix A static table.

    Raises ``Error`` on out-of-range indices; the QPACK decoder
    surfaces this as a malformed-field-line failure.
    """
    if index < 0 or index >= QPACK_STATIC_TABLE_SIZE:
        raise Error(
            "qpack: static index "
            + String(index)
            + " out of range [0, "
            + String(QPACK_STATIC_TABLE_SIZE)
            + ")"
        )
    return QpackHeader(String(static_name(index)), String(static_value(index)))


def _first_index_of_name(i: Int) -> Int:
    """Lowest index whose name equals entry ``i``'s (comptime only)."""
    var names = materialize[_NAMES]()
    for j in range(i):
        if names[j] == names[i]:
            return j
    return i


def _longest_name() -> Int:
    """Length of the longest static name (comptime only)."""
    var names = materialize[_NAMES]()
    var m = 0
    for i in range(QPACK_STATIC_TABLE_SIZE):
        m = max(m, names[i].byte_length())
    return m


comptime _LONGEST_NAME = _longest_name()


def static_table_match(name: String, value: String) -> Tuple[Int, Int]:
    """Return ``(full, named)``: the lowest static-table index of the
    ``(name, value)`` pair and the lowest index whose name is ``name``,
    each ``-1`` when none matches.

    One pass, unrolled at compile time against the literal table. Each
    distinct static name is compared once, by length, then first byte,
    then the rest; values are compared only on entries carrying the
    matched name. Lookup is case-sensitive on both fields -- callers
    normalise header names to lowercase before consulting the table
    (HTTP/3 mandates lowercase field names on the wire, RFC 9114 §4.2).

    Args:
        name: The field name, lowercase.
        value: The field value.

    Returns:
        ``(full, named)``; each is ``-1`` when there is no match.

    Example:
        ```mojo
        var m = static_table_match(":method", "GET")
        # m[0] == 17 (full match), m[1] == 15 (first ":method" entry)
        ```
    """
    var nlen = name.byte_length()
    if nlen == 0:
        return (-1, -1)  # no static name is empty
    var n0 = name.unsafe_ptr()[0]
    var vlen = value.byte_length()
    comptime for length in range(1, _LONGEST_NAME + 1):
        if nlen == length:
            comptime for i in range(QPACK_STATIC_TABLE_SIZE):
                comptime n = _NAMES[i]
                comptime if (
                    n.byte_length() == length and _first_index_of_name(i) == i
                ):
                    if n0 == n.unsafe_ptr()[0] and name == n:
                        comptime for j in range(i, QPACK_STATIC_TABLE_SIZE):
                            comptime if _first_index_of_name(j) == i:
                                comptime v = _VALUES[j]
                                if vlen == v.byte_length() and value == v:
                                    return (j, i)
                        return (-1, i)
            return (-1, -1)
    return (-1, -1)


def static_table_find(name: String, value: String) -> Int:
    """Return the lowest static-table index for the
    ``(name, value)`` pair, or ``-1`` if none matches. See
    :func:`static_table_match`.
    """
    return static_table_match(name, value)[0]


def static_table_find_name(name: String) -> Int:
    """Return the lowest static-table index whose name is ``name``,
    independent of value, or ``-1``. See :func:`static_table_match`.
    """
    return static_table_match(name, "")[1]
