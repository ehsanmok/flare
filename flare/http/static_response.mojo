"""Pre-encoded literal HTTP responses for the fastest possible fast path."""

from std.memory import unsafe_memcpy

from .headers import HeaderMap


struct StaticResponse(Copyable):
    """A pair of pre-encoded HTTP/1.1 response buffers."""

    var keepalive_bytes: List[UInt8]
    var close_bytes: List[UInt8]
    var body_length: Int
    """Exposed so the config-gate logic (e.g."""

    def __init__(
        out self,
        var keepalive_bytes: List[UInt8],
        var close_bytes: List[UInt8],
        body_length: Int,
    ):
        self.keepalive_bytes = keepalive_bytes^
        self.close_bytes = close_bytes^
        self.body_length = body_length

    def copy(self) -> Self:
        return Self(
            keepalive_bytes=self.keepalive_bytes.copy(),
            close_bytes=self.close_bytes.copy(),
            body_length=self.body_length,
        )


@always_inline
def _append_str(mut buf: List[UInt8], s: String):
    """Append all bytes of ``s`` to ``buf`` via bulk memcpy."""
    var n = s.byte_length()
    if n == 0:
        return
    var old = len(buf)
    buf.resize(old + n, UInt8(0))
    unsafe_memcpy(
        dest=buf.unsafe_ptr().unsafe_offset(old), src=s.unsafe_ptr(), count=n
    )


def _status_reason(code: Int) -> String:
    """Canonical reason phrase for well-known codes; empty string fallback."""
    if code == 200:
        return "OK"
    if code == 201:
        return "Created"
    if code == 202:
        return "Accepted"
    if code == 204:
        return "No Content"
    if code == 301:
        return "Moved Permanently"
    if code == 302:
        return "Found"
    if code == 304:
        return "Not Modified"
    if code == 400:
        return "Bad Request"
    if code == 401:
        return "Unauthorized"
    if code == 403:
        return "Forbidden"
    if code == 404:
        return "Not Found"
    if code == 500:
        return "Internal Server Error"
    if code == 503:
        return "Service Unavailable"
    return ""


def _encode(
    status: Int,
    reason: String,
    content_type: String,
    body: String,
    keep_alive: Bool,
) -> List[UInt8]:
    """Build the full HTTP/1.1 wire form for one (status, headers, body) triple in a single bulk-allocated ``List[UInt8]``.
    """
    var body_n = body.byte_length()
    var estimated = 128 + content_type.byte_length() + body_n
    var buf = List[UInt8](capacity=estimated)

    _append_str(buf, "HTTP/1.1 ")
    _append_str(buf, String(status))
    _append_str(buf, " ")
    _append_str(buf, reason)
    _append_str(buf, "\r\n")

    _append_str(buf, "Content-Type: ")
    _append_str(buf, content_type)
    _append_str(buf, "\r\n")

    _append_str(buf, "Content-Length: ")
    _append_str(buf, String(body_n))
    _append_str(buf, "\r\n")

    if keep_alive:
        _append_str(buf, "Connection: keep-alive\r\n")
    else:
        _append_str(buf, "Connection: close\r\n")

    _append_str(buf, "\r\n")

    # Body.
    if body_n > 0:
        var old = len(buf)
        buf.resize(old + body_n, UInt8(0))
        unsafe_memcpy(
            dest=buf.unsafe_ptr().unsafe_offset(old),
            src=body.unsafe_ptr(),
            count=body_n,
        )
    return buf^


def precompute_response(
    status: Int,
    content_type: String,
    body: String,
) -> StaticResponse:
    """Build a pre-encoded static response for a known ``(status, body)``."""
    var reason = _status_reason(status)
    var ka = _encode(status, reason, content_type, body, keep_alive=True)
    var cl = _encode(status, reason, content_type, body, keep_alive=False)
    return StaticResponse(
        keepalive_bytes=ka^,
        close_bytes=cl^,
        body_length=body.byte_length(),
    )
