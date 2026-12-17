"""Streaming response serializer."""

from std.collections import Optional

from .body import Body
from .cancel import Cancel
from .streaming_response import StreamingResponse


# ── Status reason resolution ───────────────────────────────────────────────


@always_inline
def _default_reason(status: Int) -> String:
    """Fallback reason phrase for a status code when the response didn't supply one.
    """
    if status == 200:
        return "OK"
    if status == 201:
        return "Created"
    if status == 204:
        return "No Content"
    if status == 301:
        return "Moved Permanently"
    if status == 302:
        return "Found"
    if status == 304:
        return "Not Modified"
    if status == 307:
        return "Temporary Redirect"
    if status == 308:
        return "Permanent Redirect"
    if status == 400:
        return "Bad Request"
    if status == 401:
        return "Unauthorized"
    if status == 403:
        return "Forbidden"
    if status == 404:
        return "Not Found"
    if status == 405:
        return "Method Not Allowed"
    if status == 408:
        return "Request Timeout"
    if status == 413:
        return "Content Too Large"
    if status == 414:
        return "URI Too Long"
    if status == 431:
        return "Request Header Fields Too Large"
    if status == 500:
        return "Internal Server Error"
    if status == 502:
        return "Bad Gateway"
    if status == 503:
        return "Service Unavailable"
    if status == 504:
        return "Gateway Timeout"
    if status >= 200 and status < 300:
        return "OK"
    if status >= 300 and status < 400:
        return "Redirect"
    if status >= 400 and status < 500:
        return "Client Error"
    return "Server Error"


@always_inline
def _hex_digit(d: Int) -> String:
    if d < 10:
        return chr(ord("0") + d)
    return chr(ord("a") + (d - 10))


@always_inline
def _hex_lower(n: Int) -> String:
    """Lowercase hex of ``n`` (no leading ``0x``). Used for chunk-size lines per RFC 7230 §4.1.
    """
    if n == 0:
        return "0"
    var out = String("")
    var v = n
    while v > 0:
        var d = v & 0xF
        var next_out = _hex_digit(d) + out
        out = next_out^
        v = v >> 4
    return out^


def _write_status_line(
    mut wire: List[UInt8],
    version: String,
    status: Int,
    reason: String,
):
    var ver = version if version.byte_length() > 0 else "HTTP/1.1"
    var reason_str = reason if reason.byte_length() > 0 else _default_reason(
        status
    )
    var line = ver + " " + String(status) + " " + reason_str + "\r\n"
    for b in line.as_bytes():
        wire.append(b)


def _write_header_line(mut wire: List[UInt8], name: String, value: String):
    var line = name + ": " + value + "\r\n"
    for b in line.as_bytes():
        wire.append(b)


def serialize_streaming_response[
    B: Body
](
    var resp: StreamingResponse[B],
    cancel: Cancel,
    keep_alive: Bool = True,
) raises -> List[UInt8]:
    """Render ``resp`` to wire bytes — status line + headers + body (Content-Length or chunked framing).
    """
    var wire = List[UInt8]()

    # Status line.
    _write_status_line(wire, resp.version, resp.status, resp.reason)

    var content_length_opt = resp.body.content_length()
    var is_chunked = not content_length_opt

    for i in range(resp.headers.len()):
        var k = resp.headers._key_ref(i)
        if (
            k == "Content-Length"
            or k == "content-length"
            or k == "Transfer-Encoding"
            or k == "transfer-encoding"
            or k == "Trailer"
            or k == "trailer"
        ):
            continue
        _write_header_line(wire, k, resp.headers._val_ref(i))

    # Framing header.
    if is_chunked:
        _write_header_line(wire, "Transfer-Encoding", "chunked")
        # Auto-emit a ``Trailer:`` header listing the declared
        # trailer field names per RFC 7230 §4.4 so peers know
        if resp.trailers.len() > 0:
            var names = String("")
            for i in range(resp.trailers.len()):
                if i > 0:
                    names += ", "
                names += resp.trailers._key_ref(i)
            _write_header_line(wire, "Trailer", names)
    else:
        _write_header_line(
            wire, "Content-Length", String(content_length_opt.value())
        )

    # Connection disposition.
    if keep_alive:
        _write_header_line(wire, "Connection", "keep-alive")
    else:
        _write_header_line(wire, "Connection", "close")

    # End-of-headers.
    wire.append(UInt8(13))  # CR
    wire.append(UInt8(10))  # LF

    # cancel flips. Chunk framing per RFC 7230 §4.1.
    while True:
        if cancel.cancelled():
            break
        var chunk_opt = resp.body.next_chunk(cancel)
        if not chunk_opt:
            break
        var chunk = chunk_opt.value().copy()
        if len(chunk) == 0:
            continue
        if is_chunked:
            # ``hex_length\r\n``
            var size_line = _hex_lower(len(chunk)) + "\r\n"
            for b in size_line.as_bytes():
                wire.append(b)
            # chunk bytes
            for b in chunk:
                wire.append(b)
            # CRLF
            wire.append(UInt8(13))
            wire.append(UInt8(10))
        else:
            # Inline framing — just the bytes.
            for b in chunk:
                wire.append(b)

    if is_chunked:
        wire.append(UInt8(ord("0")))
        wire.append(UInt8(13))
        wire.append(UInt8(10))
        for i in range(resp.trailers.len()):
            _write_header_line(
                wire, resp.trailers._key_ref(i), resp.trailers._val_ref(i)
            )
        wire.append(UInt8(13))
        wire.append(UInt8(10))

    return wire^
