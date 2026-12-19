"""Response serialisation helpers for the H1 reactor write path."""

from std.collections import List
from std.memory import unsafe_memcpy, Pointer

from flare.http.response import Response
from flare.http._scan import parse_content_length
from flare.http.server import (
    _status_reason,
    _append_str,
)
from flare.http.static_response import StaticResponse
from flare.runtime import DateCache

from .keepalive_scan import (
    _is_connection,
    _is_content_length,
    _is_date,
    _is_transfer_encoding,
)


comptime _DIGIT_PAIRS: StaticString = (
    "00010203040506070809"
    "10111213141516171819"
    "20212223242526272829"
    "30313233343536373839"
    "40414243444546474849"
    "50515253545556575859"
    "60616263646566676869"
    "70717273747576777879"
    "80818283848586878889"
    "90919293949596979899"
)


@always_inline
def _decimal_digits(n: Int) -> Int:
    if n < 10:
        return 1
    if n < 100:
        return 2
    if n < 1_000:
        return 3
    if n < 10_000:
        return 4
    if n < 100_000:
        return 5
    if n < 1_000_000:
        return 6
    var d = 6
    var x = n
    while x >= 1_000_000:
        x //= 10
        d += 1
    return d


@always_inline
def _put_str(mut buf: List[UInt8], off: Int, s: StringSpan) -> Int:
    var n = s.byte_length()
    if n > 0:
        unsafe_memcpy(
            dest=buf.unsafe_ptr().unsafe_offset(off),
            src=s.unsafe_ptr(),
            count=n,
        )
    return off + n


@always_inline
def _put_int(mut buf: List[UInt8], off: Int, n: Int) -> Int:
    var p = buf.unsafe_ptr().unsafe_offset(off)
    if n < 10:
        p[] = UInt8(48 + n)
        return off + 1
    var dp = _DIGIT_PAIRS.unsafe_ptr()
    if n < 100:
        p.unsafe_store[width=2, alignment=1](
            0, dp.unsafe_load[width=2, alignment=1](n * 2)
        )
        return off + 2
    if n < 10_000:
        var hi = n // 100
        var lo = n - hi * 100
        if hi < 10:
            p[] = UInt8(48 + hi)
            p.unsafe_store[width=2, alignment=1](
                1, dp.unsafe_load[width=2, alignment=1](lo * 2)
            )
            return off + 3
        p.unsafe_store[width=2, alignment=1](
            0, dp.unsafe_load[width=2, alignment=1](hi * 2)
        )
        p.unsafe_store[width=2, alignment=1](
            2, dp.unsafe_load[width=2, alignment=1](lo * 2)
        )
        return off + 4
    var d = _decimal_digits(n)
    var k = d
    var x = n
    while x >= 100:
        var r = x % 100
        x //= 100
        k -= 2
        p.unsafe_store[width=2, alignment=1](
            k, dp.unsafe_load[width=2, alignment=1](r * 2)
        )
    if x >= 10:
        k -= 2
        p.unsafe_store[width=2, alignment=1](
            k, dp.unsafe_load[width=2, alignment=1](x * 2)
        )
    else:
        p[] = UInt8(48 + x)
    return off + d


@always_inline
def _put_bytes(
    mut buf: List[UInt8], off: Int, src: Pointer[UInt8, _], n: Int
) -> Int:
    if n > 0:
        unsafe_memcpy(
            dest=buf.unsafe_ptr().unsafe_offset(off), src=src, count=n
        )
    return off + n


@always_inline
def _keep_prefix(mut write_buf: List[UInt8], base: Int) -> Int:
    var b = min(max(base, 0), len(write_buf))
    write_buf.resize(b, UInt8(0))
    return b


def _head_length(buf: List[UInt8]) -> Int:
    """Length of ``buf`` up to and including the first CRLFCRLF; the whole buffer when there is no header terminator.
    """
    var n = len(buf)
    var i = 0
    while i + 3 < n:
        if (
            buf[i] == 13
            and buf[i + 1] == 10
            and buf[i + 2] == 13
            and buf[i + 3] == 10
        ):
            return i + 4
        i += 1
    return n


def serialize_static_into(
    mut write_buf: List[UInt8],
    mut write_pos: Int,
    resp: StaticResponse,
    keep_alive: Bool,
    head_request: Bool = False,
    base: Int = 0,
) -> None:
    """Queue a pre-encoded static response into ``write_buf``, after its first ``base`` bytes (responses to earlier pipelined requests).
    """
    var off = _keep_prefix(write_buf, base)
    write_pos = 0
    var n: Int
    if keep_alive:
        n = len(resp.keepalive_bytes)
        if head_request:
            n = _head_length(resp.keepalive_bytes)
    else:
        n = len(resp.close_bytes)
        if head_request:
            n = _head_length(resp.close_bytes)
    write_buf.resize(unsafe_uninit_length=off + n)
    if keep_alive:
        unsafe_memcpy(
            dest=write_buf.unsafe_ptr().unsafe_offset(off),
            src=resp.keepalive_bytes.unsafe_ptr(),
            count=n,
        )
    else:
        unsafe_memcpy(
            dest=write_buf.unsafe_ptr().unsafe_offset(off),
            src=resp.close_bytes.unsafe_ptr(),
            count=n,
        )


def _wire_status(status: Int) -> Int:
    if status < 100 or status > 599:
        return 500
    return status


def _fallback_reason(resp: Response, status: Int) -> String:
    """The standard phrase to write instead of ``resp.reason``, or ``""`` when ``resp.reason`` itself goes on the wire.
    """
    ref reason = resp.reason
    if reason.byte_length() == 0 or status != resp.status:
        return _status_reason(status)
    var p = reason.unsafe_ptr()
    for i in range(reason.byte_length()):
        var c = p[unsafe_offset=i]
        if (c < 32 and c != 9) or c == 127:
            return _status_reason(status)
    return ""


def _declared_length(resp: Response) -> Int:
    """The handler's own ``Content-Length``, or -1 when it set none (or set one that is not a plain decimal).
    """
    for i in range(resp.headers.len()):
        if _is_content_length(resp.headers._key_ref(i)):
            return parse_content_length(resp.headers._val_ref(i))
    return -1


def serialize_response_into(
    mut write_buf: List[UInt8],
    date_cache: DateCache,
    resp: Response,
    keep_alive: Bool,
    head_request: Bool = False,
    length_known: Bool = True,
    base: Int = 0,
) -> None:
    """Serialise ``resp`` into ``write_buf`` ready to be sent."""
    var status = _wire_status(resp.status)
    var body_len = resp._body_len()

    # Fast path for the 99% case: 200 OK (default reason), non-HEAD,
    # emitting headers + pre-assembled status/Date prefix in one pass.
    if (
        status == 200
        and not head_request
        and (
            resp.reason.byte_length() == 0
            or (
                resp.reason.byte_length() == 2
                and resp.reason.unsafe_ptr()[unsafe_offset=0] == 79
                and resp.reason.unsafe_ptr()[unsafe_offset=1] == 75
            )
        )
    ):
        var hdr_n = resp.headers.len()
        var hdr_est = 0
        for i in range(hdr_n):
            hdr_est += (
                resp.headers._key_ref(i).byte_length()
                + resp.headers._val_ref(i).byte_length()
                + 4
            )
        var date_line = date_cache.date_line_bytes()
        var off = _keep_prefix(write_buf, base)
        var max_total = (
            17
            + hdr_est
            + 16
            + 20
            + 2
            + len(date_line)
            + (26 if keep_alive else 21)
            + body_len
        )
        write_buf.resize(unsafe_uninit_length=off + max_total)
        off = _put_str(write_buf, off, "HTTP/1.1 200 OK\r\n")
        for i in range(hdr_n):
            ref k = resp.headers._key_ref(i)
            if _is_content_length(k) or _is_connection(k) or _is_date(k):
                continue
            off = _put_str(write_buf, off, k)
            var wp = write_buf.unsafe_ptr()
            wp[unsafe_offset=off] = 58  # ':'
            wp[unsafe_offset=off + 1] = 32  # ' '
            off += 2
            off = _put_str(write_buf, off, resp.headers._val_ref(i))
            wp = write_buf.unsafe_ptr()
            wp[unsafe_offset=off] = 13
            wp[unsafe_offset=off + 1] = 10
            off += 2
        off = _put_str(write_buf, off, "Content-Length: ")
        off = _put_int(write_buf, off, body_len)
        var wp = write_buf.unsafe_ptr()
        wp[unsafe_offset=off] = 13
        wp[unsafe_offset=off + 1] = 10
        off += 2
        off = _put_bytes(write_buf, off, date_line.unsafe_ptr(), len(date_line))
        if keep_alive:
            off = _put_str(write_buf, off, "Connection: keep-alive\r\n\r\n")
        else:
            off = _put_str(write_buf, off, "Connection: close\r\n\r\n")
        if body_len > 0:
            off = _put_bytes(write_buf, off, resp._body_ptr(), body_len)
        write_buf.shrink(off)
        return

    var fallback = _fallback_reason(resp, status)
    var own_reason = fallback.byte_length() == 0
    var reason_len = (
        resp.reason.byte_length() if own_reason else fallback.byte_length()
    )
    var no_length_field = status < 200 or status == 204
    var no_content = no_length_field or head_request or status == 304
    var length_value = body_len
    if no_content:
        var declared = _declared_length(resp)
        if declared >= 0:
            length_value = declared
        elif not length_known or (head_request and body_len == 0):
            no_length_field = True
    var emit_len = not no_length_field
    var emit_body = not no_content and body_len > 0

    # Date: RFC 9110 §6.6.1, pre-assembled "Date: <IMF-fixdate>\r\n" line.
    var date_line = date_cache.date_line_bytes()
    var date_line_len = len(date_line)

    # the redundant zero-fill -- the bytes emitted are identical.
    var total = 9 + _decimal_digits(status) + 1 + reason_len + 2
    for i in range(resp.headers.len()):
        ref k = resp.headers._key_ref(i)
        # always emitted by us from the per-connection DateCache
        # (RFC 9110 §6.6.1 mandates a single Date field-line).
        if _is_content_length(k) or _is_connection(k) or _is_date(k):
            continue
        total += (
            k.byte_length() + 2 + resp.headers._val_ref(i).byte_length() + 2
        )
    if emit_len:
        total += 16 + _decimal_digits(length_value) + 2
    total += date_line_len
    total += 24 if keep_alive else 19
    total += 2
    if emit_body:
        total += body_len

    var off = _keep_prefix(write_buf, base)
    write_buf.resize(unsafe_uninit_length=off + total)

    off = _put_str(write_buf, off, "HTTP/1.1 ")
    off = _put_int(write_buf, off, status)
    off = _put_str(write_buf, off, " ")
    if own_reason:
        off = _put_str(write_buf, off, resp.reason)
    else:
        off = _put_str(write_buf, off, fallback)
    off = _put_str(write_buf, off, "\r\n")

    for i in range(resp.headers.len()):
        ref k = resp.headers._key_ref(i)
        if _is_content_length(k) or _is_connection(k) or _is_date(k):
            continue
        off = _put_str(write_buf, off, k)
        off = _put_str(write_buf, off, ": ")
        off = _put_str(write_buf, off, resp.headers._val_ref(i))
        off = _put_str(write_buf, off, "\r\n")

    if emit_len:
        off = _put_str(write_buf, off, "Content-Length: ")
        off = _put_int(write_buf, off, length_value)
        off = _put_str(write_buf, off, "\r\n")

    off = _put_bytes(write_buf, off, date_line.unsafe_ptr(), date_line_len)

    if keep_alive:
        off = _put_str(write_buf, off, "Connection: keep-alive\r\n")
    else:
        off = _put_str(write_buf, off, "Connection: close\r\n")

    off = _put_str(write_buf, off, "\r\n")

    if emit_body:
        _ = _put_bytes(write_buf, off, resp._body_ptr(), body_len)


def serialize_response_headers_chunked_into(
    mut write_buf: List[UInt8],
    date_cache: DateCache,
    resp: Response,
    keep_alive: Bool,
    base: Int = 0,
) -> None:
    """Serialise ``resp``'s status line + headers with ``Transfer-Encoding: chunked`` framing (no ``Content-Length``, no
    """
    var status = _wire_status(resp.status)
    var fallback = _fallback_reason(resp, status)
    var date_bytes = date_cache.current_bytes()

    _ = _keep_prefix(write_buf, base)
    var wire = write_buf^
    _append_str(wire, "HTTP/1.1 ")
    _append_str(wire, String(status))
    _append_str(wire, " ")
    if fallback.byte_length() == 0:
        _append_str(wire, resp.reason)
    else:
        _append_str(wire, fallback)
    _append_str(wire, "\r\n")
    for i in range(resp.headers.len()):
        ref k = resp.headers._key_ref(i)
        # Drop caller-supplied framing / hop headers -- we emit the
        if (
            _is_content_length(k)
            or _is_connection(k)
            or _is_date(k)
            or _is_transfer_encoding(k)
        ):
            continue
        _append_str(wire, k)
        _append_str(wire, ": ")
        _append_str(wire, resp.headers._val_ref(i))
        _append_str(wire, "\r\n")
    _append_str(wire, "Transfer-Encoding: chunked\r\n")
    _append_str(wire, "Date: ")
    for i in range(len(date_bytes)):
        wire.append(date_bytes[i])
    _append_str(wire, "\r\n")
    if keep_alive:
        _append_str(wire, "Connection: keep-alive\r\n")
    else:
        _append_str(wire, "Connection: close\r\n")
    _append_str(wire, "\r\n")
    write_buf = wire^


def build_error_response(status: Int, reason: String) -> Response:
    """Build a minimal text/plain error response."""
    var body_str = String(status) + " " + reason
    var resp = Response(status=status)
    var body_bytes = body_str.as_bytes()
    for i in range(len(body_bytes)):
        resp.body.append(body_bytes[i])
    try:
        resp.headers.set("Content-Type", "text/plain")
    except:
        pass
    return resp^


def queue_h2c_upgrade_101(mut write_buf: List[UInt8]) -> None:
    """Queue the ``101 Switching Protocols`` response for an h2c upgrade (RFC 7540 §3.2) into ``write_buf``.
    """
    write_buf.clear()
    var wire = write_buf^
    _append_str(wire, "HTTP/1.1 101 Switching Protocols\r\n")
    _append_str(wire, "Connection: Upgrade\r\n")
    _append_str(wire, "Upgrade: h2c\r\n\r\n")
    write_buf = wire^


@always_inline
def _serialize_200_fast_into(
    mut write_buf: List[UInt8],
    date_cache: DateCache,
    resp: Response,
    keep_alive: Bool,
    base: Int,
) -> None:
    """Inlined single-pass 200 OK serialiser for 0-, 1-, or 2-header responses.

    Produces identical wire bytes to :func:`serialize_response_into` while
    avoiding the double header scan, ``_keep_prefix`` zero-fill resize, and
    call overhead on the pipelined/baseline/json hot paths.
    """
    var body_len = resp._body_len()
    var hdr_n = resp.headers.len()
    var hdr_est = 0
    for i in range(hdr_n):
        hdr_est += (
            resp.headers._key_ref(i).byte_length()
            + resp.headers._val_ref(i).byte_length()
            + 4
        )
    var date_line = date_cache.date_line_bytes()
    var off = base
    var max_total = (
        17
        + hdr_est
        + 16
        + 20
        + 2
        + len(date_line)
        + (26 if keep_alive else 21)
        + body_len
    )
    write_buf.resize(unsafe_uninit_length=off + max_total)
    off = _put_str(write_buf, off, "HTTP/1.1 200 OK\r\n")
    for i in range(hdr_n):
        ref k = resp.headers._key_ref(i)
        if not (_is_content_length(k) or _is_connection(k) or _is_date(k)):
            off = _put_str(write_buf, off, k)
            var wp = write_buf.unsafe_ptr()
            wp[unsafe_offset=off] = 58  # ':'
            wp[unsafe_offset=off + 1] = 32  # ' '
            off += 2
            off = _put_str(write_buf, off, resp.headers._val_ref(i))
            wp = write_buf.unsafe_ptr()
            wp[unsafe_offset=off] = 13
            wp[unsafe_offset=off + 1] = 10
            off += 2
    off = _put_str(write_buf, off, "Content-Length: ")
    off = _put_int(write_buf, off, body_len)
    var wp = write_buf.unsafe_ptr()
    wp[unsafe_offset=off] = 13
    wp[unsafe_offset=off + 1] = 10
    off += 2
    off = _put_bytes(write_buf, off, date_line.unsafe_ptr(), len(date_line))
    if keep_alive:
        off = _put_str(write_buf, off, "Connection: keep-alive\r\n\r\n")
    else:
        off = _put_str(write_buf, off, "Connection: close\r\n\r\n")
    if body_len > 0:
        off = _put_bytes(write_buf, off, resp._body_ptr(), body_len)
    write_buf.shrink(off)


@always_inline
def _serialize_200_headers_only_into(
    mut write_buf: List[UInt8],
    date_cache: DateCache,
    resp: Response,
    keep_alive: Bool,
    body_len: Int,
) -> None:
    """Single-pass 200 OK header-only serialiser for zero-copy shared bodies."""
    var hdr_n = resp.headers.len()
    var hdr_est = 0
    for i in range(hdr_n):
        hdr_est += (
            resp.headers._key_ref(i).byte_length()
            + resp.headers._val_ref(i).byte_length()
            + 4
        )
    var date_line = date_cache.date_line_bytes()
    var max_total = (
        17 + hdr_est + 16 + 20 + 2 + len(date_line) + (26 if keep_alive else 21)
    )
    write_buf.resize(unsafe_uninit_length=max_total)
    var off = _put_str(write_buf, 0, "HTTP/1.1 200 OK\r\n")
    for i in range(hdr_n):
        ref k = resp.headers._key_ref(i)
        if _is_content_length(k) or _is_connection(k) or _is_date(k):
            continue
        off = _put_str(write_buf, off, k)
        var wp = write_buf.unsafe_ptr()
        wp[unsafe_offset=off] = 58
        wp[unsafe_offset=off + 1] = 32
        off += 2
        off = _put_str(write_buf, off, resp.headers._val_ref(i))
        wp = write_buf.unsafe_ptr()
        wp[unsafe_offset=off] = 13
        wp[unsafe_offset=off + 1] = 10
        off += 2
    off = _put_str(write_buf, off, "Content-Length: ")
    off = _put_int(write_buf, off, body_len)
    var wp = write_buf.unsafe_ptr()
    wp[unsafe_offset=off] = 13
    wp[unsafe_offset=off + 1] = 10
    off += 2
    off = _put_bytes(write_buf, off, date_line.unsafe_ptr(), len(date_line))
    if keep_alive:
        off = _put_str(write_buf, off, "Connection: keep-alive\r\n\r\n")
    else:
        off = _put_str(write_buf, off, "Connection: close\r\n\r\n")
    write_buf.shrink(off)
