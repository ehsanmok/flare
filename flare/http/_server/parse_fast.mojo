"""Single-pass strict RFC 9112 fast-path parser over borrowed byte spans.

Fuses header-end framing, smuggling/Upgrade/TE/CL screening, and full
request decoding (including clean ``Transfer-Encoding: chunked`` bodies)
into one linear forward scan over a kernel-delivered buffer span without
copying into ``ConnHandle.read_buf``. Any non-standard input, leniency
option, Upgrade, Expect, chunk extensions/trailers, or syntax/limit error
returns ``_FP_FALLBACK`` so the caller delegates to the standard validating
path with identical RFC 9112 error mapping and status codes.
"""

from std.memory import Pointer, unsafe_memcpy

from ..request import Request
from ...net import SocketAddr

from .parse_host import _is_valid_host_bytes
from .parse_util import (
    _C_TCHAR,
    _ascii_unchecked_string,
    _byte_class,
)


comptime _FP_OK: Int = 0
comptime _FP_NEED_MORE: Int = 1
comptime _FP_FALLBACK: Int = 2


@fieldwise_init
struct _FastParseResult(Copyable, ImplicitlyCopyable):
    """Outcome of :func:`_parse_h1_fast_from_span`."""

    var status: Int
    var consumed: Int
    var close_after: Bool
    var is_head: Bool


@always_inline
def _eq_icase_bytes(
    p: Pointer[UInt8, _], start: Int, n: Int, lit: StaticString
) -> Bool:
    """Case-insensitive ASCII equality against a lowercase ``StaticString``."""
    var lp = lit.unsafe_ptr()
    for i in range(n):
        var c = p[unsafe_offset=start + i]
        if c >= 65 and c <= 90:
            c += 32
        if c != lp[unsafe_offset=i]:
            return False
    return True


@always_inline
def _eq_exact_bytes(
    p: Pointer[UInt8, _], start: Int, n: Int, lit: StaticString
) -> Bool:
    """Exact ASCII byte equality against a ``StaticString``."""
    var lp = lit.unsafe_ptr()
    for i in range(n):
        if p[unsafe_offset=start + i] != lp[unsafe_offset=i]:
            return False
    return True


@always_inline
def _hex_digit_val(c: UInt8) -> Int:
    if c >= 48 and c <= 57:
        return Int(c - 48)
    if c >= 97 and c <= 102:
        return Int(c - 87)
    if c >= 65 and c <= 70:
        return Int(c - 55)
    return -1


def _parse_h1_fast_from_span(
    mut req: Request,
    data: Span[UInt8, _],
    start: Int,
    max_header_size: Int,
    max_body_size: Int,
    max_uri_length: Int,
    peer: SocketAddr,
    expose_errors: Bool,
) -> _FastParseResult:
    """Single-pass strict RFC 9112 parser directly over ``data[start:]``."""
    var n = len(data)
    var pos = start
    if pos >= n:
        return _FastParseResult(_FP_NEED_MORE, 0, False, False)

    var p = data.unsafe_ptr()

    # 1. Request line in one forward pass: METHOD SP target SP HTTP/1.{0,1} CRLF.
    if pos + 5 > n:
        return _FastParseResult(_FP_NEED_MORE, 0, False, False)

    var target_start: Int
    var method: String
    var is_head = False
    var b0 = p[unsafe_offset=pos]
    if (
        b0 == 71
        and p[unsafe_offset=pos + 1] == 69
        and p[unsafe_offset=pos + 2] == 84
        and p[unsafe_offset=pos + 3] == 32
    ):
        target_start = pos + 4
        method = "GET"
    elif (
        b0 == 80
        and p[unsafe_offset=pos + 1] == 79
        and p[unsafe_offset=pos + 2] == 83
        and p[unsafe_offset=pos + 3] == 84
        and p[unsafe_offset=pos + 4] == 32
    ):
        target_start = pos + 5
        method = "POST"
    elif (
        b0 == 72
        and p[unsafe_offset=pos + 1] == 69
        and p[unsafe_offset=pos + 2] == 65
        and p[unsafe_offset=pos + 3] == 68
        and p[unsafe_offset=pos + 4] == 32
    ):
        target_start = pos + 5
        method = "HEAD"
        is_head = True
    else:
        return _FastParseResult(_FP_FALLBACK, 0, False, False)

    # Scan target straight to SP while validating visible ASCII (0x21..0x7E).
    var sp2 = target_start
    while sp2 < n:
        var c = p[unsafe_offset=sp2]
        if c == 32:
            break
        if c < 33 or c > 126:
            return _FastParseResult(_FP_FALLBACK, 0, False, False)
        sp2 += 1
    if sp2 >= n:
        if n - start > max_header_size:
            return _FastParseResult(_FP_FALLBACK, 0, False, False)
        return _FastParseResult(_FP_NEED_MORE, 0, False, False)
    var target_len = sp2 - target_start
    if (
        target_len == 0
        or target_len > max_uri_length
        or p[unsafe_offset=target_start] != 47  # origin-form only on fast path
    ):
        return _FastParseResult(_FP_FALLBACK, 0, False, False)

    # Version + CRLF: 8-byte "HTTP/1.1" / "HTTP/1.0" + "\r\n".
    var ver_start = sp2 + 1
    if ver_start + 10 > n:
        if n - start > max_header_size:
            return _FastParseResult(_FP_FALLBACK, 0, False, False)
        return _FastParseResult(_FP_NEED_MORE, 0, False, False)
    var vw = p.unsafe_load[width=8, alignment=1](ver_start)
    if (
        vw[0] != 72
        or vw[1] != 84
        or vw[2] != 84
        or vw[3] != 80
        or vw[4] != 47
        or vw[5] != 49
        or vw[6] != 46
        or (vw[7] != 49 and vw[7] != 48)
        or p[unsafe_offset=ver_start + 8] != 13
        or p[unsafe_offset=ver_start + 9] != 10
    ):
        return _FastParseResult(_FP_FALLBACK, 0, False, False)
    var is_http10 = vw[7] == 48

    req._reset_keepalive_fast(expose_errors)
    req.method = method^
    req.url = _ascii_unchecked_string(data[target_start:sp2])
    req.version = "HTTP/1.0" if is_http10 else "HTTP/1.1"

    pos = ver_start + 10

    # 2. Header field lines in one linear forward pass up to empty CRLF.
    var header_bytes = 0
    var content_length = -1
    var saw_te_chunked = False
    var host_count = 0
    var saw_connection = False
    var conn_close = False
    var conn_keepalive = False

    while True:
        if pos >= n:
            if n - start > max_header_size:
                return _FastParseResult(_FP_FALLBACK, 0, False, False)
            return _FastParseResult(_FP_NEED_MORE, 0, False, False)

        var first = p[unsafe_offset=pos]
        if first == 13:
            if pos + 1 >= n:
                return _FastParseResult(_FP_NEED_MORE, 0, False, False)
            if p[unsafe_offset=pos + 1] != 10:
                return _FastParseResult(_FP_FALLBACK, 0, False, False)
            pos += 2
            break
        if first == 10 or first == 32 or first == 9:
            return _FastParseResult(_FP_FALLBACK, 0, False, False)

        var line_start = pos

        # Name: tchar bytes straight to ':' (58).
        var ci = line_start
        while ci < n:
            var c = p[unsafe_offset=ci]
            if c == 58:
                break
            if (_byte_class(c) & _C_TCHAR) == 0:
                return _FastParseResult(_FP_FALLBACK, 0, False, False)
            ci += 1
        if ci >= n:
            if n - start > max_header_size:
                return _FastParseResult(_FP_FALLBACK, 0, False, False)
            return _FastParseResult(_FP_NEED_MORE, 0, False, False)
        var colon = ci
        var name_len = colon - line_start

        # Value: strict field-value chars (0x20..0x7E or HTAB) straight to '\r'.
        var vi = colon + 1
        var val_start = -1
        var val_end = colon + 1
        while vi < n:
            var c = p[unsafe_offset=vi]
            if c == 13:
                break
            if not ((c >= 32 and c <= 126) or c == 9):
                return _FastParseResult(_FP_FALLBACK, 0, False, False)
            if c != 32 and c != 9:
                if val_start < 0:
                    val_start = vi
                val_end = vi + 1
            vi += 1
        if vi >= n:
            if n - start > max_header_size:
                return _FastParseResult(_FP_FALLBACK, 0, False, False)
            return _FastParseResult(_FP_NEED_MORE, 0, False, False)
        if vi + 1 >= n:
            return _FastParseResult(_FP_NEED_MORE, 0, False, False)
        if p[unsafe_offset=vi + 1] != 10:
            return _FastParseResult(_FP_FALLBACK, 0, False, False)

        var line_len = vi - line_start
        pos = vi + 2
        header_bytes += line_len
        if header_bytes > max_header_size:
            return _FastParseResult(_FP_FALLBACK, 0, False, False)

        if val_start < 0:
            val_start = val_end
        var val_len = val_end - val_start

        # Framing, connection, and hot exact-case header name interning.
        var key_str: String
        var f0 = first | UInt8(32)
        if f0 == UInt8(104):  # 'h'
            if name_len == 4 and _eq_icase_bytes(p, line_start, 4, "host"):
                host_count += 1
                if host_count > 1 or not _is_valid_host_bytes(
                    data[val_start:val_end]
                ):
                    return _FastParseResult(_FP_FALLBACK, 0, False, False)
                if _eq_exact_bytes(p, line_start, 4, "Host"):
                    key_str = "Host"
                else:
                    key_str = _ascii_unchecked_string(data[line_start:colon])
            else:
                key_str = _ascii_unchecked_string(data[line_start:colon])
        elif f0 == UInt8(99):  # 'c'
            if name_len == 14 and _eq_icase_bytes(
                p, line_start, 14, "content-length"
            ):
                if content_length >= 0 or saw_te_chunked or val_len == 0:
                    return _FastParseResult(_FP_FALLBACK, 0, False, False)
                var cl_n = 0
                for di in range(val_start, val_end):
                    var dc = p[unsafe_offset=di]
                    if dc < 48 or dc > 57:
                        return _FastParseResult(_FP_FALLBACK, 0, False, False)
                    cl_n = cl_n * 10 + Int(dc - 48)
                    if cl_n > max_body_size:
                        return _FastParseResult(_FP_FALLBACK, 0, False, False)
                content_length = cl_n
                if _eq_exact_bytes(p, line_start, 14, "Content-Length"):
                    key_str = "Content-Length"
                else:
                    key_str = _ascii_unchecked_string(data[line_start:colon])
            elif name_len == 10 and _eq_icase_bytes(
                p, line_start, 10, "connection"
            ):
                saw_connection = True
                if val_len == 10 and _eq_icase_bytes(
                    p, val_start, 10, "keep-alive"
                ):
                    conn_keepalive = True
                elif val_len == 5 and _eq_icase_bytes(p, val_start, 5, "close"):
                    conn_close = True
                else:
                    return _FastParseResult(_FP_FALLBACK, 0, False, False)
                if _eq_exact_bytes(p, line_start, 10, "Connection"):
                    key_str = "Connection"
                else:
                    key_str = _ascii_unchecked_string(data[line_start:colon])
            elif name_len == 12 and _eq_exact_bytes(
                p, line_start, 12, "Content-Type"
            ):
                key_str = "Content-Type"
            else:
                key_str = _ascii_unchecked_string(data[line_start:colon])
        elif f0 == UInt8(116):  # 't'
            if name_len == 17 and _eq_icase_bytes(
                p, line_start, 17, "transfer-encoding"
            ):
                if is_http10 or saw_te_chunked or content_length >= 0:
                    return _FastParseResult(_FP_FALLBACK, 0, False, False)
                if val_len == 7 and _eq_icase_bytes(p, val_start, 7, "chunked"):
                    saw_te_chunked = True
                else:
                    return _FastParseResult(_FP_FALLBACK, 0, False, False)
                if _eq_exact_bytes(p, line_start, 17, "Transfer-Encoding"):
                    key_str = "Transfer-Encoding"
                else:
                    key_str = _ascii_unchecked_string(data[line_start:colon])
            else:
                key_str = _ascii_unchecked_string(data[line_start:colon])
        elif f0 == UInt8(117):  # 'u'
            if name_len == 7 and _eq_icase_bytes(p, line_start, 7, "upgrade"):
                return _FastParseResult(_FP_FALLBACK, 0, False, False)
            if name_len == 10 and _eq_exact_bytes(
                p, line_start, 10, "User-Agent"
            ):
                key_str = "User-Agent"
            else:
                key_str = _ascii_unchecked_string(data[line_start:colon])
        elif f0 == UInt8(101):  # 'e'
            if name_len == 6 and _eq_icase_bytes(p, line_start, 6, "expect"):
                return _FastParseResult(_FP_FALLBACK, 0, False, False)
            key_str = _ascii_unchecked_string(data[line_start:colon])
        elif f0 == UInt8(97):  # 'a'
            if name_len == 15 and _eq_exact_bytes(
                p, line_start, 15, "Accept-Encoding"
            ):
                key_str = "Accept-Encoding"
            else:
                key_str = _ascii_unchecked_string(data[line_start:colon])
        else:
            key_str = _ascii_unchecked_string(data[line_start:colon])

        req.headers._append_validated(
            key_str^,
            _ascii_unchecked_string(data[val_start:val_end]),
        )

    if not is_http10 and host_count == 0:
        return _FastParseResult(_FP_FALLBACK, 0, False, False)

    # 3. Body: Transfer-Encoding: chunked or Content-Length.
    if saw_te_chunked:
        var decoded_total = 0
        while True:
            if pos >= n:
                return _FastParseResult(_FP_NEED_MORE, 0, False, False)
            var chunk_size = 0
            var digits = 0
            while pos < n:
                var c = p[unsafe_offset=pos]
                if c == 13:
                    break
                var hv = _hex_digit_val(c)
                if hv < 0:
                    return _FastParseResult(_FP_FALLBACK, 0, False, False)
                digits += 1
                if digits > 16:
                    return _FastParseResult(_FP_FALLBACK, 0, False, False)
                chunk_size = (chunk_size << 4) | hv
                pos += 1
            if pos >= n:
                return _FastParseResult(_FP_NEED_MORE, 0, False, False)
            if digits == 0:
                return _FastParseResult(_FP_FALLBACK, 0, False, False)
            if pos + 1 >= n:
                return _FastParseResult(_FP_NEED_MORE, 0, False, False)
            if p[unsafe_offset=pos + 1] != 10:
                return _FastParseResult(_FP_FALLBACK, 0, False, False)
            pos += 2
            if chunk_size == 0:
                if pos + 1 >= n:
                    return _FastParseResult(_FP_NEED_MORE, 0, False, False)
                if p[unsafe_offset=pos] != 13 or p[unsafe_offset=pos + 1] != 10:
                    return _FastParseResult(_FP_FALLBACK, 0, False, False)
                pos += 2
                break
            if chunk_size > max_body_size - decoded_total:
                return _FastParseResult(_FP_FALLBACK, 0, False, False)
            if pos + chunk_size + 2 > n:
                return _FastParseResult(_FP_NEED_MORE, 0, False, False)
            if (
                p[unsafe_offset=pos + chunk_size] != 13
                or p[unsafe_offset=pos + chunk_size + 1] != 10
            ):
                return _FastParseResult(_FP_FALLBACK, 0, False, False)
            var old_b = len(req.body)
            req.body.resize(unsafe_uninit_length=old_b + chunk_size)
            unsafe_memcpy(
                dest=req.body.unsafe_ptr().unsafe_offset(old_b),
                src=p.unsafe_offset(pos),
                count=chunk_size,
            )
            decoded_total += chunk_size
            pos += chunk_size + 2
    elif content_length > 0:
        var body_end = pos + content_length
        if body_end > n:
            return _FastParseResult(_FP_NEED_MORE, 0, False, False)
        req.body.resize(unsafe_uninit_length=content_length)
        unsafe_memcpy(
            dest=req.body.unsafe_ptr(),
            src=p.unsafe_offset(pos),
            count=content_length,
        )
        pos = body_end

    req._h1_no_connection = not saw_connection
    req._h1_no_upgrade = True

    var close_after: Bool
    if conn_close:
        close_after = True
    elif is_http10:
        close_after = not conn_keepalive
    else:
        close_after = False

    return _FastParseResult(_FP_OK, pos - start, close_after, is_head)
