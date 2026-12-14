"""Single-pass strict RFC 9112 fast-path parser over borrowed byte spans.

Fuses header-end framing, smuggling/Upgrade/TE/CL screening, and full
request decoding into one linear scan over a kernel-delivered buffer span
without copying into ``ConnHandle.read_buf``. Any non-standard input,
leniency option, chunked body, Upgrade, Expect, or syntax/limit error
returns ``_FP_FALLBACK`` so the caller delegates to the standard validating
path with identical RFC 9112 error mapping and status codes.
"""

from std.memory import Pointer, unsafe_memcpy

from ..request import Request
from ...net import SocketAddr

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

    # 1. Request line (strict CRLF).
    var rl_end = pos
    while rl_end < n:
        var c = p[unsafe_offset=rl_end]
        if c == 13 or c == 10:
            break
        rl_end += 1
    if rl_end >= n:
        if n - start > max_header_size:
            return _FastParseResult(_FP_FALLBACK, 0, False, False)
        return _FastParseResult(_FP_NEED_MORE, 0, False, False)
    if p[unsafe_offset=rl_end] == 10:
        return _FastParseResult(_FP_FALLBACK, 0, False, False)
    if rl_end + 1 >= n:
        return _FastParseResult(_FP_NEED_MORE, 0, False, False)
    if p[unsafe_offset=rl_end + 1] != 10:
        return _FastParseResult(_FP_FALLBACK, 0, False, False)

    var rl_len = rl_end - pos
    if rl_len < 14:
        return _FastParseResult(_FP_FALLBACK, 0, False, False)

    var sp1: Int
    var method: String
    var is_head = False
    var b0 = p[unsafe_offset=pos]
    if (
        b0 == 71
        and p[unsafe_offset=pos + 1] == 69
        and p[unsafe_offset=pos + 2] == 84
        and p[unsafe_offset=pos + 3] == 32
    ):
        sp1 = pos + 3
        method = "GET"
    elif (
        b0 == 80
        and p[unsafe_offset=pos + 1] == 79
        and p[unsafe_offset=pos + 2] == 83
        and p[unsafe_offset=pos + 3] == 84
        and p[unsafe_offset=pos + 4] == 32
    ):
        sp1 = pos + 4
        method = "POST"
    elif (
        b0 == 72
        and p[unsafe_offset=pos + 1] == 69
        and p[unsafe_offset=pos + 2] == 65
        and p[unsafe_offset=pos + 3] == 68
        and p[unsafe_offset=pos + 4] == 32
    ):
        sp1 = pos + 4
        method = "HEAD"
        is_head = True
    else:
        return _FastParseResult(_FP_FALLBACK, 0, False, False)

    # Request target: visible ASCII (0x21..0x7E) up to SP.
    var target_start = sp1 + 1
    var sp2 = -1
    var j = target_start
    while j < rl_end:
        var c = p[unsafe_offset=j]
        if c == 32:
            sp2 = j
            break
        if c < 33 or c > 126:
            return _FastParseResult(_FP_FALLBACK, 0, False, False)
        j += 1
    if sp2 <= target_start:
        return _FastParseResult(_FP_FALLBACK, 0, False, False)
    var target_len = sp2 - target_start
    if target_len > max_uri_length:
        return _FastParseResult(_FP_FALLBACK, 0, False, False)

    # Version: strict "HTTP/1.1" or "HTTP/1.0" (8 bytes).
    var ver_start = sp2 + 1
    if rl_end - ver_start != 8:
        return _FastParseResult(_FP_FALLBACK, 0, False, False)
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
    ):
        return _FastParseResult(_FP_FALLBACK, 0, False, False)
    var is_http10 = vw[7] == 48

    req.reset(peer, expose_errors)
    req.method = method^
    req.url = _ascii_unchecked_string(data[target_start:sp2])
    req.version = "HTTP/1.0" if is_http10 else "HTTP/1.1"

    pos = rl_end + 2

    # 2. Header field lines in one linear pass up to empty CRLF.
    var header_bytes = 0
    var content_length = -1
    var host_count = 0
    var saw_connection = False
    var conn_close = False
    var conn_keepalive = False

    while True:
        var line_start = pos
        var k = pos
        while k < n:
            var c = p[unsafe_offset=k]
            if c == 13 or c == 10:
                break
            k += 1
        if k >= n:
            if n - start > max_header_size:
                return _FastParseResult(_FP_FALLBACK, 0, False, False)
            return _FastParseResult(_FP_NEED_MORE, 0, False, False)
        if p[unsafe_offset=k] == 10:
            return _FastParseResult(_FP_FALLBACK, 0, False, False)
        if k + 1 >= n:
            return _FastParseResult(_FP_NEED_MORE, 0, False, False)
        if p[unsafe_offset=k + 1] != 10:
            return _FastParseResult(_FP_FALLBACK, 0, False, False)

        var line_len = k - line_start
        pos = k + 2
        header_bytes += line_len
        if header_bytes > max_header_size:
            return _FastParseResult(_FP_FALLBACK, 0, False, False)
        if line_len == 0:
            break

        var first = p[unsafe_offset=line_start]
        if first == 32 or first == 9:
            return _FastParseResult(_FP_FALLBACK, 0, False, False)

        # Name: tchar bytes up to ':' (58).
        var colon = -1
        var ci = line_start
        while ci < k:
            var c = p[unsafe_offset=ci]
            if c == 58:
                colon = ci
                break
            if (_byte_class(c) & _C_TCHAR) == 0:
                return _FastParseResult(_FP_FALLBACK, 0, False, False)
            ci += 1
        if colon <= line_start:
            return _FastParseResult(_FP_FALLBACK, 0, False, False)
        var name_len = colon - line_start

        # Value: strict RFC 9110 field-value chars (0x20..0x7E or HTAB), trim OWS.
        var vi = colon + 1
        var val_start = k
        var val_end = colon + 1
        while vi < k:
            var c = p[unsafe_offset=vi]
            if not ((c >= 32 and c <= 126) or c == 9):
                return _FastParseResult(_FP_FALLBACK, 0, False, False)
            if c != 32 and c != 9:
                if val_start == k:
                    val_start = vi
                val_end = vi + 1
            vi += 1
        if val_start == k:
            val_start = val_end
        var val_len = val_end - val_start

        # Framing & connection header dispatch.
        var f0 = first | UInt8(32)
        if f0 == UInt8(104):  # 'h'
            if name_len == 4 and _eq_icase_bytes(p, line_start, 4, "host"):
                host_count += 1
                if host_count > 1:
                    return _FastParseResult(_FP_FALLBACK, 0, False, False)
        elif f0 == UInt8(99):  # 'c'
            if name_len == 14 and _eq_icase_bytes(
                p, line_start, 14, "content-length"
            ):
                if content_length >= 0 or val_len == 0:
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
        elif f0 == UInt8(116):  # 't'
            if name_len == 17 and _eq_icase_bytes(
                p, line_start, 17, "transfer-encoding"
            ):
                return _FastParseResult(_FP_FALLBACK, 0, False, False)
        elif f0 == UInt8(117):  # 'u'
            if name_len == 7 and _eq_icase_bytes(p, line_start, 7, "upgrade"):
                return _FastParseResult(_FP_FALLBACK, 0, False, False)
        elif f0 == UInt8(101):  # 'e'
            if name_len == 6 and _eq_icase_bytes(p, line_start, 6, "expect"):
                return _FastParseResult(_FP_FALLBACK, 0, False, False)

        req.headers._append_validated(
            _ascii_unchecked_string(data[line_start:colon]),
            _ascii_unchecked_string(data[val_start:val_end]),
        )

    # 3. Body (Content-Length).
    if content_length > 0:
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
