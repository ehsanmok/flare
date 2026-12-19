"""HTTP/1.1 request parsers extracted from ``flare.http.server``."""

from std.memory import unsafe_memcpy

from ..intern import intern_method_bytes
from ..request import Request
from ..headers import HeaderMap
from ..proto.ascii import ascii_eq_ignore_case
from ..proto.h1_leniency import H1LeniencyConfig
from ..proto.chunked import TE_CHUNKED, classify_transfer_coding
from .._scan import parse_content_length
from ...io.byte_cursor import _is_valid_utf8
from ...net import IpAddr, SocketAddr
from ...tcp import TcpStream

from .parse_host import (
    _is_valid_host_bytes,
    _is_valid_non_abs_target,
    _parse_absolute_form,
)
from .parse_util import (
    _C_LOWER,
    _C_OBS,
    _C_TCHAR,
    _C_VALUE,
    _C_VISIBLE,
    _ascii_safe,
    _byte_class,
    _is_valid_http_version,
    _ascii_strip_slice,
    _ascii_unchecked_string,
    _find_crlfcrlf,
    _parse_int_str,
    _read_line_buf,
    _read_line_buf_lenient,
    _scan_content_length,
)


def _check_field_value(v: Span[UInt8, _], accept_obs_text: Bool) raises:
    var has_obs_text = False
    for i in range(len(v)):
        var c = _byte_class(v[i])
        if c & _C_VALUE != 0:
            continue
        if c & _C_OBS == 0:
            raise Error("invalid control character in header value")
        if not accept_obs_text:
            raise Error("obs-text byte in header value rejected")
        has_obs_text = True
    if has_obs_text and not _is_valid_utf8(v):
        raise Error("obs-text header value is not valid UTF-8")


@always_inline
def _match_http_version_fast(span: Span[UInt8, _]) -> Optional[String]:
    """8-byte SIMD match for HTTP/1.1 or HTTP/1.0 (returns interned literal)."""
    if len(span) != 8:
        return None
    var w = span.unsafe_ptr().unsafe_load[width=8, alignment=1](0)
    # "HTTP/1.1" = [72, 84, 84, 80, 47, 49, 46, 49]
    if (
        w[0] == 72
        and w[1] == 84
        and w[2] == 84
        and w[3] == 80
        and w[4] == 47
        and w[5] == 49
        and w[6] == 46
    ):
        if w[7] == 49:
            return Optional[String](String("HTTP/1.1"))
        if w[7] == 48:
            return Optional[String](String("HTTP/1.0"))
    return None


def _parse_http_request_bytes_into(
    mut req: Request,
    data: Span[UInt8, _],
    max_header_size: Int = 8_192,
    max_body_size: Int = 10 * 1024 * 1024,
    max_uri_length: Int = 8_192,
    peer: SocketAddr = SocketAddr(IpAddr("127.0.0.1", False), UInt16(0)),
    expose_errors: Bool = False,
    leniency: H1LeniencyConfig = H1LeniencyConfig(),
) raises:
    req.reset(peer, expose_errors)
    var pos = 0
    var n = len(data)

    # 0. RFC 9112 §2.2: leading whitespace before the request line.
    if leniency.allow_leading_whitespace_before_request_line:
        while pos < n:
            var c = data[pos]
            if c == 13 or c == 10 or c == 32 or c == 9:
                pos += 1
            else:
                break

    var ls = pos
    var req_line = data[
        ls : _read_line_buf_lenient(
            data, pos, leniency.allow_lf_only_line_endings
        )
    ]
    if len(req_line) == 0:
        raise Error("empty request line")

    var rl_len = len(req_line)
    var sp1 = -1
    var method: String
    if (
        rl_len >= 4
        and req_line[0] == 71
        and req_line[1] == 69
        and req_line[2] == 84
        and req_line[3] == 32
    ):
        sp1 = 3
        method = "GET"
    elif (
        rl_len >= 5
        and req_line[0] == 80
        and req_line[1] == 79
        and req_line[2] == 83
        and req_line[3] == 84
        and req_line[4] == 32
    ):
        sp1 = 4
        method = "POST"
    elif (
        rl_len >= 5
        and req_line[0] == 72
        and req_line[1] == 69
        and req_line[2] == 65
        and req_line[3] == 68
        and req_line[4] == 32
    ):
        sp1 = 4
        method = "HEAD"
    else:
        for i in range(rl_len):
            if req_line[i] == 32:
                sp1 = i
                break
        if sp1 <= 0:
            raise Error(
                "malformed request line: "
                + _ascii_safe(_ascii_unchecked_string(req_line))
            )
        # RFC 9110 sec 9.1: a method is a token.
        var seen = UInt8(0)
        for i in range(sp1):
            var c = _byte_class(req_line[i])
            if c & _C_TCHAR == 0:
                raise Error("invalid character in request method")
            seen |= c
        var method_bytes = req_line[:sp1]
        var interned = intern_method_bytes(method_bytes)
        if interned:
            method = interned.value()
        else:
            method = _ascii_unchecked_string(method_bytes)

        # RFC 9110 §9.1: methods are case-sensitive tokens.
        if seen & _C_LOWER != 0:
            if not leniency.allow_mixed_case_method:
                raise Error(
                    "method '"
                    + _ascii_safe(method)
                    + "' has lowercase letters (RFC 9110 §9.1"
                    " methods are case-sensitive); set"
                    " H1LeniencyConfig.allow_mixed_case_method to accept"
                )
            var all_letters = method.byte_length() > 0
            for i in range(method.byte_length()):
                var mc = method.unsafe_ptr()[unsafe_offset=i]
                if not (
                    (mc >= UInt8(ord("A")) and mc <= UInt8(ord("Z")))
                    or (mc >= UInt8(ord("a")) and mc <= UInt8(ord("z")))
                ):
                    all_letters = False
                    break
            if all_letters:
                method = method.upper()

    var sp2 = -1
    for i in range(sp1 + 1, rl_len):
        if req_line[i] == 32:
            sp2 = i
            break
    if sp2 < 0:
        raise Error("malformed request line: missing HTTP version")
    var target = req_line[sp1 + 1 : sp2]
    var version: String
    var ver_span = req_line[sp2 + 1 :]
    var fast_ver = _match_http_version_fast(ver_span)
    if fast_ver:
        version = fast_ver.value()
    else:
        version = _ascii_unchecked_string(ver_span)
        if not _is_valid_http_version(version):
            raise Error(
                "malformed HTTP version in request line: "
                + _ascii_safe(version)
            )

    # RFC 9112 sec 3.2: the request-target is visible ASCII.
    if len(target) == 0:
        raise Error("empty request target")
    if (
        not leniency.allow_oversized_request_uri
        and len(target) > max_uri_length
    ):
        raise Error(
            "request URI exceeds limit of " + String(max_uri_length) + " bytes"
        )
    for i in range(len(target)):
        if _byte_class(target[i]) & _C_VISIBLE == 0:
            raise Error("invalid character in request target")

    var is_absolute_form = False
    var abs_host = String("")
    var path: String
    var abs_res = _parse_absolute_form(target)
    if abs_res.kind == 2:
        raise Error("malformed absolute-form request target")
    elif abs_res.kind == 1:
        is_absolute_form = True
        abs_host = _ascii_unchecked_string(
            target[abs_res.auth_start : abs_res.auth_end]
        )
        if abs_res.path_start >= len(target):
            path = String("/")
        elif target[abs_res.path_start] == 47:
            path = _ascii_unchecked_string(target[abs_res.path_start :])
        elif target[abs_res.path_start] == 63:
            path = "/" + _ascii_unchecked_string(target[abs_res.path_start :])
        else:
            path = String("/")
    else:
        if not _is_valid_non_abs_target(method, target):
            raise Error("malformed request target")
        path = _ascii_unchecked_string(target)

    # 2. Headers with RFC 7230 token validation
    var header_bytes = 0
    var prev_header_name = String("")
    var prev_header_value = String("")
    var have_prev = False
    var content_length_seen: Int = -1
    var te_joined = String("")
    var te_seen = False
    var host_count = 0
    var saw_connection = False
    var saw_upgrade = False
    var allow_fold = leniency.allow_obs_fold

    while True:
        ls = pos
        var line = data[
            ls : _read_line_buf_lenient(
                data, pos, leniency.allow_lf_only_line_endings
            )
        ]
        var line_len = len(line)
        header_bytes += line_len
        if (
            not leniency.allow_oversized_header_list
            and header_bytes > max_header_size
        ):
            raise Error(
                "request headers exceed limit of "
                + String(max_header_size)
                + " bytes"
            )
        if line_len == 0:
            if have_prev:
                req.headers._append_validated(
                    prev_header_name^, prev_header_value^
                )
            break

        # RFC 9112 §5.2 obs-fold: a continuation line starts with SP/HTAB.
        var first = line[0]
        if first == 32 or first == 9:
            if not allow_fold or not have_prev:
                raise Error("obs-fold rejected (request smuggling vector)")
            _check_field_value(line, leniency.accept_obs_text_in_field_value)
            prev_header_value += " " + _ascii_strip_slice(line)
            continue

        var colon = -1
        for i in range(line_len):
            if line[i] == 58:
                colon = i
                break
        if colon < 0:
            raise Error("header line without a colon")

        var name_end = colon
        if leniency.allow_ows_around_colon:
            while name_end > 0:
                var nc = line[name_end - 1]
                if nc == 32 or nc == 9:
                    name_end -= 1
                else:
                    break

        if name_end == 0:
            raise Error("empty header field name")
        for i in range(name_end):
            if _byte_class(line[i]) & _C_TCHAR == 0:
                raise Error("invalid character in header name")
        _check_field_value(
            line[colon + 1 :], leniency.accept_obs_text_in_field_value
        )

        var k = _ascii_unchecked_string(line[:name_end])
        var v = _ascii_strip_slice(line[colon + 1 :])

        # First-byte + length dispatch avoids 5 icase scans on unrelated headers.
        var f0 = first | UInt8(32)
        if f0 == UInt8(104):  # 'h'
            if name_end == 4 and ascii_eq_ignore_case(k, "host"):
                host_count += 1
                if is_absolute_form:
                    # RFC 9112 §3.2.2: ignore received Host value and derive
                    # authority from the absolute-form request-target.
                    v = abs_host
                elif not _is_valid_host_bytes(v.as_bytes()):
                    raise Error("malformed Host header")
        elif f0 == UInt8(99):  # 'c'
            if name_end == 14 and ascii_eq_ignore_case(k, "content-length"):
                var cl_n = parse_content_length(v)
                if cl_n < 0:
                    raise Error("malformed Content-Length: " + v)
                if content_length_seen >= 0 and cl_n != content_length_seen:
                    raise Error(
                        "duplicate Content-Length headers with conflicting"
                        " values"
                    )
                if (
                    content_length_seen >= 0
                    and not leniency.allow_multiple_content_length
                ):
                    raise Error("duplicate Content-Length headers rejected")
                content_length_seen = cl_n
            elif name_end == 10 and ascii_eq_ignore_case(k, "connection"):
                saw_connection = True
        elif f0 == UInt8(116):  # 't'
            if name_end == 17 and ascii_eq_ignore_case(k, "transfer-encoding"):
                if te_seen:
                    te_joined += ","
                te_joined += v
                te_seen = True
        elif f0 == UInt8(117):  # 'u'
            if name_end == 7 and ascii_eq_ignore_case(k, "upgrade"):
                saw_upgrade = True

        if not allow_fold:
            req.headers._append_validated(k^, v^)
        else:
            if have_prev:
                req.headers._append_validated(
                    prev_header_name^, prev_header_value^
                )
            prev_header_name = k^
            prev_header_value = v^
            have_prev = True

    if host_count > 1:
        raise Error("more than one Host header")
    if version == "HTTP/1.1" and host_count == 0:
        raise Error("missing Host header in HTTP/1.1 request")

    if te_seen:
        if version == "HTTP/1.0":
            raise Error("Transfer-Encoding is not permitted in HTTP/1.0")
        var framing = classify_transfer_coding(te_joined)
        if framing != TE_CHUNKED:
            raise Error(
                "unsupported or malformed Transfer-Encoding: " + te_joined
            )
        if content_length_seen >= 0:
            if not leniency.allow_te_chunked_when_cl_present:
                raise Error(
                    "Transfer-Encoding: chunked + Content-Length is ambiguous"
                )
            content_length_seen = 0
            _ = req.headers.remove("Content-Length")

    # 3. Body (Content-Length)
    if content_length_seen > 0:
        var content_length = content_length_seen
        if content_length > max_body_size:
            raise Error(
                "request body exceeds limit of "
                + String(max_body_size)
                + " bytes"
            )
        var end = pos + content_length
        if end > len(data):
            raise Error(
                "request body shorter than its Content-Length ("
                + String(len(data) - pos)
                + " of "
                + String(content_length)
                + " bytes)"
            )
        var n2 = end - pos
        if n2 > 0:
            req.body.resize(unsafe_uninit_length=n2)
            unsafe_memcpy(
                dest=req.body.unsafe_ptr(),
                src=data.unsafe_ptr().unsafe_offset(pos),
                count=n2,
            )

    req.method = method^
    req.url = path^
    req.version = version^
    req._h1_no_connection = not saw_connection
    req._h1_no_upgrade = not saw_upgrade


def _parse_http_request_bytes(
    data: Span[UInt8, _],
    max_header_size: Int = 8_192,
    max_body_size: Int = 10 * 1024 * 1024,
    max_uri_length: Int = 8_192,
    peer: SocketAddr = SocketAddr(IpAddr("127.0.0.1", False), UInt16(0)),
    expose_errors: Bool = False,
    leniency: H1LeniencyConfig = H1LeniencyConfig(),
) raises -> Request:
    var req = Request(method="", url="", peer=peer, expose_errors=expose_errors)
    _parse_http_request_bytes_into(
        req,
        data,
        max_header_size,
        max_body_size,
        max_uri_length,
        peer,
        expose_errors,
        leniency,
    )
    return req^


def _parse_http_request_bytes_minimal(
    data: Span[UInt8, _],
    header_end: Int,
    content_length: Int,
    max_body_size: Int = 10 * 1024 * 1024,
    max_uri_length: Int = 8_192,
    peer: SocketAddr = SocketAddr(IpAddr("127.0.0.1", False), UInt16(0)),
    expose_errors: Bool = False,
) raises -> Request:
    """Minimal-headers parser that constructs only the request line + body, leaving the ``HeaderMap`` empty.
    """
    var pos = 0

    # 1. Request line only.
    var req_line = _read_line_buf(data, pos)
    if req_line.byte_length() == 0:
        raise Error("empty request line")

    var sp1 = -1
    for i in range(req_line.byte_length()):
        if req_line.unsafe_ptr()[unsafe_offset=i] == 32:
            sp1 = i
            break
    if sp1 < 0:
        raise Error("malformed request line: " + _ascii_safe(req_line))
    var interned = intern_method_bytes(req_line.as_bytes()[:sp1])
    var method: String
    if interned:
        method = interned.value()
    else:
        method = _ascii_unchecked_string(req_line.as_bytes()[:sp1])

    var sp2 = -1
    for i in range(sp1 + 1, req_line.byte_length()):
        if req_line.unsafe_ptr()[unsafe_offset=i] == 32:
            sp2 = i
            break
    if sp2 < 0:
        raise Error("malformed request line: missing HTTP version")
    var path = _ascii_unchecked_string(req_line.as_bytes()[sp1 + 1 : sp2])
    var version = _ascii_unchecked_string(req_line.as_bytes()[sp2 + 1 :])

    if not _is_valid_http_version(version):
        raise Error("malformed HTTP version in request line: " + version)

    if path.byte_length() > max_uri_length:
        raise Error(
            "request URI exceeds limit of " + String(max_uri_length) + " bytes"
        )

    # 3. Body (caller-supplied Content-Length).
    var body = List[UInt8]()
    if content_length > 0:
        if content_length > max_body_size:
            raise Error(
                "request body exceeds limit of "
                + String(max_body_size)
                + " bytes"
            )
        var body_start = header_end
        var body_end = body_start + content_length
        if body_end > len(data):
            raise Error("request body shorter than its Content-Length")
        var n = body_end - body_start
        if n > 0:
            body.resize(n, UInt8(0))
            unsafe_memcpy(
                dest=body.unsafe_ptr(),
                src=data.unsafe_ptr().unsafe_offset(body_start),
                count=n,
            )

    var req = Request(
        method=method^,
        url=path^,
        body=body^,
        version=version^,
        peer=peer,
        expose_errors=expose_errors,
    )
    return req^


def _parse_http_request(
    mut stream: TcpStream,
    max_header_size: Int,
    max_body_size: Int,
) raises -> Request:
    var buf = List[UInt8](capacity=8192)
    var read_buf = List[UInt8](capacity=8192)
    read_buf.resize(8192, 0)

    while True:
        var n = stream.read(read_buf.unsafe_ptr(), 8192)
        if n == 0:
            raise Error("empty request: connection closed")
        for i in range(n):
            buf.append(read_buf[i])
        var hdr_end = _find_crlfcrlf(buf, 0)
        if hdr_end >= 0:
            var cl = _scan_content_length(buf, hdr_end)
            if cl < 0:
                raise Error("malformed Content-Length")
            var total = hdr_end + cl
            while len(buf) < total:
                n = stream.read(read_buf.unsafe_ptr(), 8192)
                if n == 0:
                    break
                for i in range(n):
                    buf.append(read_buf[i])
            return _parse_http_request_bytes(
                Span[UInt8, _](buf)[:total],
                max_header_size,
                max_body_size,
                peer=stream.peer_addr(),
            )
        if len(buf) - max_header_size > max_body_size:
            raise Error("request too large")
