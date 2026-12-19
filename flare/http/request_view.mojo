"""Zero-copy HTTP request view."""

from std.collections import Dict
from std.memory import unsafe_memcpy

from .header_view import HeaderMapView, _is_token_char, parse_header_view
from .headers import HeaderMap
from .proto.ascii import ascii_unchecked_string
from ._scan import parse_content_length_bytes
from ._server.parse_host import (
    _is_valid_host_bytes,
    _is_valid_non_abs_target,
    _parse_absolute_form,
)
from .request import Request
from ..net import IpAddr, SocketAddr


# ── Helpers ─────────────────────────────────────────────────────────────────


comptime _SP: UInt8 = 32
comptime _CR: UInt8 = 13
comptime _LF: UInt8 = 10


@always_inline
def _find_byte(data: Span[UInt8, _], start: Int, target: UInt8) -> Int:
    var n = len(data)
    var p = data.unsafe_ptr()
    var i = start
    while i < n:
        if p[unsafe_offset=i] == target:
            return i
        i += 1
    return -1


def _is_http_version(v: String) -> Bool:
    if v.byte_length() != 8 or not v.startswith("HTTP/"):
        return False
    var p = v.unsafe_ptr()
    return (
        p[unsafe_offset=5] >= 48
        and p[unsafe_offset=5] <= 57
        and p[unsafe_offset=6] == 46
        and p[unsafe_offset=7] >= 48
        and p[unsafe_offset=7] <= 57
    )


@always_inline
def _scan_content_length(view: HeaderMapView) -> Int:
    """Return the ``Content-Length`` value, 0 if absent, or -1 when it is not a plain decimal of at most 18 digits (the caller rejects).
    """
    var v = view.get("Content-Length")
    var n = v.byte_length()
    if n == 0:
        return 0
    return parse_content_length_bytes(v.unsafe_ptr(), 0, n)


struct RequestView[origin: Origin](Movable):
    """Borrowed HTTP request."""

    var method: String
    var version: String
    var peer: SocketAddr
    var expose_errors: Bool
    var buf: Span[UInt8, Self.origin]
    var url_start: Int
    var url_len: Int
    var body_start: Int
    var body_len: Int
    var header_offsets: List[Int]

    @always_inline
    def __init__(
        out self,
        method: String,
        version: String,
        peer: SocketAddr,
        expose_errors: Bool,
        buf: Span[UInt8, Self.origin],
        url_start: Int,
        url_len: Int,
        body_start: Int,
        body_len: Int,
        var header_offsets: List[Int],
    ):
        self.method = method
        self.version = version
        self.peer = peer
        self.expose_errors = expose_errors
        self.buf = buf
        self.url_start = url_start
        self.url_len = url_len
        self.body_start = body_start
        self.body_len = body_len
        self.header_offsets = header_offsets^

    @always_inline
    def url(self) -> StringSpan[Self.origin]:
        """Borrowed URL slice."""
        return StringSpan[Self.origin](
            unsafe_from_utf8=self.buf[
                self.url_start : self.url_start + self.url_len
            ]
        )

    @always_inline
    def body(self) -> Span[UInt8, Self.origin]:
        """Borrowed body slice."""
        return self.buf[self.body_start : self.body_start + self.body_len]

    def headers(self) -> HeaderMapView[Self.origin]:
        """Build a ``HeaderMapView`` over this view's headers."""
        var offsets_copy = self.header_offsets.copy()
        return HeaderMapView[Self.origin](buf=self.buf, offsets=offsets_copy^)

    def into_owned(self) raises -> Request:
        """Materialise a ``Request`` whose fields are owned copies of the borrowed bytes.
        """
        var body_owned = List[UInt8](capacity=self.body_len)
        body_owned.resize(self.body_len, UInt8(0))
        if self.body_len > 0:
            unsafe_memcpy(
                dest=body_owned.unsafe_ptr(),
                src=self.buf.unsafe_ptr().unsafe_offset(self.body_start),
                count=self.body_len,
            )
        var url_owned = String(
            unsafe_from_utf8=self.buf[
                self.url_start : self.url_start + self.url_len
            ]
        )
        var req = Request(
            method=self.method,
            url=url_owned^,
            body=body_owned^,
            version=self.version,
            peer=self.peer,
            expose_errors=self.expose_errors,
        )
        req.headers = self.headers().into_owned()
        return req^


def parse_request_view[
    origin: Origin
](
    data: Span[UInt8, origin],
    max_header_size: Int = 8_192,
    max_body_size: Int = 10 * 1024 * 1024,
    max_uri_length: Int = 8_192,
    peer: SocketAddr = SocketAddr(IpAddr("127.0.0.1", False), UInt16(0)),
    expose_errors: Bool = False,
    body_len_override: Int = -1,
) raises -> RequestView[origin]:
    """Parse an HTTP/1.1 request from a byte buffer into a ``RequestView`` borrowing into the buffer.
    """
    var n = len(data)
    if n == 0:
        raise Error("empty request")

    # Request line: METHOD SP URI SP VERSION CRLF
    var line_end = _find_byte(data, 0, _LF)
    if line_end < 0:
        raise Error("missing request line terminator")
    var line_end_excl = line_end
    if line_end_excl > 0 and data[line_end_excl - 1] == _CR:
        line_end_excl -= 1
    else:
        raise Error("bare LF request line terminator")

    var sp1 = _find_byte(data, 0, _SP)
    if sp1 <= 0 or sp1 >= line_end_excl:
        raise Error("malformed request line: missing METHOD/URL space")
    for i in range(sp1):
        if not _is_token_char(data[i]):
            raise Error("invalid character in request method")
    var sp2 = _find_byte(data, sp1 + 1, _SP)

    if sp2 < 0 or sp2 >= line_end_excl:
        raise Error("malformed request line: missing HTTP version")
    var url_start = sp1 + 1
    var url_len = sp2 - url_start
    var version = ascii_unchecked_string(data[sp2 + 1 : line_end_excl])

    if url_len > max_uri_length:
        raise Error(
            "request URI exceeds limit of " + String(max_uri_length) + " bytes"
        )
    if url_len <= 0:
        raise Error("empty request target")
    for i in range(url_start, url_start + url_len):
        if data[i] < 33 or data[i] > 126:
            raise Error("invalid character in request target")
    if not _is_http_version(version):
        raise Error("malformed HTTP version in request line")

    var method = ascii_unchecked_string(data[0:sp1])
    var target_span = data[url_start : url_start + url_len]
    var is_absolute_form = False
    var abs_res = _parse_absolute_form(target_span)
    if abs_res.kind == 2:
        raise Error("malformed absolute-form request target")
    elif abs_res.kind == 1:
        is_absolute_form = True
        if (
            abs_res.path_start < url_len
            and target_span[abs_res.path_start] == 47
        ):
            url_start = url_start + abs_res.path_start
            url_len = url_len - abs_res.path_start
    elif not _is_valid_non_abs_target(method, target_span):
        raise Error("malformed request target")

    var headers_start = line_end + 1
    if headers_start > n:
        headers_start = n
    var headers_end = _find_crlfcrlf(data, headers_start)
    if headers_end < 0:
        headers_end = n
    var header_bytes = headers_end - headers_start
    if header_bytes > max_header_size:
        raise Error(
            "request headers exceed limit of "
            + String(max_header_size)
            + " bytes"
        )

    var hv = parse_header_view(data[headers_start:headers_end])
    var n_headers = hv.len()
    var header_offsets = List[Int]()
    for i in range(n_headers):
        header_offsets.append(hv._offsets[i * 4] + headers_start)
        header_offsets.append(hv._offsets[i * 4 + 1])
        header_offsets.append(hv._offsets[i * 4 + 2] + headers_start)
        header_offsets.append(hv._offsets[i * 4 + 3])

    var body_start = headers_end

    var host_count = hv.count("host")
    if host_count > 1:
        raise Error("more than one Host header")
    if version == "HTTP/1.1" and host_count == 0:
        raise Error("missing Host header in HTTP/1.1 request")
    if version == "HTTP/1.0" and hv.count("transfer-encoding") > 0:
        raise Error("Transfer-Encoding is not permitted in HTTP/1.0")
    if host_count == 1 and not is_absolute_form:
        if not _is_valid_host_bytes(hv.get("host").as_bytes()):
            raise Error("malformed Host header")

    if body_len_override >= 0:
        if body_start + body_len_override > n:
            raise Error("body override past the end of the buffer")
        return RequestView[origin](
            method=method,
            version=version,
            peer=peer,
            expose_errors=expose_errors,
            buf=data,
            url_start=url_start,
            url_len=url_len,
            body_start=body_start,
            body_len=body_len_override,
            header_offsets=header_offsets^,
        )

    var content_length = _scan_content_length(hv)
    if content_length < 0:
        raise Error("malformed Content-Length")
    if content_length > max_body_size:
        raise Error(
            "request body exceeds limit of " + String(max_body_size) + " bytes"
        )

    var body_end = body_start + content_length
    if body_end > n:
        raise Error("request body shorter than its Content-Length")

    return RequestView[origin](
        method=method,
        version=version,
        peer=peer,
        expose_errors=expose_errors,
        buf=data,
        url_start=url_start,
        url_len=url_len,
        body_start=body_start,
        body_len=body_end - body_start,
        header_offsets=header_offsets^,
    )


@always_inline
def _find_crlfcrlf(data: Span[UInt8, _], start: Int) -> Int:
    """Return the index of the empty CRLF / LF-only line that terminates a header block (the byte just past the empty
    """
    var n = len(data)
    var p = data.unsafe_ptr()
    var i = start
    while i < n:
        if p[unsafe_offset=i] == _LF:
            var prev = i - 1
            if prev >= start and p[unsafe_offset=prev] == _LF:
                # ...\\n\\n at (prev, i): body starts at i + 1.
                return i + 1
            if (
                prev - 1 >= start
                and p[unsafe_offset=prev] == _CR
                and p[unsafe_offset=prev - 1] == _LF
            ):
                return i + 1
            if (
                prev - 2 >= start
                and p[unsafe_offset=prev] == _CR
                and p[unsafe_offset=prev - 1] == _LF
                and p[unsafe_offset=prev - 2] == _CR
            ):
                return i + 1
        i += 1
    return -1
