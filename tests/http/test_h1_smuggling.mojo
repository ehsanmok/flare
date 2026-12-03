"""HTTP/1.1 request-framing disagreements (request smuggling).

The reactor decides where a request ends before the parser runs, and
hands the parser ``read_buf[:body_total]``. Any byte the two read
differently is left in the buffer and served as the next request -- a
request a front proxy never saw. Each test here sends one raw byte
sequence to a real reactor and checks how many requests the handler
was asked to serve, and with what body.

The handler echoes ``<method> <target> <body-length>`` so a smuggled
request is visible in the reply stream.
"""

from std.testing import assert_equal, assert_true, assert_false, TestSuite
from std.ffi import c_int, c_size_t
from std.memory import stack_allocation

from flare.http import (
    Cancel,
    CancelHandler,
    HttpServer,
    Request,
    RequestView,
    Response,
    ServerConfig,
    ViewHandler,
    ok,
)
from flare.http.proto import H1LeniencyConfig
from flare.http._server.parse import (
    _parse_http_request_bytes,
    _parse_http_request_bytes_minimal,
)
from flare.http._scan import (
    CONTENT_LENGTH_INVALID,
    find_crlfcrlf,
    parse_content_length,
    scan_content_length,
)
from flare.http.proto.chunked import (
    TE_ABSENT,
    TE_CHUNKED,
    TE_INVALID,
    TE_UNSUPPORTED,
    classify_transfer_coding,
    request_te_framing,
)
from flare.net import SocketAddr
from flare.net._libc import (
    AF_INET,
    MSG_NOSIGNAL,
    SOCK_STREAM,
    _close,
    _connect,
    _fill_sockaddr_in,
    _recv,
    _send,
    _socket,
    _strerror,
    get_errno,
)
from flare.utils import SIGKILL, exit, fork, kill, usleep, waitpid


def _b(s: String) -> List[UInt8]:
    var out = List[UInt8](capacity=s.byte_length())
    for c in s.as_bytes():
        out.append(c)
    return out^


def _echo(req: Request) raises -> Response:
    return ok(req.method + " " + req.url + " " + String(len(req.body)))


def _connect_loopback(port: UInt16) raises -> c_int:
    var c = _socket(AF_INET, SOCK_STREAM, c_int(0))
    if c < c_int(0):
        raise Error("socket() failed: " + _strerror(get_errno().value))
    var sa = stack_allocation[16, UInt8]()
    for i in range(16):
        (sa.unsafe_offset(i)).unsafe_write(UInt8(0))
    var ip = stack_allocation[4, UInt8]()
    (ip.unsafe_offset(0)).unsafe_write(UInt8(127))
    (ip.unsafe_offset(1)).unsafe_write(UInt8(0))
    (ip.unsafe_offset(2)).unsafe_write(UInt8(0))
    (ip.unsafe_offset(3)).unsafe_write(UInt8(1))
    _fill_sockaddr_in(sa, port, ip)
    if _connect(c, sa, c_int(16).cast[DType.uint32]()) < c_int(0):
        var msg = _strerror(get_errno().value)
        _ = _close(c)
        raise Error("connect failed: " + msg)
    return c


def _exchange(raw: String) raises -> String:
    """Send ``raw`` to a fresh reactor and return everything it wrote
    back until it closed the connection (idle timeout or close)."""
    return _exchange_with(raw, ServerConfig())


def _exchange_with(raw: String, var config: ServerConfig) raises -> String:
    var srv = HttpServer.bind(SocketAddr.localhost(0), config^)
    var port = UInt16(srv.local_addr().port)
    var pid = fork()
    if pid == 0:
        try:
            srv.serve(_echo)
        except:
            pass
        exit()
    usleep(250000)
    var got = String("")
    try:
        var fd = _connect_loopback(port)
        var bytes = _b(raw)
        _ = _send(
            fd, bytes.unsafe_ptr(), c_size_t(len(bytes)), c_int(MSG_NOSIGNAL)
        )
        var buf = stack_allocation[4096, UInt8]()
        var tries = 0
        while tries < 50:
            tries += 1
            var n = _recv(fd, buf, c_size_t(4096), c_int(0))
            if Int(n) <= 0:
                break
            for i in range(Int(n)):
                got += chr(Int(buf[unsafe_offset=i]))
        _ = _close(fd)
    except:
        pass
    _ = kill(pid, SIGKILL)
    waitpid(pid)
    return got


def _count(hay: String, needle: String) -> Int:
    var n = 0
    var i = hay.find(needle)
    while i >= 0:
        n += 1
        i = hay.find(needle, i + needle.byte_length())
    return n


# ── Content-Length must be a header, not a substring ────────────────────────


def test_scan_ignores_content_length_in_request_target() raises:
    var buf = _b(
        "POST /?content-length:0 HTTP/1.1\r\nContent-Length: 7\r\n\r\n"
    )
    assert_equal(scan_content_length(buf, find_crlfcrlf(buf, 0)), 7)


def test_scan_ignores_content_length_inside_other_names() raises:
    var buf = _b(
        "POST / HTTP/1.1\r\nX-Content-Length: 0\r\nContent-Length: 9\r\n\r\n"
    )
    assert_equal(scan_content_length(buf, find_crlfcrlf(buf, 0)), 9)


def test_scan_ignores_content_length_inside_values() raises:
    var buf = _b(
        "GET / HTTP/1.1\r\nReferer: http://x/?content-length: 5000\r\n\r\n"
    )
    assert_equal(scan_content_length(buf, find_crlfcrlf(buf, 0)), 0)


def test_content_length_in_target_does_not_smuggle() raises:
    """The request-target carries ``content-length:0``; the real header
    says 36. The 36 body bytes are a complete GET, and must stay a body.
    """
    var inner = "GET /admin HTTP/1.1\r\nHost: x\r\n\r\n"
    var raw = (
        "POST /?content-length:0 HTTP/1.1\r\nHost: x\r\nContent-Length: "
        + String(inner.byte_length())
        + "\r\n\r\n"
        + inner
    )
    var got = _exchange(raw)
    assert_false("GET /admin" in got, "smuggled request was served: " + got)
    assert_true(
        "POST /?content-length:0 " + String(inner.byte_length()) in got,
        "outer request lost its body: " + got,
    )


def test_x_content_length_does_not_smuggle() raises:
    var inner = "GET /admin HTTP/1.1\r\nHost: x\r\n\r\n"
    var raw = (
        "POST /p HTTP/1.1\r\nHost: x\r\nX-Content-Length: 0\r\n"
        + "Content-Length: "
        + String(inner.byte_length())
        + "\r\n\r\n"
        + inner
    )
    var got = _exchange(raw)
    assert_false("GET /admin" in got, "smuggled request was served: " + got)
    assert_equal(_count(got, "HTTP/1.1 200"), 1)


# ── Content-Length is 1-18 digits and nothing else ─────────────────────────


def test_parse_content_length_accepts_plain_decimals() raises:
    assert_equal(parse_content_length("0"), 0)
    assert_equal(parse_content_length("42"), 42)
    assert_equal(parse_content_length(" \t42 "), 42)
    assert_equal(parse_content_length("999999999999999999"), 999999999999999999)


def test_parse_content_length_rejects_everything_else() raises:
    for bad in [
        "",
        " ",
        "-1",
        "+5",
        "5abc",
        "5 6",
        "0x10",
        "1234567890123456789",
        "18446744073709551606",
    ]:
        assert_equal(
            parse_content_length(bad), CONTENT_LENGTH_INVALID, "accepted " + bad
        )


def test_scan_reports_an_overflowing_value_as_invalid() raises:
    var buf = _b(
        "POST / HTTP/1.1\r\nContent-Length: 18446744073709551606\r\n\r\n"
    )
    assert_equal(
        scan_content_length(buf, find_crlfcrlf(buf, 0)), CONTENT_LENGTH_INVALID
    )


def test_overflowing_content_length_is_refused() raises:
    var got = _exchange(
        "POST /u HTTP/1.1\r\nHost: x\r\n"
        "Content-Length: 18446744073709551606\r\n\r\n"
        "GET /admin HTTP/1.1\r\nHost: x\r\n\r\n"
    )
    assert_false("GET /admin" in got, "smuggled request was served: " + got)
    assert_true("HTTP/1.1 400" in got, "expected 400, got: " + got)


def test_content_length_with_trailing_garbage_is_refused() raises:
    var got = _exchange(
        "POST /u HTTP/1.1\r\nHost: x\r\nContent-Length: 5abc\r\n\r\nhello"
    )
    assert_true("HTTP/1.1 400" in got, "expected 400, got: " + got)


# ── Transfer-Encoding is a list across every line ──────────────────────────


def test_classify_transfer_coding() raises:
    assert_equal(classify_transfer_coding("chunked"), TE_CHUNKED)
    assert_equal(classify_transfer_coding(" Chunked "), TE_CHUNKED)
    assert_equal(classify_transfer_coding("gzip, chunked"), TE_UNSUPPORTED)
    assert_equal(classify_transfer_coding("gzip,chunked"), TE_UNSUPPORTED)
    assert_equal(classify_transfer_coding("chunked, gzip"), TE_INVALID)
    assert_equal(classify_transfer_coding("chunked,chunked"), TE_INVALID)
    assert_equal(classify_transfer_coding("xchunkedx"), TE_INVALID)
    assert_equal(classify_transfer_coding("identity"), TE_INVALID)
    assert_equal(classify_transfer_coding(""), TE_INVALID)


def _te(raw: String) -> Int:
    var b = _b(raw)
    return request_te_framing(Span[UInt8, _](b), find_crlfcrlf(b, 0))


def test_te_framing_reads_every_line() raises:
    # The first line alone says gzip; the last alone says chunked.
    # Together they are gzip-then-chunked, which flare cannot decode.
    assert_equal(
        _te(
            "POST / HTTP/1.1\r\nTransfer-Encoding: gzip\r\n"
            "Transfer-Encoding: chunked\r\n\r\n"
        ),
        TE_UNSUPPORTED,
    )
    # chunked then identity: chunked is not final, so no length.
    assert_equal(
        _te(
            "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n"
            "Transfer-Encoding: identity\r\n\r\n"
        ),
        TE_INVALID,
    )


def test_te_framing_rejects_te_with_content_length() raises:
    assert_equal(
        _te(
            "POST / HTTP/1.1\r\nContent-Length: 5\r\n"
            "Transfer-Encoding: chunked\r\n\r\n"
        ),
        TE_INVALID,
    )


def test_te_framing_ignores_lookalike_names() raises:
    assert_equal(
        _te(
            "POST /?transfer-encoding:chunked HTTP/1.1\r\n"
            "X-Transfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n"
        ),
        TE_ABSENT,
    )


def test_te_gzip_then_chunked_is_refused_not_smuggled() raises:
    var got = _exchange(
        "POST /u HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: gzip\r\n"
        "Transfer-Encoding: chunked\r\n\r\n"
        "1d\r\nGET /admin HTTP/1.1\r\nHost: x\r\n\r\n\r\n0\r\n\r\n"
    )
    assert_false("GET /admin" in got, "smuggled request was served: " + got)
    assert_true("HTTP/1.1 501" in got, "expected 501, got: " + got)


def test_te_chunked_then_identity_with_cl_is_refused() raises:
    var inner = "GET /admin HTTP/1.1\r\nHost: x\r\n\r\n"
    var got = _exchange(
        "POST /u HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n"
        "Transfer-Encoding: identity\r\nContent-Length: 5\r\n\r\n"
        "0\r\n\r\n"
        + inner
    )
    assert_false("GET /admin" in got, "smuggled request was served: " + got)
    assert_true("HTTP/1.1 400" in got, "expected 400, got: " + got)


# ── The reactor and the parser must read the same header lines ─────────────
#
# H1-03 / H1-04: with ``allow_ows_around_colon`` or
# ``allow_lf_only_line_endings`` the parser accepts ``Name : value`` and
# bare-LF line ends. The reactor's raw-byte framing has to find the same
# Transfer-Encoding / Content-Length lines, or the body is left in the read
# buffer and served as the next request.


def _reactor_te(raw: String) -> Int:
    var b = _b(raw)
    return request_te_framing(Span[UInt8, _](b), find_crlfcrlf(b, 0), False)


def _reactor_cl(raw: String) -> Int:
    var b = _b(raw)
    return scan_content_length(b, find_crlfcrlf(b, 0))


def _parsed_framing(
    raw: String, leniency: H1LeniencyConfig
) raises -> Tuple[String, Int]:
    """Frame ``raw`` as the reactor does, parse the framed bytes with
    ``leniency``, and return the parser's Transfer-Encoding value and
    body length. Raises if the parser refuses the framed bytes (for
    example because the body was left unframed)."""
    var b = _b(raw)
    var hend = find_crlfcrlf(b, 0)
    var te = request_te_framing(
        Span[UInt8, _](b), hend, leniency.allow_te_chunked_when_cl_present
    )
    var cl = scan_content_length(b, hend)
    assert_true(cl >= 0, "invalid Content-Length")
    var total = len(b) if te == TE_CHUNKED else hend + cl
    var parsed = _parse_http_request_bytes(
        Span[UInt8, _](b)[:total], leniency=leniency
    )
    var parsed_te = parsed.headers.get("transfer-encoding")
    if parsed_te == "chunked":
        assert_equal(
            te, TE_CHUNKED, "the parser read chunked framing the reactor missed"
        )
    return (parsed_te, len(parsed.body))


def test_te_framing_skips_ows_before_the_colon() raises:
    assert_equal(
        _reactor_te(
            "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding : chunked\r\n\r\n"
        ),
        TE_CHUNKED,
    )
    assert_equal(
        _reactor_te(
            "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding \t:"
            " chunked\r\n\r\n"
        ),
        TE_CHUNKED,
    )
    # OWS before the colon on one line still counts with the other lines.
    assert_equal(
        _reactor_te(
            "POST / HTTP/1.1\r\nTransfer-Encoding: gzip\r\n"
            "Transfer-Encoding : chunked\r\n\r\n"
        ),
        TE_UNSUPPORTED,
    )
    assert_equal(
        _reactor_te(
            "POST / HTTP/1.1\r\nContent-Length: 5\r\n"
            "Transfer-Encoding : chunked\r\n\r\n"
        ),
        TE_INVALID,
    )
    # A longer field name is still a different field.
    assert_equal(
        _reactor_te("POST / HTTP/1.1\r\nTransfer-Encoding-X : chunked\r\n\r\n"),
        TE_ABSENT,
    )
    assert_equal(
        _reactor_te("POST / HTTP/1.1\r\nTransfer-Encoding x: chunked\r\n\r\n"),
        TE_ABSENT,
    )


def test_content_length_scan_skips_ows_before_the_colon() raises:
    assert_equal(
        _reactor_cl("POST / HTTP/1.1\r\nContent-Length : 5\r\n\r\nhello"), 5
    )
    assert_equal(
        _reactor_cl("POST / HTTP/1.1\r\nContent-Length \t : 7\r\n\r\n"), 7
    )
    assert_equal(
        _reactor_cl("POST / HTTP/1.1\r\nX-Content-Length : 9\r\n\r\n"), 0
    )
    assert_equal(
        _reactor_cl("POST / HTTP/1.1\r\nContent-Length-X : 9\r\n\r\n"), 0
    )
    assert_equal(
        _reactor_cl("POST / HTTP/1.1\r\nContent-Length : x\r\n\r\n"),
        CONTENT_LENGTH_INVALID,
    )


def test_ows_before_colon_reactor_and_parser_agree() raises:
    var lenient = H1LeniencyConfig(allow_ows_around_colon=True)
    var te = _parsed_framing(
        (
            "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding : chunked\r\n\r\n"
            "5\r\nhello\r\n0\r\n\r\n"
        ),
        lenient,
    )
    assert_equal(te[0], "chunked")
    var cl = _parsed_framing(
        "POST / HTTP/1.1\r\nHost: a\r\nContent-Length : 5\r\n\r\nhello",
        lenient,
    )
    assert_equal(cl[1], 5)


def test_strict_parser_still_refuses_ows_before_the_colon() raises:
    assert_false(
        _parses(
            "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding : chunked\r\n\r\n"
        )
    )
    assert_false(
        _parses("POST / HTTP/1.1\r\nHost: a\r\nContent-Length : 5\r\n\r\nhello")
    )


def test_te_framing_ends_header_lines_at_a_bare_lf() raises:
    assert_equal(
        _reactor_te(
            "POST / HTTP/1.1\r\nHost: a\nTransfer-Encoding: chunked\r\n\r\n"
        ),
        TE_CHUNKED,
    )
    # The request line may end at a bare LF too.
    assert_equal(
        _reactor_te("POST / HTTP/1.1\nTransfer-Encoding: chunked\r\n\r\n"),
        TE_CHUNKED,
    )
    # A CR before the LF is dropped, so the value carries no CR.
    assert_equal(
        _reactor_te(
            "POST / HTTP/1.1\nHost: a\nTransfer-Encoding: chunked\r\nX:"
            " y\r\n\r\n"
        ),
        TE_CHUNKED,
    )
    assert_equal(
        _reactor_te(
            "POST / HTTP/1.1\nHost: a\nTransfer-Encoding:"
            " gzip\nTransfer-Encoding: chunked\r\n\r\n"
        ),
        TE_UNSUPPORTED,
    )
    assert_equal(
        _reactor_te(
            "POST / HTTP/1.1\r\nHost: a\nContent-Length: 5\nTransfer-Encoding:"
            " chunked\r\n\r\n"
        ),
        TE_INVALID,
    )
    # Plain CRLF requests are unchanged.
    assert_equal(
        _reactor_te("POST / HTTP/1.1\r\nHost: a\r\nX: y\r\n\r\n"), TE_ABSENT
    )


def test_bare_lf_reactor_and_parser_agree() raises:
    var lenient = H1LeniencyConfig(allow_lf_only_line_endings=True)
    var te = _parsed_framing(
        (
            "POST / HTTP/1.1\r\nHost: a\nTransfer-Encoding: chunked\r\n\r\n"
            "5\r\nhello\r\n0\r\n\r\n"
        ),
        lenient,
    )
    assert_equal(te[0], "chunked")
    var te_first = _parsed_framing(
        (
            "POST / HTTP/1.1\nTransfer-Encoding: chunked\r\n\r\n"
            "5\r\nhello\r\n0\r\n\r\n"
        ),
        lenient,
    )
    assert_equal(te_first[0], "chunked")
    var cl = _parsed_framing(
        "POST / HTTP/1.1\r\nHost: a\nContent-Length: 5\r\n\r\nhello", lenient
    )
    assert_equal(cl[1], 5)


# ── Header lines the parser used to skip or misread ────────────────────────


def _parses(raw: String) -> Bool:
    from flare.http._server.parse import _parse_http_request_bytes

    var b = _b(raw)
    try:
        _ = _parse_http_request_bytes(Span[UInt8, _](b))
        return True
    except:
        return False


def test_bare_lf_cannot_end_the_header_block() raises:
    assert_false(
        _parses(
            "GET / HTTP/1.1\r\nHost: a\r\n\nGET /admin HTTP/1.1\r\nX: y\r\n\r\n"
        )
    )


def test_header_line_without_colon_is_rejected() raises:
    assert_false(
        _parses(
            "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding chunked\r\n"
            "Content-Length: 0\r\n\r\n"
        )
    )


def test_empty_header_name_is_rejected() raises:
    assert_false(_parses("GET / HTTP/1.1\r\nHost: a\r\n: x\r\n\r\n"))


def test_well_formed_request_still_parses() raises:
    assert_true(_parses("GET / HTTP/1.1\r\nHost: a\r\nX-A: b\r\n\r\n"))


# ── Repeated fields keep every value; Host may not repeat ──────────────────


def test_duplicate_host_is_rejected() raises:
    assert_false(_parses("GET / HTTP/1.1\r\nHost: good\r\nHost: evil\r\n\r\n"))


def test_repeated_fields_keep_every_value() raises:
    from flare.http._server.parse import _parse_http_request_bytes

    var b = _b(
        "GET / HTTP/1.1\r\nHost: a\r\nCookie: a=1\r\nCookie: b=2\r\n"
        "Accept: x\r\nAccept: y\r\n\r\n"
    )
    var req = _parse_http_request_bytes(Span[UInt8, _](b))
    assert_equal(len(req.headers.get_all("cookie")), 2)
    assert_equal(req.headers.get("accept"), "x")
    var jar = req.cookies()
    assert_equal(jar.get("a"), "1")
    assert_equal(jar.get("b"), "2")


def test_duplicate_host_is_answered_400() raises:
    var got = _exchange(
        "GET / HTTP/1.1\r\nHost: good\r\nHost: evil\r\n"
        "Connection: close\r\n\r\n"
    )
    assert_true("HTTP/1.1 400" in got, "expected 400, got: " + got)


# ── Field values, method and target are validated ──────────────────────────


def test_control_bytes_in_field_values_are_rejected() raises:
    for c in [1, 8, 11, 12, 27, 31, 127]:
        assert_false(
            _parses("GET / HTTP/1.1\r\nHost: a\r\nX: a" + chr(c) + "b\r\n\r\n"),
            "accepted byte " + String(c),
        )
    # HTAB inside a value is fine.
    assert_true(_parses("GET / HTTP/1.1\r\nHost: a\r\nX: a\tb\r\n\r\n"))


def test_method_must_be_a_token() raises:
    assert_false(
        _parses("TRANSFER-ENCODING:CHUNKED / HTTP/1.1\r\nHost: a\r\n\r\n")
    )
    assert_false(_parses("G\x01T / HTTP/1.1\r\nHost: a\r\n\r\n"))
    assert_false(_parses(" / HTTP/1.1\r\nHost: a\r\n\r\n"))
    assert_true(_parses("M-SEARCH * HTTP/1.1\r\nHost: a\r\n\r\n"))


def test_target_must_be_visible_ascii() raises:
    assert_false(_parses("GET /a\x01b HTTP/1.1\r\nHost: a\r\n\r\n"))
    assert_false(_parses("GET /a\x7fb HTTP/1.1\r\nHost: a\r\n\r\n"))
    assert_true(
        _parses("GET /a%20b?x=1&y=%E2%82%AC HTTP/1.1\r\nHost: a\r\n\r\n")
    )


def test_malformed_version_error_holds_no_raw_bytes() raises:
    """A version token with a high byte is quoted as ``?`` in the error,
    like the other request-line previews, so the message stays printable
    ASCII for loggers and ``expose_error_messages`` bodies."""
    var raw = _b("GET / HTTP/1.\r\n\r\n")
    raw.insert(13, 0xFE)
    for minimal in range(2):
        var msg = String("")
        try:
            if minimal == 1:
                _ = _parse_http_request_bytes_minimal(
                    Span[UInt8, _](raw), len(raw), 0
                )
            else:
                _ = _parse_http_request_bytes(Span[UInt8, _](raw))
        except e:
            msg = String(e)
        assert_true("malformed HTTP version" in msg, msg)
        for ch in msg.as_bytes():
            assert_true(ch >= 32 and ch <= 126)


# ── ServerConfig.h1_leniency reaches the parser ────────────────────────────


def test_default_config_rejects_lowercase_method() raises:
    var got = _exchange(
        "get /m HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n"
    )
    assert_true("HTTP/1.1 400" in got, "expected 400, got: " + got)


def test_h1_leniency_is_honoured_by_the_reactor() raises:
    var cfg = ServerConfig(
        h1_leniency=H1LeniencyConfig(allow_mixed_case_method=True)
    )
    var got = _exchange_with(
        "get /m HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n", cfg^
    )
    assert_true("GET /m 0" in got, "leniency flag was ignored: " + got)


# ── The cancel and view readers get the same parsing ───────────────────────


@fieldwise_init
struct _CancelEcho(CancelHandler, Copyable):
    def serve(self, req: Request, cancel: Cancel) raises -> Response:
        return ok(
            req.method
            + " "
            + req.url
            + " "
            + String(len(req.body))
            + ":"
            + req.text()
        )


@fieldwise_init
struct _ViewEcho(Copyable, ViewHandler):
    def serve_view[
        origin: Origin
    ](self, req: RequestView[origin], cancel: Cancel) raises -> Response:
        var body = req.body()
        var s = String("")
        for b in body:
            s += chr(Int(b))
        return ok("view " + String(len(body)) + ":" + s)


def _exchange_kind(raw: String, kind: Int) raises -> String:
    """``kind`` 1 serves a CancelHandler, 2 a ViewHandler."""
    var srv = HttpServer.bind(SocketAddr.localhost(0))
    var port = UInt16(srv.local_addr().port)
    var pid = fork()
    if pid == 0:
        try:
            if kind == 1:
                srv.serve_cancellable(_CancelEcho())
            else:
                srv.serve_view(_ViewEcho())
        except:
            pass
        exit()
    usleep(250000)
    var got = String("")
    try:
        var fd = _connect_loopback(port)
        var bytes = _b(raw)
        _ = _send(
            fd, bytes.unsafe_ptr(), c_size_t(len(bytes)), c_int(MSG_NOSIGNAL)
        )
        var buf = stack_allocation[4096, UInt8]()
        var tries = 0
        while tries < 50:
            tries += 1
            var n = _recv(fd, buf, c_size_t(4096), c_int(0))
            if Int(n) <= 0:
                break
            for i in range(Int(n)):
                got += chr(Int(buf[unsafe_offset=i]))
        _ = _close(fd)
    except:
        pass
    _ = kill(pid, SIGKILL)
    waitpid(pid)
    return got


comptime _CHUNKED_POST = (
    "POST /u HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n"
    "Connection: close\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
)


def test_cancel_handler_gets_the_decoded_chunked_body() raises:
    var got = _exchange_kind(_CHUNKED_POST, 1)
    assert_true("POST /u 11:hello world" in got, "got: " + got)


def test_view_handler_gets_the_decoded_chunked_body() raises:
    var got = _exchange_kind(_CHUNKED_POST, 2)
    assert_true("view 11:hello world" in got, "got: " + got)


def test_view_path_rejects_what_the_owning_parser_rejects() raises:
    var got = _exchange_kind(
        "GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\nConnection: close\r\n\r\n", 2
    )
    assert_true("HTTP/1.1 400" in got, "duplicate Host: " + got)
    got = _exchange_kind(
        "GET /a\x01 HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n", 2
    )
    assert_true("HTTP/1.1 400" in got, "control byte in target: " + got)
    got = _exchange_kind(
        "GET / HTTP/1.1\r\nHost: a\r\nX: a\x01b\r\nConnection: close\r\n\r\n", 2
    )
    assert_true("HTTP/1.1 400" in got, "control byte in value: " + got)


def _with_value(
    prefix: String, value: List[UInt8], suffix: String
) -> List[UInt8]:
    var out = _b(prefix)
    out.extend(Span[UInt8, _](value))
    out.extend(Span[UInt8, _](_b(suffix)))
    return out^


def _obs_text_parse(raw: List[UInt8], fold: Bool) -> String:
    """The ``X`` header value under obs-text leniency, or ``!raised``."""
    var leniency = H1LeniencyConfig(
        accept_obs_text_in_field_value=True, allow_obs_fold=fold
    )
    try:
        var parsed = _parse_http_request_bytes(
            Span[UInt8, _](raw), leniency=leniency
        )
        return parsed.headers.get("x")
    except:
        return "!raised"


def test_obs_text_value_that_is_not_utf8_is_rejected() raises:
    """H1-05: a header value must stay valid UTF-8 inside its ``String``.

    obs-text is admitted as opaque octets (RFC 9110 sec 5.5), but the value
    is stored as a Mojo ``String``, which holds UTF-8. A byte string that
    is not UTF-8 used to be stored as is.
    """
    var head = "GET / HTTP/1.1\r\nHost: a\r\nX: "
    var tail = "\r\n\r\n"
    var lone = List[UInt8]()
    lone.append(0xFF)
    assert_equal(
        _obs_text_parse(_with_value(head, lone, tail), False), "!raised"
    )
    var truncated = List[UInt8]()
    truncated.append(0x61)
    truncated.append(0xC3)  # lead byte of a 2-byte sequence, cut off
    assert_equal(
        _obs_text_parse(_with_value(head, truncated, tail), False), "!raised"
    )
    var overlong = List[UInt8]()
    overlong.append(0xC0)
    overlong.append(0x80)
    assert_equal(
        _obs_text_parse(_with_value(head, overlong, tail), False), "!raised"
    )


def test_obs_text_value_that_is_utf8_is_kept() raises:
    var head = "GET / HTTP/1.1\r\nHost: a\r\nX: a"
    var e_acute = List[UInt8]()
    e_acute.append(0xC3)
    e_acute.append(0xA9)
    assert_equal(
        _obs_text_parse(_with_value(head, e_acute, "b\r\n\r\n"), False),
        "a\u00e9b",
    )


def test_obs_fold_continuation_that_is_not_utf8_is_rejected() raises:
    var head = "GET / HTTP/1.1\r\nHost: a\r\nX: a\r\n "
    var bad = List[UInt8]()
    bad.append(0xFF)
    assert_equal(
        _obs_text_parse(_with_value(head, bad, "\r\n\r\n"), True), "!raised"
    )
    var good = List[UInt8]()
    good.append(0xC3)
    good.append(0xA9)
    assert_equal(
        _obs_text_parse(_with_value(head, good, "\r\n\r\n"), True), "a \u00e9"
    )


def test_every_stored_field_is_free_of_cr_lf_nul() raises:
    """The parser stores fields without ``HeaderMap.append``'s CR/LF
    scan, so its own checks must keep CR, LF and NUL out of every stored
    name and value. Each byte at each offset of a request with a fold
    and OWS before a colon is, strict or lenient, refused or stored
    clean."""
    var base = _b("GET / HTTP/1.1\r\nHost: a\r\nX: a\r\n\tb c\r\nY : d\r\n\r\n")
    var lenient = H1LeniencyConfig(
        allow_lf_only_line_endings=True,
        allow_ows_around_colon=True,
        allow_obs_fold=True,
        accept_obs_text_in_field_value=True,
        allow_leading_whitespace_before_request_line=True,
    )
    var accepted = 0
    for at in range(len(base)):
        for byte in range(256):
            var raw = base.copy()
            raw.insert(at, UInt8(byte))
            for c in range(2):
                var stored = List[UInt8]()
                try:
                    var req = _parse_http_request_bytes(
                        Span[UInt8, _](raw),
                        leniency=lenient.copy() if c
                        == 1 else H1LeniencyConfig(),
                    )
                    accepted += 1
                    for i in range(req.headers.len()):
                        stored.extend(req.headers.name_at(i).as_bytes())
                        stored.extend(req.headers.value_at(i).as_bytes())
                except:
                    pass
                for ch in stored:
                    assert_true(
                        ch != 0 and ch != 10 and ch != 13,
                        "byte " + String(byte) + " at " + String(at),
                    )
    assert_true(accepted > 0)


def _fold_parse(raw: List[UInt8], obs_text: Bool) -> String:
    """The ``X`` header value with obs-fold on, or ``!raised``."""
    var leniency = H1LeniencyConfig(
        allow_obs_fold=True, accept_obs_text_in_field_value=obs_text
    )
    try:
        var parsed = _parse_http_request_bytes(
            Span[UInt8, _](raw), leniency=leniency
        )
        return parsed.headers.get("x")
    except:
        return "!raised"


def test_obs_fold_continuation_gets_the_value_byte_check() raises:
    """H1-10: a continuation line is field content like any other.

    The byte check ran on a field's first line only, so control bytes
    (0x01, DEL, ...) refused there reached the handler through a fold.
    """
    var head = "GET / HTTP/1.1\r\nHost: a\r\nX: a\r\n "
    var tail = "\r\n\r\n"
    var ctls = List[UInt8]()
    ctls.append(0x01)
    ctls.append(0x7F)
    assert_equal(_fold_parse(_with_value(head, ctls, tail), False), "!raised")
    # The same bytes on a first line are refused (the control).
    assert_equal(
        _fold_parse(
            _with_value("GET / HTTP/1.1\r\nHost: a\r\nX: ", ctls, tail), False
        ),
        "!raised",
    )
    # Every control byte except HTAB, one at a time.
    for c in range(32):
        if c == 9:
            continue
        var one = List[UInt8]()
        one.append(UInt8(c))
        assert_equal(
            _fold_parse(_with_value(head, one, tail), False), "!raised"
        )
    # obs-text stays gated on its own flag.
    var high = List[UInt8]()
    high.append(0xC3)
    high.append(0xA9)
    assert_equal(_fold_parse(_with_value(head, high, tail), False), "!raised")
    assert_equal(_fold_parse(_with_value(head, high, tail), True), "a \u00e9")


def test_valid_obs_fold_still_unfolds() raises:
    """Guard for H1-10: valid continuations (including an inner HTAB) fold."""
    var tab = List[UInt8]()
    tab.append(UInt8(ord("b")))
    tab.append(0x09)
    tab.append(UInt8(ord("c")))
    assert_equal(
        _fold_parse(
            _with_value(
                "GET / HTTP/1.1\r\nHost: a\r\nX: a\r\n ",
                tab,
                "\r\n \td\r\n\r\n",
            ),
            False,
        ),
        "a b\tc d",
    )


def main() raises:
    print("=" * 60)
    print("test_h1_smuggling.mojo — h1 framing disagreements")
    print("=" * 60)
    print()
    TestSuite.discover_tests[__functions_in_module()]().run()
