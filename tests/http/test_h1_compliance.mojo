"""HTTP/1.1 RFC 9112 / RFC 9110 compliance tests covering every http11probe check.

Covers:
- RFC9112-7.1-MISSING-HOST
- RFC9112-3-MISSING-TARGET
- COMP-HOST-WITH-USERINFO
- COMP-HOST-WITH-PATH
- COMP-ABSOLUTE-FORM
- COMP-HOST-EMPTY-ABSOLUTE-FORM
- COMP-HEAD-CL-MATCHES-GET (serializer + Router + ComptimeRouter)
- SMUG-MULTIPLE-HOST-COMMA
"""

from std.testing import TestSuite, assert_equal, assert_false, assert_true

from flare.http import (
    ComptimeRoute,
    ComptimeRouter,
    Request,
    Response,
    Router,
    ok,
)
from flare.http._reactor.conn_handle import _request_line_is_http10
from flare.http._reactor.write_path import serialize_response_into
from flare.http._server.parse import _parse_http_request_bytes
from flare.http._server.parse_fast import (
    _FP_FALLBACK,
    _FP_OK,
    _parse_h1_fast_from_span,
)
from flare.http.request_view import parse_request_view
from flare.net import IpAddr, SocketAddr
from flare.runtime.date_cache import DateCache


def _b(s: String) -> List[UInt8]:
    var out = List[UInt8](capacity=s.byte_length())
    for c in s.as_bytes():
        out.append(c)
    return out^


def _parse_err(raw: String) -> String:
    try:
        _ = _parse_http_request_bytes(Span[UInt8, _](_b(raw)))
        return ""
    except e:
        return String(e)


def _view_err(raw: String) -> String:
    try:
        _ = parse_request_view(Span[UInt8, _](_b(raw)))
        return ""
    except e:
        return String(e)


def _fast_status(raw: String) -> Int:
    var b = _b(raw)
    var req = Request(method="", url="")
    var peer = SocketAddr(IpAddr("127.0.0.1", False), UInt16(0))
    var res = _parse_h1_fast_from_span(
        req, Span[UInt8, _](b), 0, 8192, 1024 * 1024, 8192, peer, False
    )
    return res.status


def test_missing_host_rejected_on_http11() raises:
    """RFC9112-7.1-MISSING-HOST: HTTP/1.1 without Host MUST fail across all parsers.
    """
    var raw = "GET / HTTP/1.1\r\n\r\n"
    assert_true("missing Host" in _parse_err(raw))
    assert_true("missing Host" in _view_err(raw))
    assert_equal(_fast_status(raw), _FP_FALLBACK)
    # HTTP/1.0 without Host remains accepted.
    assert_equal(_parse_err("GET / HTTP/1.0\r\n\r\n"), "")
    assert_equal(_fast_status("GET / HTTP/1.0\r\n\r\n"), _FP_OK)


def test_missing_target_rejected() raises:
    """RFC9112-3-MISSING-TARGET: request line with missing target MUST fail."""
    for raw in [
        "GET  HTTP/1.1\r\nHost: example.com\r\n\r\n",
        "GET HTTP/1.1\r\nHost: example.com\r\n\r\n",
        "GET /x\r\nHost: example.com\r\n\r\n",
        "GET foo HTTP/1.1\r\nHost: example.com\r\n\r\n",
    ]:
        assert_true(_parse_err(raw) != "", raw)
        assert_true(_view_err(raw) != "", raw)
        assert_equal(_fast_status(raw), _FP_FALLBACK, raw)


def test_host_with_userinfo_path_and_comma_rejected() raises:
    """COMP-HOST-WITH-USERINFO, COMP-HOST-WITH-PATH, SMUG-MULTIPLE-HOST-COMMA.
    """
    for bad_host in [
        "user@example.com",
        "user:pass@example.com:80",
        "example.com/path",
        "example.com:80/path",
        "a.example.com, b.example.com",
        "a,b",
        "example.com:99999",
        "example.com:abc",
        ":8080",
        "bad host",
        "[::1",
        "[::1]extra",
    ]:
        var raw = "GET / HTTP/1.1\r\nHost: " + bad_host + "\r\n\r\n"
        assert_true(_parse_err(raw) != "", bad_host)
        assert_true(_view_err(raw) != "", bad_host)
        assert_equal(_fast_status(raw), _FP_FALLBACK, bad_host)

    # Valid Host shapes stay on the fast path.
    for good_host in [
        "example.com",
        "example.com:8080",
        "127.0.0.1:8080",
        "[::1]:8080",
        "[2001:db8::1]",
    ]:
        var raw = "GET / HTTP/1.1\r\nHost: " + good_host + "\r\n\r\n"
        assert_equal(_parse_err(raw), "", good_host)
        assert_equal(_view_err(raw), "", good_host)
        assert_equal(_fast_status(raw), _FP_OK, good_host)


def test_absolute_form_target_normalized() raises:
    """COMP-ABSOLUTE-FORM and COMP-HOST-EMPTY-ABSOLUTE-FORM."""
    var raw = (
        "GET http://example.com:8080/echo?a=1 HTTP/1.1\r\nHost:"
        " other.invalid\r\n\r\n"
    )
    var req = _parse_http_request_bytes(Span[UInt8, _](_b(raw)))
    assert_equal(req.url, "/echo?a=1")
    assert_equal(req.headers.get("Host"), "example.com:8080")
    assert_equal(_fast_status(raw), _FP_FALLBACK)

    # Empty Host with absolute-form MUST be accepted and replaced with target authority.
    var empty_host = "GET http://example.com/echo HTTP/1.1\r\nHost:\r\n\r\n"
    var req2 = _parse_http_request_bytes(Span[UInt8, _](_b(empty_host)))
    assert_equal(req2.url, "/echo")
    assert_equal(req2.headers.get("Host"), "example.com")

    # Root absolute-form without trailing slash normalizes to "/".
    var root_abs = (
        "GET http://example.com HTTP/1.1\r\nHost: example.com\r\n\r\n"
    )
    var req3 = _parse_http_request_bytes(Span[UInt8, _](_b(root_abs)))
    assert_equal(req3.url, "/")

    # Absolute-form with query only normalizes to "/?k=v".
    var q_abs = (
        "GET http://example.com?k=v HTTP/1.1\r\nHost: example.com\r\n\r\n"
    )
    var req4 = _parse_http_request_bytes(Span[UInt8, _](_b(q_abs)))
    assert_equal(req4.url, "/?k=v")

    # Absolute-form with userinfo in authority is rejected.
    var bad_abs = (
        "GET http://user@example.com/echo HTTP/1.1\r\nHost: example.com\r\n\r\n"
    )
    assert_true(_parse_err(bad_abs) != "")


def _spec_get(req: Request) raises -> Response:
    return ok("flare-spec")


def test_head_content_length_and_router_fallback() raises:
    """COMP-HEAD-CL-MATCHES-GET: HEAD omits CL when empty & undeclared, preserves GET CL on fallback.
    """
    var dc = DateCache()

    # 1. Empty HEAD response with no declared Content-Length MUST omit Content-Length.
    var empty_head = Response(status=200, body=List[UInt8]())
    var wire1 = List[UInt8]()
    serialize_response_into(
        wire1, dc, empty_head, keep_alive=True, head_request=True
    )
    var s1 = String(StringSpan(unsafe_from_utf8=Span(wire1)))
    assert_false("Content-Length:" in s1, s1)

    # 2. Router HEAD -> GET fallback computes GET body; serializer emits CL=10 and no body.
    var r = Router()
    r.get("/spec", _spec_get)
    var head_resp = r.serve(Request(method="HEAD", url="/spec"))
    var wire2 = List[UInt8]()
    serialize_response_into(
        wire2, dc, head_resp, keep_alive=True, head_request=True
    )
    var s2 = String(StringSpan(unsafe_from_utf8=Span(wire2)))
    assert_true("Content-Length: 10\r\n" in s2, s2)
    assert_false("flare-spec" in s2, s2)

    # 3. ComptimeRouter HEAD -> GET fallback matches Router.
    var cr = ComptimeRouter[[ComptimeRoute("GET", "/spec", _spec_get)]]()
    var head_resp2 = cr.serve(Request(method="HEAD", url="/spec"))
    var wire3 = List[UInt8]()
    serialize_response_into(
        wire3, dc, head_resp2, keep_alive=True, head_request=True
    )
    var s3 = String(StringSpan(unsafe_from_utf8=Span(wire3)))
    assert_true("Content-Length: 10\r\n" in s3, s3)
    assert_false("flare-spec" in s3, s3)


def test_http10_transfer_encoding_rejected() raises:
    """RFC 9112 §6.1: Transfer-Encoding on HTTP/1.0 MUST be rejected (smuggling defense).
    """
    var h10_chunked = (
        "POST / HTTP/1.0\r\nHost: example.com\r\nTransfer-Encoding:"
        " chunked\r\n\r\n0\r\n\r\n"
    )
    var h10_te_cl = (
        "POST / HTTP/1.0\r\nHost: example.com\r\nContent-Length:"
        " 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
    )
    var h10_gzip = (
        "POST / HTTP/1.0\r\nHost: example.com\r\nTransfer-Encoding:"
        " gzip\r\n\r\n"
    )
    # Slow parser rejects all three with 400.
    assert_true(_parse_err(h10_chunked) != "")
    assert_true(_parse_err(h10_te_cl) != "")
    assert_true(_parse_err(h10_gzip) != "")
    # Fast parser refuses to fast-accept HTTP/1.0 TE (falls back to rejection).
    assert_equal(_fast_status(h10_chunked), _FP_FALLBACK)
    # Zero-copy RequestView rejects HTTP/1.0 TE too.
    var view_rejected = False
    try:
        var b = _b(h10_chunked)
        _ = parse_request_view(Span[UInt8, _](b))
    except:
        view_rejected = True
    assert_true(view_rejected, "parse_request_view must reject HTTP/1.0 TE")
    # Reactor framing guard detects HTTP/1.0 request line accurately.
    var raw10 = _b(h10_chunked)
    assert_true(_request_line_is_http10(Span[UInt8, _](raw10), len(raw10)))
    var raw11 = _b(
        "POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding:"
        " chunked\r\n\r\n0\r\n\r\n"
    )
    assert_false(_request_line_is_http10(Span[UInt8, _](raw11), len(raw11)))


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
