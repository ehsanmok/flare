"""TLS receive-side behaviour: pipelining, split records, keep-alive,
size limits and HTTP/2 frame delivery.

Every test forks a TLS server and drives it with a real ``TlsStream``
client over loopback. The handler echoes the method, target, body
length and stored fields, so a reply shows exactly what the server
decrypted and parsed.

The cases pin what a connection receives per read event, because the
record layer can hold more than one plaintext request:

* two pipelined HTTP/1.1 requests are answered in order whether they
  arrive in one TLS record or in two, and the connection stays usable;
* a request split across records at an awkward boundary parses the
  same as one sent whole, including a body delivered separately;
* a long request followed by a short one never leaks the first
  request's bytes into the second reply;
* sequential keep-alive requests reuse one TLS session;
* the body cap and the malformed-request path still answer with
  their sanitized statuses over TLS;
* a large body spanning several records is read entirely;
* HTTP/2 HEADERS frames delivered in one record or split across
  records each get their own response.
"""

from std.ffi import c_size_t
from std.memory import stack_allocation
from std.testing import assert_equal, assert_false, assert_true, TestSuite

from flare.http import HttpServer, Request, Response, ServerConfig, ok
from flare.http2 import HpackHeader, Http2ClientConnection
from flare.net import SocketAddr
from flare.testing import fork_server, kill_forked_server
from flare.tls import TlsConfig, TlsStream
from flare.utils import usleep


comptime _SERVER_CRT: String = "tests/certs/server.crt"
comptime _SERVER_KEY: String = "tests/certs/server.key"
comptime _CA_CRT: String = "tests/certs/ca.crt"

comptime _RECV_TIMEOUT_MS: Int = 4000


def _bytes(s: String) -> List[UInt8]:
    var out = List[UInt8](capacity=s.byte_length())
    for b in s.as_bytes():
        out.append(b)
    return out^


def _describe(req: Request) raises -> Response:
    var s = req.method + " " + req.url + " " + String(len(req.body)) + "\n"
    for i in range(req.headers.len()):
        s += req.headers.name_at(i) + ": " + req.headers.value_at(i) + "\n"
    if len(req.body) > 0:
        s += String(unsafe_from_utf8=Span[UInt8, _](req.body))
    return ok(s)


def _alpn_h1() -> List[String]:
    var a = List[String]()
    a.append("http/1.1")
    return a^


def _alpn_h2() -> List[String]:
    var a = List[String]()
    a.append("h2")
    return a^


def _tls_server(
    var config: ServerConfig, var alpn: List[String]
) raises -> HttpServer:
    var srv = HttpServer.bind_tls(
        SocketAddr.localhost(0),
        _SERVER_CRT,
        _SERVER_KEY,
        alpn=alpn^,
        config=config^,
    )
    return srv^


def _client(port: UInt16) raises -> TlsStream:
    var cfg = TlsConfig(ca_bundle=_CA_CRT)
    var s = TlsStream.connect("localhost", port, cfg)
    s.set_recv_timeout(_RECV_TIMEOUT_MS)
    return s^


def _fill(mut s: TlsStream, mut pending: List[UInt8]) raises -> Int:
    """Read one chunk from the record layer into ``pending``."""
    var buf = stack_allocation[8192, UInt8]()
    var n = s.read(buf, 8192)
    for i in range(n):
        pending.append(buf[unsafe_offset=i])
    return n


def _read_response(mut s: TlsStream, mut pending: List[UInt8]) raises -> String:
    """One full HTTP/1.1 reply (head plus ``Content-Length`` body).

    Returns ``""`` when the peer closes before a reply starts. A read
    that stalls past the socket timeout raises, so a dropped request
    fails the test instead of hanging it.
    """
    while True:
        var head_end = -1
        for i in range(len(pending) - 3):
            if (
                pending[i] == 13
                and pending[i + 1] == 10
                and pending[i + 2] == 13
                and pending[i + 3] == 10
            ):
                head_end = i + 4
                break
        if head_end >= 0:
            var head = String("")
            for i in range(head_end):
                head += chr(Int(pending[i]))
            var cl = 0
            var low = head.lower()
            var at = low.find("\r\ncontent-length:")
            if at:
                var j = at.value() + 17
                while j < low.byte_length() and low.as_bytes()[j] == 32:
                    j += 1
                while (
                    j < low.byte_length()
                    and low.as_bytes()[j] >= 48
                    and low.as_bytes()[j] <= 57
                ):
                    cl = cl * 10 + Int(low.as_bytes()[j]) - 48
                    j += 1
            if len(pending) >= head_end + cl:
                var out = head
                for i in range(head_end, head_end + cl):
                    out += chr(Int(pending[i]))
                var rest = List[UInt8]()
                for i in range(head_end + cl, len(pending)):
                    rest.append(pending[i])
                pending = rest^
                return out^
        if _fill(s, pending) <= 0:
            return ""


def _status(resp: String) -> String:
    if resp.byte_length() < 12:
        return "<none>"
    return String(resp[byte=9:12])


def _body(resp: String) -> String:
    var at = resp.find("\r\n\r\n")
    if not at:
        return ""
    return String(resp[byte = at.value() + 4 :])


# ── HTTP/1.1 over TLS ───────────────────────────────────────────────────────


def test_pipelined_requests_in_one_record() raises:
    """Two requests written together are both answered, in order, and
    the session stays open for a third."""
    var srv = _tls_server(ServerConfig(), _alpn_h1())
    var port = srv.local_addr().port
    var pid = fork_server(srv^, _describe)
    try:
        var s = _client(port)
        var pending = List[UInt8]()
        try:
            s.write_all(
                Span[UInt8, _](
                    _bytes(
                        "GET /one HTTP/1.1\r\nHost: h\r\n\r\n"
                        "GET /two HTTP/1.1\r\nHost: h\r\nA: 1\r\n\r\n"
                    )
                )
            )
            var r1 = _read_response(s, pending)
            var r2 = _read_response(s, pending)
            assert_equal(_status(r1), "200", r1)
            assert_equal(_body(r1), "GET /one 0\nHost: h\n")
            assert_equal(_status(r2), "200", r2)
            assert_equal(_body(r2), "GET /two 0\nHost: h\nA: 1\n")
            s.write_all(
                Span[UInt8, _](_bytes("GET /three HTTP/1.1\r\nHost: h\r\n\r\n"))
            )
            assert_equal(
                _body(_read_response(s, pending)), "GET /three 0\nHost: h\n"
            )
        finally:
            s.close()
    finally:
        kill_forked_server(pid)


def test_pipelined_requests_in_separate_records() raises:
    """Two requests sent as separate TLS records (each its own write)
    are both answered, in order."""
    var srv = _tls_server(ServerConfig(), _alpn_h1())
    var port = srv.local_addr().port
    var pid = fork_server(srv^, _describe)
    try:
        var s = _client(port)
        var pending = List[UInt8]()
        try:
            s.write_all(
                Span[UInt8, _](_bytes("GET /first HTTP/1.1\r\nHost: h\r\n\r\n"))
            )
            usleep(20000)
            s.write_all(
                Span[UInt8, _](
                    _bytes("GET /second HTTP/1.1\r\nHost: h\r\nB: 2\r\n\r\n")
                )
            )
            var r1 = _read_response(s, pending)
            var r2 = _read_response(s, pending)
            assert_equal(_body(r1), "GET /first 0\nHost: h\n", r1)
            assert_equal(_body(r2), "GET /second 0\nHost: h\nB: 2\n", r2)
        finally:
            s.close()
    finally:
        kill_forked_server(pid)


def test_request_split_across_records() raises:
    """A request delivered in several records at header and body
    boundaries parses the same as one sent whole, and the connection
    is reusable."""
    var srv = _tls_server(ServerConfig(), _alpn_h1())
    var port = srv.local_addr().port
    var pid = fork_server(srv^, _describe)
    try:
        var s = _client(port)
        var pending = List[UInt8]()
        try:
            s.write_all(
                Span[UInt8, _](
                    _bytes("POST /split HTTP/1.1\r\nHost: h\r\nX-Na")
                )
            )
            usleep(20000)
            s.write_all(
                Span[UInt8, _](
                    _bytes("me: value\r\nContent-Length: 10\r\n\r\nhel")
                )
            )
            usleep(20000)
            s.write_all(Span[UInt8, _](_bytes("lo body")))
            var r = _read_response(s, pending)
            assert_equal(_status(r), "200", r)
            assert_equal(
                _body(r),
                (
                    "POST /split 10\nHost: h\nX-Name: value\n"
                    "Content-Length: 10\nhello body"
                ),
            )
            s.write_all(
                Span[UInt8, _](_bytes("GET /next HTTP/1.1\r\nHost: h\r\n\r\n"))
            )
            assert_equal(
                _body(_read_response(s, pending)), "GET /next 0\nHost: h\n"
            )
        finally:
            s.close()
    finally:
        kill_forked_server(pid)


def test_short_request_after_long_request_shows_no_earlier_bytes() raises:
    """The read buffer is reused across requests; a short reply must
    contain only its own fields, never a tail of the previous one."""
    var srv = _tls_server(ServerConfig(), _alpn_h1())
    var port = srv.local_addr().port
    var pid = fork_server(srv^, _describe)
    try:
        var s = _client(port)
        var pending = List[UInt8]()
        try:
            var big = String("")
            for _ in range(3000):
                big += "q"
            s.write_all(
                Span[UInt8, _](
                    _bytes(
                        "GET /long HTTP/1.1\r\nHost: h\r\nX-Secret: "
                        + big
                        + "\r\nCookie: s=1\r\n\r\n"
                    )
                )
            )
            var r1 = _read_response(s, pending)
            assert_equal(_status(r1), "200", r1)
            assert_true("X-Secret: " + big in _body(r1))
            s.write_all(
                Span[UInt8, _](_bytes("GET /s HTTP/1.1\r\nHost: h\r\n\r\n"))
            )
            var r2 = _read_response(s, pending)
            assert_equal(_body(r2), "GET /s 0\nHost: h\n")
        finally:
            s.close()
    finally:
        kill_forked_server(pid)


def test_sequential_keepalive_requests_reuse_the_session() raises:
    """Several requests on one TLS session, none marked ``close``, all
    answered and the session remains open throughout."""
    var srv = _tls_server(ServerConfig(), _alpn_h1())
    var port = srv.local_addr().port
    var pid = fork_server(srv^, _describe)
    try:
        var s = _client(port)
        var pending = List[UInt8]()
        try:
            for i in range(6):
                var path = "/k" + String(i)
                s.write_all(
                    Span[UInt8, _](
                        _bytes("GET " + path + " HTTP/1.1\r\nHost: h\r\n\r\n")
                    )
                )
                var r = _read_response(s, pending)
                assert_equal(_status(r), "200", r)
                assert_equal(_body(r), "GET " + path + " 0\nHost: h\n")
        finally:
            s.close()
    finally:
        kill_forked_server(pid)


def test_body_limit_is_enforced_over_tls() raises:
    """A body just inside the cap is served and one byte over it gets
    the sanitized 413, without echoing any request bytes."""
    var srv = _tls_server(ServerConfig(max_body_size=16), _alpn_h1())
    var port = srv.local_addr().port
    var pid = fork_server(srv^, _describe)
    try:
        var ok_client = _client(port)
        var ok_pending = List[UInt8]()
        try:
            ok_client.write_all(
                Span[UInt8, _](
                    _bytes(
                        "POST /fit HTTP/1.1\r\nHost: h\r\nContent-Length:"
                        " 16\r\n\r\n0123456789abcdef"
                    )
                )
            )
            var fit = _read_response(ok_client, ok_pending)
            assert_equal(_status(fit), "200", fit)
            assert_true("0123456789abcdef" in _body(fit), fit)
        finally:
            ok_client.close()

        var over_client = _client(port)
        var over_pending = List[UInt8]()
        try:
            over_client.write_all(
                Span[UInt8, _](
                    _bytes(
                        "POST /over HTTP/1.1\r\nHost: h\r\nContent-Length:"
                        " 17\r\n\r\n0123456789abcdefg"
                    )
                )
            )
            var over = _read_response(over_client, over_pending)
            assert_equal(_status(over), "413", over)
            assert_false("0123456789abcdefg" in over, over)
        finally:
            over_client.close()
    finally:
        kill_forked_server(pid)


def test_malformed_request_gets_400_and_ends_the_pipeline() raises:
    """A malformed head in a pipeline is answered 400 and the request
    queued behind it is not served over the same connection."""
    var srv = _tls_server(ServerConfig(), _alpn_h1())
    var port = srv.local_addr().port
    var pid = fork_server(srv^, _describe)
    try:
        var s = _client(port)
        var pending = List[UInt8]()
        try:
            s.write_all(
                Span[UInt8, _](
                    _bytes(
                        "GET /a HTTP/1.1\r\nHost: h\r\n\r\n"
                        "GET /b HTTP/1.1\r\nHost: h\r\nBad Name: x\r\n\r\n"
                        "GET /c HTTP/1.1\r\nHost: h\r\n\r\n"
                    )
                )
            )
            var r1 = _read_response(s, pending)
            assert_equal(_body(r1), "GET /a 0\nHost: h\n", r1)
            var r2 = _read_response(s, pending)
            assert_equal(_status(r2), "400", r2)
            assert_false("GET /c" in r2, r2)
        finally:
            s.close()
    finally:
        kill_forked_server(pid)


def test_large_body_spanning_records_is_read_completely() raises:
    """A body larger than one TLS record round-trips byte for byte."""
    var srv = _tls_server(ServerConfig(), _alpn_h1())
    var port = srv.local_addr().port
    var pid = fork_server(srv^, _describe)
    try:
        var s = _client(port)
        var pending = List[UInt8]()
        try:
            var body = String("")
            for i in range(20000):
                body += chr(97 + i % 26)
            s.write_all(
                Span[UInt8, _](
                    _bytes(
                        "POST /big HTTP/1.1\r\nHost: h\r\nContent-Length:"
                        " 20000\r\n\r\n"
                        + body
                    )
                )
            )
            var r = _read_response(s, pending)
            assert_equal(_status(r), "200", r)
            var echoed = _body(r)
            assert_true(echoed.endswith(body), "body truncated or corrupted")
            assert_true("POST /big 20000\nHost: h\n" in echoed, echoed)
        finally:
            s.close()
    finally:
        kill_forked_server(pid)


# ── HTTP/2 over TLS ─────────────────────────────────────────────────────────


def _h2_client(port: UInt16) raises -> TlsStream:
    var cfg = TlsConfig(ca_bundle=_CA_CRT)
    cfg.alpn = List[String]()
    cfg.alpn.append("h2")
    var s = TlsStream.connect("localhost", port, cfg)
    assert_equal(s.alpn_selected(), "h2")
    s.set_recv_timeout(_RECV_TIMEOUT_MS)
    return s^


def _h2_pump(
    mut s: TlsStream, mut hc: Http2ClientConnection, sids: List[Int]
) raises:
    """Feed server frames into ``hc`` until every stream in ``sids``
    has a complete response, writing back any client frames (ACRs,
    WINDOW_UPDATEs). A stalled read raises rather than looping."""
    var all_ready = False
    var buf = stack_allocation[16384, UInt8]()
    while not all_ready:
        all_ready = True
        for i in range(len(sids)):
            if not hc.response_ready(sids[i]):
                all_ready = False
        if all_ready:
            break
        var n = s.read(buf, 16384)
        if n <= 0:
            break
        var chunk = List[UInt8](capacity=n)
        for i in range(n):
            chunk.append(buf[unsafe_offset=i])
        hc.feed(Span[UInt8, _](chunk))
        var back = hc.drain()
        if len(back) > 0:
            s.write_all(Span[UInt8, _](back))
    for i in range(len(sids)):
        assert_true(hc.response_ready(sids[i]), "a response was not delivered")


def test_h2_requests_in_one_record_are_all_answered() raises:
    """Two HEADERS frames written in one TLS write each get their own
    response; the second must not be left buffered in the record
    layer after the first is served."""
    var srv = _tls_server(ServerConfig(), _alpn_h2())
    var port = srv.local_addr().port
    var pid = fork_server(srv^, _describe)
    try:
        var s = _h2_client(port)
        try:
            var hc = Http2ClientConnection()
            var empty = List[UInt8]()
            var sid1 = hc.next_stream_id()
            hc.send_request(
                sid1,
                "GET",
                "https",
                "localhost",
                "/one",
                List[HpackHeader](),
                Span[UInt8, _](empty),
            )
            var sid2 = hc.next_stream_id()
            hc.send_request(
                sid2,
                "GET",
                "https",
                "localhost",
                "/two",
                List[HpackHeader](),
                Span[UInt8, _](empty),
            )
            s.write_all(Span[UInt8, _](hc.drain()))
            var sids = List[Int]()
            sids.append(sid1)
            sids.append(sid2)
            _h2_pump(s, hc, sids)
            var r1 = hc.take_response(sid1)
            var r2 = hc.take_response(sid2)
            assert_equal(r1.status, 200)
            assert_true(
                String(unsafe_from_utf8=Span[UInt8, _](r1.body)).startswith(
                    "GET /one 0"
                )
            )
            assert_equal(r2.status, 200)
            assert_true(
                String(unsafe_from_utf8=Span[UInt8, _](r2.body)).startswith(
                    "GET /two 0"
                )
            )
        finally:
            s.close()
    finally:
        kill_forked_server(pid)


def test_h2_frames_split_across_records_are_all_answered() raises:
    """A HEADERS frame delivered in a later record is still served,
    after the preface and an earlier request have already been
    consumed."""
    var srv = _tls_server(ServerConfig(), _alpn_h2())
    var port = srv.local_addr().port
    var pid = fork_server(srv^, _describe)
    try:
        var s = _h2_client(port)
        try:
            var hc = Http2ClientConnection()
            var empty = List[UInt8]()
            var sid1 = hc.next_stream_id()
            hc.send_request(
                sid1,
                "GET",
                "https",
                "localhost",
                "/first",
                List[HpackHeader](),
                Span[UInt8, _](empty),
            )
            s.write_all(Span[UInt8, _](hc.drain()))
            usleep(20000)
            var sid2 = hc.next_stream_id()
            hc.send_request(
                sid2,
                "GET",
                "https",
                "localhost",
                "/second",
                List[HpackHeader](),
                Span[UInt8, _](empty),
            )
            s.write_all(Span[UInt8, _](hc.drain()))
            var sids = List[Int]()
            sids.append(sid1)
            sids.append(sid2)
            _h2_pump(s, hc, sids)
            var r1 = hc.take_response(sid1)
            var r2 = hc.take_response(sid2)
            assert_equal(r1.status, 200)
            assert_true(
                String(unsafe_from_utf8=Span[UInt8, _](r1.body)).startswith(
                    "GET /first 0"
                )
            )
            assert_equal(r2.status, 200)
            assert_true(
                String(unsafe_from_utf8=Span[UInt8, _](r2.body)).startswith(
                    "GET /second 0"
                )
            )
        finally:
            s.close()
    finally:
        kill_forked_server(pid)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
