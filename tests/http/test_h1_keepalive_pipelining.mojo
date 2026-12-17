"""HTTP/1.1 connection handling on a live reactor: keep-alive decisions,
Upgrade fields, pipelining order and split reads.

Each test forks one server and talks raw bytes to it over loopback. The
handler echoes the method, target, body length and every stored field,
so a reply shows exactly what the parser handed it. The tests pin:

* when a connection stays open after a response and when it closes,
  across HTTP/1.0 / 1.1 and every shape of the Connection field
  (casing, option lists, empty value, repeats, lookalike names), for
  both the plain and the cancellable handler paths;
* that requests carrying Upgrade with no upgrade the server can do are
  served as ordinary HTTP/1.1 requests;
* that pipelined requests are answered in order, with each reply
  showing only its own request's fields, and that a malformed request
  in the pipeline is answered 400 and ends the connection;
* that a request split across many reads at awkward points gives the
  same reply as one sent whole;
* the statuses for requests over the header, URI and body limits.
"""

from std.testing import assert_equal, assert_true, assert_false, TestSuite
from std.ffi import c_int, c_size_t, c_uint
from std.memory import stack_allocation

from flare.http import (
    Cancel,
    CancelHandler,
    HttpServer,
    Request,
    Response,
    ServerConfig,
    ok,
)
from flare.http.proto import H1LeniencyConfig
from flare.net import SocketAddr
from flare.net._libc import (
    AF_INET,
    MSG_NOSIGNAL,
    SOCK_STREAM,
    SOL_SOCKET,
    SO_RCVTIMEO,
    TIMEVAL_SIZE,
    _close,
    _connect,
    _fill_sockaddr_in,
    _recv,
    _send,
    _setsockopt,
    _socket,
    _strerror,
    get_errno,
)
from flare.utils import SIGKILL, exit, fork, kill, usleep, waitpid


# ── Server side ─────────────────────────────────────────────────────────────


def _describe(req: Request) raises -> String:
    var s = req.method + " " + req.url + " " + String(len(req.body)) + "\n"
    for i in range(req.headers.len()):
        s += req.headers.name_at(i) + ": " + req.headers.value_at(i) + "\n"
    return s^


def _echo(req: Request) raises -> Response:
    return ok(_describe(req))


@fieldwise_init
struct _CancelEcho(CancelHandler, Copyable):
    def serve(self, req: Request, cancel: Cancel) raises -> Response:
        return ok(_describe(req))


comptime _PLAIN = 0
comptime _CANCEL = 1


struct _Server(Movable):
    var pid: Int
    var port: UInt16

    def __init__(out self, kind: Int, var config: ServerConfig) raises:
        var srv = HttpServer.bind(SocketAddr.localhost(0), config^)
        self.port = UInt16(srv.local_addr().port)
        self.pid = fork()
        if self.pid < 0:
            raise Error("fork failed")
        if self.pid == 0:
            try:
                if kind == _CANCEL:
                    srv.serve_cancellable(_CancelEcho())
                else:
                    srv.serve(_echo)
            except:
                pass
            exit()
        usleep(250000)

    def stop(self):
        _ = kill(self.pid, SIGKILL)
        waitpid(self.pid)


# ── Client side ─────────────────────────────────────────────────────────────


def _b(s: String) -> List[UInt8]:
    var out = List[UInt8](capacity=s.byte_length())
    for c in s.as_bytes():
        out.append(c)
    return out^


struct _Conn(Movable):
    """A loopback client with a 1 s receive timeout and a buffer for
    bytes read past the end of the current reply."""

    var fd: c_int
    var pending: List[UInt8]

    def __init__(out self, port: UInt16) raises:
        self.pending = List[UInt8]()
        var sa = stack_allocation[16, UInt8]()
        for i in range(16):
            sa.unsafe_offset(i).unsafe_write(UInt8(0))
        var ip = stack_allocation[4, UInt8]()
        ip.unsafe_offset(0).unsafe_write(UInt8(127))
        ip.unsafe_offset(1).unsafe_write(UInt8(0))
        ip.unsafe_offset(2).unsafe_write(UInt8(0))
        ip.unsafe_offset(3).unsafe_write(UInt8(1))
        _fill_sockaddr_in(sa, port, ip)
        self.fd = c_int(-1)
        for _ in range(50):
            var c = _socket(AF_INET, SOCK_STREAM, c_int(0))
            if c < c_int(0):
                raise Error("socket() failed: " + _strerror(get_errno().value))
            if _connect(c, sa, c_uint(16)) >= c_int(0):
                var tv = stack_allocation[16, UInt8]()
                for i in range(16):
                    tv.unsafe_offset(i).unsafe_write(UInt8(0))
                tv.unsafe_offset(0).unsafe_write(UInt8(1))
                _ = _setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, tv, TIMEVAL_SIZE)
                self.fd = c
                return
            _ = _close(c)
            usleep(20000)
        raise Error("could not connect to the forked server")

    def send(self, s: String):
        var b = _b(s)
        _ = _send(
            self.fd, b.unsafe_ptr(), c_size_t(len(b)), c_int(MSG_NOSIGNAL)
        )

    def send_in_pieces(self, s: String, cuts: List[Int]):
        """Send ``s`` split at each offset in ``cuts``, pausing between
        pieces so each one arrives as its own read."""
        var b = _b(s)
        var start = 0
        for i in range(len(cuts) + 1):
            var stop = cuts[i] if i < len(cuts) else len(b)
            if stop > start:
                _ = _send(
                    self.fd,
                    b.unsafe_ptr().unsafe_offset(start),
                    c_size_t(stop - start),
                    c_int(MSG_NOSIGNAL),
                )
            start = stop
            usleep(5000)

    def _fill(mut self) -> Int:
        var buf = stack_allocation[4096, UInt8]()
        var n = Int(_recv(self.fd, buf, c_size_t(4096), c_int(0)))
        for i in range(n):
            self.pending.append(buf[unsafe_offset=i])
        return n

    def read_response(mut self) -> String:
        """One full reply (head plus Content-Length body), or ``""`` if
        the connection closed or went quiet first."""
        while True:
            var head_end = -1
            for i in range(len(self.pending) - 3):
                if (
                    self.pending[i] == 13
                    and self.pending[i + 1] == 10
                    and self.pending[i + 2] == 13
                    and self.pending[i + 3] == 10
                ):
                    head_end = i + 4
                    break
            if head_end >= 0:
                var head = String("")
                for i in range(head_end):
                    head += chr(Int(self.pending[i]))
                var cl = 0
                var low = head.lower()
                var at = low.find("\r\ncontent-length:").or_else(-1)
                if at >= 0:
                    var j = at + 17
                    while j < low.byte_length() and low.as_bytes()[j] == 32:
                        j += 1
                    while (
                        j < low.byte_length()
                        and low.as_bytes()[j] >= 48
                        and low.as_bytes()[j] <= 57
                    ):
                        cl = cl * 10 + Int(low.as_bytes()[j]) - 48
                        j += 1
                if len(self.pending) >= head_end + cl:
                    var out = head
                    for i in range(head_end, head_end + cl):
                        out += chr(Int(self.pending[i]))
                    var rest = List[UInt8]()
                    for i in range(head_end + cl, len(self.pending)):
                        rest.append(self.pending[i])
                    self.pending = rest^
                    return out^
            if self._fill() <= 0:
                return ""

    def closed(mut self) -> Bool:
        """True when the server has closed its side (EOF within the
        receive timeout) and no unread reply bytes are buffered."""
        if len(self.pending) > 0:
            return False
        return self._fill() == 0

    def close(mut self):
        if self.fd >= c_int(0):
            _ = _close(self.fd)
            self.fd = c_int(-1)

    def __deinit__(deinit self):
        # Also runs when an assertion raises mid-test, so the next forked
        # server never inherits a client socket.
        if self.fd >= c_int(0):
            _ = _close(self.fd)


def _status(resp: String) -> String:
    if resp.byte_length() < 12:
        return "<none>"
    return String(resp[byte=9:12])


def _body(resp: String) -> String:
    var at = resp.find("\r\n\r\n").or_else(-1)
    if at < 0:
        return ""
    return String(resp[byte = at + 4 :])


# ── Keep-alive ──────────────────────────────────────────────────────────────


@fieldwise_init
struct _Case(Copyable, Movable):
    var version: String
    var fields: String
    var expect_close: Bool


def _keepalive_cases() -> List[_Case]:
    var c = List[_Case]()
    c.append(_Case("HTTP/1.1", "", False))
    c.append(_Case("HTTP/1.0", "", True))
    c.append(_Case("HTTP/1.1", "Connection: close\r\n", True))
    c.append(_Case("HTTP/1.1", "Connection: Close\r\n", True))
    c.append(_Case("HTTP/1.1", "CONNECTION: CLOSE\r\n", True))
    c.append(_Case("HTTP/1.1", "connection: keep-alive, close\r\n", True))
    c.append(_Case("HTTP/1.1", "Connection: TE,close\r\n", True))
    c.append(_Case("HTTP/1.1", "Connection: keep-alive\r\n", False))
    c.append(_Case("HTTP/1.1", "Connection: Keep-Alive\r\n", False))
    c.append(_Case("HTTP/1.1", "Connection:\r\n", False))
    c.append(_Case("HTTP/1.1", "Connection: TE\r\n", False))
    c.append(_Case("HTTP/1.0", "Connection: keep-alive\r\n", False))
    c.append(_Case("HTTP/1.0", "connection: Keep-Alive\r\n", False))
    c.append(_Case("HTTP/1.0", "Connection: TE\r\n", True))
    c.append(_Case("HTTP/1.0", "Connection: keep-alive, close\r\n", True))
    # Only the first Connection field is read.
    c.append(
        _Case(
            "HTTP/1.1",
            "Connection: keep-alive\r\nConnection: close\r\n",
            False,
        )
    )
    c.append(
        _Case(
            "HTTP/1.1",
            "Connection: close\r\nConnection: keep-alive\r\n",
            True,
        )
    )
    # Lookalike names do not count.
    c.append(_Case("HTTP/1.1", "Proxy-Connection: close\r\n", False))
    c.append(_Case("HTTP/1.1", "X-Connection: close\r\n", False))
    c.append(_Case("HTTP/1.1", "Connectio: close\r\n", False))
    c.append(_Case("HTTP/1.0", "Connectionx: keep-alive\r\n", True))
    return c^


def _run_keepalive_cases(
    srv: _Server, cases: List[_Case], label: String
) raises:
    for i in range(len(cases)):
        var cs = cases[i].copy()
        var what = label + " " + cs.version + " [" + cs.fields + "]"
        var conn = _Conn(srv.port)
        conn.send(
            "GET /first "
            + cs.version
            + "\r\nHost: h\r\n"
            + cs.fields
            + "X-Tail: t\r\n\r\n"
        )
        var r1 = conn.read_response()
        assert_equal(_status(r1), "200", what + ": " + r1)
        assert_true(
            _body(r1).startswith("GET /first 0\nHost: h\n"), what + ": " + r1
        )
        assert_true(_body(r1).endswith("X-Tail: t\n"), what + ": " + r1)
        if cs.expect_close:
            assert_true(conn.closed(), what + ": connection stayed open")
        else:
            conn.send("GET /second HTTP/1.1\r\nHost: h\r\n\r\n")
            var r2 = conn.read_response()
            assert_equal(_status(r2), "200", what + ": second reply " + r2)
            assert_equal(_body(r2), "GET /second 0\nHost: h\n", what)
        conn.close()


def test_keepalive_decisions_plain_handler() raises:
    var srv = _Server(_PLAIN, ServerConfig())
    try:
        _run_keepalive_cases(srv, _keepalive_cases(), "plain")
    finally:
        srv.stop()


def test_keepalive_decisions_cancel_handler() raises:
    var srv = _Server(_CANCEL, ServerConfig())
    try:
        _run_keepalive_cases(srv, _keepalive_cases(), "cancel")
    finally:
        srv.stop()


def test_keepalive_decisions_with_leniency() raises:
    """A Connection field reached through OWS before the colon or an
    obs-fold continuation is read the same way."""
    var cfg = ServerConfig(
        h1_leniency=H1LeniencyConfig(
            allow_ows_around_colon=True, allow_obs_fold=True
        )
    )
    var srv = _Server(_PLAIN, cfg^)
    try:
        var c = List[_Case]()
        c.append(_Case("HTTP/1.1", "Connection : close\r\n", True))
        c.append(_Case("HTTP/1.1", "Connection\t: keep-alive\r\n", False))
        c.append(
            _Case("HTTP/1.1", "Connection: keep-alive\r\n ,close\r\n", True)
        )
        c.append(_Case("HTTP/1.0", "Connection:\r\n keep-alive\r\n", False))
        _run_keepalive_cases(srv, c, "lenient")
    finally:
        srv.stop()


# ── Upgrade ─────────────────────────────────────────────────────────────────


def test_upgrade_requests_without_an_upgrade_path_are_served() raises:
    var srv = _Server(_PLAIN, ServerConfig())
    try:
        var shapes = List[String]()
        shapes.append("Upgrade: h2c\r\nConnection: Upgrade\r\n")
        shapes.append(
            "Upgrade: websocket\r\nConnection: Upgrade\r\n"
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
            "Sec-WebSocket-Version: 13\r\n"
        )
        shapes.append("UPGRADE: something/1.0\r\n")
        shapes.append("Upgrade:\r\n")
        shapes.append("X-Upgrade: websocket\r\n")
        for i in range(len(shapes)):
            var conn = _Conn(srv.port)
            conn.send("GET /u HTTP/1.1\r\nHost: h\r\n" + shapes[i] + "\r\n")
            var r = conn.read_response()
            assert_equal(_status(r), "200", shapes[i] + ": " + r)
            assert_true(_body(r).startswith("GET /u 0\nHost: h\n"), r)
            conn.send("GET /after HTTP/1.1\r\nHost: h\r\n\r\n")
            var r2 = conn.read_response()
            assert_equal(_body(r2), "GET /after 0\nHost: h\n", shapes[i])
            conn.close()
    finally:
        srv.stop()


def test_h2c_upgrade_is_detected_in_any_field_casing() raises:
    """A complete h2c upgrade request is answered 101 whatever the
    casing of the Upgrade field name."""
    var srv = _Server(_PLAIN, ServerConfig())
    try:
        for name in ["Upgrade", "upgrade", "UPGRADE"]:
            var conn = _Conn(srv.port)
            conn.send(
                "GET /h2c HTTP/1.1\r\nHost: h\r\n"
                + name
                + ": h2c\r\nConnection: Upgrade, HTTP2-Settings\r\n"
                "HTTP2-Settings: AAMAAABkAARAAAAAAAIAAAAA\r\n\r\n"
            )
            var r = conn.read_response()
            assert_equal(_status(r), "101", name + ": " + r)
            conn.close()
    finally:
        srv.stop()


# ── Pipelining ──────────────────────────────────────────────────────────────


def test_pipelined_requests_answered_in_order() raises:
    """Five requests in one write: replies come back in order and each
    shows only its own fields, including after a request with many
    long fields."""
    var srv = _Server(_PLAIN, ServerConfig())
    try:
        var big = String("")
        for _ in range(300):
            big += "z"
        var reqs = List[String]()
        var expect = List[String]()
        var many = String("GET /1 HTTP/1.1\r\nHost: h\r\n")
        var many_e = String("GET /1 0\nHost: h\n")
        for i in range(20):
            many += "X-Long-" + String(i) + ": " + big + "\r\n"
            many_e += "X-Long-" + String(i) + ": " + big + "\n"
        reqs.append(many + "\r\n")
        expect.append(many_e)
        reqs.append("GET /2 HTTP/1.1\r\nHost: h\r\n\r\n")
        expect.append("GET /2 0\nHost: h\n")
        reqs.append(
            "POST /3 HTTP/1.1\r\nHost: h\r\nContent-Length: 11\r\n\r\n"
            "GET /x HTTP"
        )
        expect.append("POST /3 11\nHost: h\nContent-Length: 11\n")
        reqs.append("GET /4 HTTP/1.1\r\nHost: h\r\nA: 1\r\na: 2\r\n\r\n")
        expect.append("GET /4 0\nHost: h\nA: 1\na: 2\n")
        reqs.append("GET /5 HTTP/1.1\r\nhost: h5\r\n\r\n")
        expect.append("GET /5 0\nhost: h5\n")
        var all = String("")
        for i in range(len(reqs)):
            all += reqs[i]
        var conn = _Conn(srv.port)
        conn.send(all)
        for i in range(len(expect)):
            var r = conn.read_response()
            assert_equal(_status(r), "200", "reply " + String(i + 1) + ": " + r)
            assert_equal(_body(r), expect[i], "reply " + String(i + 1))
        # Still open after the pipeline.
        conn.send("GET /6 HTTP/1.1\r\nHost: h\r\n\r\n")
        assert_equal(_body(conn.read_response()), "GET /6 0\nHost: h\n")
        conn.close()
    finally:
        srv.stop()


def test_short_request_after_long_one_shows_no_earlier_bytes() raises:
    var srv = _Server(_PLAIN, ServerConfig())
    try:
        var conn = _Conn(srv.port)
        var big = String("")
        for _ in range(3000):
            big += "q"
        conn.send(
            "GET /long HTTP/1.1\r\nHost: h\r\nX-Secret: "
            + big
            + "\r\nCookie: s=1\r\n\r\n"
        )
        var r1 = conn.read_response()
        assert_equal(_status(r1), "200", r1)
        conn.send("GET /s HTTP/1.1\r\nHost: h\r\n\r\n")
        var r2 = conn.read_response()
        assert_equal(_body(r2), "GET /s 0\nHost: h\n")
        conn.close()
    finally:
        srv.stop()


def test_malformed_request_in_pipeline_is_answered_400_and_closes() raises:
    var srv = _Server(_PLAIN, ServerConfig())
    try:
        var bad = List[String]()
        bad.append("Bad Name: x\r\n")
        bad.append("NoColon\r\n")
        bad.append("X: a\r\n folded\r\n")
        bad.append("X: a\x01b\r\n")
        bad.append("Host: second\r\n")
        bad.append("Content-Length: 1\r\nContent-Length: 2\r\n")
        bad.append("Transfer-Encoding: chunked\r\nContent-Length: 2\r\n")
        bad.append(": empty-name\r\n")
        bad.append(
            "Transfer-Encoding: chunked\r\nTransfer-Encoding: identity\r\n"
        )
        for i in range(len(bad)):
            var conn = _Conn(srv.port)
            conn.send(
                "GET /a HTTP/1.1\r\nHost: h\r\n\r\n"
                + "GET /b HTTP/1.1\r\nHost: h\r\n"
                + bad[i]
                + "\r\n"
                + "GET /c HTTP/1.1\r\nHost: h\r\n\r\n"
            )
            var r1 = conn.read_response()
            assert_equal(_body(r1), "GET /a 0\nHost: h\n", bad[i])
            var r2 = conn.read_response()
            assert_equal(_status(r2), "400", bad[i] + ": " + r2)
            assert_false("GET /b" in r2, bad[i])
            assert_true(conn.closed(), bad[i] + ": stayed open after 400")
            conn.close()
    finally:
        srv.stop()


def test_bare_lf_request_is_not_served() raises:
    var srv = _Server(_PLAIN, ServerConfig())
    try:
        var conn = _Conn(srv.port)
        conn.send("GET /lf HTTP/1.1\r\nHost: h\nX: y\r\n\r\n")
        var r = conn.read_response()
        assert_false("GET /lf" in r, r)
        conn.close()
    finally:
        srv.stop()


# ── Split reads ─────────────────────────────────────────────────────────────


def test_split_reads_give_the_same_reply() raises:
    var srv = _Server(_PLAIN, ServerConfig())
    try:
        var req = String(
            "POST /split?x=1 HTTP/1.1\r\nHost: h\r\nX-Name: some value\r\n"
            "Connection: keep-alive\r\nContent-Length: 4\r\n\r\nbody"
        )
        var whole = _Conn(srv.port)
        whole.send(req)
        var want = whole.read_response()
        assert_equal(_status(want), "200", want)
        assert_equal(
            _body(want),
            (
                "POST /split?x=1 4\nHost: h\nX-Name: some value\n"
                "Connection: keep-alive\nContent-Length: 4\n"
            ),
        )
        whole.close()

        var hdr_end = req.find("\r\n\r\n").or_else(-1)
        var name_mid = req.find("X-Na").or_else(-1) + 3
        var cr_lf = req.find("value\r\n").or_else(-1) + 6
        var plans = List[List[Int]]()
        var p1 = List[Int]()
        p1.append(name_mid)
        plans.append(p1^)
        var p2 = List[Int]()
        p2.append(cr_lf)
        plans.append(p2^)
        for k in range(1, 4):
            var p = List[Int]()
            p.append(hdr_end + k)
            plans.append(p^)
        var p6 = List[Int]()
        p6.append(hdr_end + 6)
        plans.append(p6^)
        var bytewise = List[Int]()
        for i in range(1, req.byte_length()):
            bytewise.append(i)
        plans.append(bytewise^)
        for i in range(len(plans)):
            var conn = _Conn(srv.port)
            conn.send_in_pieces(req, plans[i])
            var got = conn.read_response()
            assert_equal(_status(got), "200", "split plan " + String(i))
            assert_equal(_body(got), _body(want), "split plan " + String(i))
            # The connection is still usable after a split request.
            conn.send_in_pieces(
                "GET /next HTTP/1.1\r\nHost: h\r\n\r\n", plans[0]
            )
            assert_equal(_body(conn.read_response()), "GET /next 0\nHost: h\n")
            conn.close()
    finally:
        srv.stop()


# ── Limits ──────────────────────────────────────────────────────────────────


def test_header_limit_status() raises:
    """A head over ``max_header_size`` with the default body cap is
    refused by the parser's header-size limit."""
    var srv = _Server(_PLAIN, ServerConfig(max_header_size=512))
    try:
        var pad = String("")
        for _ in range(600):
            pad += "p"
        var c1 = _Conn(srv.port)
        c1.send("GET / HTTP/1.1\r\nHost: h\r\nX-Pad: " + pad + "\r\n\r\n")
        var r1 = c1.read_response()
        assert_equal(_status(r1), "400", r1)
        assert_false("X-Pad" in r1, r1)
        c1.close()
        var c2 = _Conn(srv.port)
        c2.send("GET /ok HTTP/1.1\r\nHost: h\r\nX-Pad: ppp\r\n\r\n")
        assert_equal(_status(c2.read_response()), "200")
        c2.close()
    finally:
        srv.stop()


def test_limit_statuses() raises:
    var cfg = ServerConfig(
        max_header_size=512, max_uri_length=64, max_body_size=16
    )
    var srv = _Server(_PLAIN, cfg^)
    try:
        var pad = String("")
        for _ in range(600):
            pad += "p"
        var c1 = _Conn(srv.port)
        c1.send("GET / HTTP/1.1\r\nHost: h\r\nX-Pad: " + pad + "\r\n\r\n")
        var r1 = c1.read_response()
        # With a small body cap the oversized head is answered 413.
        assert_equal(_status(r1), "413", r1)
        c1.close()

        var uri = String("/")
        for _ in range(64):
            uri += "u"
        var c2 = _Conn(srv.port)
        c2.send("GET " + uri + " HTTP/1.1\r\nHost: h\r\n\r\n")
        var r2 = c2.read_response()
        assert_equal(_status(r2), "400", r2)
        c2.close()

        var c3 = _Conn(srv.port)
        c3.send(
            "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 17\r\n\r\n"
            "12345678901234567"
        )
        var r3 = c3.read_response()
        assert_equal(_status(r3), "413", r3)
        c3.close()

        # Just inside every limit is served.
        var c4 = _Conn(srv.port)
        c4.send(
            "POST "
            + String(uri[byte=0:64])
            + " HTTP/1.1\r\nHost: h\r\nContent-Length: 16\r\n\r\n"
            "1234567890123456"
        )
        var r4 = c4.read_response()
        assert_equal(_status(r4), "200", r4)
        assert_true(_body(r4).startswith("POST /u"), r4)
        c4.close()
    finally:
        srv.stop()


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
