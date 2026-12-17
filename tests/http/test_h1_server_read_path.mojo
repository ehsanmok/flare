"""A live ``HttpServer`` reading HTTP/1.1 requests off the socket: how
reads are split, how a pipelined tail is kept, and what the peer sees.

The handler echoes what reached it (method, target, body length, a
checksum and both ends of the body, and two fields). Every response is
compared byte for byte, with the ``Date`` value masked. The tests pin:

* a request sent one byte per write, and one split mid line and mid
  body, is served exactly as if sent whole;
* requests whose total size sits just around the server's 8 KiB read
  size, and bodies spanning many reads, arrive intact;
* a short request read together with the start of a long one (and the
  reverse) keeps the tail in order, also when the tail spans several
  passes, and later requests never see bytes of earlier ones;
* malformed heads (obs-fold, bare CR, NUL, a non-token byte, whitespace
  before the colon, a bad method or target byte) get one sanitized
  ``400`` and the connection closes, also behind a good pipelined
  request;
* an unterminated head over the limit gets ``431``, a declared body
  over the limit ``413``, and heads and targets exactly at their limits
  are served;
* a request followed by a half-close is answered with ``close``, and a
  FIN in the middle of a request gets no response.
"""

from std.testing import assert_equal, assert_true, assert_false, TestSuite

from flare.http import HttpServer, Request, Response, ServerConfig, ok
from flare.net import SocketAddr
from flare.tcp import TcpStream
from flare.testing import fork_server, kill_forked_server
from flare.utils import usleep


comptime _MAX_HEADER = 2048
comptime _MAX_BODY = 1 << 20
comptime _MAX_URI = 256


def _checksum(body: List[UInt8]) -> UInt64:
    var s = UInt64(0)
    for i in range(len(body)):
        s = s * 31 + UInt64(body[i]) + UInt64(i & 0xFF)
    return s


def _ends(body: List[UInt8]) -> String:
    """The first and last eight bytes of an ASCII body."""
    var n = len(body)
    var s = String("")
    for i in range(min(8, n)):
        s += chr(Int(body[i]))
    s += "~"
    for i in range(max(0, n - 8), n):
        s += chr(Int(body[i]))
    return s^


def _echo_text(
    method: String,
    url: String,
    body: List[UInt8],
    tag: String,
    long_len: Int,
) -> String:
    return (
        method
        + "|"
        + url
        + "|"
        + String(len(body))
        + "|"
        + String(_checksum(body))
        + "|"
        + _ends(body)
        + "|"
        + tag
        + "|"
        + String(long_len)
    )


def _handler(req: Request) raises -> Response:
    return ok(
        _echo_text(
            req.method,
            req.url,
            req.body,
            req.headers.get("x-tag"),
            req.headers.get("x-long").byte_length(),
        )
    )


def _cfg() -> ServerConfig:
    var cfg = ServerConfig()
    cfg.max_header_size = _MAX_HEADER
    cfg.max_body_size = _MAX_BODY
    cfg.max_uri_length = _MAX_URI
    cfg.idle_timeout_ms = 10_000
    cfg.read_body_timeout_ms = 10_000
    cfg.request_timeout_ms = 20_000
    return cfg^


struct _Server(Movable):
    var pid: Int
    var port: UInt16

    def __init__(out self) raises:
        var srv = HttpServer.bind(SocketAddr.localhost(0), _cfg())
        self.port = UInt16(srv.local_addr().port)
        self.pid = fork_server(srv^, _handler, startup_us=250_000)

    def connect(self) raises -> TcpStream:
        var c = TcpStream.connect(SocketAddr.localhost(self.port))
        c.set_recv_timeout(10_000)
        c.set_nodelay(True)
        return c^

    def stop(self):
        kill_forked_server(self.pid)


def _b(s: String) -> List[UInt8]:
    var out = List[UInt8](capacity=s.byte_length())
    for c in s.as_bytes():
        out.append(c)
    return out^


def _body(n: Int, seed: Int) -> List[UInt8]:
    """``n`` lowercase letters that depend on position and ``seed``."""
    var out = List[UInt8](capacity=n)
    for i in range(n):
        out.append(UInt8(97 + ((i * 7 + seed + i // 26) % 26)))
    return out^


def _post(
    url: String, body: List[UInt8], tag: String, close: Bool = False
) -> List[UInt8]:
    var head = "POST " + url + " HTTP/1.1\r\nHost: h\r\nX-Tag: " + tag
    head += "\r\nContent-Length: " + String(len(body)) + "\r\n"
    if close:
        head += "Connection: close\r\n"
    head += "\r\n"
    var raw = _b(head)
    for c in body:
        raw.append(c)
    return raw^


def _get(url: String, tag: String, close: Bool = False) -> List[UInt8]:
    var head = "GET " + url + " HTTP/1.1\r\nHost: h\r\nX-Tag: " + tag + "\r\n"
    if close:
        head += "Connection: close\r\n"
    return _b(head + "\r\n")


def _resp(text: String, close: Bool = False) -> String:
    return (
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\n"
        + "Content-Length: "
        + String(text.byte_length())
        + "\r\nDate: <date>\r\nConnection: "
        + ("close" if close else "keep-alive")
        + "\r\n\r\n"
        + text
    )


def _send(mut c: TcpStream, bytes: List[UInt8], lo: Int, hi: Int) raises:
    if hi > lo:
        c.write_all(Span[UInt8, _](bytes)[lo:hi])


def _send_all(mut c: TcpStream, bytes: List[UInt8]) raises:
    _send(c, bytes, 0, len(bytes))


def _read_to_eof(mut c: TcpStream) raises -> String:
    var got = List[UInt8]()
    var buf = List[UInt8](capacity=65536)
    buf.resize(65536, 0)
    while True:
        var n = c.read(buf.unsafe_ptr(), len(buf))
        if n == 0:
            break
        for i in range(n):
            got.append(buf[i])
    return String(unsafe_from_utf8=Span[UInt8](got))


def _read_n_responses(mut c: TcpStream, count: Int) raises -> String:
    """Read until ``count`` whole responses (by Content-Length) are in."""
    var got = String("")
    var buf = List[UInt8](capacity=65536)
    buf.resize(65536, 0)
    while True:
        var pos = 0
        var whole = 0
        while whole < count:
            var he = got.find("\r\n\r\n", pos).or_else(-1)
            if he < 0:
                break
            var cl_at = got.find("Content-Length: ", pos).or_else(-1)
            if cl_at < 0 or cl_at > he:
                raise Error("response without Content-Length")
            var cl_end = got.find("\r\n", cl_at).or_else(-1)
            var cl = Int(String(got[byte = cl_at + 16 : cl_end]))
            if got.byte_length() < he + 4 + cl:
                break
            pos = he + 4 + cl
            whole += 1
        if whole == count:
            return got^
        var n = c.read(buf.unsafe_ptr(), len(buf))
        if n == 0:
            raise Error("closed after " + String(whole) + " responses")
        got += String(unsafe_from_utf8=Span[UInt8](buf)[:n])


def _mask_dates(s: String) raises -> String:
    var out = String("")
    var pos = 0
    while True:
        var at = s.find("\r\nDate: ", pos).or_else(-1)
        if at < 0:
            out += String(s[byte=pos:])
            return out^
        var start = at + 8
        var end = s.find("\r\n", start).or_else(-1)
        if end < 0:
            raise Error("unterminated Date line")
        out += String(s[byte=pos:start]) + "<date>"
        pos = end


def _count(s: String, needle: String) -> Int:
    var n = 0
    var pos = 0
    while True:
        var at = s.find(needle, pos).or_else(-1)
        if at < 0:
            return n
        n += 1
        pos = at + needle.byte_length()


def _post_echo(
    url: String, body: List[UInt8], tag: String, close: Bool = False
) -> String:
    return _resp(_echo_text("POST", url, body, tag, 0), close)


def _get_echo(url: String, tag: String, close: Bool = False) -> String:
    return _resp(_echo_text("GET", url, List[UInt8](), tag, 0), close)


# ── Split reads ─────────────────────────────────────────────────────────────


def test_request_sent_one_byte_per_write() raises:
    var srv = _Server()
    try:
        var c = srv.connect()
        var body = _body(37, 1)
        var a = _post("/one?x=1", body, "bytes")
        for i in range(len(a)):
            _send(c, a, i, i + 1)
            usleep(1_000)
        var b = _get("/two", "after", close=True)
        _send_all(c, b)
        var got = _mask_dates(_read_to_eof(c))
        assert_equal(
            got,
            _post_echo("/one?x=1", body, "bytes")
            + _get_echo("/two", "after", close=True),
        )
        c.close()
    finally:
        srv.stop()


def test_request_split_mid_line_and_mid_body() raises:
    var srv = _Server()
    try:
        var body = _body(5000, 2)
        var a = _post("/split", body, "s", close=True)
        var cuts = List[Int]()
        cuts.append(3)
        cuts.append(17)
        cuts.append(40)
        cuts.append(len(a) - 4000)
        cuts.append(len(a) - 1)
        var c = srv.connect()
        var lo = 0
        for i in range(len(cuts)):
            _send(c, a, lo, cuts[i])
            lo = cuts[i]
            usleep(20_000)
        _send(c, a, lo, len(a))
        assert_equal(
            _mask_dates(_read_to_eof(c)),
            _post_echo("/split", body, "s", close=True),
        )
        c.close()
    finally:
        srv.stop()


def test_sizes_around_the_read_size() raises:
    """Whole requests of 8191, 8192, 8193, 16384, 16385 and 24583 bytes,
    each sent in one write."""
    var srv = _Server()
    try:
        var head_len = len(_post("/z", List[UInt8](), "n", close=True))
        for total in [8191, 8192, 8193, 16384, 16385, 3 * 8192 + 7]:
            # The Content-Length digits grow the head; settle on a size.
            var n = total - head_len
            while len(_post("/z", _body(n, 0), "n", close=True)) > total:
                n -= 1
            var body = _body(n, total)
            var raw = _post("/z", body, "n", close=True)
            assert_equal(len(raw), total)
            var c = srv.connect()
            _send_all(c, raw)
            assert_equal(
                _mask_dates(_read_to_eof(c)),
                _post_echo("/z", body, "n", close=True),
                "total " + String(total),
            )
            c.close()
    finally:
        srv.stop()


def test_body_spanning_many_reads() raises:
    var srv = _Server()
    try:
        var body = _body(300_001, 3)
        var c = srv.connect()
        _send_all(c, _post("/big", body, "big", close=True))
        assert_equal(
            _mask_dates(_read_to_eof(c)),
            _post_echo("/big", body, "big", close=True),
        )
        c.close()
    finally:
        srv.stop()


def test_head_with_long_field_across_reads() raises:
    """A field value that straddles the 8 KiB read size is stored whole
    when the head is under the limit."""
    var srv = _Server()
    try:
        var c = srv.connect()
        var long = String("")
        for i in range(1900):
            long += chr(97 + (i % 26))
        var raw = _b(
            "GET /long HTTP/1.1\r\nHost: h\r\nX-Long: "
            + long
            + "\r\nX-Tag: t\r\nConnection: close\r\n\r\n"
        )
        _send(c, raw, 0, 1000)
        usleep(20_000)
        _send(c, raw, 1000, len(raw))
        assert_equal(
            _mask_dates(_read_to_eof(c)),
            _resp(_echo_text("GET", "/long", List[UInt8](), "t", 1900), True),
        )
        c.close()
    finally:
        srv.stop()


# ── Pipelined tails ─────────────────────────────────────────────────────────


def test_short_request_then_start_of_long_one() raises:
    var srv = _Server()
    try:
        var a = _get("/a", "first")
        var body = _body(12_000, 4)
        var b = _post("/b", body, "second", close=True)
        var first = a.copy()
        for i in range(6000):
            first.append(b[i])
        var c = srv.connect()
        _send_all(c, first)
        usleep(30_000)
        _send(c, b, 6000, len(b))
        assert_equal(
            _mask_dates(_read_to_eof(c)),
            _get_echo("/a", "first")
            + _post_echo("/b", body, "second", close=True),
        )
        c.close()
    finally:
        srv.stop()


def test_long_request_then_start_of_short_one() raises:
    var srv = _Server()
    try:
        var body = _body(20_000, 5)
        var a = _post("/a", body, "long")
        var b = _get("/b", "short", close=True)
        var first = a.copy()
        for i in range(20):
            first.append(b[i])
        var c = srv.connect()
        _send_all(c, first)
        usleep(30_000)
        _send(c, b, 20, len(b))
        assert_equal(
            _mask_dates(_read_to_eof(c)),
            _post_echo("/a", body, "long") + _get_echo("/b", "short", True),
        )
        c.close()
    finally:
        srv.stop()


def test_tail_kept_across_several_passes() raises:
    """Three pipelined requests sent in pieces that each end inside a
    request: every pass keeps the unfinished tail and answers in
    order."""
    var srv = _Server()
    try:
        var b1 = _body(3000, 6)
        var b2 = _body(9000, 7)
        var all = _post("/1", b1, "p1")
        for c in _post("/2", b2, "p2"):
            all.append(c)
        for c in _get("/3", "p3", close=True):
            all.append(c)
        var cuts = List[Int]()
        cuts.append(10)
        cuts.append(2000)
        cuts.append(3100)
        cuts.append(3150)
        cuts.append(8000)
        cuts.append(len(all) - 30)
        cuts.append(len(all) - 2)
        var c = srv.connect()
        var lo = 0
        for i in range(len(cuts)):
            _send(c, all, lo, cuts[i])
            lo = cuts[i]
            usleep(20_000)
        _send(c, all, lo, len(all))
        assert_equal(
            _mask_dates(_read_to_eof(c)),
            _post_echo("/1", b1, "p1")
            + _post_echo("/2", b2, "p2")
            + _get_echo("/3", "p3", True),
        )
        c.close()
    finally:
        srv.stop()


def test_later_requests_never_see_earlier_bytes() raises:
    """A large request full of one letter, then short requests on the
    same connection (one split mid head, one mid body): each later
    answer is exact, with no byte of the earlier body."""
    var srv = _Server()
    try:
        var c = srv.connect()
        var big = List[UInt8]()
        for _ in range(50_000):
            big.append(UInt8(ord("S")))
        _send_all(c, _post("/big", big, "big"))
        var r1 = _read_n_responses(c, 1)
        assert_equal(_mask_dates(r1), _post_echo("/big", big, "big"))

        var g = _get("/g", "g")
        _send(c, g, 0, 9)
        usleep(20_000)
        _send(c, g, 9, len(g))
        var r2 = _read_n_responses(c, 1)
        assert_equal(_mask_dates(r2), _get_echo("/g", "g"))

        var hello = _b("hello")
        var p = _post("/p", hello, "p")
        _send(c, p, 0, len(p) - 3)
        usleep(20_000)
        _send(c, p, len(p) - 3, len(p))
        var r3 = _read_n_responses(c, 1)
        assert_equal(_mask_dates(r3), _post_echo("/p", hello, "p"))

        var empty = List[UInt8]()
        _send_all(c, _post("/e", empty, "e", close=True))
        var r4 = _mask_dates(_read_to_eof(c))
        assert_equal(r4, _post_echo("/e", empty, "e", True))
        assert_false("SSSS" in r2 + r3 + r4)
        c.close()
    finally:
        srv.stop()


# ── Refusals on the wire ────────────────────────────────────────────────────


def _bad_heads() -> List[List[UInt8]]:
    var out = List[List[UInt8]]()
    out.append(_b("GET / HTTP/1.1\r\nHost: h\r\nX-A: a\r\n b\r\n\r\n"))
    out.append(_b("GET / HTTP/1.1\r\nHost: h\r\nX-A: a\rb\r\n\r\n"))
    var nul = _b("GET / HTTP/1.1\r\nHost: h\r\nX-A: a")
    nul.append(0)
    for c in "b\r\n\r\n".as_bytes():
        nul.append(c)
    out.append(nul^)
    out.append(_b("GET / HTTP/1.1\r\nHost: h\r\nX(A: a\r\n\r\n"))
    out.append(_b("GET / HTTP/1.1\r\nHost : h\r\n\r\n"))
    out.append(_b("G@T / HTTP/1.1\r\nHost: h\r\n\r\n"))
    var tgt = _b("GET /a")
    tgt.append(0x7F)
    for c in " HTTP/1.1\r\nHost: h\r\n\r\n".as_bytes():
        tgt.append(c)
    out.append(tgt^)
    var hi = _b("GET / HTTP/1.1\r\nHost: h\r\nX-A: caf")
    hi.append(0xC3)
    hi.append(0xA9)
    for c in "\r\n\r\n".as_bytes():
        hi.append(c)
    out.append(hi^)
    out.append(_b("GET / HTTP/1.1\r\nHost: h\r\nX-A\r\n\r\n"))
    return out^


def _assert_one_400(got: String, what: String) raises:
    assert_true(got.startswith("HTTP/1.1 400 "), what + ": " + got)
    assert_equal(_count(got, "HTTP/1.1 "), 1, what)
    assert_false("invalid" in got, what + " leaked a parser message")
    assert_false("obs-" in got, what + " leaked a parser message")


def test_malformed_heads_get_one_400_and_close() raises:
    var srv = _Server()
    try:
        var bad = _bad_heads()
        for i in range(len(bad)):
            var c = srv.connect()
            _send_all(c, bad[i])
            _assert_one_400(_read_to_eof(c), "case " + String(i))
            c.close()
    finally:
        srv.stop()


def test_malformed_head_behind_a_good_request() raises:
    var srv = _Server()
    try:
        var bad = _bad_heads()
        for i in range(len(bad)):
            var raw = _get("/ok", "ok")
            for c in bad[i]:
                raw.append(c)
            var c = srv.connect()
            _send_all(c, raw)
            var got = _mask_dates(_read_to_eof(c))
            var first = _get_echo("/ok", "ok")
            assert_true(got.startswith(first), "case " + String(i) + ": " + got)
            _assert_one_400(
                String(got[byte = first.byte_length() :]), "case " + String(i)
            )
            c.close()
    finally:
        srv.stop()


def test_unterminated_head_over_the_limit_gets_431() raises:
    var srv = _Server()
    try:
        var raw = _b("GET / HTTP/1.1\r\nHost: h\r\nX-Long: ")
        while len(raw) < _MAX_HEADER + 200:
            raw.append(UInt8(ord("a")))
        var c = srv.connect()
        _send_all(c, raw)
        var got = _read_to_eof(c)
        assert_true(got.startswith("HTTP/1.1 431 "), got)
        assert_equal(_count(got, "HTTP/1.1 "), 1)
        c.close()
    finally:
        srv.stop()


def test_declared_body_over_the_limit_gets_413() raises:
    var srv = _Server()
    try:
        var c = srv.connect()
        _send_all(
            c,
            _b(
                "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: "
                + String(_MAX_BODY + 1)
                + "\r\n\r\nabc"
            ),
        )
        var got = _read_to_eof(c)
        assert_true(got.startswith("HTTP/1.1 413 "), got)
        assert_equal(_count(got, "HTTP/1.1 "), 1)
        c.close()
        # One byte under the limit is read and served.
        var body = _body(_MAX_BODY, 9)
        var c2 = srv.connect()
        _send_all(c2, _post("/max", body, "m", close=True))
        assert_equal(
            _mask_dates(_read_to_eof(c2)),
            _post_echo("/max", body, "m", True),
        )
        c2.close()
    finally:
        srv.stop()


def test_head_and_target_at_their_limits() raises:
    var srv = _Server()
    try:
        # Field lines total exactly the limit (line endings excluded).
        var fixed = String("Host: h") + "X-Tag: t" + "Connection: close"
        var pad = _MAX_HEADER - fixed.byte_length() - "X-Long: ".byte_length()
        var long = String("")
        for i in range(pad):
            long += chr(97 + (i % 26))
        var raw = _b(
            "GET /at HTTP/1.1\r\nHost: h\r\nX-Tag: t\r\nX-Long: "
            + long
            + "\r\nConnection: close\r\n\r\n"
        )
        var c = srv.connect()
        _send_all(c, raw)
        assert_equal(
            _mask_dates(_read_to_eof(c)),
            _resp(_echo_text("GET", "/at", List[UInt8](), "t", pad), True),
        )
        c.close()

        var target = String("/")
        while target.byte_length() < _MAX_URI:
            target += "u"
        var c2 = srv.connect()
        _send_all(c2, _get(target, "u", close=True))
        assert_equal(
            _mask_dates(_read_to_eof(c2)), _get_echo(target, "u", True)
        )
        c2.close()
        var c3 = srv.connect()
        _send_all(c3, _get(target + "v", "u", close=True))
        _assert_one_400(_read_to_eof(c3), "target over the limit")
        c3.close()
    finally:
        srv.stop()


# ── End of stream ───────────────────────────────────────────────────────────


def test_request_then_half_close_is_answered() raises:
    var srv = _Server()
    try:
        var c = srv.connect()
        _send_all(c, _post("/hc", _b("xyz"), "hc"))
        c.shutdown_write()
        assert_equal(
            _mask_dates(_read_to_eof(c)),
            _post_echo("/hc", _b("xyz"), "hc", close=True),
        )
        c.close()
    finally:
        srv.stop()


def test_fin_inside_a_request_gets_no_response() raises:
    var srv = _Server()
    try:
        var c = srv.connect()
        _send_all(c, _b("GET /x HTTP/1.1\r\nHost: h\r\nX-Ta"))
        c.shutdown_write()
        assert_equal(_read_to_eof(c), "")
        c.close()
        var c2 = srv.connect()
        _send_all(
            c2,
            _b("POST /x HTTP/1.1\r\nHost: h\r\nContent-Length: 9\r\n\r\nabc"),
        )
        c2.shutdown_write()
        assert_equal(_read_to_eof(c2), "")
        c2.close()
    finally:
        srv.stop()


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
