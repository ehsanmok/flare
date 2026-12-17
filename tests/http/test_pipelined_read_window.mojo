"""Pipelined requests served from one read buffer and answered from one
write buffer.

Requests behind the first one in a read are parsed from their own bytes
only, and their answers are written straight behind the earlier ones.
These tests pin what that must never change: a response queued for an
earlier request is never lost or overtaken, bytes of one request never
decide the framing or the answer of the next, and the buffers keep only
the unread tail.
"""

from std.ffi import c_size_t
from std.memory import stack_allocation
from std.testing import assert_equal, assert_true, assert_false, TestSuite

from flare.http import ok, precompute_response
from flare.http.handler import FnHandler
from flare.http.request import Request
from flare.http.response import Response
from flare.http.server import ServerConfig
from flare.http._scan import find_crlfcrlf, scan_content_length
from flare.http._server_reactor_impl import (
    ConnHandle,
    STATE_READING,
    STATE_WRITING,
)
from flare.http._reactor.write_path import (
    serialize_response_headers_chunked_into,
    serialize_response_into,
    serialize_static_into,
)
from flare.net import SocketAddr
from flare.net._libc import MSG_DONTWAIT, _recv
from flare.runtime import DateCache, Reactor, Event, INTEREST_READ
from flare.tcp import TcpListener, TcpStream


def _echo(req: Request) raises -> Response:
    var body = String(unsafe_from_utf8=Span[UInt8](req.body))
    return ok(
        req.method
        + " "
        + req.url
        + " len="
        + String(len(req.body))
        + " body="
        + body
    )


def _b(s: String) -> List[UInt8]:
    var out = List[UInt8](capacity=s.byte_length())
    for c in s.as_bytes():
        out.append(c)
    return out^


def _mask_date(data: List[UInt8]) -> String:
    """Replace the 29-byte value of every ``Date:`` header with ``X``."""
    var pat = _b("\r\nDate: ")
    var out = List[UInt8](capacity=len(data))
    var i = 0
    var n = len(data)
    while i < n:
        var hit = i + len(pat) + 29 <= n
        if hit:
            for j in range(len(pat)):
                if data[i + j] != pat[j]:
                    hit = False
                    break
        if hit:
            for j in range(len(pat)):
                out.append(pat[j])
            out.append(UInt8(ord("X")))
            i += len(pat) + 29
        else:
            out.append(data[i])
            i += 1
    return String(unsafe_from_utf8=Span[UInt8](out))


struct _Wire:
    """A loopback connection: the client socket, the server-side
    ``ConnHandle`` and every byte the client has received."""

    var client: TcpStream
    var ch: ConnHandle
    var reactor: Reactor
    var got: List[UInt8]
    var static: Bool

    def __init__(out self, static: Bool = False) raises:
        var listener = TcpListener.bind(SocketAddr.localhost(0))
        var port = listener.local_addr().port
        self.client = TcpStream.connect(SocketAddr.localhost(port))
        var server = listener.accept()
        server._socket.set_nonblocking(True)
        listener.close()
        self.ch = ConnHandle(server^)
        self.reactor = Reactor()
        self.reactor.register(self.ch.fd(), UInt64(1), INTEREST_READ)
        self.got = List[UInt8]()
        self.static = static

    def send(mut self, s: String) raises:
        self.client.write_all(Span[UInt8](_b(s)))
        var events = List[Event]()
        for _ in range(40):
            events.clear()
            _ = self.reactor.poll(25, events)
            for i in range(len(events)):
                if events[i].token == UInt64(1) and events[i].is_readable():
                    return

    def drain_client(mut self):
        var buf = stack_allocation[65536, UInt8]()
        while True:
            var n = _recv(
                self.client._socket.fd, buf, c_size_t(65536), MSG_DONTWAIT
            )
            if Int(n) <= 0:
                return
            for i in range(Int(n)):
                self.got.append(buf[unsafe_offset=i])

    def read_once(mut self, cfg: ServerConfig) raises:
        if self.static:
            var resp = precompute_response(200, "text/plain", "static")
            _ = self.ch.on_readable_static(resp, cfg)
        else:
            var h = FnHandler(_echo)
            _ = self.ch.on_readable(h, cfg)

    def pump(mut self, cfg: ServerConfig) raises:
        """One readable event, then flush, and again while a whole request
        is still buffered -- what the reactor loops do."""
        var iter_guard = 0
        while iter_guard < 1000:
            self.read_once(cfg)
            while self.ch.state == STATE_WRITING:
                var step = self.ch.on_writable(cfg)
                self.drain_client()
                if step.done or not step.want_write:
                    break
            iter_guard += 1
            if not (
                self.ch.state == STATE_READING
                and self.ch.has_buffered_request()
            ):
                break
        self.drain_client()

    def text(mut self) -> String:
        self.drain_client()
        return _mask_date(self.got)

    def close(mut self):
        try:
            self.reactor.unregister(self.ch.fd())
        except:
            pass
        self.client.close()


def _cfg() -> ServerConfig:
    var cfg = ServerConfig()
    cfg.idle_timeout_ms = 0
    cfg.write_timeout_ms = 0
    cfg.max_body_size = 8192
    cfg.max_header_size = 1024
    return cfg^


def _alone(req: String, static: Bool = False) raises -> String:
    var w = _Wire(static)
    w.send(req)
    w.pump(_cfg())
    var out = w.text()
    w.close()
    return out^


comptime _GET = "GET /a HTTP/1.1\r\nHost: a\r\n\r\n"


def test_answer_queued_ahead_of_an_incomplete_body_is_sent() raises:
    """A whole request and the head of a POST whose body has not arrived,
    in one read: the first answer goes out at once, and the POST is
    answered after it once its body arrives."""
    var head = String(
        "POST /p HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\n\r\nbo"
    )
    for static in [False, True]:
        var w = _Wire(static)
        w.send(_GET + head)
        w.pump(_cfg())
        assert_equal(w.text(), _alone(_GET, static))
        w.send("dy")
        w.pump(_cfg())
        assert_equal(
            w.text(),
            _alone(_GET, static) + _alone(head + "dy", static),
        )
        w.close()


def test_interim_continue_never_overtakes_an_earlier_answer() raises:
    """``Expect: 100-continue`` on a POST read together with an earlier
    whole request: the earlier answer, then the interim, then the POST's
    answer."""
    var head = String(
        "POST /e HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\n"
        "Content-Length: 4\r\n\r\n"
    )
    var interim = String("HTTP/1.1 100 Continue\r\n\r\n")
    for static in [False, True]:
        var w = _Wire(static)
        w.send(_GET + head)
        w.pump(_cfg())
        assert_equal(w.text(), _alone(_GET, static) + interim)
        w.send("body")
        w.pump(_cfg())
        var fresh = _alone(head + "body", static)
        assert_equal(w.text(), _alone(_GET, static) + interim + fresh)
        w.close()


def _batched(stream: String, static: Bool = False) raises -> String:
    return _alone(stream, static)


def test_body_text_that_looks_like_a_head_stays_body() raises:
    """A POST whose body reads like a HEAD request with ``Connection:
    close`` and ``Content-Length``, then a GET, in one read: each is
    answered as when sent alone."""
    var fake = String(
        "HEAD /x HTTP/1.0\r\nConnection: close\r\nContent-Length: 9\r\n\r\n"
    )
    var post = (
        String("POST /p HTTP/1.1\r\nHost: a\r\nContent-Length: ")
        + String(fake.byte_length())
        + "\r\n\r\n"
        + fake
    )
    for static in [False, True]:
        assert_equal(
            _batched(post + _GET + _GET, static),
            _alone(post, static) + _alone(_GET, static) + _alone(_GET, static),
        )


def test_request_line_that_reads_like_content_length() raises:
    """A request line spelled like a ``Content-Length`` field, behind a
    whole request: its framing is decided from its own bytes, so it gets
    the answer it gets alone (the byte before it ends the earlier head)."""
    var odd = String("Content-Length: 5 / HTTP/1.1\r\nHost: a\r\n\r\nhello")
    var got = _batched(_GET + odd)
    assert_equal(got, _alone(_GET) + _alone(odd))
    assert_true("HTTP/1.1 400" in got)


def test_error_for_a_head_behind_a_get_carries_no_body() raises:
    """A malformed HEAD served in the same pass as a GET is refused
    without content, exactly as when it arrives alone."""
    var bad = String("HEAD /h HTTP/1.1\r\nHost: a\r\nContent-Length: x\r\n\r\n")
    var alone = _alone(bad)
    assert_true(alone.startswith("HTTP/1.1 400"))
    assert_true(alone.endswith("\r\n\r\n"))
    assert_equal(_batched(_GET + bad), _alone(_GET) + alone)


def test_partial_tail_is_kept_alone_after_the_pass() raises:
    """Whole requests plus the start of the next one in one read: after
    the pass only the unread tail is held, at the front of a buffer no
    larger than the 16 KiB retention cap."""
    var tail = String("GET /p HTT")
    for static in [False, True]:
        var w = _Wire(static)
        w.send(_GET + _GET + _GET + tail)
        w.pump(_cfg())
        assert_equal(w.ch.read_off, 0)
        assert_equal(len(w.ch.read_buf), tail.byte_length())
        assert_true(w.ch.read_buf.capacity() <= 16 * 1024)
        assert_equal(String(unsafe_from_utf8=Span[UInt8](w.ch.read_buf)), tail)
        w.close()


def test_partial_head_holds_one_read_buffer() raises:
    """The first bytes of a request cost one 8 KiB read buffer, whether
    or not the driver lets a short read skip the EAGAIN probe: the probe
    reads into the spare room left by the first read."""
    var tail = String("GET /p HTT")
    for short_read_ok in [False, True]:
        var w = _Wire()
        w.send(tail)
        w.ch.short_read_ok = short_read_ok
        w.read_once(_cfg())
        assert_equal(w.ch.state, STATE_READING)
        assert_equal(String(unsafe_from_utf8=Span[UInt8](w.ch.read_buf)), tail)
        assert_true(
            w.ch.read_buf.capacity() <= 8192,
            "capacity " + String(w.ch.read_buf.capacity()),
        )
        w.close()


def test_streamed_body_stays_within_the_read_buffer_bound() raises:
    """A body under the cap arriving over many reads never makes the read
    buffer hold more than ``max_header_size + max_body_size`` plus one
    8 KiB read, however the growth rounds."""
    var cfg = _cfg()
    cfg.max_header_size = 8192
    cfg.max_body_size = 100000
    var bound = cfg.max_header_size + cfg.max_body_size + 8192
    var w = _Wire()
    w.send("POST /u HTTP/1.1\r\nHost: a\r\nContent-Length: 100000\r\n\r\n")
    var chunk = String("a") * 4096
    var max_cap = 0
    for _ in range(22):
        w.send(chunk)
        w.read_once(cfg)
        assert_equal(w.ch.state, STATE_READING)
        max_cap = max(max_cap, w.ch.read_buf.capacity())
    assert_true(
        max_cap <= bound,
        "capacity " + String(max_cap) + " > bound " + String(bound),
    )
    w.close()


def _resp() -> Response:
    var r = ok("hello")
    try:
        r.headers.set("X-A", "1")
    except:
        pass
    return r^


def _fresh_response(keep_alive: Bool) raises -> List[UInt8]:
    var out = List[UInt8]()
    var dc = DateCache()
    serialize_response_into(out, dc, _resp(), keep_alive)
    return out^


def test_serializer_writes_after_the_kept_prefix() raises:
    """``base`` keeps that many queued bytes and writes the response
    behind them, byte-identical to a response written alone; ``base`` 0
    replaces stale content; a ``base`` outside the buffer is clamped, so
    no uninitialised byte is ever queued."""
    var alone = _mask_date(_fresh_response(True))
    var dc = DateCache()
    # A short prefix in an exactly sized buffer, so the response forces
    # the buffer to grow.
    var buf = _b("EARLIER")
    serialize_response_into(buf, dc, _resp(), True, base=len(buf))
    assert_equal(_mask_date(buf), "EARLIER" + alone)
    var two = _b("EARLIER")
    serialize_response_into(two, dc, _resp(), True, base=7)
    serialize_response_into(two, dc, _resp(), True, base=len(two))
    assert_equal(_mask_date(two), "EARLIER" + alone + alone)

    var stale = _b("stale bytes")
    serialize_response_into(stale, dc, _resp(), True)
    assert_equal(_mask_date(stale), alone)
    var cut = _b("keep-drop")
    serialize_response_into(cut, dc, _resp(), True, base=4)
    assert_equal(_mask_date(cut), "keep" + alone)
    var over = _b("abc")
    serialize_response_into(over, dc, _resp(), True, base=100)
    assert_equal(_mask_date(over), "abc" + alone)
    var neg = _b("abc")
    serialize_response_into(neg, dc, _resp(), True, base=-5)
    assert_equal(_mask_date(neg), alone)


def test_static_and_chunked_heads_write_after_the_kept_prefix() raises:
    var sr = precompute_response(200, "text/plain", "static")
    var pos = 3
    var alone = List[UInt8]()
    serialize_static_into(alone, pos, sr, True)
    var buf = _b("EARLIER")
    serialize_static_into(buf, pos, sr, True, base=len(buf))
    assert_equal(pos, 0)
    assert_equal(
        String(unsafe_from_utf8=Span[UInt8](buf)),
        "EARLIER" + String(unsafe_from_utf8=Span[UInt8](alone)),
    )
    var over = _b("abc")
    serialize_static_into(over, pos, sr, False, True, base=100)
    var head_close = List[UInt8]()
    serialize_static_into(head_close, pos, sr, False, True)
    assert_equal(
        String(unsafe_from_utf8=Span[UInt8](over)),
        "abc" + String(unsafe_from_utf8=Span[UInt8](head_close)),
    )

    var dc = DateCache()
    var head = List[UInt8]()
    serialize_response_headers_chunked_into(head, dc, _resp(), True)
    var after = _b("EARLIER")
    serialize_response_headers_chunked_into(
        after, dc, _resp(), True, base=len(after)
    )
    assert_equal(_mask_date(after), "EARLIER" + _mask_date(head))
    var stale = _b("stale")
    serialize_response_headers_chunked_into(stale, dc, _resp(), True)
    assert_equal(_mask_date(stale), _mask_date(head))


def test_static_pass_grows_the_write_buffer_geometrically() raises:
    """Responses queued one behind the other move the buffer's storage a
    logarithmic number of times, not once per response."""
    var sr = precompute_response(200, "text/plain", "static")
    var buf = List[UInt8]()
    var pos = 0
    var moves = 0
    var last = Int(buf.unsafe_ptr())
    for _ in range(32):
        serialize_static_into(buf, pos, sr, True, base=len(buf))
        if Int(buf.unsafe_ptr()) != last:
            moves += 1
            last = Int(buf.unsafe_ptr())
    assert_true(moves <= 8)
    var one = List[UInt8]()
    serialize_static_into(one, pos, sr, True)
    assert_equal(len(buf), 32 * len(one))
    for i in range(len(buf)):
        assert_equal(buf[i], one[i % len(one)])


def test_content_length_scan_reads_only_its_own_request() raises:
    """The ``Content-Length`` scan over a request that starts mid-buffer
    sees only that request: a field-like request line right after the
    previous head is not a field line."""
    var buf = _b(
        "GET / HTTP/1.1\r\n\r\nPOST / HTTP/1.1\r\nContent-Length: 7\r\n\r\n"
    )
    var start = find_crlfcrlf(buf, 0)
    var sub = Span[UInt8](buf)[start:]
    var end = find_crlfcrlf(buf, start) - start
    assert_equal(scan_content_length(sub, end), 7)
    var odd = _b("GET / HTTP/1.1\r\n\r\nContent-Length: 5 x\r\nA: b\r\n\r\n")
    var s2 = find_crlfcrlf(odd, 0)
    var e2 = find_crlfcrlf(odd, s2) - s2
    assert_equal(scan_content_length(Span[UInt8](odd)[s2:], e2), 0)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
