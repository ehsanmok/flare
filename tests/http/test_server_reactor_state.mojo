"""Tests for ``ConnHandle`` state machine (Phase 1.4).

Drives the state machine with real non-blocking socket pairs on loopback.
Each test sets up a (client, server) pair, makes the server's fd
non-blocking, wraps it in a ``ConnHandle``, and drives the event handlers
with pre-composed client writes.
"""

from std.testing import (
    assert_equal,
    assert_not_equal,
    assert_true,
    assert_false,
    TestSuite,
)
from std.ffi import c_int

from flare.net import SocketAddr
from flare.tcp import TcpStream, TcpListener
from flare.http.request import Request
from flare.http.response import Response
from flare.http import ok, precompute_response, WsUpgrade
from flare.http.handler import FnHandler
from flare.http.server import ServerConfig
from flare.http._server_reactor_impl import (
    ConnHandle,
    StepResult,
    STATE_READING,
    STATE_WRITING,
    STATE_CLOSING,
)
from flare.ws import WsConnection
from flare.runtime import (
    Reactor,
    Event,
    INTEREST_READ,
    INTEREST_WRITE,
)


# ── Test helpers ──────────────────────────────────────────────────────────────


def _echo_handler(req: Request) raises -> Response:
    """Return a canned 200 OK with a short plaintext body."""
    var b = List[UInt8]()
    var s = "Hello, World!"
    var sb = s.as_bytes()
    for i in range(len(sb)):
        b.append(sb[i])
    var r = Response(status=200, reason="OK", body=b^)
    r.headers.set("Content-Type", "text/plain")
    return r^


def _raising_handler(req: Request) raises -> Response:
    raise Error("boom")


def _bytes_of(s: String) raises -> List[UInt8]:
    var b = s.as_bytes()
    var out = List[UInt8]()
    for i in range(len(b)):
        out.append(b[i])
    return out^


def _default_config() raises -> ServerConfig:
    var cfg = ServerConfig()
    cfg.idle_timeout_ms = 0
    cfg.write_timeout_ms = 0
    return cfg^


def _drive_readable(
    mut ch: ConnHandle,
    mut r: Reactor,
    handler: def(Request) raises thin -> Response,
    config: ServerConfig,
    timeout_ms: Int = 500,
) raises -> StepResult:
    """Wait for the conn's fd to be readable via a loopback Reactor, then
    drive on_readable once.

    Tests operate on real loopback sockets, so there is a race between
    the client's write() and the arrival of data in the server's recv
    queue. We use the Reactor (which wraps epoll/kqueue) to wait for the
    kernel to signal readiness, exactly like the real server will.
    """
    from flare.http.handler import FnHandler

    var fd = ch.fd()
    r.register(fd, UInt64(1), INTEREST_READ)
    var events = List[Event]()
    var got_readable = False
    # poll up to timeout_ms in small chunks so we can surface the readable
    # event reliably even if kqueue trickles events.
    var waited = 0
    var slice_ms = 50
    while waited < timeout_ms and not got_readable:
        events.clear()
        _ = r.poll(slice_ms, events)
        for i in range(len(events)):
            if events[i].token == UInt64(1) and events[i].is_readable():
                got_readable = True
                break
        waited += slice_ms
    # Whether or not we observed readable, always drive the state
    # machine at least once — kqueue sometimes delivers the event on a
    # later poll but the data is already in the queue.
    var h = FnHandler(handler)
    var result = ch.on_readable(h, config)
    try:
        r.unregister(fd)
    except:
        pass
    return result


def _drive_writable(
    mut ch: ConnHandle, config: ServerConfig
) raises -> StepResult:
    """Drive on_writable; a freshly-connected socket is typically writable
    immediately so no poll dance is needed."""
    return ch.on_writable(config)


# ── Basic lifecycle ───────────────────────────────────────────────────────────


def test_fresh_connhandle_is_in_reading_state() raises:
    """A newly-constructed ConnHandle starts in STATE_READING."""
    var listener = TcpListener.bind(SocketAddr.localhost(0))
    var port = listener.local_addr().port
    var client = TcpStream.connect(SocketAddr.localhost(port))
    var server = listener.accept()
    server._socket.set_nonblocking(True)
    listener.close()
    var ch = ConnHandle(server^)
    assert_equal(ch.state, STATE_READING)
    assert_equal(ch.headers_end, -1)
    assert_equal(ch.keepalive_count, 0)
    client.close()


# ── Full request / response round-trip ────────────────────────────────────────


def test_simple_get_reaches_writing_state() raises:
    """A complete GET with empty body drives the state machine to WRITING."""
    var r = Reactor()
    var listener = TcpListener.bind(SocketAddr.localhost(0))
    var port = listener.local_addr().port
    var client = TcpStream.connect(SocketAddr.localhost(port))
    var server = listener.accept()
    server._socket.set_nonblocking(True)
    listener.close()
    var ch = ConnHandle(server^)
    var req = _bytes_of("GET / HTTP/1.1\r\nHost: x\r\n\r\n")
    _ = client.write(Span[UInt8](req))
    var cfg = _default_config()
    var step = _drive_readable(ch, r, _echo_handler, cfg)
    assert_equal(ch.state, STATE_WRITING)
    assert_true(step.want_write)
    assert_false(step.want_read)
    assert_false(step.done)
    assert_true(len(ch.write_buf) > 0)
    client.close()


def test_full_round_trip_writes_response() raises:
    """After WRITING, on_writable drains the buffer and goes back to READING
    or CLOSING."""
    var r = Reactor()
    var listener = TcpListener.bind(SocketAddr.localhost(0))
    var port = listener.local_addr().port
    var client = TcpStream.connect(SocketAddr.localhost(port))
    var server = listener.accept()
    server._socket.set_nonblocking(True)
    listener.close()
    var ch = ConnHandle(server^)
    var req = _bytes_of("GET / HTTP/1.1\r\nHost: x\r\n\r\n")
    _ = client.write(Span[UInt8](req))
    var cfg = _default_config()
    _ = _drive_readable(ch, r, _echo_handler, cfg)
    var step = ch.on_writable(cfg)
    # Keep-alive default: server should be ready to read another request.
    assert_equal(ch.state, STATE_READING)
    assert_true(step.want_read)
    assert_false(step.want_write)
    # Client should receive the response bytes.
    var rbuf = List[UInt8]()
    rbuf.resize(2048, 0)
    var n = client.read(rbuf.unsafe_ptr(), 2048)
    assert_true(n > 0)
    # Body "Hello, World!" should be present.
    var s = String(unsafe_from_utf8=Span[UInt8](rbuf)[:n])
    assert_true(Bool(s.find("Hello, World!")))
    client.close()


# ── Partial reads ─────────────────────────────────────────────────────────────


def test_partial_header_stays_in_reading() raises:
    """A header split across two reads stays in STATE_READING until the full
    \\r\\n\\r\\n arrives."""
    var r = Reactor()
    var listener = TcpListener.bind(SocketAddr.localhost(0))
    var port = listener.local_addr().port
    var client = TcpStream.connect(SocketAddr.localhost(port))
    var server = listener.accept()
    server._socket.set_nonblocking(True)
    listener.close()
    var ch = ConnHandle(server^)
    # First chunk: not yet a full request (missing final \r\n).
    _ = client.write(Span[UInt8](_bytes_of("GET / HTTP/1.1\r\nHost: x\r\n")))
    var cfg = _default_config()
    var s1 = _drive_readable(ch, r, _echo_handler, cfg)
    assert_equal(ch.state, STATE_READING)
    assert_true(s1.want_read)
    assert_false(s1.want_write)
    # Send the terminator.
    _ = client.write(Span[UInt8](_bytes_of("\r\n")))
    var s2 = _drive_readable(ch, r, _echo_handler, cfg)
    assert_equal(ch.state, STATE_WRITING)
    assert_true(s2.want_write)
    client.close()


def test_partial_body_waits_for_content_length() raises:
    """A request with Content-Length but incomplete body waits for more bytes.
    """
    var r = Reactor()
    var listener = TcpListener.bind(SocketAddr.localhost(0))
    var port = listener.local_addr().port
    var client = TcpStream.connect(SocketAddr.localhost(port))
    var server = listener.accept()
    server._socket.set_nonblocking(True)
    listener.close()
    var ch = ConnHandle(server^)
    _ = client.write(
        Span[UInt8](
            _bytes_of(
                "POST /x HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n\r\nabc"
            )
        )
    )
    var cfg = _default_config()
    var s1 = _drive_readable(ch, r, _echo_handler, cfg)
    # Only 3 of 5 body bytes; still reading.
    assert_equal(ch.state, STATE_READING)
    assert_true(s1.want_read)
    _ = client.write(Span[UInt8](_bytes_of("de")))
    var s2 = _drive_readable(ch, r, _echo_handler, cfg)
    # All 5 body bytes now; should have run the handler and be writing.
    assert_equal(ch.state, STATE_WRITING)
    assert_true(s2.want_write)
    client.close()


# ── Error responses ──────────────────────────────────────────────────────────


def test_malformed_request_produces_400() raises:
    """Garbage that terminates with \\r\\n\\r\\n gets rejected with 400."""
    var r = Reactor()
    var listener = TcpListener.bind(SocketAddr.localhost(0))
    var port = listener.local_addr().port
    var client = TcpStream.connect(SocketAddr.localhost(port))
    var server = listener.accept()
    server._socket.set_nonblocking(True)
    listener.close()
    var ch = ConnHandle(server^)
    # Only one token on the request line — parser must reject.
    _ = client.write(Span[UInt8](_bytes_of("GARBAGE\r\n\r\n")))
    var cfg = _default_config()
    _ = _drive_readable(ch, r, _echo_handler, cfg)
    assert_equal(ch.state, STATE_WRITING)
    assert_true(ch.should_close)
    _ = ch.on_writable(cfg)
    # The client should see "400 Bad Request" in the reply.
    var rbuf = List[UInt8]()
    rbuf.resize(2048, 0)
    var n = client.read(rbuf.unsafe_ptr(), 2048)
    assert_true(n > 0)
    var s = String(unsafe_from_utf8=Span[UInt8](rbuf)[:n])
    assert_true(Bool(s.find("400")))
    client.close()


def test_handler_exception_becomes_500() raises:
    """When the handler throws, we queue a 500 and close."""
    var r = Reactor()
    var listener = TcpListener.bind(SocketAddr.localhost(0))
    var port = listener.local_addr().port
    var client = TcpStream.connect(SocketAddr.localhost(port))
    var server = listener.accept()
    server._socket.set_nonblocking(True)
    listener.close()
    var ch = ConnHandle(server^)
    _ = client.write(
        Span[UInt8](_bytes_of("GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
    )
    var cfg = _default_config()
    _ = _drive_readable(ch, r, _raising_handler, cfg)
    assert_true(ch.should_close)
    _ = ch.on_writable(cfg)
    var rbuf = List[UInt8]()
    rbuf.resize(2048, 0)
    var n = client.read(rbuf.unsafe_ptr(), 2048)
    assert_true(n > 0)
    var s = String(unsafe_from_utf8=Span[UInt8](rbuf)[:n])
    assert_true(Bool(s.find("500")))
    client.close()


def test_oversized_body_returns_413() raises:
    """A Content-Length beyond max_body_size triggers 413 without reading body.
    """
    var r = Reactor()
    var listener = TcpListener.bind(SocketAddr.localhost(0))
    var port = listener.local_addr().port
    var client = TcpStream.connect(SocketAddr.localhost(port))
    var server = listener.accept()
    server._socket.set_nonblocking(True)
    listener.close()
    var ch = ConnHandle(server^)
    var cfg = ServerConfig()
    cfg.max_body_size = 10
    cfg.idle_timeout_ms = 0
    cfg.write_timeout_ms = 0
    _ = client.write(
        Span[UInt8](
            _bytes_of(
                "POST /x HTTP/1.1\r\nHost: h\r\nContent-Length: 1000\r\n\r\n"
            )
        )
    )
    _ = _drive_readable(ch, r, _echo_handler, cfg)
    assert_true(ch.should_close)
    _ = ch.on_writable(cfg)
    var rbuf = List[UInt8]()
    rbuf.resize(2048, 0)
    var n = client.read(rbuf.unsafe_ptr(), 2048)
    assert_true(n > 0)
    var s = String(unsafe_from_utf8=Span[UInt8](rbuf)[:n])
    assert_true(Bool(s.find("413")))
    client.close()


# ── Keep-alive ────────────────────────────────────────────────────────────────


def test_keep_alive_serves_two_requests() raises:
    """After the first response flushes, a second request on the same conn
    also reaches WRITING."""
    var r = Reactor()
    var listener = TcpListener.bind(SocketAddr.localhost(0))
    var port = listener.local_addr().port
    var client = TcpStream.connect(SocketAddr.localhost(port))
    var server = listener.accept()
    server._socket.set_nonblocking(True)
    listener.close()
    var ch = ConnHandle(server^)
    var cfg = _default_config()
    # Request 1
    _ = client.write(
        Span[UInt8](_bytes_of("GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
    )
    _ = _drive_readable(ch, r, _echo_handler, cfg)
    _ = ch.on_writable(cfg)
    assert_equal(ch.state, STATE_READING)
    assert_equal(ch.keepalive_count, 1)
    # Drain client-side bytes before sending next request so we don't
    # intermix them.
    var rbuf = List[UInt8]()
    rbuf.resize(2048, 0)
    _ = client.read(rbuf.unsafe_ptr(), 2048)
    # Request 2
    _ = client.write(
        Span[UInt8](_bytes_of("GET /second HTTP/1.1\r\nHost: x\r\n\r\n"))
    )
    _ = _drive_readable(ch, r, _echo_handler, cfg)
    assert_equal(ch.state, STATE_WRITING)
    assert_equal(ch.keepalive_count, 2)
    client.close()


def test_connection_close_header_closes_after_response() raises:
    """Connection: close in the request -> done=True after on_writable."""
    var r = Reactor()
    var listener = TcpListener.bind(SocketAddr.localhost(0))
    var port = listener.local_addr().port
    var client = TcpStream.connect(SocketAddr.localhost(port))
    var server = listener.accept()
    server._socket.set_nonblocking(True)
    listener.close()
    var ch = ConnHandle(server^)
    var cfg = _default_config()
    _ = client.write(
        Span[UInt8](
            _bytes_of("GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        )
    )
    _ = _drive_readable(ch, r, _echo_handler, cfg)
    assert_true(ch.should_close)
    var step = ch.on_writable(cfg)
    assert_true(step.done)
    client.close()


def test_http_1_0_defaults_to_close() raises:
    """HTTP/1.0 without explicit Keep-Alive should close after one response."""
    var r = Reactor()
    var listener = TcpListener.bind(SocketAddr.localhost(0))
    var port = listener.local_addr().port
    var client = TcpStream.connect(SocketAddr.localhost(port))
    var server = listener.accept()
    server._socket.set_nonblocking(True)
    listener.close()
    var ch = ConnHandle(server^)
    var cfg = _default_config()
    _ = client.write(
        Span[UInt8](_bytes_of("GET / HTTP/1.0\r\nHost: x\r\n\r\n"))
    )
    _ = _drive_readable(ch, r, _echo_handler, cfg)
    assert_true(ch.should_close)
    client.close()


def test_max_keepalive_requests_closes_conn() raises:
    """Hitting max_keepalive_requests flips should_close even if client wants
    keep-alive."""
    var r = Reactor()
    var listener = TcpListener.bind(SocketAddr.localhost(0))
    var port = listener.local_addr().port
    var client = TcpStream.connect(SocketAddr.localhost(port))
    var server = listener.accept()
    server._socket.set_nonblocking(True)
    listener.close()
    var ch = ConnHandle(server^)
    var cfg = _default_config()
    cfg.max_keepalive_requests = 1
    _ = client.write(
        Span[UInt8](_bytes_of("GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
    )
    _ = _drive_readable(ch, r, _echo_handler, cfg)
    assert_true(ch.should_close)
    client.close()


# ── Timeout handling ─────────────────────────────────────────────────────────


def test_on_timeout_marks_closing() raises:
    """On_timeout flips state to CLOSING and returns done=True."""
    var listener = TcpListener.bind(SocketAddr.localhost(0))
    var port = listener.local_addr().port
    var client = TcpStream.connect(SocketAddr.localhost(port))
    var server = listener.accept()
    server._socket.set_nonblocking(True)
    listener.close()
    var ch = ConnHandle(server^)
    var step = ch.on_timeout()
    assert_equal(ch.state, STATE_CLOSING)
    assert_true(step.done)
    assert_true(ch.should_close)
    client.close()


# ── Peer close detection ──────────────────────────────────────────────────────


def test_peer_close_marks_done() raises:
    """When the peer closes before sending a full request, on_readable
    reports done."""
    var r = Reactor()
    var listener = TcpListener.bind(SocketAddr.localhost(0))
    var port = listener.local_addr().port
    var client = TcpStream.connect(SocketAddr.localhost(port))
    var server = listener.accept()
    server._socket.set_nonblocking(True)
    listener.close()
    client.close()  # peer disconnects immediately
    var ch = ConnHandle(server^)
    var cfg = _default_config()
    var step = _drive_readable(ch, r, _echo_handler, cfg)
    assert_true(step.done)


# ── Step result helpers ───────────────────────────────────────────────────────


def test_step_result_defaults() raises:
    """StepResult with all defaults has every field at sensible 'no-op' value.
    """
    var sr = StepResult()
    assert_false(sr.want_read)
    assert_false(sr.want_write)
    assert_false(sr.done)
    assert_equal(sr.idle_timeout_ms, -1)


def _wait_readable(mut ch: ConnHandle, mut r: Reactor) raises:
    """Block (bounded) until the conn's fd is readable, via the Reactor."""
    var fd = ch.fd()
    r.register(fd, UInt64(1), INTEREST_READ)
    var events = List[Event]()
    var waited = 0
    var got = False
    while waited < 2000 and not got:
        events.clear()
        _ = r.poll(50, events)
        for i in range(len(events)):
            if events[i].token == UInt64(1) and events[i].is_readable():
                got = True
        waited += 50
    r.unregister(fd)


def test_static_head_queues_head_only() raises:
    """APP-04: a HEAD request on the static fast path queues only the
    pre-encoded head (up to the first CRLFCRLF), keeps the connection
    alive, and GET still queues the whole pre-encoded response."""
    var r = Reactor()
    var listener = TcpListener.bind(SocketAddr.localhost(0))
    var port = listener.local_addr().port
    var client = TcpStream.connect(SocketAddr.localhost(port))
    var server = listener.accept()
    server._socket.set_nonblocking(True)
    listener.close()
    var ch = ConnHandle(server^)
    var cfg = _default_config()
    var resp = precompute_response(
        status=200, content_type="text/plain", body="Hello, World!"
    )
    _ = client.write(
        Span[UInt8](_bytes_of("HEAD / HTTP/1.1\r\nHost: a\r\n\r\n"))
    )
    _wait_readable(ch, r)
    _ = ch.on_readable_static(resp, cfg)
    assert_equal(ch.state, STATE_WRITING)
    var wire = String(unsafe_from_utf8=Span[UInt8](ch.write_buf))
    var hdr_end = wire.find("\r\n\r\n").or_else(-1)
    assert_true(hdr_end >= 0)
    assert_equal(len(ch.write_buf), hdr_end + 4)
    assert_true("Connection: keep-alive" in wire)
    assert_false(ch.should_close)

    # The connection stays usable: a following GET gets head + body.
    _ = ch.on_writable(cfg)
    assert_equal(ch.state, STATE_READING)
    _ = client.write(
        Span[UInt8](_bytes_of("GET / HTTP/1.1\r\nHost: a\r\n\r\n"))
    )
    _wait_readable(ch, r)
    _ = ch.on_readable_static(resp, cfg)
    assert_equal(len(ch.write_buf), len(resp.keepalive_bytes))
    client.close()


def _ws_noop(mut c: WsConnection) raises -> None:
    pass


def test_ws_426_closes_connection() raises:
    """APP-01: the 426 for a bad Sec-WebSocket-Version says
    ``Connection: close`` and then actually closes: ``should_close`` is set,
    the flush ends the connection, and a pipelined request behind it is
    never served."""
    var r = Reactor()
    var listener = TcpListener.bind(SocketAddr.localhost(0))
    var port = listener.local_addr().port
    var client = TcpStream.connect(SocketAddr.localhost(port))
    var server = listener.accept()
    server._socket.set_nonblocking(True)
    listener.close()
    var ch = ConnHandle(server^)
    var cfg = _default_config()
    cfg.ws = WsUpgrade(_ws_noop)
    var req = _bytes_of(
        "GET /chat HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\n"
        "Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        "Sec-WebSocket-Version: 8\r\n\r\n"
        "GET /after HTTP/1.1\r\nHost: a\r\n\r\n"
    )
    _ = client.write(Span[UInt8](req))
    _ = _drive_readable(ch, r, _echo_handler, cfg)
    assert_equal(ch.state, STATE_WRITING)
    var wire = String(unsafe_from_utf8=Span[UInt8](ch.write_buf))
    assert_true(wire.startswith("HTTP/1.1 426"))
    assert_true("Connection: close" in wire)
    assert_true("Sec-WebSocket-Version: 13" in wire)
    # Only the 426 is queued: the pipelined GET is not dispatched.
    assert_false("200 OK" in wire)
    assert_true(ch.should_close)
    var step = ch.on_writable(cfg)
    assert_true(step.done)
    assert_false(step.want_read)
    client.close()


def _url_handler(req: Request) raises -> Response:
    return ok(req.url)


def test_pipelined_requests_flush_together_in_order() raises:
    """Whole requests buffered behind the first are served in the same pass
    and their responses queued in order, so one flush answers them all. A
    request carrying Upgrade ends the batch and waits for the flush."""
    var r = Reactor()
    var listener = TcpListener.bind(SocketAddr.localhost(0))
    var port = listener.local_addr().port
    var client = TcpStream.connect(SocketAddr.localhost(port))
    var server = listener.accept()
    server._socket.set_nonblocking(True)
    listener.close()
    var ch = ConnHandle(server^)
    var cfg = _default_config()
    var req = _bytes_of(
        "GET /a HTTP/1.1\r\nHost: a\r\n\r\n"
        "GET /b HTTP/1.1\r\nHost: a\r\n\r\n"
        "GET /c HTTP/1.1\r\nHost: a\r\n\r\n"
        "GET /d HTTP/1.1\r\nHost: a\r\nUpgrade: h2c\r\n\r\n"
    )
    _ = client.write(Span[UInt8](req))
    _ = _drive_readable(ch, r, _url_handler, cfg)
    assert_equal(ch.state, STATE_WRITING)
    var wire = String(unsafe_from_utf8=Span[UInt8](ch.write_buf))
    assert_equal(wire.count("HTTP/1.1 200"), 3)
    var a = wire.find("\r\n\r\n/a").or_else(-1)
    var b = wire.find("\r\n\r\n/b").or_else(-1)
    var c = wire.find("\r\n\r\n/c").or_else(-1)
    assert_true(a >= 0 and a < b and b < c)
    assert_false("/d" in wire)
    client.close()


# ── Error responses to HEAD carry no content (APP-05) ───────────────────────


def _queued_error(
    request: String,
    handler: def(Request) raises thin -> Response,
    cfg: ServerConfig,
) raises -> String:
    """Feed ``request`` to a fresh ConnHandle and return the bytes it queued."""
    var r = Reactor()
    var listener = TcpListener.bind(SocketAddr.localhost(0))
    var port = listener.local_addr().port
    var client = TcpStream.connect(SocketAddr.localhost(port))
    var server = listener.accept()
    server._socket.set_nonblocking(True)
    listener.close()
    var ch = ConnHandle(server^)
    _ = client.write(Span[UInt8](_bytes_of(request)))
    _ = _drive_readable(ch, r, handler, cfg)
    assert_true(ch.should_close)
    var wire = String(unsafe_from_utf8=Span[UInt8](ch.write_buf))
    client.close()
    return wire^


def _assert_head_only(wire: String, status: String) raises:
    assert_true(status in wire)
    var hdr_end = wire.find("\r\n\r\n").or_else(-1)
    assert_true(hdr_end >= 0)
    assert_equal(len(wire.as_bytes()), hdr_end + 4)


def test_handler_error_for_head_has_no_body() raises:
    """APP-05: the 500 queued for a HEAD whose handler raised ends at the
    header terminator; the same error for GET still has its body."""
    var cfg = _default_config()
    _assert_head_only(
        _queued_error(
            "HEAD / HTTP/1.1\r\nHost: x\r\n\r\n", _raising_handler, cfg
        ),
        " 500 ",
    )
    var get_wire = _queued_error(
        "GET / HTTP/1.1\r\nHost: x\r\n\r\n", _raising_handler, cfg
    )
    var hdr_end = get_wire.find("\r\n\r\n").or_else(-1)
    assert_true(len(get_wire.as_bytes()) > hdr_end + 4)


def test_parse_errors_for_head_have_no_body() raises:
    """APP-05: errors raised before the request is parsed (400, 413, 431)
    also leave HEAD without content."""
    var cfg = _default_config()
    _assert_head_only(
        _queued_error(
            "HEAD / HTTP/1.1\r\nno colon here\r\n\r\n", _echo_handler, cfg
        ),
        " 400 ",
    )
    var cfg413 = _default_config()
    cfg413.max_body_size = 10
    _assert_head_only(
        _queued_error(
            "HEAD /x HTTP/1.1\r\nHost: h\r\nContent-Length: 1000\r\n\r\n",
            _echo_handler,
            cfg413,
        ),
        " 413 ",
    )
    var cfg431 = _default_config()
    cfg431.max_header_size = 64
    _assert_head_only(
        _queued_error(
            "HEAD / HTTP/1.1\r\nX: " + String("a") * 200,
            _echo_handler,
            cfg431,
        ),
        " 431 ",
    )
    # Control: the same 413 for a POST keeps its body.
    var post = _queued_error(
        "POST /x HTTP/1.1\r\nHost: h\r\nContent-Length: 1000\r\n\r\n",
        _echo_handler,
        cfg413,
    )
    assert_true(len(post.as_bytes()) > post.find("\r\n\r\n").or_else(-1) + 4)


def test_error_after_head_on_keepalive_conn_keeps_body() raises:
    """APP-05: a HEAD served earlier on the connection must not make a later
    GET's error response bodyless."""
    var r = Reactor()
    var listener = TcpListener.bind(SocketAddr.localhost(0))
    var port = listener.local_addr().port
    var client = TcpStream.connect(SocketAddr.localhost(port))
    var server = listener.accept()
    server._socket.set_nonblocking(True)
    listener.close()
    var ch = ConnHandle(server^)
    var cfg = _default_config()
    _ = client.write(
        Span[UInt8](_bytes_of("HEAD / HTTP/1.1\r\nHost: x\r\n\r\n"))
    )
    _ = _drive_readable(ch, r, _echo_handler, cfg)
    _ = ch.on_writable(cfg)
    assert_equal(ch.state, STATE_READING)
    _ = client.write(
        Span[UInt8](_bytes_of("GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
    )
    _ = _drive_readable(ch, r, _raising_handler, cfg)
    assert_true(ch.should_close)
    var wire = String(unsafe_from_utf8=Span[UInt8](ch.write_buf))
    assert_true(len(wire.as_bytes()) > wire.find("\r\n\r\n").or_else(-1) + 4)
    client.close()


# ── Read-buffer cap with an unlimited body cap (APP-06) ──────────────────────


def test_unlimited_body_cap_serves_request() raises:
    """APP-06: ``max_header_size + max_body_size`` used to wrap for
    ``max_body_size = Int.MAX`` and every request got 413."""
    var r = Reactor()
    var listener = TcpListener.bind(SocketAddr.localhost(0))
    var port = listener.local_addr().port
    var client = TcpStream.connect(SocketAddr.localhost(port))
    var server = listener.accept()
    server._socket.set_nonblocking(True)
    listener.close()
    var ch = ConnHandle(server^)
    var cfg = _default_config()
    cfg.max_body_size = Int.MAX
    _ = client.write(
        Span[UInt8](_bytes_of("GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
    )
    _ = _drive_readable(ch, r, _echo_handler, cfg)
    assert_equal(ch.state, STATE_WRITING)
    assert_false(ch.should_close)
    var wire = String(unsafe_from_utf8=Span[UInt8](ch.write_buf))
    assert_true(" 200 " in wire)
    assert_false(" 413 " in wire)
    client.close()


def test_unlimited_body_cap_bufring_path() raises:
    """APP-06: the io_uring buffer-ring ingest path has the same cap."""
    var listener = TcpListener.bind(SocketAddr.localhost(0))
    var port = listener.local_addr().port
    var client = TcpStream.connect(SocketAddr.localhost(port))
    var server = listener.accept()
    server._socket.set_nonblocking(True)
    listener.close()
    var ch = ConnHandle(server^)
    var cfg = _default_config()
    cfg.max_body_size = Int.MAX
    var h = FnHandler(_echo_handler)
    var req = _bytes_of("GET / HTTP/1.1\r\nHost: x\r\n\r\n")
    _ = ch.on_readable_from_buf(Span[UInt8](req), h, cfg)
    assert_equal(ch.state, STATE_WRITING)
    assert_false(ch.should_close)
    var wire = String(unsafe_from_utf8=Span[UInt8](ch.write_buf))
    assert_true(" 200 " in wire)
    client.close()


def test_body_cap_still_rejects_oversized_input() raises:
    """APP-06: the subtraction form keeps rejecting a buffer larger than
    ``max_header_size + max_body_size`` (here 64 + 64 = 128 bytes)."""
    var cfg = _default_config()
    cfg.max_header_size = 64
    cfg.max_body_size = 64
    var big = String("POST / HTTP/1.1\r\nHost: x\r\nX: ") + String("a") * 200
    var wire = _queued_error(big, _echo_handler, cfg)
    assert_true(" 413 " in wire)


def test_response_includes_date_header_from_cache() raises:
    """The serialised response carries an IMF-fixdate ``Date:`` line.

    Closes critique register §C2 (DateCache existed but was never
    plumbed into the response writer): every response now emits
    ``Date: <wkday>, <DD> <Mon> <YYYY> HH:MM:SS GMT`` from the
    per-connection :class:`DateCache`. The test asserts on the
    fixed-width header shape (29 wire bytes after ``Date: ``,
    trailing ``GMT``) rather than the exact wall-clock value so
    it stays stable across builds.
    """
    var r = Reactor()
    var listener = TcpListener.bind(SocketAddr.localhost(0))
    var port = listener.local_addr().port
    var client = TcpStream.connect(SocketAddr.localhost(port))
    var server = listener.accept()
    server._socket.set_nonblocking(True)
    listener.close()
    var ch = ConnHandle(server^)
    var req = _bytes_of("GET / HTTP/1.1\r\nHost: x\r\n\r\n")
    _ = client.write(Span[UInt8](req))
    var cfg = _default_config()
    _ = _drive_readable(ch, r, _echo_handler, cfg)
    _ = ch.on_writable(cfg)

    var rbuf = List[UInt8]()
    rbuf.resize(2048, 0)
    var n = client.read(rbuf.unsafe_ptr(), 2048)
    assert_true(n > 0)
    var wire = String(unsafe_from_utf8=Span[UInt8](rbuf)[:n])
    var date_pos = wire.find("\r\nDate: ").or_else(-1)
    assert_true(date_pos >= 0)
    # IMF-fixdate is exactly 29 bytes; the line ends ``GMT\r\n``.
    var gmt_pos = wire.find(" GMT\r\n", date_pos).or_else(-1)
    assert_true(gmt_pos >= 0)
    assert_equal(gmt_pos - (date_pos + "\r\nDate: ".byte_length()), 25)
    client.close()


# ── Request deadline start ────────────────────────────────────────────────────


def _deadline_conn(mut listener: TcpListener) raises -> ConnHandle:
    var server = listener.accept()
    server._socket.set_nonblocking(True)
    return ConnHandle(server^)


def test_whole_request_does_not_start_the_deadline() raises:
    """A request read whole is served without stamping its start."""
    var r = Reactor()
    var listener = TcpListener.bind(SocketAddr.localhost(0))
    var client = TcpStream.connect(
        SocketAddr.localhost(listener.local_addr().port)
    )
    var ch = _deadline_conn(listener)
    _ = client.write(
        Span[UInt8](_bytes_of("GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
    )
    var cfg = _default_config()
    _ = _drive_readable(ch, r, _echo_handler, cfg)
    assert_equal(ch.state, STATE_WRITING)
    assert_equal(ch.request_started_ms, 0)
    client.close()


def test_empty_read_does_not_start_the_deadline() raises:
    """A readable event with no request bytes leaves the deadline unset."""
    var r = Reactor()
    var listener = TcpListener.bind(SocketAddr.localhost(0))
    var client = TcpStream.connect(
        SocketAddr.localhost(listener.local_addr().port)
    )
    var ch = _deadline_conn(listener)
    var cfg = _default_config()
    _ = _drive_readable(ch, r, _echo_handler, cfg, timeout_ms=50)
    assert_equal(ch.state, STATE_READING)
    assert_equal(ch.request_started_ms, 0)
    client.close()


def test_incomplete_request_starts_the_deadline_once() raises:
    """The first incomplete read stamps the start, later partial reads keep
    it, and completing the request clears it."""
    var r = Reactor()
    var listener = TcpListener.bind(SocketAddr.localhost(0))
    var client = TcpStream.connect(
        SocketAddr.localhost(listener.local_addr().port)
    )
    var ch = _deadline_conn(listener)
    var cfg = _default_config()
    _ = client.write(
        Span[UInt8](
            _bytes_of(
                "POST /x HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n\r\nab"
            )
        )
    )
    _ = _drive_readable(ch, r, _echo_handler, cfg)
    assert_equal(ch.state, STATE_READING)
    var started = ch.request_started_ms
    assert_true(started > 0)
    _ = client.write(Span[UInt8](_bytes_of("c")))
    _ = _drive_readable(ch, r, _echo_handler, cfg)
    assert_equal(ch.state, STATE_READING)
    assert_equal(ch.request_started_ms, started)
    _ = client.write(Span[UInt8](_bytes_of("de")))
    _ = _drive_readable(ch, r, _echo_handler, cfg)
    assert_equal(ch.state, STATE_WRITING)
    assert_equal(ch.request_started_ms, 0)
    client.close()


def test_disabled_deadline_is_never_started() raises:
    """With ``request_timeout_ms = 0`` an incomplete request is not stamped."""
    var r = Reactor()
    var listener = TcpListener.bind(SocketAddr.localhost(0))
    var client = TcpStream.connect(
        SocketAddr.localhost(listener.local_addr().port)
    )
    var ch = _deadline_conn(listener)
    var cfg = _default_config()
    cfg.request_timeout_ms = 0
    _ = client.write(Span[UInt8](_bytes_of("GET / HTTP/1.1\r\nHost: x\r\n")))
    _ = _drive_readable(ch, r, _echo_handler, cfg)
    assert_equal(ch.state, STATE_READING)
    assert_equal(ch.request_started_ms, 0)
    client.close()


def test_expired_deadline_wins_over_the_completing_read() raises:
    """A request first seen incomplete whose budget has run out is answered
    408 even when the read that completes it arrives."""
    var r = Reactor()
    var listener = TcpListener.bind(SocketAddr.localhost(0))
    var client = TcpStream.connect(
        SocketAddr.localhost(listener.local_addr().port)
    )
    var ch = _deadline_conn(listener)
    var cfg = _default_config()
    cfg.request_timeout_ms = 1000
    _ = client.write(Span[UInt8](_bytes_of("GET / HTTP/1.1\r\nHost: x\r\n")))
    _ = _drive_readable(ch, r, _echo_handler, cfg)
    assert_true(ch.request_started_ms > 0)
    # Age the stamp past the budget instead of sleeping.
    ch.request_started_ms -= 2000
    _ = client.write(Span[UInt8](_bytes_of("\r\n")))
    _ = _drive_readable(ch, r, _echo_handler, cfg)
    assert_equal(ch.state, STATE_WRITING)
    var wire = String(unsafe_from_utf8=Span[UInt8](ch.write_buf))
    assert_true(wire.startswith("HTTP/1.1 408 "))
    assert_equal(ch.request_started_ms, 0)
    client.close()


def main() raises:
    print("=" * 60)
    print("test_server_reactor_state.mojo — Phase 1.4 state machine")
    print("=" * 60)
    print()
    TestSuite.discover_tests[__functions_in_module()]().run()
