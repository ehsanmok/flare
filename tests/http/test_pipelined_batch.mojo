"""HTTP/1.1 pipelining through ``ConnHandle``: wire bytes, verdicts, limits.

Each test drives a ``ConnHandle`` over a real loopback socket pair and
reads what the client actually receives. The reference for a pipelined
stream is the same requests sent one per fresh connection: the bytes a
pipelining client gets back must be exactly the concatenation of those
single-request answers (only the ``Date`` value is masked). This holds
for every request shape in every position of a batch, for every split
of the stream into reads, on both header-parse paths and on every reader
entry point (plain, cancel-aware, view, and pre-received bytes), so a
request never sees bytes, headers or limits left over from the one
before it.
"""

from std.ffi import c_size_t
from std.memory import stack_allocation
from std.testing import assert_equal, assert_true, assert_false, TestSuite

from flare.http import ok, precompute_response
from flare.http.body import ChunkSource
from flare.http.cancel import Cancel
from flare.http.handler import FnHandler, ViewHandler, WithCancel
from flare.http.request import Request
from flare.http.request_view import RequestView
from flare.http.response import Response, stream_response
from flare.http.server import ServerConfig
from flare.http.static_response import StaticResponse
from flare.http._server_reactor_impl import (
    ConnHandle,
    STATE_READING,
    STATE_WRITING,
)
from flare.net import SocketAddr
from flare.net._libc import MSG_DONTWAIT, _recv
from flare.runtime import Reactor, Event, INTEREST_READ
from flare.tcp import TcpListener, TcpStream


# Reader entry points.
comptime PLAIN = 0
comptime CANCEL = 1
comptime VIEW = 2
comptime FROM_BUF = 3


# ── Handlers ─────────────────────────────────────────────────────────────────


struct _Chunks(ChunkSource, Movable):
    """Yields "s0", "s1", "s2", then ends."""

    var i: Int

    def __init__(out self):
        self.i = 0

    def next(mut self, cancel: Cancel) raises -> Optional[List[UInt8]]:
        if self.i >= 3:
            return Optional[List[UInt8]]()
        var s = String("s") + String(self.i)
        self.i += 1
        var out = List[UInt8]()
        for b in s.as_bytes():
            out.append(b)
        return Optional[List[UInt8]](out^)


def _echo(req: Request) raises -> Response:
    """Echo everything a request carries that could leak into the next."""
    if req.url == "/big":
        return ok(String("b") * 20000)
    if req.url == "/stream":
        return stream_response[_Chunks](_Chunks())
    var body = String(unsafe_from_utf8=Span[UInt8](req.body))
    return ok(
        req.method
        + " "
        + req.url
        + " v="
        + req.version
        + " tag="
        + req.headers.get("x-tag")
        + " tr="
        + req.trailers.get("x-trailer")
        + " len="
        + String(len(req.body))
        + " body="
        + body
    )


@fieldwise_init
struct _ViewEcho(Copyable, ViewHandler):
    def serve_view[
        origin: Origin
    ](self, req: RequestView[origin], cancel: Cancel) raises -> Response:
        var url = String(req.url())
        if url == "/big":
            return ok(String("b") * 20000)
        if url == "/stream":
            return stream_response[_Chunks](_Chunks())
        var body = req.body()
        var s = String("")
        for b in body:
            s += chr(Int(b))
        return ok(
            req.method
            + " "
            + url
            + " v="
            + req.version
            + " len="
            + String(len(body))
            + " body="
            + s
        )


# ── Harness ──────────────────────────────────────────────────────────────────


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


def _count(hay: String, needle: String) -> Int:
    return hay.count(needle)


struct _Wire:
    """A client socket and the server-side ``ConnHandle`` of one
    loopback connection, plus every byte the client has received.

    On the ``FROM_BUF`` path request bytes are handed to the handle
    directly (as the io_uring buffer ring does) instead of being written
    to the socket; answers still go over the socket."""

    var client: TcpStream
    var ch: ConnHandle
    var reactor: Reactor
    var got: List[UInt8]
    var path: Int
    var pending: List[UInt8]

    def __init__(out self, path: Int = PLAIN) raises:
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
        self.path = path
        self.pending = List[UInt8]()

    def wait_readable(mut self) raises:
        var events = List[Event]()
        for _ in range(40):
            events.clear()
            _ = self.reactor.poll(25, events)
            for i in range(len(events)):
                if events[i].token == UInt64(1) and events[i].is_readable():
                    return

    def send(mut self, s: String) raises:
        var bytes = _b(s)
        if self.path == FROM_BUF:
            for c in bytes:
                self.pending.append(c)
            return
        self.client.write_all(Span[UInt8](bytes))
        self.wait_readable()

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

    def flush(mut self, cfg: ServerConfig) raises:
        var iter_guard = 0
        while self.ch.state == STATE_WRITING and iter_guard < 100000:
            var step = self.ch.on_writable(cfg)
            self.drain_client()
            iter_guard += 1
            # ``done``: flushed and closing; no write interest: a
            # migration cue. Either way the writes are over.
            if step.done or not step.want_write:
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


def _read_once(mut w: _Wire, cfg: ServerConfig) raises:
    """One readable event on the connection's reader entry point."""
    if w.path == CANCEL:
        var h = WithCancel[FnHandler](FnHandler(_echo))
        _ = w.ch.on_readable_cancel(h, cfg)
    elif w.path == VIEW:
        var h = _ViewEcho()
        _ = w.ch.on_readable_view(h, cfg)
    elif w.path == FROM_BUF:
        var h = FnHandler(_echo)
        var bytes = w.pending.copy()
        w.pending.clear()
        _ = w.ch.on_readable_from_buf(Span[UInt8](bytes), h, cfg)
    else:
        var h = FnHandler(_echo)
        _ = w.ch.on_readable(h, cfg)


def _pump(mut w: _Wire, cfg: ServerConfig, poke: Bool = False) raises:
    """Serve what is buffered the way the reactor loops do: one readable
    event, flush, and again while a whole request is still buffered.
    ``poke`` adds one more readable pass at the end, as a later readable
    event would (it re-checks a partial request against the limits)."""
    _read_once(w, cfg)
    w.flush(cfg)
    var iter_guard = 0
    while (
        w.ch.state == STATE_READING
        and w.ch.has_buffered_request()
        and iter_guard < 1000
    ):
        _read_once(w, cfg)
        w.flush(cfg)
        iter_guard += 1
    if poke and w.ch.state == STATE_READING:
        _read_once(w, cfg)
        w.flush(cfg)


def _pump_static(mut w: _Wire, resp: StaticResponse, cfg: ServerConfig) raises:
    _ = w.ch.on_readable_static(resp, cfg)
    w.flush(cfg)
    var iter_guard = 0
    while (
        w.ch.state == STATE_READING
        and w.ch.has_buffered_request()
        and iter_guard < 1000
    ):
        _ = w.ch.on_readable_static(resp, cfg)
        w.flush(cfg)
        iter_guard += 1


def _cfg(skip_header_decode: Bool = False) -> ServerConfig:
    var cfg = ServerConfig()
    cfg.idle_timeout_ms = 0
    cfg.write_timeout_ms = 0
    cfg.max_body_size = 8192
    cfg.max_header_size = 1024
    cfg.skip_header_decode_for_short_requests = skip_header_decode
    return cfg^


def _batched(
    stream: String, cfg: ServerConfig, path: Int = PLAIN
) raises -> String:
    """What a client gets for ``stream`` arriving in one read."""
    var w = _Wire(path)
    w.send(stream)
    _pump(w, cfg, poke=True)
    var out = w.text()
    w.close()
    return out^


def _alone(req: String, cfg: ServerConfig, path: Int = PLAIN) raises -> String:
    """What a client gets for ``req`` sent alone on a fresh connection."""
    return _batched(req, cfg, path)


def _path_name(path: Int) -> String:
    if path == CANCEL:
        return "cancel"
    if path == VIEW:
        return "view"
    if path == FROM_BUF:
        return "from_buf"
    return "plain"


# ── Request shapes ───────────────────────────────────────────────────────────


def _keepalive_shapes() -> List[String]:
    """Requests that leave the connection open."""
    var s = List[String]()
    s.append("GET /g?q=1 HTTP/1.1\r\nHost: a\r\nX-Tag: g\r\n\r\n")
    s.append("HEAD /h HTTP/1.1\r\nHost: a\r\nX-Tag: h\r\n\r\n")
    s.append(
        "POST /long HTTP/1.1\r\nHost: a\r\nX-Tag: l\r\nContent-Length:"
        " 3000\r\n\r\n"
        + String("A") * 3000
    )
    s.append("POST /short HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\nxyz")
    s.append(
        "POST /chunk HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n"
        "5\r\nhello\r\n3\r\n wo\r\n0\r\nX-Trailer: t1\r\n\r\n"
    )
    s.append("POST /zero HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\n\r\n")
    s.append("GET /old HTTP/1.0\r\nConnection: keep-alive\r\n\r\n")
    s.append("GET /mixed HTTP/1.1\r\nhost: a\r\nCONNECTION: Keep-Alive\r\n\r\n")
    s.append(
        "POST /exp HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\n"
        "Content-Length: 4\r\n\r\nbody"
    )
    s.append("GET /up HTTP/1.1\r\nHost: a\r\nUpgrade: foo\r\n\r\n")
    s.append("GET /big HTTP/1.1\r\nHost: a\r\n\r\n")
    s.append("GET /stream HTTP/1.1\r\nHost: a\r\n\r\n")
    s.append("HEAD /stream HTTP/1.1\r\nHost: a\r\n\r\n")
    return s^


def _closing_shapes() -> List[String]:
    """Requests whose answer ends the connection (errors and close)."""
    var s = List[String]()
    s.append("GET /bye HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
    s.append("GET /ten HTTP/1.0\r\n\r\n")
    s.append("GET /bad HTTP/1.1\r\nHost a\r\n\r\n")
    s.append("HEAD /bad HTTP/1.1\r\nHost a\r\n\r\n")
    s.append("POST /te HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip\r\n\r\n")
    s.append("HEAD /te HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip\r\n\r\n")
    s.append(
        "POST /cl HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n"
        "Content-Length: 4\r\n\r\nabcd"
    )
    s.append("POST /huge HTTP/1.1\r\nHost: a\r\nContent-Length: 8193\r\n\r\n")
    s.append(
        "GET /hdr HTTP/1.1\r\nHost: a\r\nX-Big: "
        + String("b") * 1100
        + "\r\n\r\n"
    )
    s.append(
        "POST /badchunk HTTP/1.1\r\nHost: a\r\nTransfer-Encoding:"
        " chunked\r\n\r\nzz\r\n"
    )
    return s^


def _all_shapes() -> List[String]:
    var s = _keepalive_shapes()
    for x in _closing_shapes():
        s.append(x)
    return s^


# ── Write side: the batch is the concatenation of single answers ─────────────


def test_golden_bytes_for_a_pipelined_pair() raises:
    """Two pipelined GETs produce these exact bytes (Date masked)."""
    var got = _batched(
        "GET /a HTTP/1.1\r\nHost: a\r\n\r\nGET /bb HTTP/1.1\r\nHost: a\r\n\r\n",
        _cfg(),
    )
    var one = (
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain;"
        " charset=utf-8\r\nContent-Length: 38\r\nDate: X\r\nConnection:"
        " keep-alive\r\n\r\nGET /a v=HTTP/1.1 tag= tr= len=0 body="
    )
    var two = (
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain;"
        " charset=utf-8\r\nContent-Length: 39\r\nDate: X\r\nConnection:"
        " keep-alive\r\n\r\nGET /bb v=HTTP/1.1 tag= tr= len=0 body="
    )
    assert_equal(got, one + two)


def test_batch_of_n_equals_requests_sent_alone() raises:
    """Batches below, at and above the per-pass request cap answer every
    request, in order, with the bytes it gets alone."""
    var cfg = _cfg()
    for n in [2, 16, 31, 32, 33, 100]:
        var stream = String()
        var want = String()
        for i in range(n):
            var req = (
                "GET /r"
                + String(i)
                + "?"
                + String("q") * (i % 7)
                + " HTTP/1.1\r\nHost: a\r\n\r\n"
            )
            stream += req
            want += _alone(req, cfg)
        assert_equal(_batched(stream, cfg), want, "batch of " + String(n))


def _check_pairs(cfg: ServerConfig, path: Int, label: String) raises:
    var preds = _keepalive_shapes()
    var succs = _all_shapes()
    var alone_p = List[String]()
    for p in preds:
        alone_p.append(_alone(p, cfg, path))
    var alone_s = List[String]()
    for s in succs:
        alone_s.append(_alone(s, cfg, path))
    for i in range(len(preds)):
        for j in range(len(succs)):
            var got = _batched(preds[i] + succs[j], cfg, path)
            assert_equal(
                got,
                alone_p[i] + alone_s[j],
                label + " pair " + String(i) + "," + String(j),
            )


def test_every_shape_after_every_shape() raises:
    """Each request shape gets the same answer as the second of a
    pipelined pair as it gets alone, behind every keep-alive shape, on
    both header-parse paths. Catches a request seeing the previous one's
    bytes, headers, body length, trailers, HEAD-ness or version, and a
    streamed or error answer landing out of place."""
    _check_pairs(_cfg(False), PLAIN, "plain")
    _check_pairs(_cfg(True), PLAIN, "plain minimal")


def test_every_shape_after_every_shape_on_other_readers() raises:
    """The same pairs through the cancel-aware, view and pre-received
    bytes entry points."""
    for path in [CANCEL, VIEW, FROM_BUF]:
        _check_pairs(_cfg(), path, _path_name(path))


def test_long_mixed_stream_in_both_orders() raises:
    """All keep-alive shapes back to back, then one closing request; the
    same again reversed. Three or more deep exposes offset drift that a
    pair cannot."""
    var cfg = _cfg()
    var ka = _keepalive_shapes()
    var closing = _closing_shapes()
    for path in [PLAIN, CANCEL, VIEW, FROM_BUF]:
        for k in range(len(closing)):
            var fwd = String()
            var fwd_want = String()
            var rev = String()
            var rev_want = String()
            for i in range(len(ka)):
                fwd += ka[i]
                fwd_want += _alone(ka[i], cfg, path)
                var r = ka[len(ka) - 1 - i]
                rev += r
                rev_want += _alone(r, cfg, path)
            var c = closing[k]
            # The last request and the one behind it answered as on a
            # fresh connection: where the last request closes, the one
            # behind it is never served.
            var tail = String("GET /never HTTP/1.1\r\nHost: a\r\n\r\n")
            var c_alone = _batched(c + tail, cfg, path)
            var label = _path_name(path) + " closing " + String(k)
            assert_equal(
                _batched(fwd + c + tail, cfg, path), fwd_want + c_alone, label
            )
            assert_equal(
                _batched(rev + c + tail, cfg, path), rev_want + c_alone, label
            )


def test_connection_close_mid_batch_stops_the_batch() raises:
    """A ``Connection: close`` request in the middle is answered with
    ``close`` and the requests behind it are not served."""
    var cfg = _cfg()
    var a = String("GET /a HTTP/1.1\r\nHost: a\r\n\r\n")
    var b = String("GET /b HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
    var c = String("GET /c HTTP/1.1\r\nHost: a\r\n\r\n")
    var w = _Wire()
    w.send(a + b + c)
    _pump(w, cfg)
    var got = w.text()
    assert_equal(got, _alone(a, cfg) + _alone(b, cfg))
    assert_true("Connection: close" in got)
    assert_false("/c" in got)
    assert_true(w.ch.should_close)
    w.close()


def test_first_pass_respects_request_cap() raises:
    """One readable pass answers at most 32 buffered requests; the rest
    follow after the flush, in order."""
    var cfg = _cfg()
    var h = FnHandler(_echo)
    var w = _Wire()
    var stream = String()
    var want = String()
    for i in range(72):
        var req = "GET /n" + String(i) + " HTTP/1.1\r\nHost: a\r\n\r\n"
        stream += req
        want += _alone(req, cfg)
    w.send(stream)
    _ = w.ch.on_readable(h, cfg)
    w.flush(cfg)
    assert_equal(_count(w.text(), "HTTP/1.1 200"), 64)
    _pump(w, cfg)
    assert_equal(w.text(), want)
    w.close()


def test_first_pass_respects_byte_cap() raises:
    """A pass stops adding responses once the queued bytes exceed 128 KiB:
    with ~20 KB responses the first flush carries the response that
    crossed the cap and no more."""
    var cfg = _cfg()
    var big = String("GET /big HTTP/1.1\r\nHost: a\r\n\r\n")
    var one = _alone(big, cfg)
    var size = one.byte_length()
    var expect_first = 131072 // size + 1
    var h = FnHandler(_echo)
    var w = _Wire()
    var stream = String()
    for _ in range(10):
        stream += big
    w.send(stream)
    _ = w.ch.on_readable(h, cfg)
    w.flush(cfg)
    assert_equal(_count(w.text(), "HTTP/1.1 200"), expect_first)
    _pump(w, cfg)
    var want = String()
    for _ in range(10):
        want += one
    assert_equal(w.text(), want)
    w.close()


def test_upgrade_request_waits_for_the_flush_and_is_then_served() raises:
    """A request carrying ``Upgrade`` ends the pass; once the earlier
    answers are flushed it and the requests behind it are served with
    the bytes they get alone."""
    var cfg = _cfg()
    var a = String("GET /a HTTP/1.1\r\nHost: a\r\n\r\n")
    var u = String("GET /u HTTP/1.1\r\nHost: a\r\nUpgrade: foo\r\n\r\n")
    var h = FnHandler(_echo)
    var w = _Wire()
    w.send(a + a + u + a)
    _ = w.ch.on_readable(h, cfg)
    w.flush(cfg)
    var first = w.text()
    assert_equal(first, _alone(a, cfg) + _alone(a, cfg))
    _pump(w, cfg)
    assert_equal(
        w.text(),
        _alone(a, cfg) + _alone(a, cfg) + _alone(u, cfg) + _alone(a, cfg),
    )
    w.close()


def test_streamed_answer_ends_the_pass_and_keeps_its_place() raises:
    """A streamed (chunked) answer is never held back for a later
    request: the pass ends at it, and the requests on either side are
    answered in order with the bytes they get alone."""
    var cfg = _cfg()
    var a = String("GET /a HTTP/1.1\r\nHost: a\r\n\r\n")
    var s = String("GET /stream HTTP/1.1\r\nHost: a\r\n\r\n")
    var got = _batched(a + a + s + a + s + s + a, cfg)
    var sa = _alone(s, cfg)
    assert_true("Transfer-Encoding: chunked" in sa)
    var aa = _alone(a, cfg)
    assert_equal(got, aa + aa + sa + aa + sa + sa + aa)


def test_static_batch_equals_requests_sent_alone() raises:
    """The pre-encoded fast path answers a pipelined GET/HEAD mix with
    the concatenation of its single answers, past the request cap."""
    var cfg = _cfg()
    var resp = precompute_response(
        status=200, content_type="text/plain", body="Hello, World!"
    )
    var get = String("GET / HTTP/1.1\r\nHost: a\r\n\r\n")
    var head = String("HEAD / HTTP/1.1\r\nHost: a\r\n\r\n")
    var post = String(
        "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nhello"
    )
    var shapes = List[String]()
    shapes.append(get)
    shapes.append(head)
    shapes.append(post)
    var alone = List[String]()
    for s in shapes:
        var w = _Wire()
        w.send(s)
        _pump_static(w, resp, cfg)
        alone.append(w.text())
        w.close()
    var stream = String()
    var want = String()
    for i in range(70):
        stream += shapes[i % 3]
        want += alone[i % 3]
    var w = _Wire()
    w.send(stream)
    _pump_static(w, resp, cfg)
    assert_equal(w.text(), want)
    w.close()


# ── Read side: split reads ───────────────────────────────────────────────────


def _split_parts() -> List[String]:
    """Only the first request has a body: on the batching reader a read
    that ends inside a later request's body takes a different path."""
    var s = List[String]()
    s.append(
        String("POST /first HTTP/1.1\r\nHost: a\r\nX-Tag: f\r\n")
        + "Content-Length: 40\r\n\r\n"
        + String("F") * 40
    )
    s.append("GET /g HTTP/1.1\r\nHost: a\r\nX-Tag: g\r\n\r\n")
    s.append("HEAD /h HTTP/1.1\r\nHost: a\r\n\r\n")
    s.append("GET /last HTTP/1.1\r\nHost: a\r\n\r\n")
    return s^


def _body_parts() -> List[String]:
    """Bodies in later requests, for the readers that serve one request
    per readable event."""
    var s = List[String]()
    s.append("GET /g HTTP/1.1\r\nHost: a\r\nX-Tag: g\r\n\r\n")
    s.append(
        "POST /p HTTP/1.1\r\nHost: a\r\nContent-Length: 12\r\n\r\npppppppppppp"
    )
    s.append(
        "POST /c HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n"
        "3\r\nccc\r\n0\r\nX-Trailer: t\r\n\r\n"
    )
    s.append("HEAD /h HTTP/1.1\r\nHost: a\r\n\r\n")
    s.append("POST /q HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\n\r\nqq")
    return s^


def _check_two_way_splits(
    parts: List[String], cfg: ServerConfig, path: Int
) raises:
    var joined = String()
    var want = String()
    for p in parts:
        joined += p
        want += _alone(p, cfg, path)
    var stream = _b(joined)
    for k in range(1, len(stream)):
        var w = _Wire(path)
        var head = List[UInt8](Span[UInt8](stream)[:k])
        var tail = List[UInt8](Span[UInt8](stream)[k:])
        w.send(String(unsafe_from_utf8=Span[UInt8](head)))
        _pump(w, cfg)
        w.send(String(unsafe_from_utf8=Span[UInt8](tail)))
        _pump(w, cfg)
        assert_equal(
            w.text(), want, _path_name(path) + " split at " + String(k)
        )
        w.close()


def test_every_two_way_split_gives_the_same_bytes() raises:
    """The stream cut at every byte position into two reads (the first
    request's body and every later request's head get cut) is answered
    exactly as when it arrives in one read."""
    _check_two_way_splits(_split_parts(), _cfg(False), PLAIN)
    _check_two_way_splits(_split_parts(), _cfg(True), PLAIN)


def test_every_two_way_split_on_other_readers() raises:
    """Same, with bodies in later requests, through the cancel-aware,
    view and pre-received bytes entry points."""
    for path in [CANCEL, VIEW, FROM_BUF]:
        _check_two_way_splits(_split_parts(), _cfg(), path)
        _check_two_way_splits(_body_parts(), _cfg(), path)


def test_byte_at_a_time_gives_the_same_bytes() raises:
    """One byte per read, the slowest client possible."""
    var cfg = _cfg()
    for path in [PLAIN, CANCEL, VIEW, FROM_BUF]:
        var parts = _split_parts() if path == PLAIN else _body_parts()
        var joined = String()
        var want = String()
        for p in parts:
            joined += p
            want += _alone(p, cfg, path)
        var stream = _b(joined)
        var w = _Wire(path)
        for i in range(len(stream)):
            var one = List[UInt8]()
            one.append(stream[i])
            w.send(String(unsafe_from_utf8=Span[UInt8](one)))
            _pump(w, cfg)
        assert_equal(w.text(), want, _path_name(path))
        w.close()


def test_expect_continue_after_a_flushed_request() raises:
    """A head with ``Expect: 100-continue`` that arrives after an earlier
    request was answered gets the interim, then the final answer, as it
    does on a fresh connection."""
    var cfg = _cfg()
    var a = String("GET /a HTTP/1.1\r\nHost: a\r\n\r\n")
    var head = String(
        "POST /e HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\n"
        "Content-Length: 4\r\n\r\n"
    )
    for path in [PLAIN, CANCEL, VIEW, FROM_BUF]:
        var fresh = _Wire(path)
        fresh.send(head)
        _pump(fresh, cfg)
        fresh.send("body")
        _pump(fresh, cfg)
        var want_e = fresh.text()
        fresh.close()
        assert_true(
            want_e.startswith("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200"),
            _path_name(path),
        )

        var w = _Wire(path)
        w.send(a)
        _pump(w, cfg)
        w.send(head)
        _pump(w, cfg)
        w.send("body")
        _pump(w, cfg)
        assert_equal(w.text(), _alone(a, cfg, path) + want_e, _path_name(path))
        w.close()


def test_expect_continue_with_body_in_the_batch_sends_no_interim() raises:
    """With the body already buffered no ``100 Continue`` is written."""
    var cfg = _cfg()
    var got = _batched(
        (
            "GET /a HTTP/1.1\r\nHost: a\r\n\r\n"
            "POST /e HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\n"
            "Content-Length: 4\r\n\r\nbody"
        ),
        cfg,
    )
    assert_false("100 Continue" in got)
    assert_equal(_count(got, "HTTP/1.1 200"), 2)
    assert_true("POST /e v=HTTP/1.1 tag= tr= len=4 body=body" in got)


# ── Limits count only the bytes not yet consumed ─────────────────────────────


def test_traffic_far_above_the_caps_on_one_connection() raises:
    """Many small requests whose total far exceeds the header and body
    caps are all served: the caps bound one request, not a connection."""
    var cfg = _cfg()
    cfg.max_header_size = 128
    cfg.max_body_size = 64
    var req = (
        String("POST /s HTTP/1.1\r\nHost: a\r\nContent-Length: 50\r\n\r\n")
        + String("s") * 50
    )
    for path in [PLAIN, CANCEL, VIEW, FROM_BUF]:
        var one = _alone(req, cfg, path)
        assert_true(one.startswith("HTTP/1.1 200"), _path_name(path))
        var w = _Wire(path)
        var want = String()
        for _ in range(20):
            # Each read stays under the buffered-bytes cap (128 + 64).
            w.send(req)
            _pump(w, cfg)
            want += one
        assert_equal(w.text(), want, _path_name(path))
        w.close()


def test_partial_head_behind_a_served_request_counts_alone() raises:
    """A served request plus 100 bytes of the next head, then 20 more:
    the next head (124 bytes) is under ``max_header_size`` (128) on its
    own, so no 431, and it is served once complete."""
    var cfg = _cfg()
    cfg.max_header_size = 128
    var a = (
        String("GET /a HTTP/1.1\r\nHost: a\r\nX-Pad: ")
        + String("p") * 60
        + "\r\n\r\n"
    )
    var nxt = (
        String("GET /n HTTP/1.1\r\nHost: a\r\nX-Tag: ")
        + String("t") * 87
        + "\r\n\r\n"
    )
    var nb = _b(nxt)
    assert_true(len(nb) <= 128)
    for path in [PLAIN, CANCEL, VIEW, FROM_BUF]:
        var w = _Wire(path)
        w.send(a + String(unsafe_from_utf8=Span[UInt8](nb)[:100]))
        _pump(w, cfg, poke=True)
        w.send(String(unsafe_from_utf8=Span[UInt8](nb)[100:120]))
        _pump(w, cfg, poke=True)
        w.send(String(unsafe_from_utf8=Span[UInt8](nb)[120:]))
        _pump(w, cfg, poke=True)
        assert_equal(
            w.text(),
            _alone(a, cfg, path) + _alone(nxt, cfg, path),
            _path_name(path),
        )
        w.close()


def test_partial_head_cap_boundary_is_position_independent() raises:
    """An unterminated head of exactly ``max_header_size`` bytes waits;
    one byte more is answered 431. Same verdict first on a connection
    and behind an answered request."""
    var cfg = _cfg()
    cfg.max_header_size = 128
    var a = String("GET /a HTTP/1.1\r\nHost: a\r\n\r\n")
    for path in [PLAIN, CANCEL, VIEW, FROM_BUF]:
        var label = _path_name(path)
        for extra in [0, 1]:
            var partial = String("GET /p HTTP/1.1\r\nX: ") + String("x") * (
                128 + extra - 20
            )
            assert_equal(partial.byte_length(), 128 + extra)

            var fresh = _Wire(path)
            fresh.send(partial)
            _pump(fresh, cfg, poke=True)
            var want = fresh.text()
            fresh.close()
            if extra == 0:
                assert_equal(want, "", label)
            else:
                assert_true(want.startswith("HTTP/1.1 431"), label)

            # Same read as the answered request.
            var w = _Wire(path)
            w.send(a + partial)
            _pump(w, cfg, poke=True)
            assert_equal(w.text(), _alone(a, cfg, path) + want, label)
            w.close()

            # A later read than the answered request.
            var w2 = _Wire(path)
            w2.send(a)
            _pump(w2, cfg)
            w2.send(partial)
            _pump(w2, cfg, poke=True)
            assert_equal(w2.text(), _alone(a, cfg, path) + want, label)
            w2.close()


def _post(path: String, n: Int) -> String:
    return (
        "POST "
        + path
        + " HTTP/1.1\r\nHost: a\r\nContent-Length: "
        + String(n)
        + "\r\n\r\n"
        + String("z") * n
    )


def test_buffered_bytes_cap_counts_only_unconsumed_bytes() raises:
    """Buffered bytes are capped at ``max_header_size + max_body_size``
    (128 + 128 = 256). A served request is not counted against the next
    one: the next request (169 bytes) arrives split over two reads whose
    total with the earlier request is far above 256, and is served."""
    var cfg = _cfg()
    cfg.max_header_size = 128
    cfg.max_body_size = 128
    var p = _post("/p", 120)
    var n = _post("/n", 120)
    var pb = _b(p)
    var nb = _b(n)
    # The cut falls inside the next head, so the first read is one whole
    # request plus an unterminated head.
    assert_true(len(pb) + 30 < 256)
    for path in [PLAIN, CANCEL, VIEW, FROM_BUF]:
        var w = _Wire(path)
        w.send(p + String(unsafe_from_utf8=Span[UInt8](nb)[:30]))
        _pump(w, cfg)
        w.send(String(unsafe_from_utf8=Span[UInt8](nb)[30:]))
        _pump(w, cfg)
        var want = _alone(p, cfg, path) + _alone(n, cfg, path)
        assert_equal(want.count("HTTP/1.1 200"), 2, _path_name(path))
        assert_equal(w.text(), want, _path_name(path))
        w.close()


def test_buffered_bytes_cap_boundary_is_position_independent() raises:
    """A read leaving exactly 256 unconsumed bytes is accepted, 257 is
    answered 413, whether it is the first read on the connection or
    arrives behind an answered request whose read also carried the first
    20 bytes of it."""
    var cfg = _cfg()
    cfg.max_header_size = 128
    cfg.max_body_size = 128
    var x = _post("/x", 100)
    var a = String("GET /a HTTP/1.1\r\nHost: a\r\n\r\n")
    for path in [PLAIN, CANCEL, VIEW, FROM_BUF]:
        var label = _path_name(path)
        for extra in [0, 1]:
            var fill = 256 + extra - x.byte_length()
            var chunk = _b(x + String("G") * fill)
            assert_equal(len(chunk), 256 + extra)

            var fresh = _Wire(path)
            fresh.send(String(unsafe_from_utf8=Span[UInt8](chunk)))
            _pump(fresh, cfg)
            var want = fresh.text()
            fresh.close()
            if extra == 0:
                assert_equal(want, _alone(x, cfg, path), label)
            else:
                assert_true(want.startswith("HTTP/1.1 413"), label)

            var w = _Wire(path)
            w.send(a + String(unsafe_from_utf8=Span[UInt8](chunk)[:20]))
            _pump(w, cfg)
            w.send(String(unsafe_from_utf8=Span[UInt8](chunk)[20:]))
            _pump(w, cfg)
            assert_equal(w.text(), _alone(a, cfg, path) + want, label)
            w.close()


def test_one_read_over_the_buffered_cap_is_rejected_whole() raises:
    """The buffered-bytes cap applies to everything not yet consumed,
    whole pipelined requests included: two 3000-byte POSTs read at once
    (above 1024 + 4096) get a single 413 and the connection closes."""
    var cfg = _cfg()
    cfg.max_body_size = 4096
    var p = _post("/p", 3000)
    for path in [PLAIN, CANCEL, VIEW, FROM_BUF]:
        var got = _batched(p + p, cfg, path)
        assert_true(got.startswith("HTTP/1.1 413"), _path_name(path))
        assert_equal(_count(got, "HTTP/1.1 "), 1, _path_name(path))
        assert_true("Connection: close" in got, _path_name(path))
        # Each alone fits.
        assert_true(
            _alone(p, cfg, path).startswith("HTTP/1.1 200"), _path_name(path)
        )


# ── Buffer release ───────────────────────────────────────────────────────────


def test_fully_consumed_batch_releases_the_read_buffer() raises:
    """After pipelined requests are consumed and answered the connection
    holds no read buffer, so an idle keep-alive connection costs none."""
    var cfg = _cfg()
    for path in [PLAIN, CANCEL, VIEW, FROM_BUF]:
        var w = _Wire(path)
        var stream = String()
        for i in range(40):
            stream += "GET /k" + String(i) + " HTTP/1.1\r\nHost: a\r\n\r\n"
        stream += _post("/p", 3000)
        w.send(stream)
        _pump(w, cfg)
        assert_equal(_count(w.text(), "HTTP/1.1 200"), 41, _path_name(path))
        assert_equal(w.ch.state, STATE_READING)
        assert_equal(len(w.ch.read_buf), 0, _path_name(path))
        assert_true(w.ch.read_buf.capacity() <= 16384, _path_name(path))
        w.close()


# ── Date per pass ────────────────────────────────────────────────────────────

comptime _OLD_DATE = "Thu, 01 Jan 1970 00:00:00 GMT"


def _age_date(mut ch: ConnHandle):
    """Make the connection's cached ``Date`` stale and recognisable."""
    var old = _b(_OLD_DATE)
    for i in range(len(old)):
        ch._date_cache._buf[23 + i] = old[i]
    ch._date_cache._epoch_second = 0


def _dates(mut w: _Wire) -> List[String]:
    """The ``Date`` value of every response the client has received."""
    w.drain_client()
    var s = String(unsafe_from_utf8=Span[UInt8](w.got))
    var out = List[String]()
    var at = s.find("\r\nDate: ").or_else(-1)
    while at >= 0:
        var start = at + 8
        out.append(String(s[byte = start : start + 29]))
        at = s.find("\r\nDate: ", start).or_else(-1)
    return out^


def test_pipelined_pass_reads_the_date_once() raises:
    """Every response of one pass carries the ``Date`` read for its first
    response; the next pass reads the clock again."""
    var cfg = _cfg()
    var w = _Wire()
    _age_date(w.ch)
    var req = "GET /a HTTP/1.1\r\nHost: a\r\n\r\n"
    w.send(req + req + req)
    _read_once(w, cfg)
    w.flush(cfg)
    var first = _dates(w)
    assert_equal(len(first), 3)
    assert_true(first[0] != _OLD_DATE)
    assert_equal(first[1], first[0])
    assert_equal(first[2], first[0])
    _age_date(w.ch)
    w.send(req + req)
    _read_once(w, cfg)
    w.flush(cfg)
    var all = _dates(w)
    assert_equal(len(all), 5)
    assert_true(all[3] != _OLD_DATE)
    assert_true(all[4] != _OLD_DATE)
    w.close()


def test_error_inside_a_pass_carries_the_pass_date() raises:
    """An error answered as a later response of a pass reuses its Date."""
    var cfg = _cfg()
    var w = _Wire()
    _age_date(w.ch)
    w.send(
        "GET /a HTTP/1.1\r\nHost: a\r\n\r\nPOST /b HTTP/1.1\r\nHost:"
        " a\r\nContent-Length: x\r\n\r\n"
    )
    _read_once(w, cfg)
    w.flush(cfg)
    var t = w.text()
    assert_true(t.find("HTTP/1.1 400 ").or_else(-1) > 0, t)
    var d = _dates(w)
    assert_equal(len(d), 2)
    assert_true(d[0] != _OLD_DATE)
    assert_equal(d[1], d[0])
    w.close()


def test_date_is_reused_only_inside_a_pass() raises:
    """Outside a pass every response refreshes the Date."""
    var w = _Wire()
    w.ch.batch_pass = True
    w.ch.date_read_in_pass = True
    _age_date(w.ch)
    w.ch._refresh_date()
    assert_equal(w.ch._date_cache.current_string(), _OLD_DATE)
    w.ch.batch_pass = False
    w.ch._refresh_date()
    assert_true(w.ch._date_cache.current_string() != _OLD_DATE)
    w.close()
    var cfg = _cfg()
    for path in [CANCEL, VIEW, FROM_BUF]:
        var v = _Wire(path)
        for _ in range(2):
            _age_date(v.ch)
            v.send("GET /a HTTP/1.1\r\nHost: a\r\n\r\n")
            _read_once(v, cfg)
            v.flush(cfg)
        var d = _dates(v)
        assert_equal(len(d), 2, _path_name(path))
        assert_true(d[0] != _OLD_DATE, _path_name(path))
        assert_true(d[1] != _OLD_DATE, _path_name(path))
        v.close()


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
