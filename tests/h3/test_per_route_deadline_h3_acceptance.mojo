"""G8 acceptance: a per-route deadline for deferred requests over HTTP/3.

The h3 twin of ``tests/http/test_per_route_deadline_acceptance.mojo``:
``defer(p, deadline_ms=N)`` under ``serve_http3``, driven by flare's own
QUIC + HTTP/3 client over loopback. The effective deadline is
``min(N, handler_timeout_ms)``, measured from the park; on expiry that
stream answers 504 with an empty body, ``release`` runs once with
``TIMEOUT`` and ``ParkStats.released_timeout`` counts it. Sibling streams
and the QUIC connection are unaffected.

The only use of the new keyword is the single ``defer(..., deadline_ms=)``
call in ``_App.serve``. Timing windows as in the h1/h2 file: no earlier
than the deadline, no later than deadline + ``_TICK_MS`` + ``_SLACK_MS``
(the client polls in 10 ms steps, inside the slack).

Needs the rustls QUIC shim (``build-rustls-quic``) like the other h3
end-to-end tests.
"""

from std.atomic import Atomic
from std.ffi import c_int, external_call
from std.memory import Layout, Pointer, alloc
from std.pathlib import Path
from std.testing import TestSuite, assert_equal, assert_true

from flare.http import HttpServer, Request, Response, ServerConfig, ok
from flare.http.cancel import CancelReason
from flare.http.deferred import Park, ParkStats, Pending, Poll, defer
from flare.http.handler import Handler
from flare.http3 import Http3ClientConnection, Http3Response
from flare.net import IpAddr, SocketAddr
from flare.qpack import QpackHeader
from flare.quic.client import QuicClientConnection
from flare.quic.server import QuicServerConfig
from flare.runtime._libc_time import libc_nanosleep_ms, monotonic_now_ms
from flare.runtime._thread import ThreadHandle
from flare.tls import RustlsQuicConnector


comptime _FIXDIR: String = "tests/tls/fixtures/rustls-quic-client/"
comptime _TICK_MS = 100
comptime _SLACK_MS = 150
comptime _LONG_HANDLER_MS = 30_000
comptime _CLIENT_WAIT_MS = 3_000

comptime _I64P = Pointer[Scalar[DType.int64], MutUntrackedOrigin]
comptime _Opaque = Pointer[UInt8, MutUntrackedOrigin]

comptime C_REL = 1
comptime C_VIOL = 7
comptime C_IDS = 16
comptime _STRIDE = 3  # per id: polls, releases, reason + 1
comptime _MAX_IDS = 16


def _ctr_new() -> Int:
    var n = C_IDS + _STRIDE * _MAX_IDS
    var p = alloc(Layout[Int64](count=n)).unsafe_leak()
    for i in range(n):
        p[unsafe_offset=i] = Int64(0)
    return Int(p)


def _cell(base: Int, i: Int) -> _I64P:
    return _I64P(unsafe_from_address=base + i * 8)


def _ld(base: Int, i: Int) -> Int:
    return Int(Atomic[Int64].load(_cell(base, i)))


def _add(base: Int, i: Int, v: Int = 1) -> Int:
    return Int(Atomic[Int64].fetch_add(_cell(base, i), Int64(v)))


def _id_releases(base: Int, id: Int) -> Int:
    return _ld(base, C_IDS + _STRIDE * id + 1)


def _id_reason(base: Int, id: Int) -> Int:
    return _ld(base, C_IDS + _STRIDE * id + 2) - 1


def _assert_conserved(st: ParkStats) raises:
    assert_equal(
        st.admitted,
        st.completed
        + st.released_peer
        + st.released_timeout
        + st.released_shutdown
        + st.released_error
        + st.parked,
        "ParkStats conservation identity broken",
    )


def _assert_window(elapsed: Int, deadline: Int, what: String) raises:
    assert_true(
        elapsed >= deadline - 1,
        what
        + ": answered early, "
        + String(elapsed)
        + " ms < "
        + String(deadline),
    )
    assert_true(
        elapsed <= deadline + _TICK_MS + _SLACK_MS,
        what
        + ": answered late, "
        + String(elapsed)
        + " ms for "
        + String(deadline),
    )


def _pipe() raises -> List[Int]:
    var fds = List[c_int](length=2, fill=0)
    if external_call["pipe", c_int](fds.unsafe_ptr()) != 0:
        raise Error("pipe() failed")
    return [Int(fds[0]), Int(fds[1])]


def _fd_write(fd: Int, s: String):
    var b = s.as_bytes()
    var off = 0
    while off < len(b):
        var n = external_call["write", Int](
            c_int(fd), b.unsafe_ptr().unsafe_offset(off), UInt(len(b) - off)
        )
        if n <= 0:
            return
        off += n


def _fd_close(fd: Int):
    if fd >= 0:
        _ = external_call["close", c_int](c_int(fd))


struct _Pipes(Movable):
    """``n`` pipes, read ends in an fd table the app reads. The test owns
    and closes both ends after the server stopped."""

    var tbl: Int
    var r: List[Int]
    var w: List[Int]

    def __init__(out self, n: Int) raises:
        var p = alloc(Layout[Int64](count=_MAX_IDS)).unsafe_leak()
        for i in range(_MAX_IDS):
            p[unsafe_offset=i] = Int64(-1)
        self.tbl = Int(p)
        self.r = List[Int]()
        self.w = List[Int]()
        for i in range(n):
            var fds = _pipe()
            Atomic[Int64].store(_cell(self.tbl, i), Int64(fds[0]))
            self.r.append(fds[0])
            self.w.append(fds[1])

    def finish(mut self, id: Int, body: String):
        _fd_write(self.w[id], body)
        _fd_close(self.w[id])
        self.w[id] = -1

    def close_all(mut self):
        for i in range(len(self.r)):
            _fd_close(self.r[i])
            _fd_close(self.w[i])
            self.r[i] = -1
            self.w[i] = -1


struct _Gate(Pending):
    var ctr: Int
    var id: Int
    var fd: Int
    var body: List[UInt8]
    var armed: Bool
    var released: Bool

    def __init__(out self, ctr: Int, id: Int, fd: Int):
        self.ctr = ctr
        self.id = id
        self.fd = fd
        self.body = List[UInt8]()
        self.armed = False
        self.released = False

    def poll(mut self, mut park: Park) raises -> Poll:
        if self.released:
            _ = _add(self.ctr, C_VIOL)
        _ = _add(self.ctr, C_IDS + _STRIDE * self.id)
        if not self.armed:
            self.armed = True
            return Poll.readable(c_int(self.fd))
        var buf = List[UInt8](length=4096, fill=0)
        var n = external_call["read", Int](
            c_int(self.fd), buf.unsafe_ptr(), UInt(4096)
        )
        if n < 0:
            raise Error("pipe read failed")
        if n == 0:
            return Poll.ready(
                ok(String(unsafe_from_utf8=Span[UInt8, _](self.body)))
            )
        if len(self.body) + n > 64 * 1024:
            raise Error("reply too large")
        for i in range(n):
            self.body.append(buf[i])
        return Poll.readable(c_int(self.fd))

    def release(mut self, reason: Int):
        if self.released:
            _ = _add(self.ctr, C_VIOL)
            return
        self.released = True
        var base = C_IDS + _STRIDE * self.id
        Atomic[Int64].store(_cell(self.ctr, base + 2), Int64(reason + 1))
        if reason < 0 or reason > 4:
            _ = _add(self.ctr, C_VIOL)
        if _add(self.ctr, base + 1) != 0:
            _ = _add(self.ctr, C_VIOL)
        _ = _add(self.ctr, C_REL)


def _seg(url: String, i: Int) -> String:
    var parts = url.split("/")
    if i + 1 < len(parts):
        return String(parts[i + 1])
    return String("")


@fieldwise_init
struct _App(Copyable, Handler):
    """``/plain``; ``/d/<id>`` parks with the server-wide bound;
    ``/t/<ms>/<id>`` parks with ``deadline_ms=<ms>``."""

    var ctr: Int
    var fds: Int

    def serve(self, req: Request) raises -> Response:
        var top = _seg(req.url, 0)
        if top == "plain":
            return ok("plain")
        if top == "d":
            var id = atol(_seg(req.url, 1))
            var fd = Int(Atomic[Int64].load(_cell(self.fds, id)))
            return defer(_Gate(self.ctr, id, fd))
        if top == "t":
            var ms = atol(_seg(req.url, 1))
            var id = atol(_seg(req.url, 2))
            var fd = Int(Atomic[Int64].load(_cell(self.fds, id)))
            return defer(_Gate(self.ctr, id, fd), deadline_ms=ms)
        return Response(status=404)


# ── Server on an OS thread ───────────────────────────────────────────────────


struct _Run(Movable):
    var srv: Int
    var app: _App
    var started: Int

    def __init__(out self, srv: Int, var app: _App):
        self.srv = srv
        self.app = app^
        self.started = _ctr_new()


def _null() -> _Opaque:
    var z = 0
    return _Opaque(unsafe_from_address=z)


def _serve_entry(arg: _Opaque) -> _Opaque:
    var run = arg.unsafe_bitcast[_Run]()
    var srv = Pointer[HttpServer, MutUntrackedOrigin](
        unsafe_from_address=run[].srv
    )
    var app = run[].app.copy()
    Atomic[Int64].store(_cell(run[].started, 0), Int64(1))
    try:
        srv[].serve_http3[_App](app^)
    except e:
        print("per-route deadline h3 acceptance: serve_http3 raised:", e)
    return _null()


def _start(mut run: _Run) raises -> ThreadHandle:
    var th = ThreadHandle.spawn_os[_serve_entry](
        _Opaque(unsafe_from_address=Int(Pointer[_Run, _](to=run)))
    )
    for _ in range(5_000):
        if _ld(run.started, 0) == 1:
            _ = libc_nanosleep_ms(100)
            return th^
        _ = libc_nanosleep_ms(1)
    raise Error("serve thread did not start")


def _alpn() -> List[String]:
    var a = List[String]()
    a.append(String("h3"))
    return a^


def _bind(handler_ms: Int) raises -> HttpServer:
    var q = QuicServerConfig()
    q.host = String("127.0.0.1")
    q.port = UInt16(0)
    q.rustls_config.cert_chain_pem = Path(_FIXDIR + "cert.pem").read_text()
    q.rustls_config.private_key_pem = Path(_FIXDIR + "key.pem").read_text()
    q.rustls_config.alpn_protocols = _alpn()
    return HttpServer.bind_with_http3(
        SocketAddr(IpAddr.localhost(), UInt16(0)),
        q^,
        ServerConfig(handler_timeout_ms=handler_ms),
    )


def _client(addr: SocketAddr) raises -> Http3ClientConnection:
    var connector = RustlsQuicConnector(
        Path(_FIXDIR + "ca.pem").read_text(), _alpn()
    )
    var quic = QuicClientConnection.start(addr, connector, String("localhost"))
    for _ in range(250):
        _ = quic.poll(timeout_ms=20)
        if quic.is_established():
            break
    if not quic.is_established():
        raise Error("h3 handshake did not complete")
    return Http3ClientConnection(quic^)


def _get(mut h3: Http3ClientConnection, path: String) raises -> UInt64:
    return h3.request(
        "GET", "https", "localhost", path, List[QpackHeader](), List[UInt8]()
    )


struct _Got(Copyable):
    var status: Int
    var body: String

    def __init__(out self, status: Int, body: String):
        self.status = status
        self.body = body


def _collect(
    mut h3: Http3ClientConnection,
    sids: List[UInt64],
    mut got: Dict[Int, _Got],
    ms: Int = _CLIENT_WAIT_MS,
) raises -> Bool:
    """Drive the client until every stream in ``sids`` has a response."""
    var t0 = monotonic_now_ms()
    while monotonic_now_ms() - t0 < ms:
        _ = h3.poll_responses(10)
        var all = True
        for s in sids:
            if Int(s) in got:
                continue
            var r: Optional[Http3Response]
            try:
                r = h3.take_if_complete(s)
            except:
                got[Int(s)] = _Got(-1, "")
                continue
            if r:
                var resp = r.value().copy()
                got[Int(s)] = _Got(
                    resp.status,
                    String(unsafe_from_utf8=Span[UInt8, _](resp.body)),
                )
            else:
                all = False
        if all:
            return True
    return False


def _pump_ms(mut h3: Http3ClientConnection, ms: Int) raises:
    var t0 = monotonic_now_ms()
    while monotonic_now_ms() - t0 < ms:
        _ = h3.poll_responses(10)


def _pump_parked(
    mut h3: Http3ClientConnection, srv: HttpServer, n: Int
) raises -> Bool:
    var t0 = monotonic_now_ms()
    while monotonic_now_ms() - t0 < _CLIENT_WAIT_MS:
        if srv.park_stats().parked == n:
            return True
        _ = h3.poll_responses(10)
    return srv.park_stats().parked == n


def _pump_released(
    mut h3: Http3ClientConnection, ctr: Int, n: Int
) raises -> Bool:
    var t0 = monotonic_now_ms()
    while monotonic_now_ms() - t0 < _CLIENT_WAIT_MS:
        if _ld(ctr, C_REL) >= n:
            return True
        _ = h3.poll_responses(10)
    return _ld(ctr, C_REL) >= n


def _shutdown(
    mut h3: Http3ClientConnection, mut srv: HttpServer, mut th: ThreadHandle
) raises:
    h3.close()
    _ = srv.drain(timeout_ms=0)
    th.join()


# ── Tests ────────────────────────────────────────────────────────────────────


def test_route_deadline_h3_stream_504_siblings_continue() raises:
    """On h3, ``deadline_ms=200`` under ``handler_timeout_ms=30000``
    answers 504 with an empty body between 200 ms and 200 ms plus one
    tick; a default-deadline sibling stream on the same QUIC connection
    stays parked and then completes."""
    var ctr = _ctr_new()
    var pipes = _Pipes(2)
    var srv = _bind(_LONG_HANDLER_MS)
    var addr = srv.local_http3_addr()
    var run = _Run(Int(Pointer[HttpServer, _](to=srv)), _App(ctr, pipes.tbl))
    var th = _start(run)
    var h3 = _client(addr)
    var sib = _get(h3, "/d/1")
    var parked_sib = _pump_parked(h3, srv, 1)
    var t0 = monotonic_now_ms()
    var s = _get(h3, "/t/200/0")
    var got = Dict[Int, _Got]()
    var answered = _collect(h3, [s], got)
    var elapsed = monotonic_now_ms() - t0
    var mid = srv.park_stats()
    var sib_released_mid = _id_releases(ctr, 1)
    pipes.finish(1, "sibling-h3")
    var sib_done = _collect(h3, [sib], got)
    _ = _pump_released(h3, ctr, 2)
    _shutdown(h3, srv, th)
    pipes.close_all()
    var st = srv.park_stats()
    assert_true(parked_sib)
    assert_true(answered, "no response on the h3 deadline stream")
    assert_equal(got[Int(s)].status, 504)
    assert_equal(got[Int(s)].body, "")
    _assert_window(elapsed, 200, "h3 deadline_ms=200")
    assert_equal(sib_released_mid, 0, "sibling released with the deadline")
    assert_equal(mid.parked, 1)
    assert_true(sib_done, "sibling stream did not complete")
    assert_equal(got[Int(sib)].status, 200)
    assert_equal(got[Int(sib)].body, "sibling-h3")
    assert_equal(_id_releases(ctr, 0), 1)
    assert_equal(_id_reason(ctr, 0), CancelReason.TIMEOUT)
    assert_equal(_id_releases(ctr, 1), 1)
    assert_equal(_id_reason(ctr, 1), CancelReason.NONE)
    assert_equal(st.released_timeout, 1)
    assert_equal(st.completed, 1)
    assert_equal(st.parked, 0)
    _assert_conserved(st)
    assert_equal(_ld(ctr, C_VIOL), 0)


def test_route_deadline_h3_is_clamped_to_handler_timeout() raises:
    """A ``deadline_ms=5000`` under ``handler_timeout_ms=300`` answers at
    300 ms."""
    var ctr = _ctr_new()
    var pipes = _Pipes(1)
    var srv = _bind(300)
    var addr = srv.local_http3_addr()
    var run = _Run(Int(Pointer[HttpServer, _](to=srv)), _App(ctr, pipes.tbl))
    var th = _start(run)
    var h3 = _client(addr)
    var t0 = monotonic_now_ms()
    var s = _get(h3, "/t/5000/0")
    var got = Dict[Int, _Got]()
    var answered = _collect(h3, [s], got)
    var elapsed = monotonic_now_ms() - t0
    _ = _pump_released(h3, ctr, 1)
    _shutdown(h3, srv, th)
    pipes.close_all()
    var st = srv.park_stats()
    assert_true(answered)
    assert_equal(got[Int(s)].status, 504)
    _assert_window(elapsed, 300, "h3 deadline_ms=5000 clamped to 300")
    assert_equal(_id_releases(ctr, 0), 1)
    assert_equal(_id_reason(ctr, 0), CancelReason.TIMEOUT)
    assert_equal(st.released_timeout, 1)
    assert_equal(st.parked, 0)
    _assert_conserved(st)


def test_route_deadline_h3_completion_before_deadline_wins() raises:
    """Completing before the deadline returns the Pending's own response,
    released once with ``NONE``; nothing fires once the deadline passes and
    the connection still serves a new stream."""
    var ctr = _ctr_new()
    var pipes = _Pipes(1)
    var srv = _bind(_LONG_HANDLER_MS)
    var addr = srv.local_http3_addr()
    var run = _Run(Int(Pointer[HttpServer, _](to=srv)), _App(ctr, pipes.tbl))
    var th = _start(run)
    var h3 = _client(addr)
    var s = _get(h3, "/t/400/0")
    var parked = _pump_parked(h3, srv, 1)
    _pump_ms(h3, 100)
    pipes.finish(0, "early-h3")
    var got = Dict[Int, _Got]()
    var done = _collect(h3, [s], got)
    _pump_ms(h3, 500)  # past the 400 ms deadline
    var p = _get(h3, "/plain")
    var plain = _collect(h3, [p], got)
    _shutdown(h3, srv, th)
    pipes.close_all()
    var st = srv.park_stats()
    assert_true(parked)
    assert_true(done)
    assert_equal(got[Int(s)].status, 200)
    assert_equal(got[Int(s)].body, "early-h3")
    assert_true(plain, "connection unusable after a met deadline")
    assert_equal(got[Int(p)].status, 200)
    assert_equal(_id_releases(ctr, 0), 1)
    assert_equal(_id_reason(ctr, 0), CancelReason.NONE)
    assert_equal(st.completed, 1)
    assert_equal(st.released_timeout, 0)
    assert_equal(st.parked, 0)
    _assert_conserved(st)
    assert_equal(_ld(ctr, C_VIOL), 0)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
