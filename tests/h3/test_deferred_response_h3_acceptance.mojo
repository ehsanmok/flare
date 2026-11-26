"""G1 acceptance: deferred responses over HTTP/3 (``serve_http3``).

The same ``defer(p)`` handler shape as on h1/h2, served by
``HttpServer.serve_http3`` running in-process on an OS thread, driven by
flare's own QUIC + HTTP/3 client over loopback. Each test ``Pending``
parks on its own pipe; the test writes the pipes in a chosen order.

Checked:

- many requests multiplexed on one QUIC connection park at once and
  complete in a shuffled order with the right bodies (one 20 KB body
  forces re-parks); a plain request on the same connection answers
  while they are parked;
- a client RESET_STREAM/STOP_SENDING (``cancel_stream``) releases that
  one parked stream exactly once with ``PEER_CLOSED`` and is never
  answered, while a sibling stream still completes;
- closing the QUIC connection releases every parked stream once;
- ``handler_timeout_ms`` releases a parked stream once with ``TIMEOUT``
  (status 503 or 504: sketch section 9 leaves it open);
- the per-worker limit answers 503 with ``Retry-After`` on that stream
  and never polls the refused ``Pending``;
- ``ParkStats`` conservation at rest.

Needs the rustls QUIC shim (``build-rustls-quic``) like the other h3
end-to-end tests.
"""

from std.atomic import Atomic
from std.ffi import c_int, external_call
from std.memory import Layout, Pointer, alloc
from std.pathlib import Path
from std.testing import TestSuite, assert_equal, assert_false, assert_true

from flare.http import HttpServer, Request, Response, ServerConfig, ok
from flare.http.cancel import CancelReason
from flare.http.deferred import Park, ParkStats, Pending, Poll, defer
from flare.http.handler import Handler
from flare.http3 import Http3ClientConnection, Http3Response
from flare.net import IpAddr, SocketAddr
from flare.qpack import QpackHeader
from flare.quic.client import QuicClientConnection
from flare.quic.server import QuicServerConfig
from flare.runtime._libc_time import libc_nanosleep_ms
from flare.runtime._thread import ThreadHandle
from flare.tls import RustlsQuicConnector


comptime _FIXDIR: String = "tests/tls/fixtures/rustls-quic-client/"

comptime _I64P = Pointer[Scalar[DType.int64], MutUntrackedOrigin]
comptime _Opaque = Pointer[UInt8, MutUntrackedOrigin]

comptime C_POLLS = 0
comptime C_REL = 1
comptime C_REL_NONE = 2  # + CancelReason
comptime C_VIOL = 7
comptime C_IDS = 16
comptime _MAX_IDS = 128


def _ctr_new() -> Int:
    var n = C_IDS + 3 * _MAX_IDS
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


def _id_polls(base: Int, id: Int) -> Int:
    return _ld(base, C_IDS + 3 * id)


def _id_releases(base: Int, id: Int) -> Int:
    return _ld(base, C_IDS + 3 * id + 1)


def _id_reason(base: Int, id: Int) -> Int:
    return _ld(base, C_IDS + 3 * id + 2) - 1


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


def _fd_table_new() -> Int:
    var p = alloc(Layout[Int64](count=_MAX_IDS)).unsafe_leak()
    for i in range(_MAX_IDS):
        p[unsafe_offset=i] = Int64(-1)
    return Int(p)


def _perm(n: Int, seed: Int) -> List[Int]:
    var out = List[Int](capacity=n)
    for i in range(n):
        out.append(i)
    var s = UInt64(seed) * 6364136223846793005 + 1442695040888963407
    var i = n - 1
    while i > 0:
        s = s * 6364136223846793005 + 1442695040888963407
        var j = Int((s >> 33) % UInt64(i + 1))
        var t = out[i]
        out[i] = out[j]
        out[j] = t
        i -= 1
    return out^


def _value_for(id: Int) -> String:
    var v = String("h3-") + String(id)
    if id == 3:
        v += String("-") + String("z") * 20_000
    return v^


# ── Test Pending: park on an owned pipe read end, body = bytes to EOF ───────


struct _PipeGet(Pending):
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
        _ = _add(self.ctr, C_POLLS)
        _ = _add(self.ctr, C_IDS + 3 * self.id)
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
            var resp = ok(String(unsafe_from_utf8=Span[UInt8, _](self.body)))
            return Poll.ready(resp^)
        if len(self.body) + n > 1024 * 1024:
            raise Error("reply too large")
        for i in range(n):
            self.body.append(buf[i])
        return Poll.readable(c_int(self.fd))

    def release(mut self, reason: Int):
        if self.released:
            _ = _add(self.ctr, C_VIOL)
            return
        self.released = True
        _ = _add(self.ctr, C_REL)
        if reason >= 0 and reason <= 4:
            _ = _add(self.ctr, C_REL_NONE + reason)
        if _add(self.ctr, C_IDS + 3 * self.id + 1) != 0:
            _ = _add(self.ctr, C_VIOL)
        Atomic[Int64].store(
            _cell(self.ctr, C_IDS + 3 * self.id + 2), Int64(reason + 1)
        )
        _fd_close(self.fd)
        self.fd = -1


@fieldwise_init
struct _App(Copyable, Handler):
    var ctr: Int
    var fds: Int

    def serve(self, req: Request) raises -> Response:
        if req.url == "/plain":
            return ok("plain")
        if req.url.startswith("/d/"):
            var id = atol(String(req.url[byte=3:]))
            if id < 0 or id >= _MAX_IDS:
                return Response(status=400)
            var fd = Int(Atomic[Int64].load(_cell(self.fds, id)))
            return defer(_PipeGet(self.ctr, id, fd))
        return Response(status=404)


# ── Server on an OS thread ───────────────────────────────────────────────────


struct _Run(Movable):
    var srv: Int
    var app: _App
    var started: Int  # heap Int64 cell: 1 once the serve thread copied `self`

    def __init__(out self, srv: Int, var app: _App):
        self.srv = srv
        self.app = app^
        self.started = _ctr_new()


def _wait_started(run: _Run) raises:
    """The caller's `_Run` may end its lifetime after this returns, so the
    serve thread copies what it needs first and then signals."""
    for _ in range(5_000):
        if _ld(run.started, 0) == 1:
            _ = libc_nanosleep_ms(100)
            return
        _ = libc_nanosleep_ms(1)
    raise Error("serve thread did not start")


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
        print("deferred h3 acceptance: serve_http3 raised:", e)
    return _null()


def _alpn() -> List[String]:
    var a = List[String]()
    a.append(String("h3"))
    return a^


def _bind(var cfg: ServerConfig = ServerConfig()) raises -> HttpServer:
    var q = QuicServerConfig()
    q.host = String("127.0.0.1")
    q.port = UInt16(0)
    q.rustls_config.cert_chain_pem = Path(_FIXDIR + "cert.pem").read_text()
    q.rustls_config.private_key_pem = Path(_FIXDIR + "key.pem").read_text()
    q.rustls_config.alpn_protocols = _alpn()
    return HttpServer.bind_with_http3(
        SocketAddr(IpAddr.localhost(), UInt16(0)), q^, cfg^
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
    var retry_after: String

    def __init__(out self, status: Int, body: String, retry_after: String):
        self.status = status
        self.body = body
        self.retry_after = retry_after


def _collect(
    mut h3: Http3ClientConnection,
    sids: List[UInt64],
    mut got: Dict[Int, _Got],
    ms: Int = 15_000,
) raises -> Bool:
    """Drive the client until every stream in ``sids`` has a response."""
    var waited = 0
    while waited < ms:
        _ = h3.poll_responses(10)
        waited += 10
        var all = True
        for s in sids:
            if Int(s) in got:
                continue
            var r: Optional[Http3Response]
            try:
                r = h3.take_if_complete(s)
            except:
                got[Int(s)] = _Got(-1, "", "")
                continue
            if r:
                var resp = r.value().copy()
                var ra = String("")
                for h in resp.headers:
                    if h.name == "retry-after":
                        ra = h.value
                got[Int(s)] = _Got(
                    resp.status,
                    String(unsafe_from_utf8=Span[UInt8, _](resp.body)),
                    ra,
                )
            else:
                all = False
        if all:
            return True
    return False


def _pump_until(
    mut h3: Http3ClientConnection,
    srv: HttpServer,
    parked: Int,
    ms: Int = 10_000,
) raises -> Bool:
    var waited = 0
    while waited < ms:
        if srv.park_stats().parked == parked:
            return True
        _ = h3.poll_responses(10)
        waited += 10
    return srv.park_stats().parked == parked


def _pump_ctr(
    mut h3: Http3ClientConnection,
    ctr: Int,
    i: Int,
    target: Int,
    ms: Int = 10_000,
) raises -> Bool:
    var waited = 0
    while waited < ms:
        if _ld(ctr, i) >= target:
            return True
        _ = h3.poll_responses(10)
        waited += 10
    return _ld(ctr, i) >= target


# ── Tests ────────────────────────────────────────────────────────────────────


def test_deferred_h3_streams_complete_out_of_order() raises:
    comptime N = 24
    var ctr = _ctr_new()
    var tbl = _fd_table_new()
    var wfds = List[Int]()
    for i in range(N):
        var p = _pipe()
        Atomic[Int64].store(_cell(tbl, i), Int64(p[0]))
        wfds.append(p[1])
    var srv = _bind()
    var addr = srv.local_http3_addr()
    var run = _Run(Int(Pointer[HttpServer, _](to=srv)), _App(ctr, tbl))
    var th = ThreadHandle.spawn_os[_serve_entry](
        _Opaque(unsafe_from_address=Int(Pointer[_Run, _](to=run)))
    )
    _wait_started(run)
    var h3 = _client(addr)
    var sids = List[UInt64]()
    for i in range(N):
        sids.append(_get(h3, String("/d/") + String(i)))
    var parked = _pump_until(h3, srv, N)
    var mid = srv.park_stats()
    var got = Dict[Int, _Got]()
    var plain_sid = _get(h3, "/plain")
    var plain_ok = _collect(h3, [plain_sid], got, 5_000)
    var order = _perm(N, 5)
    for k in range(N):
        _fd_write(wfds[order[k]], _value_for(order[k]))
        _fd_close(wfds[order[k]])
    var all = _collect(h3, sids, got)
    _ = _pump_ctr(h3, ctr, C_REL, N)
    h3.close()
    _ = srv.drain(timeout_ms=0)
    th.join()
    var st = srv.park_stats()
    assert_true(parked, "h3 requests were not all parked at once")
    assert_equal(mid.parked, N)
    assert_true(plain_ok)
    assert_equal(got[Int(plain_sid)].status, 200)
    assert_true(all, "not every deferred h3 stream got a response")
    for i in range(N):
        var g = got[Int(sids[i])].copy()
        assert_equal(g.status, 200)
        assert_equal(g.body, _value_for(i))
        assert_equal(_id_releases(ctr, i), 1)
        assert_equal(_id_reason(ctr, i), CancelReason.NONE)
    assert_true(_id_polls(ctr, 3) > 3, "20 KB body did not re-park")
    assert_equal(st.completed, N)
    assert_equal(st.parked, 0)
    _assert_conserved(st)
    assert_equal(_ld(ctr, C_VIOL), 0)


def test_deferred_h3_reset_stream_releases_one_stream() raises:
    var ctr = _ctr_new()
    var tbl = _fd_table_new()
    var wfds = List[Int]()
    for i in range(2):
        var p = _pipe()
        Atomic[Int64].store(_cell(tbl, i), Int64(p[0]))
        wfds.append(p[1])
    var srv = _bind()
    var addr = srv.local_http3_addr()
    var run = _Run(Int(Pointer[HttpServer, _](to=srv)), _App(ctr, tbl))
    var th = ThreadHandle.spawn_os[_serve_entry](
        _Opaque(unsafe_from_address=Int(Pointer[_Run, _](to=run)))
    )
    _wait_started(run)
    var h3 = _client(addr)
    var a = _get(h3, "/d/0")
    var b = _get(h3, "/d/1")
    var parked = _pump_until(h3, srv, 2)
    h3.quic.cancel_stream(a)  # STOP_SENDING + RESET_STREAM
    var released = _pump_ctr(h3, ctr, C_REL, 1)
    _fd_write(wfds[1], "sibling")
    _fd_close(wfds[1])
    var got = Dict[Int, _Got]()
    var sib = _collect(h3, [b], got)
    _ = _pump_ctr(h3, ctr, C_REL, 2)
    h3.close()
    _ = srv.drain(timeout_ms=0)
    th.join()
    _fd_close(wfds[0])
    var st = srv.park_stats()
    assert_true(parked)
    assert_true(released, "RESET_STREAM did not release the parked stream")
    assert_true(sib, "sibling stream did not complete")
    assert_equal(got[Int(b)].status, 200)
    assert_equal(got[Int(b)].body, "sibling")
    assert_equal(_id_releases(ctr, 0), 1)
    assert_equal(_id_reason(ctr, 0), CancelReason.PEER_CLOSED)
    assert_equal(_id_polls(ctr, 0), 1, "reset stream polled again")
    assert_equal(_id_reason(ctr, 1), CancelReason.NONE)
    assert_equal(st.released_peer, 1)
    assert_equal(st.completed, 1)
    assert_equal(st.parked, 0)
    _assert_conserved(st)


def test_deferred_h3_connection_close_releases_parked_streams() raises:
    var ctr = _ctr_new()
    var tbl = _fd_table_new()
    var wfds = List[Int]()
    for i in range(3):
        var p = _pipe()
        Atomic[Int64].store(_cell(tbl, i), Int64(p[0]))
        wfds.append(p[1])
    var srv = _bind()
    var addr = srv.local_http3_addr()
    var run = _Run(Int(Pointer[HttpServer, _](to=srv)), _App(ctr, tbl))
    var th = ThreadHandle.spawn_os[_serve_entry](
        _Opaque(unsafe_from_address=Int(Pointer[_Run, _](to=run)))
    )
    _wait_started(run)
    var h3 = _client(addr)
    for i in range(3):
        _ = _get(h3, String("/d/") + String(i))
    var parked = _pump_until(h3, srv, 3)
    h3.close()  # QUIC CONNECTION_CLOSE
    var released = False
    for _ in range(10_000):
        if _ld(ctr, C_REL) >= 3:
            released = True
            break
        _ = libc_nanosleep_ms(1)
    _ = libc_nanosleep_ms(100)
    _ = srv.drain(timeout_ms=0)
    th.join()
    for i in range(3):
        _fd_close(wfds[i])
    var st = srv.park_stats()
    assert_true(parked)
    assert_true(released, "QUIC close did not release the parked streams")
    assert_equal(_ld(ctr, C_REL), 3)
    for i in range(3):
        assert_equal(_id_releases(ctr, i), 1)
        assert_equal(_id_reason(ctr, i), CancelReason.PEER_CLOSED)
    assert_equal(st.released_peer, 3)
    assert_equal(st.parked, 0)
    _assert_conserved(st)


def test_deferred_h3_deadline_releases_once() raises:
    var ctr = _ctr_new()
    var tbl = _fd_table_new()
    var p = _pipe()
    Atomic[Int64].store(_cell(tbl, 0), Int64(p[0]))
    var srv = _bind(ServerConfig(handler_timeout_ms=300))
    var addr = srv.local_http3_addr()
    var run = _Run(Int(Pointer[HttpServer, _](to=srv)), _App(ctr, tbl))
    var th = ThreadHandle.spawn_os[_serve_entry](
        _Opaque(unsafe_from_address=Int(Pointer[_Run, _](to=run)))
    )
    _wait_started(run)
    var h3 = _client(addr)
    var s = _get(h3, "/d/0")
    var got = Dict[Int, _Got]()
    var answered = _collect(h3, [s], got, 10_000)
    _ = _pump_ctr(h3, ctr, C_REL, 1)
    h3.close()
    _ = srv.drain(timeout_ms=0)
    th.join()
    _fd_close(p[1])
    var st = srv.park_stats()
    assert_true(answered, "no response after the parked deadline")
    var status = got[Int(s)].status
    assert_true(status == 504 or status == 503, "deadline: " + String(status))
    assert_equal(_id_releases(ctr, 0), 1)
    assert_equal(_id_reason(ctr, 0), CancelReason.TIMEOUT)
    assert_equal(st.released_timeout, 1)
    assert_equal(st.parked, 0)
    _assert_conserved(st)


def test_deferred_h3_per_worker_limit_returns_503() raises:
    var ctr = _ctr_new()
    var tbl = _fd_table_new()
    var wfds = List[Int]()
    for i in range(3):
        var p = _pipe()
        Atomic[Int64].store(_cell(tbl, i), Int64(p[0]))
        wfds.append(p[1])
    var srv = _bind(
        ServerConfig(max_parked_per_worker=2, max_parked_per_conn=2)
    )
    var addr = srv.local_http3_addr()
    var run = _Run(Int(Pointer[HttpServer, _](to=srv)), _App(ctr, tbl))
    var th = ThreadHandle.spawn_os[_serve_entry](
        _Opaque(unsafe_from_address=Int(Pointer[_Run, _](to=run)))
    )
    _wait_started(run)
    var h3 = _client(addr)
    var s0 = _get(h3, "/d/0")
    var s1 = _get(h3, "/d/1")
    var parked = _pump_until(h3, srv, 2)
    var s2 = _get(h3, "/d/2")
    var got = Dict[Int, _Got]()
    var refused = _collect(h3, [s2], got, 10_000)
    var mid = srv.park_stats()
    for k in range(2):
        _fd_write(wfds[k], _value_for(k))
        _fd_close(wfds[k])
    var done = _collect(h3, [s0, s1], got)
    _ = _pump_ctr(h3, ctr, C_REL, 3)
    h3.close()
    _ = srv.drain(timeout_ms=0)
    th.join()
    _fd_close(wfds[2])
    var st = srv.park_stats()
    assert_true(parked)
    assert_true(refused)
    assert_equal(got[Int(s2)].status, 503)
    assert_equal(got[Int(s2)].retry_after, "1")
    assert_equal(got[Int(s2)].body, "")
    assert_equal(mid.rejected, 1)
    assert_true(done)
    assert_equal(got[Int(s0)].body, _value_for(0))
    assert_equal(got[Int(s1)].body, _value_for(1))
    assert_equal(_id_polls(ctr, 2), 0)
    assert_equal(_id_releases(ctr, 2), 1)
    assert_equal(_id_reason(ctr, 2), CancelReason.REJECTED)
    assert_equal(st.rejected, 1)
    assert_equal(st.completed, 2)
    assert_equal(st.parked, 0)
    _assert_conserved(st)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
