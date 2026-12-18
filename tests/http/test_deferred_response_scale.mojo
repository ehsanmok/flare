"""Deferred responses at scale: 10_000 parked requests on a mock fd server.

Each request's handler opens its own TCP connection to a mock upstream
(a forked child process), sends the key and returns ``defer(...)`` with a
``Pending`` that parks on that socket (``TcpStream.fd()``). The mock
collects all 10_000 upstream connections, waits for the test's go
signal, then answers them in a shuffled order and closes each one.

Because the mock does not answer anything until every upstream
connection exists, the test can only pass if the worker parks each
request instead of blocking on its upstream read. The test checks:

- all 10_000 are parked at once (``park_stats().parked``), and a plain
  route on a fresh connection answers while they are;
- every response body matches its key, whatever the completion order
  (one in seven bodies is 6 KB, so its ``Pending`` re-parks);
- at rest: ``parked == 0``, ``completed == 10_000``, the conservation
  identity holds, and each request was released exactly once with
  ``CancelReason.NONE``.

Precondition: about 30_000 fds in this process. ``RLIMIT_NOFILE`` is
raised to 65_536 (and restored afterwards); if the hard limit is lower
the test prints an explicit SKIP line and returns.
"""

from std.atomic import Atomic
from std.ffi import c_int, external_call
from std.memory import Layout, Pointer, alloc, stack_allocation
from std.sys.info import CompilationTarget
from std.testing import TestSuite, assert_equal, assert_true

from flare.http import HttpServer, Request, Response, ServerConfig, ok
from flare.http.cancel import CancelReason
from flare.http.deferred import Park, ParkStats, Pending, Poll, defer
from flare.http.handler import Handler
from flare.net import SocketAddr
from flare.runtime._libc_time import libc_nanosleep_ms
from flare.runtime._thread import ThreadHandle
from flare.tcp import TcpListener, TcpStream
from flare.testing import kill_forked_server
from flare.utils import exit, fork


comptime N = 10_000
comptime _NOFILE = 65_536

comptime _I64P = Pointer[Scalar[DType.int64], MutUntrackedOrigin]
comptime _Opaque = Pointer[UInt8, MutUntrackedOrigin]

comptime C_POLLS = 0
comptime C_REL = 1
comptime C_REL_NONE = 2
comptime C_VIOL = 7
comptime C_IDS = 16


def _ctr_new() -> Int:
    var n = C_IDS + 3 * N
    var p = alloc(Layout[Int64](length=n)).unsafe_leak()
    for i in range(n):
        p[unsafe_offset=i] = Int64(0)
    return Int(p)


def _cell(base: Int, i: Int) -> _I64P:
    return _I64P(unsafe_from_address=base + i * 8)


def _ld(base: Int, i: Int) -> Int:
    return Int(Atomic[Int64].load(_cell(base, i)))


def _add(base: Int, i: Int, v: Int = 1) -> Int:
    return Int(Atomic[Int64].fetch_add(_cell(base, i), Int64(v)))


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


def _value_for(key: Int) -> String:
    var v = String("v") + String(key)
    if key % 7 == 0:
        v += String("u") * 6000
    return v^


# ── The upstream Pending (one TCP connection per request) ────────────────────


struct _Upstream(Pending):
    var ctr: Int
    var id: Int
    var conn: TcpStream
    var body: List[UInt8]
    var armed: Bool
    var released: Bool

    def __init__(out self, ctr: Int, id: Int, var conn: TcpStream):
        self.ctr = ctr
        self.id = id
        self.conn = conn^
        self.body = List[UInt8]()
        self.armed = False
        self.released = False

    def poll(mut self, mut park: Park) raises -> Poll:
        if self.released:
            _ = _add(self.ctr, C_VIOL)
        _ = _add(self.ctr, C_POLLS)
        _ = _add(self.ctr, C_IDS + 3 * self.id)
        if not self.armed:
            # First poll runs before any readiness: never read here.
            self.armed = True
            return Poll.readable(self.conn.fd())
        var buf = List[UInt8](length=4096, fill=0)
        var n = self.conn.read(buf.unsafe_ptr(), 4096)
        if n == 0:
            var resp = ok(String(unsafe_from_utf8=Span[UInt8, _](self.body)))
            return Poll.ready(resp^)
        if len(self.body) + n > 64 * 1024:
            raise Error("upstream reply too large")
        for i in range(n):
            self.body.append(buf[i])
        return Poll.readable(self.conn.fd())

    def release(mut self, reason: Int):
        if self.released:
            _ = _add(self.ctr, C_VIOL)
            return
        self.released = True
        _ = _add(self.ctr, C_REL)
        if reason == CancelReason.NONE:
            _ = _add(self.ctr, C_REL_NONE)
        if _add(self.ctr, C_IDS + 3 * self.id + 1) != 0:
            _ = _add(self.ctr, C_VIOL)
        Atomic[Int64].store(
            _cell(self.ctr, C_IDS + 3 * self.id + 2), Int64(reason + 1)
        )
        self.conn.close()


@fieldwise_init
struct _KvApp(Copyable, Handler):
    var ctr: Int
    var upstream_port: UInt16

    def serve(self, req: Request) raises -> Response:
        if req.url == "/health":
            return ok("up")
        if not req.url.startswith("/kv/"):
            return Response(status=404)
        var key = atol(String(req.url[byte=4:]))
        if key < 0 or key >= N:
            return Response(status=400)
        var conn = TcpStream.connect(SocketAddr.localhost(self.upstream_port))
        conn.write_all((String(key) + "\n").as_bytes())
        return defer(_Upstream(self.ctr, key, conn^))


# ── The mock upstream (forked child) ─────────────────────────────────────────


def _mock_child(mut listener: TcpListener, go_fd: Int, seed: Int):
    """Accept N connections, read each key, wait for go, answer shuffled."""
    try:
        var conns = List[TcpStream]()
        var keys = List[Int]()
        for _ in range(N):
            var c = listener.accept()
            c.set_recv_timeout(60_000)
            var line = String("")
            while not line.endswith("\n"):
                var b = List[UInt8](length=64, fill=0)
                var k = c.read(b.unsafe_ptr(), 64)
                if k <= 0:
                    break
                line += String(unsafe_from_utf8=Span[UInt8, _](b)[0:k])
            keys.append(atol(String(line.strip())))
            conns.append(c^)
        var one = List[UInt8](length=1, fill=0)
        _ = external_call["read", Int](c_int(go_fd), one.unsafe_ptr(), UInt(1))
        var order = _perm(N, seed)
        for i in range(N):
            var j = order[i]
            try:
                conns[j].write_all(_value_for(keys[j]).as_bytes())
            except:
                pass
            conns[j].close()
    except:
        pass


# ── In-process server thread ─────────────────────────────────────────────────


struct _Run(Movable):
    var srv: Int
    var app: _KvApp
    var started: Int  # heap Int64 cell: 1 once the serve thread copied `self`

    def __init__(out self, srv: Int, var app: _KvApp):
        self.srv = srv
        self.app = app^
        self.started = _ctr_new()


def _null() -> _Opaque:
    return _Opaque(unsafe_from_address=1)


def _serve_entry(arg: _Opaque) -> _Opaque:
    var run = arg.unsafe_bitcast[_Run]()
    var srv = Pointer[HttpServer, MutUntrackedOrigin](
        unsafe_from_address=run[].srv
    )
    # Copy out of the caller's `_Run` before signalling (see the wait below).
    var app = run[].app.copy()
    Atomic[Int64].store(_cell(run[].started, 0), Int64(1))
    try:
        srv[].serve(app^)
    except e:
        print("deferred scale test: serve raised:", e)
    return _null()


# ── h1 client helpers ────────────────────────────────────────────────────────


def _find(buf: List[UInt8], pat: String, start: Int = 0) -> Int:
    var p = pat.as_bytes()
    var i = start
    while i + len(p) <= len(buf):
        var hit = True
        for j in range(len(p)):
            if buf[i + j] != p[j]:
                hit = False
                break
        if hit:
            return i
        i += 1
    return -1


def _read_resp(mut c: TcpStream) -> List[String]:
    """Returns [status, body]; status "-1" on EOF / timeout."""
    var buf = List[UInt8]()
    var tmp = List[UInt8](length=16384, fill=0)
    var end = -1
    while end < 0:
        var n: Int
        try:
            n = c.read(tmp.unsafe_ptr(), 16384)
        except:
            return ["-1", ""]
        if n <= 0:
            return ["-1", ""]
        for i in range(n):
            buf.append(tmp[i])
        end = _find(buf, "\r\n\r\n")
    var head = String(unsafe_from_utf8=Span[UInt8, _](buf)[0:end]).lower()
    var status = String(head.split(" ")[1])
    var want = 0
    var at = head.find("content-length:").or_else(-1)
    if at >= 0:
        var rest = String(head[byte = at + 15 :])
        var eol = rest.find("\r\n").or_else(-1)
        if eol >= 0:
            var cut = String(rest[byte=:eol])
            rest = cut^
        try:
            want = atol(String(rest.strip()))
        except:
            return ["-1", ""]
    while len(buf) < end + 4 + want:
        var n: Int
        try:
            n = c.read(tmp.unsafe_ptr(), 16384)
        except:
            return ["-1", ""]
        if n <= 0:
            return ["-1", ""]
        for i in range(n):
            buf.append(tmp[i])
    var body = String(
        unsafe_from_utf8=Span[UInt8, _](buf)[end + 4 : end + 4 + want]
    )
    return [status, body]


def _rlimit_res() -> c_int:
    return c_int(7) if CompilationTarget.is_linux() else c_int(8)


def test_deferred_10k_parked_complete_in_any_order() raises:
    var lim = stack_allocation[2, UInt64]()
    _ = external_call["getrlimit", c_int](_rlimit_res(), lim)
    var soft = lim[unsafe_offset=0]
    var hard = lim[unsafe_offset=1]
    if hard < UInt64(_NOFILE):
        print(
            (
                "SKIP test_deferred_10k_parked_complete_in_any_order:"
                " RLIMIT_NOFILE hard limit"
            ),
            hard,
            "< 65536; raise it (ulimit -Hn) to run the 10k parked check",
        )
        return
    if soft < UInt64(_NOFILE):
        lim[unsafe_offset=0] = UInt64(_NOFILE)
        if external_call["setrlimit", c_int](_rlimit_res(), lim) != 0:
            print(
                "SKIP test_deferred_10k_parked_complete_in_any_order:"
                " setrlimit(RLIMIT_NOFILE, 65536) failed"
            )
            return

    var ctr = _ctr_new()
    var go = List[c_int](length=2, fill=0)
    if external_call["pipe", c_int](go.unsafe_ptr()) != 0:
        raise Error("pipe() failed")
    var mock = TcpListener.bind_with_options(SocketAddr.localhost(0), 4096)
    var mport = mock.local_addr().port
    var pid = fork()
    if pid < 0:
        raise Error("fork failed")
    if pid == 0:
        _mock_child(mock, Int(go[0]), 4242)
        exit()
    mock.close()

    var srv = HttpServer.bind(
        SocketAddr.localhost(0), ServerConfig(handler_timeout_ms=180_000)
    )
    var addr = srv.local_addr()
    var run = _Run(Int(Pointer[HttpServer, _](to=srv)), _KvApp(ctr, mport))
    var th = ThreadHandle.spawn_os[_serve_entry](
        _Opaque(unsafe_from_address=Int(Pointer[_Run, _](to=run)))
    )
    for _ in range(5_000):
        if _ld(run.started, 0) == 1:
            break
        _ = libc_nanosleep_ms(1)
    _ = libc_nanosleep_ms(50)

    var conns = List[TcpStream]()
    var send_err = 0
    for i in range(N):
        try:
            var c = TcpStream.connect(addr)
            c.set_recv_timeout(120_000)
            c.write_all(
                (
                    String("GET /kv/")
                    + String(i)
                    + " HTTP/1.1\r\nHost: x\r\n\r\n"
                ).as_bytes()
            )
            conns.append(c^)
        except:
            send_err += 1
            break
    var all_parked = False
    for _ in range(120_000):
        if srv.park_stats().parked == N:
            all_parked = True
            break
        _ = libc_nanosleep_ms(1)
    var mid = srv.park_stats()
    var health: List[String]
    try:
        var h = TcpStream.connect(addr)
        h.set_recv_timeout(10_000)
        h.write_all("GET /health HTTP/1.1\r\nHost: x\r\n\r\n".as_bytes())
        health = _read_resp(h)
        h.close()
    except:
        health = ["-1", ""]

    var g = List[UInt8](length=1, fill=103)
    _ = external_call["write", Int](go[1], g.unsafe_ptr(), UInt(1))
    var good = 0
    var first_bad = String("")
    for i in range(len(conns)):
        var r = _read_resp(conns[i])
        if r[0] == "200" and r[1] == _value_for(i):
            good += 1
        elif first_bad.byte_length() == 0:
            first_bad = String("key ") + String(i) + " status " + r[0]
        conns[i].close()
    for _ in range(30_000):
        if _ld(ctr, C_REL) >= N:
            break
        _ = libc_nanosleep_ms(1)
    _ = srv.drain(timeout_ms=0)
    th.join()
    kill_forked_server(pid)
    _ = external_call["close", c_int](go[0])
    _ = external_call["close", c_int](go[1])
    var st = srv.park_stats()
    lim[unsafe_offset=0] = soft
    _ = external_call["setrlimit", c_int](_rlimit_res(), lim)

    assert_equal(send_err, 0, "could not open all client connections")
    assert_true(all_parked, "not all 10k requests were parked at once")
    assert_equal(mid.parked, N)
    assert_equal(health[0], "200", "plain route blocked while 10k parked")
    assert_equal(health[1], "up")
    assert_equal(good, N, "wrong or missing body: " + first_bad)
    assert_equal(st.parked, 0)
    assert_equal(st.admitted, N)
    assert_equal(st.completed, N)
    assert_equal(st.rejected, 0)
    _assert_conserved(st)
    assert_equal(_ld(ctr, C_REL), N)
    assert_equal(_ld(ctr, C_REL_NONE), N)
    assert_equal(_ld(ctr, C_VIOL), 0)
    for i in range(N):
        assert_equal(_ld(ctr, C_IDS + 3 * i + 1), 1, "release count")
        assert_equal(
            _ld(ctr, C_IDS + 3 * i + 2) - 1, CancelReason.NONE, "release reason"
        )
    # The 6 KB bodies were read in several polls (re-park on the same fd).
    assert_true(_ld(ctr, C_IDS + 0) > 2)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
