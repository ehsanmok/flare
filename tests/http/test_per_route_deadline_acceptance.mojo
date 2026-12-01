"""G8 acceptance: a per-route deadline for deferred requests (h1 + h2).

Locked acceptance tests, written before the feature exists (story S022).
A handler returns ``defer(p, deadline_ms=N)``; the deadline runs from the
moment the request is parked, and the effective bound is
``min(N, handler_timeout_ms)``. On expiry the request answers 504 with an
empty body (``Connection: close`` on h1), ``release`` runs exactly once
with ``TIMEOUT`` and ``ParkStats.released_timeout`` counts it. A plain
``defer(p)`` keeps the server-wide ``handler_timeout_ms`` bound.

The only use of the new keyword is the single ``defer(..., deadline_ms=)``
call in ``_App.serve``; every other part of this file compiles today.

Timing windows: a deadline of ``D`` must answer no earlier than ``D``
(measured from before the request is sent, so the park happens later) and
no later than ``D + _TICK_MS + _SLACK_MS``. ``_TICK_MS`` is the largest
loop poll bound in the reactors (``URING_STOP_POLL_MS`` = 100); while a
request is parked the epoll/kqueue loop wakes at the next parked deadline
(``ParkTable.poll_timeout``), so a correct build lands well inside it.
``_SLACK_MS`` absorbs client-side scheduling under ``-D ASSERT=all``.
The handler bound in the per-route tests is 30 s, so a build that ignores
``deadline_ms`` fails on a 3 s client read rather than hanging.

h3 is covered by ``tests/h3/test_per_route_deadline_h3_acceptance.mojo``.
"""

from std.atomic import Atomic
from std.ffi import c_int, external_call
from std.memory import Layout, Pointer, alloc
from std.testing import TestSuite, assert_equal, assert_false, assert_true

from flare.http import HttpServer, Request, Response, ServerConfig, ok
from flare.http.cancel import CancelReason
from flare.http.deferred import Park, ParkStats, Pending, Poll, defer
from flare.http.handler import Handler
from flare.http2 import (
    Frame,
    FrameFlags,
    FrameType,
    H2_PREFACE,
    HpackDecoder,
    HpackEncoder,
    HpackHeader,
    encode_frame,
    parse_frame,
)
from flare.net import SocketAddr
from flare.runtime._libc_time import libc_nanosleep_ms, monotonic_now_ms
from flare.runtime._thread import ThreadHandle
from flare.tcp import TcpStream


comptime _TICK_MS = 100
comptime _SLACK_MS = 150
comptime _LONG_HANDLER_MS = 30_000
comptime _CLIENT_WAIT_MS = 3_000


# ── Counter block (heap Int64 atomics shared by test and worker) ────────────

comptime _I64P = Pointer[Scalar[DType.int64], MutUntrackedOrigin]
comptime _Opaque = Pointer[UInt8, MutUntrackedOrigin]

comptime C_POLLS = 0
comptime C_REL = 1
comptime C_VIOL = 7  # double release, poll after release, bad reason
comptime C_IDS = 16
comptime _STRIDE = 4  # per id: polls, releases, reason + 1, release time ms
comptime _MAX_IDS = 128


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


def _id_polls(base: Int, id: Int) -> Int:
    return _ld(base, C_IDS + _STRIDE * id)


def _id_releases(base: Int, id: Int) -> Int:
    return _ld(base, C_IDS + _STRIDE * id + 1)


def _id_reason(base: Int, id: Int) -> Int:
    """Last release reason for ``id``, or -1 if never released."""
    return _ld(base, C_IDS + _STRIDE * id + 2) - 1


def _id_released_at(base: Int, id: Int) -> Int:
    """``monotonic_now_ms()`` inside ``release`` for ``id``."""
    return _ld(base, C_IDS + _STRIDE * id + 3)


def _wait_ctr(base: Int, i: Int, target: Int, ms: Int = 5_000) -> Bool:
    for _ in range(ms):
        if _ld(base, i) >= target:
            return True
        _ = libc_nanosleep_ms(1)
    return _ld(base, i) >= target


def _wait_parked(srv: HttpServer, n: Int, ms: Int = 5_000) -> Bool:
    for _ in range(ms):
        if srv.park_stats().parked == n:
            return True
        _ = libc_nanosleep_ms(1)
    return srv.park_stats().parked == n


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
    """``deadline <= elapsed <= deadline + one tick + slack`` (1 ms of
    clock truncation allowed on the low side)."""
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


# ── Fds ──────────────────────────────────────────────────────────────────────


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


def _fd_table_set(tbl: Int, id: Int, fd: Int):
    Atomic[Int64].store(_cell(tbl, id), Int64(fd))


def _fd_table_get(tbl: Int, id: Int) -> Int:
    return Int(Atomic[Int64].load(_cell(tbl, id)))


struct _Pipes(Movable):
    """``n`` pipes; read ends go in the app's fd table. The test owns and
    closes both ends (after the server stopped), so a write after the
    ``Pending`` was released can never raise SIGPIPE."""

    var tbl: Int
    var r: List[Int]
    var w: List[Int]

    def __init__(out self, n: Int) raises:
        self.tbl = _fd_table_new()
        self.r = List[Int]()
        self.w = List[Int]()
        for i in range(n):
            var p = _pipe()
            _fd_table_set(self.tbl, i, p[0])
            self.r.append(p[0])
            self.w.append(p[1])

    def finish(mut self, id: Int, body: String):
        """Write ``body`` then EOF: the parked request completes."""
        _fd_write(self.w[id], body)
        _fd_close(self.w[id])
        self.w[id] = -1

    def close_all(mut self):
        for i in range(len(self.r)):
            _fd_close(self.r[i])
            _fd_close(self.w[i])
            self.r[i] = -1
            self.w[i] = -1


# ── The test Pending: park on a pipe, body = bytes until EOF ────────────────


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
        _ = _add(self.ctr, C_POLLS)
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
        Atomic[Int64].store(
            _cell(self.ctr, base + 3), Int64(monotonic_now_ms())
        )
        Atomic[Int64].store(_cell(self.ctr, base + 2), Int64(reason + 1))
        if reason < 0 or reason > 4:
            _ = _add(self.ctr, C_VIOL)
        if _add(self.ctr, base + 1) != 0:
            _ = _add(self.ctr, C_VIOL)
        _ = _add(self.ctr, C_REL)


# ── The app ──────────────────────────────────────────────────────────────────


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
            return defer(_Gate(self.ctr, id, _fd_table_get(self.fds, id)))
        if top == "t":
            var ms = atol(_seg(req.url, 1))
            var id = atol(_seg(req.url, 2))
            return defer(
                _Gate(self.ctr, id, _fd_table_get(self.fds, id)),
                deadline_ms=ms,
            )
        return Response(status=404)


# ── In-process server on an OS thread ────────────────────────────────────────


def _null() -> _Opaque:
    var z = 0
    return _Opaque(unsafe_from_address=z)


struct _Run(Movable):
    var srv: Int
    var app: _App
    var workers: Int
    var started: Int

    def __init__(out self, srv: Int, var app: _App, workers: Int = 1):
        self.srv = srv
        self.app = app^
        self.workers = workers
        self.started = _ctr_new()


def _serve_entry(arg: _Opaque) -> _Opaque:
    var run = arg.unsafe_bitcast[_Run]()
    var srv = Pointer[HttpServer, MutUntrackedOrigin](
        unsafe_from_address=run[].srv
    )
    var app = run[].app.copy()
    var workers = run[].workers
    Atomic[Int64].store(_cell(run[].started, 0), Int64(1))
    try:
        if workers > 1:
            srv[].serve(app^, num_workers=workers, pin_cores=False)
        else:
            srv[].serve(app^)
    except e:
        print("per-route deadline acceptance: serve raised:", e)
    return _null()


def _start(mut run: _Run) raises -> ThreadHandle:
    var th = ThreadHandle.spawn_os[_serve_entry](
        _Opaque(unsafe_from_address=Int(Pointer[_Run, _](to=run)))
    )
    if not _wait_ctr(run.started, 0, 1, 5_000):
        raise Error("serve thread did not start")
    _ = libc_nanosleep_ms(50)
    return th^


def _stop(mut srv: HttpServer, mut th: ThreadHandle) raises:
    _ = srv.drain(timeout_ms=0)
    th.join()


def _server(handler_ms: Int) raises -> HttpServer:
    # The idle reaper (default 500 ms) must not close a keep-alive
    # connection the completion tests reuse after the deadline passed.
    return HttpServer.bind(
        SocketAddr.localhost(0),
        ServerConfig(idle_timeout_ms=10_000, handler_timeout_ms=handler_ms),
    )


# ── Minimal h1 client ────────────────────────────────────────────────────────


struct _Resp(Movable):
    var status: Int  # -1: closed / timed out before a response
    var head: String
    var body: String

    def __init__(out self, status: Int, head: String, body: String):
        self.status = status
        self.head = head
        self.body = body

    def header(self, name: String) -> String:
        var want = name.lower()
        var lines = self.head.split("\r\n")
        for i in range(1, len(lines)):
            var line = String(lines[i])
            var c = line.find(":")
            if c > 0 and String(line[byte=:c]).strip().lower() == want:
                return String(String(line[byte = c + 1 :]).strip())
        return String("")


def _connect(addr: SocketAddr) raises -> TcpStream:
    var c = TcpStream.connect(addr)
    c.set_recv_timeout(_CLIENT_WAIT_MS)
    return c^


def _send(addr: SocketAddr, path: String) raises -> TcpStream:
    var c = _connect(addr)
    c.write_all(
        (String("GET ") + path + " HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes()
    )
    return c^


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


def _fill(mut c: TcpStream, mut buf: List[UInt8]) -> Bool:
    var tmp = List[UInt8](length=65536, fill=0)
    var n: Int
    try:
        n = c.read(tmp.unsafe_ptr(), 65536)
    except:
        return False
    if n <= 0:
        return False
    for i in range(n):
        buf.append(tmp[i])
    return True


def _bytes_str(buf: List[UInt8], a: Int, b: Int) -> String:
    return String(unsafe_from_utf8=Span[UInt8, _](buf)[a:b])


def _read_resp(mut c: TcpStream) -> _Resp:
    """One response with a Content-Length (or no) body."""
    var carry = List[UInt8]()
    var end = _find(carry, "\r\n\r\n")
    while end < 0:
        if not _fill(c, carry):
            return _Resp(-1, "", "")
        end = _find(carry, "\r\n\r\n")
    var head = _bytes_str(carry, 0, end)
    var sl = head.split(" ")
    if len(sl) < 2:
        return _Resp(-1, head, "")
    var r = _Resp(0, head, "")
    try:
        r.status = atol(String(sl[1]))
    except:
        return _Resp(-1, head, "")
    var pos = end + 4
    var cl = r.header("content-length")
    if cl.byte_length() > 0:
        var want: Int
        try:
            want = atol(cl)
        except:
            return _Resp(-1, head, "")
        while len(carry) < pos + want:
            if not _fill(c, carry):
                return _Resp(-1, head, "")
        r.body = _bytes_str(carry, pos, pos + want)
    return r^


def _peer_closed(mut c: TcpStream) -> Bool:
    """True on EOF or reset; False if the socket stays open (a recv
    timeout) or more bytes arrive."""
    var tmp = List[UInt8](length=4096, fill=0)
    try:
        return c.read(tmp.unsafe_ptr(), 4096) == 0
    except e:
        return not String(e).startswith("Timeout")


# ── h1 ───────────────────────────────────────────────────────────────────────


def test_route_deadline_h1_answers_504_at_its_deadline() raises:
    """A ``deadline_ms=200`` under ``handler_timeout_ms=30000``: 504
    between 200 ms and 200 ms plus one tick, empty body, Connection: close, one release
    with TIMEOUT, counted in released_timeout."""
    var ctr = _ctr_new()
    var pipes = _Pipes(1)
    var srv = _server(_LONG_HANDLER_MS)
    var addr = srv.local_addr()
    var run = _Run(Int(Pointer[HttpServer, _](to=srv)), _App(ctr, pipes.tbl))
    var th = _start(run)
    var t0 = monotonic_now_ms()
    var c = _send(addr, "/t/200/0")
    var r = _read_resp(c)
    var elapsed = monotonic_now_ms() - t0
    var closed = _peer_closed(c)
    c.close()
    _ = _wait_ctr(ctr, C_REL, 1)
    _ = libc_nanosleep_ms(100)  # a second release would land here
    _stop(srv, th)
    pipes.close_all()
    var st = srv.park_stats()
    assert_equal(
        r.status, 504, "per-route deadline answered " + String(r.status)
    )
    assert_equal(r.body, "", "the 504 must carry an empty body")
    assert_equal(r.header("connection").lower(), "close")
    assert_true(closed, "h1 connection kept open after the deadline 504")
    _assert_window(elapsed, 200, "h1 deadline_ms=200")
    assert_equal(_id_releases(ctr, 0), 1)
    assert_equal(_id_reason(ctr, 0), CancelReason.TIMEOUT)
    assert_equal(_ld(ctr, C_REL), 1)
    assert_equal(_ld(ctr, C_VIOL), 0)
    assert_equal(st.released_timeout, 1)
    assert_equal(st.admitted, 1)
    assert_equal(st.parked, 0)
    _assert_conserved(st)


def test_route_deadline_h1_is_clamped_to_handler_timeout() raises:
    """A ``deadline_ms=5000`` under ``handler_timeout_ms=300``: a route can only
    shorten the server-wide bound, so the 504 comes at 300 ms."""
    var ctr = _ctr_new()
    var pipes = _Pipes(1)
    var srv = _server(300)
    var addr = srv.local_addr()
    var run = _Run(Int(Pointer[HttpServer, _](to=srv)), _App(ctr, pipes.tbl))
    var th = _start(run)
    var t0 = monotonic_now_ms()
    var c = _send(addr, "/t/5000/0")
    var r = _read_resp(c)
    var elapsed = monotonic_now_ms() - t0
    c.close()
    _ = _wait_ctr(ctr, C_REL, 1)
    _stop(srv, th)
    pipes.close_all()
    var st = srv.park_stats()
    assert_equal(r.status, 504, "clamped deadline answered " + String(r.status))
    assert_equal(r.body, "")
    _assert_window(elapsed, 300, "h1 deadline_ms=5000 clamped to 300")
    assert_equal(_id_releases(ctr, 0), 1)
    assert_equal(_id_reason(ctr, 0), CancelReason.TIMEOUT)
    assert_equal(st.released_timeout, 1)
    assert_equal(st.parked, 0)
    _assert_conserved(st)


def test_route_deadline_h1_completion_before_deadline_wins() raises:
    """A Pending that completes before its deadline returns its own
    response and is released once with NONE. Its cancelled deadline must
    not fire later: the keep-alive connection still serves a request
    after the deadline has passed, and nothing more is released."""
    var ctr = _ctr_new()
    var pipes = _Pipes(1)
    var srv = _server(_LONG_HANDLER_MS)
    var addr = srv.local_addr()
    var run = _Run(Int(Pointer[HttpServer, _](to=srv)), _App(ctr, pipes.tbl))
    var th = _start(run)
    var c = _send(addr, "/t/400/0")
    var parked = _wait_parked(srv, 1)
    _ = libc_nanosleep_ms(100)
    pipes.finish(0, "early")
    var r = _read_resp(c)
    _ = libc_nanosleep_ms(500)  # past the 400 ms deadline
    c.write_all(String("GET /plain HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes())
    var r2 = _read_resp(c)
    c.close()
    _stop(srv, th)
    pipes.close_all()
    var st = srv.park_stats()
    assert_true(parked)
    assert_equal(
        r.status, 200, "completed request answered " + String(r.status)
    )
    assert_equal(r.body, "early")
    assert_equal(r2.status, 200, "keep-alive broken after a met deadline")
    assert_equal(r2.body, "plain")
    assert_equal(_id_releases(ctr, 0), 1)
    assert_equal(_id_reason(ctr, 0), CancelReason.NONE)
    assert_equal(_ld(ctr, C_REL), 1)
    assert_equal(_ld(ctr, C_VIOL), 0)
    assert_equal(st.completed, 1)
    assert_equal(st.released_timeout, 0)
    assert_equal(st.parked, 0)
    _assert_conserved(st)


def test_route_deadline_h1_runs_from_park_not_from_last_poll() raises:
    """Data trickling in re-parks the request every 40 ms; the deadline
    is measured from the first park and is not re-armed by each poll."""
    var ctr = _ctr_new()
    var pipes = _Pipes(1)
    var srv = _server(_LONG_HANDLER_MS)
    var addr = srv.local_addr()
    var run = _Run(Int(Pointer[HttpServer, _](to=srv)), _App(ctr, pipes.tbl))
    var th = _start(run)
    var t0 = monotonic_now_ms()
    var c = _send(addr, "/t/300/0")
    for _ in range(20):  # 800 ms of drip, well past the deadline
        _ = libc_nanosleep_ms(40)
        _fd_write(pipes.w[0], "x")
    var r = _read_resp(c)
    c.close()
    _ = _wait_ctr(ctr, C_REL, 1)
    _stop(srv, th)
    pipes.close_all()
    var st = srv.park_stats()
    assert_equal(r.status, 504, "dripping request answered " + String(r.status))
    assert_true(_id_polls(ctr, 0) > 3, "the drip did not re-park the request")
    assert_equal(_id_releases(ctr, 0), 1)
    assert_equal(_id_reason(ctr, 0), CancelReason.TIMEOUT)
    _assert_window(
        _id_released_at(ctr, 0) - t0, 300, "release of a re-parked request"
    )
    assert_equal(st.released_timeout, 1)
    _assert_conserved(st)


def test_route_deadline_h1_does_not_touch_default_neighbour() raises:
    """A default-deadline request parked next to a deadline_ms=200 one is
    not released when the short one expires; it completes normally."""
    var ctr = _ctr_new()
    var pipes = _Pipes(2)
    var srv = _server(_LONG_HANDLER_MS)
    var addr = srv.local_addr()
    var run = _Run(Int(Pointer[HttpServer, _](to=srv)), _App(ctr, pipes.tbl))
    var th = _start(run)
    var a = _send(addr, "/d/0")
    var parked_a = _wait_parked(srv, 1)
    var t0 = monotonic_now_ms()
    var b = _send(addr, "/t/200/1")
    var rb = _read_resp(b)
    var elapsed = monotonic_now_ms() - t0
    b.close()
    _ = libc_nanosleep_ms(400)  # well past the short deadline
    var mid = srv.park_stats()
    var a_released_mid = _id_releases(ctr, 0)
    pipes.finish(0, "neighbour")
    var ra = _read_resp(a)
    a.close()
    _ = _wait_ctr(ctr, C_REL, 2)
    _stop(srv, th)
    pipes.close_all()
    var st = srv.park_stats()
    assert_true(parked_a)
    assert_equal(rb.status, 504)
    _assert_window(elapsed, 200, "deadline next to a default request")
    assert_equal(a_released_mid, 0, "the default request was released early")
    assert_equal(mid.parked, 1)
    assert_equal(ra.status, 200)
    assert_equal(ra.body, "neighbour")
    assert_equal(_id_reason(ctr, 0), CancelReason.NONE)
    assert_equal(_id_reason(ctr, 1), CancelReason.TIMEOUT)
    assert_equal(st.completed, 1)
    assert_equal(st.released_timeout, 1)
    assert_equal(st.parked, 0)
    _assert_conserved(st)
    assert_equal(_ld(ctr, C_VIOL), 0)


def test_route_deadline_mixed_run_conserves_park_stats() raises:
    """Two workers, 25 requests in five classes (property-style mix):
    per-route expiry, per-route clamped and completed, default completed,
    default expiry at handler_timeout_ms, and peer FIN. Every request is
    released once with the right reason; the identity
    admitted == completed + released_* + parked holds and the counters
    match the classes exactly."""
    comptime N = 25
    comptime H = 600
    var ctr = _ctr_new()
    var pipes = _Pipes(N)
    var srv = _server(H)
    var addr = srv.local_addr()
    var run = _Run(
        Int(Pointer[HttpServer, _](to=srv)), _App(ctr, pipes.tbl), workers=2
    )
    var th = _start(run)
    var t0 = monotonic_now_ms()
    var conns = List[TcpStream]()
    for i in range(N):
        var k = i % 5
        var path: String
        if k == 0:
            path = String("/t/250/") + String(i)  # expires at 250
        elif k == 1:
            path = String("/t/5000/") + String(i)  # clamped, completes
        elif k == 2:
            path = String("/d/") + String(i)  # default, completes
        elif k == 3:
            path = String("/d/") + String(i)  # default, expires at H
        else:
            path = String("/t/1000/") + String(i)  # peer FIN
        conns.append(_send(addr, path))
    # ``admitted`` is monotonic: the short deadlines may already have
    # fired by the time every request is in.
    var all_parked = False
    for _ in range(5_000):
        if srv.park_stats().admitted >= N:
            all_parked = True
            break
        _ = libc_nanosleep_ms(1)
    for i in range(N):
        var k = i % 5
        if k == 1 or k == 2:
            pipes.finish(i, String("v") + String(i))
        elif k == 4:
            conns[i].close()
    var good = 0
    var bad = String("")
    for i in range(N):
        var k = i % 5
        if k == 4:
            continue
        var r = _read_resp(conns[i])
        var want = 504 if (k == 0 or k == 3) else 200
        var body_ok = want == 504 or r.body == String("v") + String(i)
        if r.status == want and body_ok:
            good += 1
        elif bad.byte_length() == 0:
            bad = String("id ") + String(i) + " status " + String(r.status)
        conns[i].close()
    _ = _wait_ctr(ctr, C_REL, N)
    _ = libc_nanosleep_ms(100)
    _stop(srv, th)
    pipes.close_all()
    var st = srv.park_stats()
    assert_true(all_parked, "the mix was not all admitted")
    assert_equal(good, N - 5, "wrong response in the mix: " + bad)
    for i in range(N):
        var k = i % 5
        assert_equal(_id_releases(ctr, i), 1, "id " + String(i))
        var reason = _id_reason(ctr, i)
        if k == 0 or k == 3:
            assert_equal(reason, CancelReason.TIMEOUT, "id " + String(i))
        elif k == 4:
            assert_equal(reason, CancelReason.PEER_CLOSED, "id " + String(i))
        else:
            assert_equal(reason, CancelReason.NONE, "id " + String(i))
        var at = _id_released_at(ctr, i) - t0
        if k == 0:
            assert_true(at < H - 100, "per-route expiry used the server bound")
            assert_true(at >= 249, "per-route expiry fired early")
        elif k == 3:
            assert_true(at >= H - 1, "default expiry fired early")
    assert_equal(_ld(ctr, C_VIOL), 0)
    assert_equal(st.admitted, N)
    assert_equal(st.completed, 10)
    assert_equal(st.released_timeout, 10)
    assert_equal(st.released_peer, 5)
    assert_equal(st.released_error, 0)
    assert_equal(st.rejected, 0)
    assert_equal(st.parked, 0)
    _assert_conserved(st)


# ── h2 (prior knowledge) with a hand-rolled frame client ────────────────────


struct _H2(Movable):
    var conn: TcpStream
    var buf: List[UInt8]
    var dec: HpackDecoder
    var status: Dict[Int, Int]
    var bodies: Dict[Int, String]
    var done: Dict[Int, Bool]
    var goaway: Bool

    def __init__(out self, addr: SocketAddr) raises:
        self.conn = TcpStream.connect(addr)
        self.conn.set_recv_timeout(200)
        self.buf = List[UInt8]()
        self.dec = HpackDecoder()
        self.status = Dict[Int, Int]()
        self.bodies = Dict[Int, String]()
        self.done = Dict[Int, Bool]()
        self.goaway = False
        var out = List[UInt8](String(H2_PREFACE).as_bytes())
        var st = Frame()
        st.header.type = FrameType.SETTINGS()
        out.extend(Span[UInt8, _](encode_frame(st)))
        self.conn.write_all(Span[UInt8, _](out))

    def get(mut self, sid: Int, path: String) raises:
        var enc = HpackEncoder()
        var hdrs = List[HpackHeader]()
        hdrs.append(HpackHeader(":method", "GET"))
        hdrs.append(HpackHeader(":scheme", "http"))
        hdrs.append(HpackHeader(":path", path))
        hdrs.append(HpackHeader(":authority", "localhost"))
        var f = Frame()
        f.header.type = FrameType.HEADERS()
        f.header.stream_id = sid
        f.header.flags = FrameFlags(
            FrameFlags.END_HEADERS() | FrameFlags.END_STREAM()
        )
        f.payload = enc.encode(Span[HpackHeader, _](hdrs))
        self.conn.write_all(Span[UInt8, _](encode_frame(f)))

    def pump(mut self, ms: Int) raises:
        for _ in range(max(1, ms // 200)):
            var tmp = List[UInt8](length=65536, fill=0)
            var n: Int
            try:
                n = self.conn.read(tmp.unsafe_ptr(), 65536)
            except:
                n = -1
            if n == 0:
                self.goaway = True
                return
            if n > 0:
                for i in range(n):
                    self.buf.append(tmp[i])
            while True:
                var maybe = parse_frame(Span[UInt8, _](self.buf))
                if not maybe:
                    break
                var f = maybe.value().copy()
                var used = 9 + f.header.length
                var rest = List[UInt8]()
                for i in range(used, len(self.buf)):
                    rest.append(self.buf[i])
                self.buf = rest^
                self._on_frame(f)

    def _on_frame(mut self, f: Frame) raises:
        var t = f.header.type.value
        var sid = f.header.stream_id
        if t == FrameType.SETTINGS().value:
            if not f.header.flags.has(FrameFlags.ACK()):
                var ack = Frame()
                ack.header.type = FrameType.SETTINGS()
                ack.header.flags = FrameFlags(FrameFlags.ACK())
                self.conn.write_all(Span[UInt8, _](encode_frame(ack)))
        elif t == FrameType.GOAWAY().value:
            self.goaway = True
        elif t == FrameType.HEADERS().value:
            var hs = self.dec.decode(Span[UInt8, _](f.payload))
            for h in hs:
                if h.name == ":status":
                    self.status[sid] = atol(h.value)
            if sid not in self.bodies:
                self.bodies[sid] = String("")
            if f.header.flags.has(FrameFlags.END_STREAM()):
                self.done[sid] = True
        elif t == FrameType.DATA().value:
            var prev = self.bodies.get(sid, String(""))
            self.bodies[sid] = prev + String(
                unsafe_from_utf8=Span[UInt8, _](f.payload)
            )
            if f.header.flags.has(FrameFlags.END_STREAM()):
                self.done[sid] = True

    def wait_done(
        mut self, sids: List[Int], ms: Int = _CLIENT_WAIT_MS
    ) raises -> Bool:
        var t0 = monotonic_now_ms()
        while monotonic_now_ms() - t0 < ms:
            var all = True
            for s in sids:
                if s not in self.done:
                    all = False
            if all:
                return True
            if self.goaway:
                return False
            self.pump(200)
        return False


def test_route_deadline_h2_stream_504_siblings_continue() raises:
    """On h2, ``deadline_ms=200`` on one stream answers 504 with an empty body
    in the window; a default-deadline sibling on the same connection stays
    parked, the connection stays open (no GOAWAY) and the sibling then
    completes."""
    var ctr = _ctr_new()
    var pipes = _Pipes(2)
    var srv = _server(_LONG_HANDLER_MS)
    var addr = srv.local_addr()
    var run = _Run(Int(Pointer[HttpServer, _](to=srv)), _App(ctr, pipes.tbl))
    var th = _start(run)
    var h2 = _H2(addr)
    h2.get(1, "/d/1")
    var t0 = monotonic_now_ms()
    h2.get(3, "/t/200/0")
    var timed_out = h2.wait_done([3])
    var elapsed = monotonic_now_ms() - t0
    var mid = srv.park_stats()
    var sib_released_mid = _id_releases(ctr, 1)
    pipes.finish(1, "sibling")
    var sib = h2.wait_done([1])
    var goaway = h2.goaway
    _ = _wait_ctr(ctr, C_REL, 2)
    h2.conn.close()
    _stop(srv, th)
    pipes.close_all()
    var st = srv.park_stats()
    assert_true(timed_out, "no response on the deadline stream")
    assert_equal(h2.status.get(3, 0), 504)
    assert_equal(h2.bodies.get(3, String("?")), "")
    _assert_window(elapsed, 200, "h2 deadline_ms=200")
    assert_equal(sib_released_mid, 0, "sibling released with the deadline")
    assert_equal(mid.parked, 1)
    assert_true(sib, "sibling stream did not complete")
    assert_false(goaway, "the h2 connection was closed by a stream deadline")
    assert_equal(h2.status.get(1, 0), 200)
    assert_equal(h2.bodies.get(1, String("")), "sibling")
    assert_equal(_id_releases(ctr, 0), 1)
    assert_equal(_id_reason(ctr, 0), CancelReason.TIMEOUT)
    assert_equal(_id_releases(ctr, 1), 1)
    assert_equal(_id_reason(ctr, 1), CancelReason.NONE)
    assert_equal(st.released_timeout, 1)
    assert_equal(st.completed, 1)
    assert_equal(st.parked, 0)
    _assert_conserved(st)
    assert_equal(_ld(ctr, C_VIOL), 0)


def test_route_deadline_h2_is_clamped_to_handler_timeout() raises:
    var ctr = _ctr_new()
    var pipes = _Pipes(1)
    var srv = _server(300)
    var addr = srv.local_addr()
    var run = _Run(Int(Pointer[HttpServer, _](to=srv)), _App(ctr, pipes.tbl))
    var th = _start(run)
    var h2 = _H2(addr)
    var t0 = monotonic_now_ms()
    h2.get(1, "/t/5000/0")
    var answered = h2.wait_done([1])
    var elapsed = monotonic_now_ms() - t0
    _ = _wait_ctr(ctr, C_REL, 1)
    h2.conn.close()
    _stop(srv, th)
    pipes.close_all()
    var st = srv.park_stats()
    assert_true(answered)
    assert_equal(h2.status.get(1, 0), 504)
    _assert_window(elapsed, 300, "h2 deadline_ms=5000 clamped to 300")
    assert_equal(_id_releases(ctr, 0), 1)
    assert_equal(_id_reason(ctr, 0), CancelReason.TIMEOUT)
    assert_equal(st.released_timeout, 1)
    _assert_conserved(st)


def test_route_deadline_h2_completion_before_deadline_wins() raises:
    var ctr = _ctr_new()
    var pipes = _Pipes(1)
    var srv = _server(_LONG_HANDLER_MS)
    var addr = srv.local_addr()
    var run = _Run(Int(Pointer[HttpServer, _](to=srv)), _App(ctr, pipes.tbl))
    var th = _start(run)
    var h2 = _H2(addr)
    h2.get(1, "/t/400/0")
    var parked = _wait_parked(srv, 1)
    _ = libc_nanosleep_ms(100)
    pipes.finish(0, "early-h2")
    var done = h2.wait_done([1])
    h2.pump(600)  # past the 400 ms deadline
    h2.get(3, "/plain")
    var plain = h2.wait_done([3])
    var goaway = h2.goaway
    h2.conn.close()
    _stop(srv, th)
    pipes.close_all()
    var st = srv.park_stats()
    assert_true(parked)
    assert_true(done)
    assert_equal(h2.status.get(1, 0), 200)
    assert_equal(h2.bodies.get(1, String("")), "early-h2")
    assert_true(plain, "connection unusable after a met deadline")
    assert_false(goaway)
    assert_equal(h2.status.get(3, 0), 200)
    assert_equal(_id_releases(ctr, 0), 1)
    assert_equal(_id_reason(ctr, 0), CancelReason.NONE)
    assert_equal(st.completed, 1)
    assert_equal(st.released_timeout, 0)
    assert_equal(st.parked, 0)
    _assert_conserved(st)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
