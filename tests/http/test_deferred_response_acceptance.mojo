"""G1 acceptance: deferred responses for ``Handler`` (h1 + h2 + TLS h2).

Locked acceptance tests, written against the G1 API sketch before the
feature exists. A handler returns ``defer(p)`` with a user ``Pending``;
the worker parks the request on an fd or on its ``Waker`` and finishes
it later without blocking. These tests drive a real ``HttpServer`` that
runs in-process on an OS thread, so both the server's ``park_stats()``
and the test ``Pending``'s own per-request release counters are
observable, and they must agree.

What is checked:

- completion in any order with correct bodies (incl. bodies that force a
  re-park), a plain route answering while requests are parked, a parked
  request outliving ``idle_timeout_ms``, pipelining held behind a parked
  request;
- peer FIN, deadline, drain (both rows: completes before ``t`` / still
  parked at ``t``), h2 RST_STREAM and h2 connection close each release
  exactly once, with the right ``CancelReason``;
- the per-worker limit (h1) and the per-connection limit (h2) answer a
  503 with ``Retry-After`` and an empty body, never poll the refused
  ``Pending`` and release it once with ``REJECTED``;
- ``Waker``: shuffled same-worker wakes, coalescing, a stale wake is a
  counted no-op returning False, a cross-thread wake raises;
- a multiplexed upstream socket whose replies arrive out of order;
- fail closed: raising ``poll`` (sanitized 500), invalid fd, disabled
  ``handler_timeout_ms``, ``serve_cancellable``, placeholder dropped by
  ``TestClient``, a placeholder body set by middleware;
- middleware headers merged into the final response;
- conservation of ``ParkStats`` at rest, N workers summed;
- a seeded random mix of completions and peer FINs (property style).

Open owner points (sketch section 9) are deliberately not locked: the
deadline status is accepted as 503 or 504, and the shared-fd tests
assert outcomes, never which waiter was polled first.
"""

from std.atomic import Atomic
from std.ffi import c_int, external_call
from std.memory import Layout, Pointer, alloc
from std.sys import size_of
from std.testing import TestSuite, assert_equal, assert_false, assert_true

from flare.http import (
    HttpClient,
    HttpServer,
    Request,
    Response,
    ServerConfig,
    ok,
)
from flare.http.cancel import CancelReason
from flare.http.deferred import Park, ParkStats, Pending, Poll, Waker, defer
from flare.http.handler import Handler, WithCancel
from flare.http.middleware import RequestId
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
from flare.runtime._libc_time import libc_nanosleep_ms
from flare.runtime._thread import ThreadHandle
from flare.tcp import TcpListener, TcpStream
from flare.testing import TestClient
from flare.tls import TlsConfig


# ── Counter block (heap Int64 atomics shared by test and worker) ────────────

comptime _I64P = Pointer[Scalar[DType.int64], MutUntrackedOrigin]
comptime _Opaque = Pointer[UInt8, MutUntrackedOrigin]

comptime C_POLLS = 0
comptime C_REL = 1
comptime C_REL_NONE = 2  # + CancelReason: NONE 2, PEER 3, TIMEOUT 4, SHUTDOWN 5, REJECTED 6
comptime C_VIOL = 7  # double release, poll after release, spurious poll
comptime C_AUX0 = 8
comptime C_AUX1 = 9
comptime C_AUX2 = 10
comptime C_AUX3 = 11
comptime C_IDS = 16
comptime _MAX_IDS = 512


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
    """Last release reason for ``id``, or -1 if never released."""
    return _ld(base, C_IDS + 3 * id + 2) - 1


def _rec_poll(base: Int, id: Int):
    _ = _add(base, C_POLLS)
    _ = _add(base, C_IDS + 3 * id)


def _rec_release(base: Int, id: Int, reason: Int):
    _ = _add(base, C_REL)
    if reason >= 0 and reason <= 4:
        _ = _add(base, C_REL_NONE + reason)
    else:
        _ = _add(base, C_VIOL)
    if _add(base, C_IDS + 3 * id + 1) != 0:
        _ = _add(base, C_VIOL)
    Atomic[Int64].store(_cell(base, C_IDS + 3 * id + 2), Int64(reason + 1))


def _wait_ctr(base: Int, i: Int, target: Int, ms: Int = 10_000) -> Bool:
    for _ in range(ms):
        if _ld(base, i) >= target:
            return True
        _ = libc_nanosleep_ms(1)
    return _ld(base, i) >= target


def _wait_parked(srv: HttpServer, n: Int, ms: Int = 10_000) -> Bool:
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


# ── Waker registry (one Waker slot per id, written on the worker) ───────────


def _wk_new() -> Int:
    var p = alloc(
        Layout[UInt8](count=_MAX_IDS * size_of[Waker]())
    ).unsafe_leak()
    return Int(p)


def _wk_ptr(wk: Int, id: Int) -> Pointer[Waker, MutUntrackedOrigin]:
    return Pointer[Waker, MutUntrackedOrigin](
        unsafe_from_address=wk + id * size_of[Waker]()
    )


# ── Deterministic shuffles ───────────────────────────────────────────────────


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
    """Expected body for ``id``. Every 16th id is 20 KB so the Pending's
    4 KB reads must re-park on the same fd several times."""
    var v = String("val-") + String(id)
    if id % 16 == 3:
        v += String("-") + String("z") * 20_000
    return v^


# ── The test Pending ─────────────────────────────────────────────────────────

comptime M_PIPE = 0  # park on owned pipe read end; body = bytes until EOF
comptime M_BYTE = 1  # park on a shared test-owned fd; read 1 byte; body tok-<id>
comptime M_RAISE = 2  # first poll raises with a secret
comptime M_BADFD = 3  # first poll parks on fd -1
comptime M_WREG = 4  # register Waker, park woken(); body w-<val>
comptime M_XWAKE = 5  # register Waker for the test thread, then M_PIPE
comptime M_NOW = 6  # first poll returns ready
comptime M_DRAIN = 7  # M_PIPE, records park.cancel().reason() in C_AUX0
comptime M_MERGE = 8  # M_PIPE, final response sets X-Both: inner

comptime _SECRET = "XYZZY-secret-from-poll"


struct _Probe(Pending):
    var ctr: Int
    var id: Int
    var mode: Int
    var fd: Int
    var owns_fd: Bool
    var aux: Int  # waker / value table address
    var body: List[UInt8]
    var armed: Bool
    var released: Bool

    def __init__(
        out self,
        ctr: Int,
        id: Int,
        mode: Int,
        fd: Int,
        owns_fd: Bool,
        aux: Int = 0,
    ):
        self.ctr = ctr
        self.id = id
        self.mode = mode
        self.fd = fd
        self.owns_fd = owns_fd
        self.aux = aux
        self.body = List[UInt8]()
        self.armed = False
        self.released = False

    def _final(mut self) raises -> Poll:
        var resp = ok(String(unsafe_from_utf8=Span[UInt8, _](self.body)))
        if self.mode == M_MERGE:
            resp.headers.set("X-Both", "inner")
        return Poll.ready(resp^)

    def poll(mut self, mut park: Park) raises -> Poll:
        if self.released:
            _ = _add(self.ctr, C_VIOL)
        _rec_poll(self.ctr, self.id)
        if self.mode == M_RAISE:
            raise Error(_SECRET)
        if self.mode == M_BADFD:
            return Poll.readable(c_int(-1))
        if self.mode == M_NOW:
            return Poll.ready(ok(String("now-") + String(self.id)))
        if self.mode == M_WREG:
            if not self.armed:
                self.armed = True
                _wk_ptr(self.aux, self.id).unsafe_write(park.waker())
                _ = _add(self.ctr, C_AUX0)
                return Poll.woken()
            var v = _ld(self.aux + _MAX_IDS * size_of[Waker](), self.id)
            if v == 0:
                _ = _add(self.ctr, C_VIOL)  # polled without a wake
                return Poll.woken()
            return Poll.ready(ok(String("w-") + String(v)))
        if self.mode == M_BYTE:
            if not self.armed:
                self.armed = True
                return Poll.readable(c_int(self.fd))
            var one = List[UInt8](length=1, fill=0)
            _ = external_call["read", Int](
                c_int(self.fd), one.unsafe_ptr(), UInt(1)
            )
            return Poll.ready(ok(String("tok-") + String(self.id)))
        # M_PIPE, M_XWAKE, M_DRAIN, M_MERGE
        if not self.armed:
            self.armed = True
            if self.mode == M_XWAKE:
                _wk_ptr(self.aux, self.id).unsafe_write(park.waker())
                _ = _add(self.ctr, C_AUX3)
            return Poll.readable(c_int(self.fd))
        if self.mode == M_DRAIN:
            var c = park.cancel()
            Atomic[Int64].store(
                _cell(self.ctr, C_AUX0), Int64(c.reason() + 100)
            )
            return Poll.ready(ok("drained-ok"))
        var buf = List[UInt8](length=4096, fill=0)
        var n = external_call["read", Int](
            c_int(self.fd), buf.unsafe_ptr(), UInt(4096)
        )
        if n < 0:
            raise Error("pipe read failed")
        if n == 0:
            return self._final()
        if len(self.body) + n > 1024 * 1024:
            raise Error("upstream reply too large")
        for i in range(n):
            self.body.append(buf[i])
        return Poll.readable(c_int(self.fd))

    def release(mut self, reason: Int):
        if self.released:
            _ = _add(self.ctr, C_VIOL)
            return
        self.released = True
        _rec_release(self.ctr, self.id, reason)
        if self.owns_fd:
            _fd_close(self.fd)
            self.fd = -1


# ── The app (one Handler, routes by path) ────────────────────────────────────


def _seg(url: String, i: Int) -> String:
    """``i``-th '/'-separated segment of the path (query stripped)."""
    var path = url
    var q = url.find("?")
    if q >= 0:
        path = String(url[byte=:q])
    var parts = path.split("/")
    if i + 1 < len(parts):
        return String(parts[i + 1])
    return String("")


def _mode_of(name: String) -> Int:
    if name == "pipe":
        return M_PIPE
    if name == "byte":
        return M_BYTE
    if name == "raise":
        return M_RAISE
    if name == "badfd":
        return M_BADFD
    if name == "wreg":
        return M_WREG
    if name == "xwake":
        return M_XWAKE
    if name == "now":
        return M_NOW
    if name == "drain":
        return M_DRAIN
    if name == "merge":
        return M_MERGE
    return -1


@fieldwise_init
struct _App(Copyable, Handler):
    var ctr: Int
    var fds: Int  # fd table: id -> pipe read end (owned by the Pending)
    var shared_fd: Int
    var wk: Int  # waker registry; value table follows it

    def serve(self, req: Request) raises -> Response:
        var top = _seg(req.url, 0)
        if top == "plain":
            return ok("plain")
        if top == "d":
            var mode = _mode_of(_seg(req.url, 1))
            var id = atol(_seg(req.url, 2))
            if mode == M_BYTE:
                return defer(_Probe(self.ctr, id, mode, self.shared_fd, False))
            if mode == M_WREG or mode == M_RAISE or mode == M_BADFD:
                return defer(_Probe(self.ctr, id, mode, -1, False, self.wk))
            if mode == M_NOW:
                return defer(_Probe(self.ctr, id, mode, -1, False))
            return defer(
                _Probe(
                    self.ctr,
                    id,
                    mode,
                    _fd_table_get(self.fds, id),
                    True,
                    self.wk,
                )
            )
        if top == "fire":
            # A same-worker component completing parked requests: wake
            # every registered id in a shuffled order, twice (coalesce).
            var n = atol(_seg(req.url, 1))
            var order = _perm(n, atol(_seg(req.url, 2)))
            var vals = self.wk + _MAX_IDS * size_of[Waker]()
            for k in range(n):
                var id = order[k]
                Atomic[Int64].store(_cell(vals, id), Int64(id * 7 + 1))
                for _ in range(2):
                    if _wk_ptr(self.wk, id)[].wake():
                        _ = _add(self.ctr, C_AUX1)
                    else:
                        _ = _add(self.ctr, C_AUX2)
            return ok("fired")
        if top == "stale":
            var id = atol(_seg(req.url, 1))
            var live = _wk_ptr(self.wk, id)[].wake()
            return ok(String("stale=") + ("1" if live else "0"))
        return Response(status=404)


def _wk_with_vals() -> Int:
    """Waker registry followed by an Int64 value table (zeroed)."""
    var bytes = _MAX_IDS * size_of[Waker]() + _MAX_IDS * 8
    var p = alloc(Layout[UInt8](count=bytes)).unsafe_leak()
    for i in range(bytes):
        p[unsafe_offset=i] = UInt8(0)
    return Int(p)


def _app(ctr: Int, fds: Int = 0, shared_fd: Int = -1) -> _App:
    return _App(
        ctr, fds if fds != 0 else _fd_table_new(), shared_fd, _wk_with_vals()
    )


# Middleware used by the composition tests.


@fieldwise_init
struct _TagHeaders[Inner: Handler & Copyable](Copyable, Handler):
    """Adds headers on the way out (to the placeholder when deferred)."""

    var inner: Self.Inner

    def serve(self, req: Request) raises -> Response:
        var resp = self.inner.serve(req).lower()
        resp.headers.set("X-Tag", "outer")
        resp.headers.set("X-Both", "outer")
        if resp.is_deferred():
            resp.headers.set("X-Saw-Deferred", "1")
        return resp^


@fieldwise_init
struct _StuffBody[Inner: Handler & Copyable](Copyable, Handler):
    """A misbehaving wrapper: writes a body into the placeholder."""

    var inner: Self.Inner

    def serve(self, req: Request) raises -> Response:
        var resp = self.inner.serve(req).lower()
        resp.body = List[UInt8](String("junk-body").as_bytes())
        return resp^


# ── In-process server on an OS thread ────────────────────────────────────────


def _null() -> _Opaque:
    var z = 0
    return _Opaque(unsafe_from_address=z)


struct _Run[H: Handler & Copyable](Movable):
    var srv: Int
    var handler: Self.H
    var workers: Int
    var cancellable: Bool
    var started: Int  # heap Int64 cell: 1 once the serve thread copied `self`

    def __init__(
        out self,
        srv: Int,
        var handler: Self.H,
        workers: Int = 1,
        cancellable: Bool = False,
    ):
        self.srv = srv
        self.handler = handler^
        self.workers = workers
        self.cancellable = cancellable
        self.started = _ctr_new()


def _serve_entry[H: Handler & Copyable](arg: _Opaque) -> _Opaque:
    # Copy everything out of the caller's `_Run` before signalling: the
    # caller's stack value may end its lifetime once `_start` returns.
    var run = arg.unsafe_bitcast[_Run[H]]()
    var srv = Pointer[HttpServer, MutUntrackedOrigin](
        unsafe_from_address=run[].srv
    )
    var handler = run[].handler.copy()
    var workers = run[].workers
    var cancellable = run[].cancellable
    Atomic[Int64].store(_cell(run[].started, 0), Int64(1))
    try:
        if cancellable:
            srv[].serve_cancellable(WithCancel(handler^))
        elif workers > 1:
            srv[].serve(handler^, num_workers=workers, pin_cores=False)
        else:
            srv[].serve(handler^)
    except e:
        print("deferred acceptance: serve raised:", e)
    return _null()


def _start[H: Handler & Copyable](mut run: _Run[H]) raises -> ThreadHandle:
    var th = ThreadHandle.spawn_os[_serve_entry[H]](
        _Opaque(unsafe_from_address=Int(Pointer[_Run[H], _](to=run)))
    )
    if not _wait_ctr(run.started, 0, 1, 5_000):
        raise Error("serve thread did not start")
    _ = libc_nanosleep_ms(50)
    return th^


def _stop(mut srv: HttpServer, mut th: ThreadHandle) raises:
    _ = srv.drain(timeout_ms=0)
    th.join()


struct _DrainArg(Movable):
    var srv: Int
    var ms: Int

    def __init__(out self, srv: Int, ms: Int):
        self.srv = srv
        self.ms = ms


def _drain_entry(arg: _Opaque) -> _Opaque:
    var d = arg.unsafe_bitcast[_DrainArg]()
    var srv = Pointer[HttpServer, MutUntrackedOrigin](
        unsafe_from_address=d[].srv
    )
    try:
        _ = srv[].drain(timeout_ms=d[].ms)
    except:
        pass
    return _null()


# ── Minimal h1 client ────────────────────────────────────────────────────────


struct _Resp(Movable):
    var status: Int  # -1: connection closed / timed out before a response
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

    def header_count(self, name: String) -> Int:
        var want = name.lower()
        var n = 0
        var lines = self.head.split("\r\n")
        for i in range(1, len(lines)):
            var line = String(lines[i])
            var c = line.find(":")
            if c > 0 and String(line[byte=:c]).strip().lower() == want:
                n += 1
        return n


def _connect(addr: SocketAddr, recv_ms: Int = 10_000) raises -> TcpStream:
    var c = TcpStream.connect(addr)
    c.set_recv_timeout(recv_ms)
    return c^


def _req(path: String, extra: String = "") -> String:
    return String("GET ") + path + " HTTP/1.1\r\nHost: x\r\n" + extra + "\r\n"


def _send(
    addr: SocketAddr, path: String, extra: String = ""
) raises -> TcpStream:
    var c = _connect(addr)
    c.write_all(_req(path, extra).as_bytes())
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


def _read_resp(mut c: TcpStream, mut carry: List[UInt8]) -> _Resp:
    """Read one response; leftover bytes stay in ``carry`` (pipelining)."""
    var end = _find(carry, "\r\n\r\n")
    while end < 0:
        if not _fill(c, carry):
            return _Resp(-1, "", "")
        end = _find(carry, "\r\n\r\n")
    var head = _bytes_str(carry, 0, end)
    var r = _Resp(0, head, "")
    var sl = head.split(" ")
    if len(sl) < 2:
        return _Resp(-1, head, "")
    try:
        r.status = atol(String(sl[1]))
    except:
        return _Resp(-1, head, "")
    var pos = end + 4
    var cl = r.header("content-length")
    var body = List[UInt8]()
    if r.header("transfer-encoding").lower() == "chunked":
        while True:
            var le = _find(carry, "\r\n", pos)
            while le < 0:
                if not _fill(c, carry):
                    return _Resp(-1, head, "")
                le = _find(carry, "\r\n", pos)
            var size: Int
            try:
                size = atol(String(_bytes_str(carry, pos, le)).strip(), 16)
            except:
                return _Resp(-1, head, "")
            pos = le + 2
            while len(carry) < pos + size + 2:
                if not _fill(c, carry):
                    return _Resp(-1, head, "")
            for i in range(size):
                body.append(carry[pos + i])
            pos += size + 2
            if size == 0:
                break
    elif cl.byte_length() > 0:
        var want: Int
        try:
            want = atol(cl)
        except:
            return _Resp(-1, head, "")
        while len(carry) < pos + want:
            if not _fill(c, carry):
                return _Resp(-1, head, "")
        for i in range(want):
            body.append(carry[pos + i])
        pos += want
    var rest = List[UInt8]()
    for i in range(pos, len(carry)):
        rest.append(carry[i])
    carry = rest^
    r.body = String(unsafe_from_utf8=Span[UInt8, _](body))
    return r^


def _get(addr: SocketAddr, path: String, extra: String = "") raises -> _Resp:
    var c = _send(addr, path, extra)
    var carry = List[UInt8]()
    var r = _read_resp(c, carry)
    c.close()
    return r^


def _peer_closed(mut c: TcpStream) -> Bool:
    """True once the server has closed (EOF, or reset)."""
    var buf = List[UInt8]()
    return not _fill(c, buf)


# ── TestClient: the placeholder ──────────────────────────────────────────────


def test_deferred_placeholder_in_test_client() raises:
    """No wire: the test gets the placeholder (status 0, is_deferred) and
    dropping it releases the Pending once with REJECTED, never polled."""
    var ctr = _ctr_new()
    var tc = TestClient(_app(ctr))
    var resp = tc.get("/d/now/1")
    assert_true(resp.is_deferred(), "defer() must return a placeholder")
    assert_equal(resp.status, 0)
    assert_equal(len(resp.body), 0)
    assert_equal(_ld(ctr, C_REL), 0, "released while still owned")
    _ = resp^
    assert_equal(_id_releases(ctr, 1), 1, "drop must release exactly once")
    assert_equal(_id_reason(ctr, 1), CancelReason.REJECTED)
    assert_equal(_id_polls(ctr, 1), 0, "a dropped placeholder is never polled")
    var plain = tc.get("/plain")
    assert_false(plain.is_deferred())
    assert_equal(_ld(ctr, C_VIOL), 0)


def test_deferred_config_defaults() raises:
    var cfg = ServerConfig()
    assert_equal(cfg.max_parked_per_conn, 100)
    assert_equal(cfg.max_parked_per_worker, 16_384)
    assert_equal(cfg.handler_timeout_ms, 30_000)
    assert_equal(CancelReason.REJECTED, 4)


# ── h1: completion in any order ──────────────────────────────────────────────


def test_deferred_h1_completes_out_of_order_with_correct_bodies() raises:
    comptime N = 64
    var ctr = _ctr_new()
    var tbl = _fd_table_new()
    var wfds = List[Int]()
    for i in range(N):
        var p = _pipe()
        _fd_table_set(tbl, i, p[0])
        wfds.append(p[1])
    var srv = HttpServer.bind(SocketAddr.localhost(0))
    var addr = srv.local_addr()
    var run = _Run[_App](Int(Pointer[HttpServer, _](to=srv)), _app(ctr, tbl))
    var th = _start(run)

    var conns = List[TcpStream]()
    for i in range(N):
        conns.append(_send(addr, String("/d/pipe/") + String(i)))
    var all_parked = _wait_parked(srv, N)
    var mid = srv.park_stats()
    # A plain route answers while N requests are parked: the worker is free.
    var plain = _get(addr, "/plain")
    # Parked past idle_timeout_ms (500): the idle timer must not reap them.
    _ = libc_nanosleep_ms(800)
    var order = _perm(N, 7)
    for k in range(N):
        var id = order[k]
        _fd_write(wfds[id], _value_for(id))
        _fd_close(wfds[id])
    var good = 0
    var bad = String("")
    for i in range(N):
        var carry = List[UInt8]()
        var r = _read_resp(conns[i], carry)
        if r.status == 200 and r.body == _value_for(i):
            good += 1
        elif bad.byte_length() == 0:
            bad = String("id ") + String(i) + " status " + String(r.status)
        conns[i].close()
    _ = _wait_ctr(ctr, C_REL, N)
    _stop(srv, th)
    var st = srv.park_stats()

    assert_true(all_parked, "the N requests were not all parked at once")
    assert_equal(mid.parked, N)
    assert_equal(plain.status, 200, "plain route blocked by parked requests")
    assert_equal(plain.body, "plain")
    assert_equal(good, N, "wrong or missing deferred response: " + bad)
    assert_equal(st.parked, 0)
    assert_equal(st.admitted, N)
    assert_equal(st.completed, N)
    assert_equal(st.rejected, 0)
    _assert_conserved(st)
    assert_equal(_ld(ctr, C_REL_NONE), N)
    assert_equal(_ld(ctr, C_REL), N)
    assert_equal(_ld(ctr, C_VIOL), 0)
    for i in range(N):
        assert_equal(_id_releases(ctr, i), 1)
        assert_equal(_id_reason(ctr, i), CancelReason.NONE)
    # The 20 KB bodies needed several polls (re-park on the same fd).
    assert_true(_id_polls(ctr, 3) > 3, "large body did not re-park")


def test_deferred_completes_on_first_poll() raises:
    var ctr = _ctr_new()
    var srv = HttpServer.bind(SocketAddr.localhost(0))
    var addr = srv.local_addr()
    var run = _Run[_App](Int(Pointer[HttpServer, _](to=srv)), _app(ctr))
    var th = _start(run)
    var r = _get(addr, "/d/now/9")
    _ = _wait_ctr(ctr, C_REL, 1)
    _stop(srv, th)
    var st = srv.park_stats()
    assert_equal(r.status, 200)
    assert_equal(r.body, "now-9")
    assert_equal(_id_polls(ctr, 9), 1)
    assert_equal(_id_releases(ctr, 9), 1)
    assert_equal(_id_reason(ctr, 9), CancelReason.NONE)
    assert_equal(st.completed, 1)
    assert_equal(st.parked, 0)
    _assert_conserved(st)


def test_deferred_h1_pipelined_request_waits_for_deferred_response() raises:
    """No pipelined request is dispatched until the parked response has
    been written; responses go out in request order."""
    var ctr = _ctr_new()
    var tbl = _fd_table_new()
    var p = _pipe()
    _fd_table_set(tbl, 0, p[0])
    var srv = HttpServer.bind(SocketAddr.localhost(0))
    var addr = srv.local_addr()
    var run = _Run[_App](Int(Pointer[HttpServer, _](to=srv)), _app(ctr, tbl))
    var th = _start(run)
    var c = _connect(addr, recv_ms=300)
    c.write_all((_req("/d/pipe/0") + _req("/plain")).as_bytes())
    var parked = _wait_parked(srv, 1)
    var carry = List[UInt8]()
    # Nothing may come back while the first request is parked.
    var early = _fill(c, carry)
    c.set_recv_timeout(10_000)
    _fd_write(p[1], "first")
    _fd_close(p[1])
    var r1 = _read_resp(c, carry)
    var r2 = _read_resp(c, carry)
    c.close()
    _stop(srv, th)
    assert_true(parked)
    assert_false(early, "a response was written while the first was parked")
    assert_equal(r1.status, 200)
    assert_equal(r1.body, "first")
    assert_equal(r2.status, 200)
    assert_equal(r2.body, "plain")
    assert_equal(_id_releases(ctr, 0), 1)


# ── h1: each release path exactly once ───────────────────────────────────────


def test_deferred_h1_peer_fin_releases_once() raises:
    var ctr = _ctr_new()
    var tbl = _fd_table_new()
    var p = _pipe()
    _fd_table_set(tbl, 0, p[0])
    var srv = HttpServer.bind(SocketAddr.localhost(0))
    var addr = srv.local_addr()
    var run = _Run[_App](Int(Pointer[HttpServer, _](to=srv)), _app(ctr, tbl))
    var th = _start(run)
    var c = _send(addr, "/d/pipe/0")
    var parked = _wait_parked(srv, 1)
    c.close()  # peer FIN while parked
    var released = _wait_ctr(ctr, C_REL, 1)
    _ = libc_nanosleep_ms(100)  # a second release would land here
    var plain = _get(addr, "/plain")
    _stop(srv, th)
    _fd_close(p[1])
    var st = srv.park_stats()
    assert_true(parked)
    assert_true(released, "peer FIN did not release the parked request")
    assert_equal(_id_releases(ctr, 0), 1)
    assert_equal(_id_reason(ctr, 0), CancelReason.PEER_CLOSED)
    assert_equal(_ld(ctr, C_REL), 1)
    assert_equal(_ld(ctr, C_VIOL), 0)
    assert_equal(st.released_peer, 1)
    assert_equal(st.parked, 0)
    _assert_conserved(st)
    assert_equal(plain.status, 200, "server unhealthy after a released park")


def test_deferred_h1_deadline_releases_once() raises:
    var ctr = _ctr_new()
    var tbl = _fd_table_new()
    var p = _pipe()
    _fd_table_set(tbl, 0, p[0])
    var srv = HttpServer.bind(
        SocketAddr.localhost(0), ServerConfig(handler_timeout_ms=300)
    )
    var addr = srv.local_addr()
    var run = _Run[_App](Int(Pointer[HttpServer, _](to=srv)), _app(ctr, tbl))
    var th = _start(run)
    var c = _send(addr, "/d/pipe/0")
    var carry = List[UInt8]()
    var r = _read_resp(c, carry)
    var closed = _peer_closed(c)
    c.close()
    _ = _wait_ctr(ctr, C_REL, 1)
    _ = libc_nanosleep_ms(100)
    _stop(srv, th)
    _fd_close(p[1])
    var st = srv.park_stats()
    # Sketch proposes 504; section 9 leaves 503 open. Either fails closed.
    assert_true(
        r.status == 504 or r.status == 503,
        "deadline answered " + String(r.status),
    )
    assert_equal(r.header("connection").lower(), "close")
    assert_true(closed, "connection kept open after the deadline response")
    assert_equal(_id_releases(ctr, 0), 1)
    assert_equal(_id_reason(ctr, 0), CancelReason.TIMEOUT)
    assert_equal(_ld(ctr, C_REL), 1)
    assert_equal(st.released_timeout, 1)
    assert_equal(st.parked, 0)
    _assert_conserved(st)


def test_deferred_drain_lets_a_parked_request_complete() raises:
    """During drain the cell is already SHUTDOWN when the Pending is
    polled; it may still complete normally before ``t`` (release NONE)."""
    var ctr = _ctr_new()
    var tbl = _fd_table_new()
    var p = _pipe()
    _fd_table_set(tbl, 0, p[0])
    var srv = HttpServer.bind(SocketAddr.localhost(0))
    var addr = srv.local_addr()
    var run = _Run[_App](Int(Pointer[HttpServer, _](to=srv)), _app(ctr, tbl))
    var th = _start(run)
    var c = _send(addr, "/d/drain/0")
    var parked = _wait_parked(srv, 1)
    var d = _DrainArg(Int(Pointer[HttpServer, _](to=srv)), 2000)
    var dt = ThreadHandle.spawn_os[_drain_entry](
        _Opaque(unsafe_from_address=Int(Pointer[_DrainArg, _](to=d)))
    )
    _ = libc_nanosleep_ms(200)
    _fd_write(p[1], "go")
    _fd_close(p[1])
    var carry = List[UInt8]()
    var r = _read_resp(c, carry)
    c.close()
    dt.join()
    th.join()
    _ = d.ms  # keep the drain thread's argument alive until it joined
    var st = srv.park_stats()
    assert_true(parked)
    assert_equal(r.status, 200)
    assert_equal(r.body, "drained-ok")
    assert_equal(
        _ld(ctr, C_AUX0) - 100,
        CancelReason.SHUTDOWN,
        "Park.cancel() was not SHUTDOWN while draining",
    )
    assert_equal(_id_releases(ctr, 0), 1)
    assert_equal(_id_reason(ctr, 0), CancelReason.NONE)
    assert_equal(st.completed, 1)
    assert_equal(st.released_shutdown, 0)
    _assert_conserved(st)


def test_deferred_drain_deadline_releases_once() raises:
    var ctr = _ctr_new()
    var tbl = _fd_table_new()
    var p = _pipe()
    _fd_table_set(tbl, 0, p[0])
    var srv = HttpServer.bind(SocketAddr.localhost(0))
    var addr = srv.local_addr()
    var run = _Run[_App](Int(Pointer[HttpServer, _](to=srv)), _app(ctr, tbl))
    var th = _start(run)
    var c = _send(addr, "/d/pipe/0")
    var parked = _wait_parked(srv, 1)
    _ = srv.drain(timeout_ms=300)
    th.join()
    var carry = List[UInt8]()
    var r = _read_resp(c, carry)  # best-effort 503, or just closed
    c.close()
    _fd_close(p[1])
    var st = srv.park_stats()
    assert_true(parked)
    assert_true(
        r.status == 503 or r.status == -1,
        "drain deadline answered " + String(r.status),
    )
    if r.status == 503:
        assert_equal(r.header("connection").lower(), "close")
    assert_equal(_id_releases(ctr, 0), 1)
    assert_equal(_id_reason(ctr, 0), CancelReason.SHUTDOWN)
    assert_equal(_ld(ctr, C_REL), 1)
    assert_equal(st.released_shutdown, 1)
    assert_equal(st.parked, 0)
    _assert_conserved(st)


# ── Limits ───────────────────────────────────────────────────────────────────


def test_deferred_per_worker_limit_returns_503() raises:
    comptime K = 4
    var ctr = _ctr_new()
    var shared = _pipe()
    var srv = HttpServer.bind(
        SocketAddr.localhost(0),
        ServerConfig(max_parked_per_worker=K, max_parked_per_conn=1),
    )
    var addr = srv.local_addr()
    var run = _Run[_App](
        Int(Pointer[HttpServer, _](to=srv)), _app(ctr, 0, shared[0])
    )
    var th = _start(run)
    var conns = List[TcpStream]()
    for i in range(K):
        conns.append(_send(addr, String("/d/byte/") + String(i)))
    var full = _wait_parked(srv, K)
    var over = _get(addr, String("/d/byte/") + String(K))
    var plain = _get(addr, "/plain")  # a full table never blocks plain routes
    var mid = srv.park_stats()
    _fd_write(shared[1], "x" * K)
    var good = 0
    for i in range(K):
        var carry = List[UInt8]()
        var r = _read_resp(conns[i], carry)
        if r.status == 200 and r.body == String("tok-") + String(i):
            good += 1
        conns[i].close()
    _ = _wait_ctr(ctr, C_REL, K + 1)
    _stop(srv, th)
    _fd_close(shared[0])
    _fd_close(shared[1])
    var st = srv.park_stats()
    assert_true(full)
    assert_equal(over.status, 503)
    assert_equal(over.header("retry-after"), "1")
    assert_equal(over.body, "", "503 must carry an empty body")
    assert_equal(plain.status, 200)
    assert_equal(mid.rejected, 1)
    assert_equal(mid.parked, K)
    assert_equal(good, K)
    assert_equal(_id_polls(ctr, K), 0, "a refused Pending must not be polled")
    assert_equal(_id_releases(ctr, K), 1)
    assert_equal(_id_reason(ctr, K), CancelReason.REJECTED)
    assert_equal(st.rejected, 1)
    assert_equal(st.admitted, K)
    assert_equal(st.completed, K)
    assert_equal(st.parked, 0)
    _assert_conserved(st)
    assert_equal(_ld(ctr, C_VIOL), 0)


# ── Waker ────────────────────────────────────────────────────────────────────


def test_deferred_waker_completes_in_shuffled_order() raises:
    comptime N = 64
    var ctr = _ctr_new()
    var srv = HttpServer.bind(SocketAddr.localhost(0))
    var addr = srv.local_addr()
    var run = _Run[_App](Int(Pointer[HttpServer, _](to=srv)), _app(ctr))
    var th = _start(run)
    var conns = List[TcpStream]()
    for i in range(N):
        conns.append(_send(addr, String("/d/wreg/") + String(i)))
    var parked = _wait_parked(srv, N)
    var registered = _wait_ctr(ctr, C_AUX0, N)
    var fire = _get(addr, String("/fire/") + String(N) + "/11")
    var good = 0
    for i in range(N):
        var carry = List[UInt8]()
        var r = _read_resp(conns[i], carry)
        if r.status == 200 and r.body == String("w-") + String(i * 7 + 1):
            good += 1
        conns[i].close()
    _ = _wait_ctr(ctr, C_REL, N)
    # A wake for a completed request: a counted no-op returning False.
    var stale = _get(addr, "/stale/5")
    var st = srv.park_stats()
    _stop(srv, th)
    assert_true(parked)
    assert_true(registered)
    assert_equal(fire.status, 200)
    assert_equal(good, N, "a woken request got a wrong or no body")
    assert_equal(_ld(ctr, C_AUX1), 2 * N, "a wake on a live request was False")
    assert_equal(_ld(ctr, C_AUX2), 0)
    for i in range(N):
        # first poll + exactly one poll for the two coalesced wakes
        assert_equal(_id_polls(ctr, i), 2, "repeated wakes did not coalesce")
        assert_equal(_id_releases(ctr, i), 1)
        assert_equal(_id_reason(ctr, i), CancelReason.NONE)
    assert_equal(stale.status, 200)
    assert_equal(stale.body, "stale=0")
    assert_equal(st.stale_wakes, 1)
    assert_equal(st.completed, N)
    assert_equal(st.parked, 0)
    _assert_conserved(st)
    assert_equal(_ld(ctr, C_VIOL), 0)


def test_deferred_waker_from_another_thread_raises() raises:
    var ctr = _ctr_new()
    var tbl = _fd_table_new()
    var p = _pipe()
    _fd_table_set(tbl, 0, p[0])
    var app = _app(ctr, tbl)
    var wk = app.wk
    var srv = HttpServer.bind(SocketAddr.localhost(0))
    var addr = srv.local_addr()
    var run = _Run[_App](Int(Pointer[HttpServer, _](to=srv)), app^)
    var th = _start(run)
    var c = _send(addr, "/d/xwake/0")
    var registered = _wait_ctr(ctr, C_AUX3, 1)
    var raised = False
    if registered:
        var w = _wk_ptr(wk, 0)[]
        try:
            _ = w.wake()  # test thread != owning worker
        except:
            raised = True
    _fd_write(p[1], "still-fine")
    _fd_close(p[1])
    var carry = List[UInt8]()
    var r = _read_resp(c, carry)
    c.close()
    _ = _wait_ctr(ctr, C_REL, 1)
    _stop(srv, th)
    var st = srv.park_stats()
    assert_true(registered)
    assert_true(raised, "a cross-thread wake must raise")
    assert_equal(r.status, 200, "request broken by the refused wake")
    assert_equal(r.body, "still-fine")
    assert_equal(_id_releases(ctr, 0), 1)
    assert_equal(st.completed, 1)
    assert_equal(st.stale_wakes, 0)


# ── Multiplexed upstream: one shared socket, replies out of order ───────────


struct _Mux(Movable):
    """A per-worker multiplexed client (one socket, tagged replies)."""

    var port: UInt16
    var conn: Optional[TcpStream]
    var replies: Dict[Int, String]
    var wakers: Dict[Int, Waker]
    var partial: String
    var stray_false: Int

    def __init__(out self, port: UInt16):
        self.port = port
        self.conn = None
        self.replies = Dict[Int, String]()
        self.wakers = Dict[Int, Waker]()
        self.partial = String("")
        self.stray_false = 0


def _mux(addr: Int) -> Pointer[_Mux, MutUntrackedOrigin]:
    return Pointer[_Mux, MutUntrackedOrigin](unsafe_from_address=addr)


struct _MuxGet(Pending):
    var ctr: Int
    var tag: Int
    var mux: Int
    var armed: Bool
    var released: Bool

    def __init__(out self, ctr: Int, tag: Int, mux: Int):
        self.ctr = ctr
        self.tag = tag
        self.mux = mux
        self.armed = False
        self.released = False

    def poll(mut self, mut park: Park) raises -> Poll:
        _rec_poll(self.ctr, self.tag)
        ref m = _mux(self.mux)[]
        var fd = m.conn.value().fd()
        if not self.armed:
            self.armed = True
            m.wakers[self.tag] = park.waker()
            return Poll.readable(fd)
        if self.tag in m.replies:
            return Poll.ready(ok(m.replies[self.tag]))
        # Not woken for our own reply, so this poll follows readiness:
        # one read cannot block. File every reply, wake its owner.
        var buf = List[UInt8](length=4096, fill=0)
        var n = m.conn.value().read(buf.unsafe_ptr(), 4096)
        if n <= 0:
            raise Error("mux upstream closed")
        m.partial += String(unsafe_from_utf8=Span[UInt8, _](buf)[0:n])
        while True:
            var nl = m.partial.find("\n")
            if nl < 0:
                break
            var line = String(m.partial[byte=:nl])
            var rest = String(m.partial[byte = nl + 1 :])
            m.partial = rest^
            var colon = line.find(":")
            var t = atol(String(line[byte=:colon]))
            m.replies[t] = String(line[byte = colon + 1 :])
            if t != self.tag and t in m.wakers:
                if m.wakers[t].wake():
                    _ = _add(self.ctr, C_AUX1)
                else:
                    m.stray_false += 1
        if self.tag in m.replies:
            return Poll.ready(ok(m.replies[self.tag]))
        return Poll.readable(fd)

    def release(mut self, reason: Int):
        if self.released:
            _ = _add(self.ctr, C_VIOL)
            return
        self.released = True
        _rec_release(self.ctr, self.tag, reason)
        ref m = _mux(self.mux)[]
        try:
            _ = m.wakers.pop(self.tag)
        except:
            pass


@fieldwise_init
struct _MuxApp(Copyable, Handler):
    var ctr: Int
    var mux: Int

    def serve(self, req: Request) raises -> Response:
        if _seg(req.url, 0) != "mux":
            return ok("plain")
        var tag = atol(_seg(req.url, 1))
        ref m = _mux(self.mux)[]
        if not m.conn:
            m.conn = TcpStream.connect(SocketAddr.localhost(m.port))
        m.conn.value().write_all((String(tag) + "\n").as_bytes())
        return defer(_MuxGet(self.ctr, tag, self.mux))


struct _MuxMock(Movable):
    """The upstream: reads N tags on one connection, then answers them
    one by one in a shuffled order."""

    var listener: TcpListener
    var n: Int
    var seed: Int
    var conn: Optional[TcpStream]
    var answered: Int

    def __init__(out self, var listener: TcpListener, n: Int, seed: Int):
        self.listener = listener^
        self.n = n
        self.seed = seed
        self.conn = None
        self.answered = 0


def _mux_value(tag: Int) -> String:
    return String("m-") + String(tag * 3)


def _mux_mock_entry(arg: _Opaque) -> _Opaque:
    var m = arg.unsafe_bitcast[_MuxMock]()
    try:
        var c = m[].listener.accept()
        c.set_recv_timeout(20_000)
        var buf = List[UInt8]()
        var lines = 0
        while lines < m[].n:
            var tmp = List[UInt8](length=4096, fill=0)
            var k = c.read(tmp.unsafe_ptr(), 4096)
            if k <= 0:
                break
            for i in range(k):
                buf.append(tmp[i])
                if tmp[i] == UInt8(10):
                    lines += 1
        var order = _perm(m[].n, m[].seed)
        for i in range(m[].n):
            var t = order[i]
            c.write_all((String(t) + ":" + _mux_value(t) + "\n").as_bytes())
            m[].answered += 1
            if i % 8 == 0:
                _ = libc_nanosleep_ms(1)
        m[].conn = c^
    except:
        pass
    return _null()


def test_deferred_multiplexed_upstream_out_of_order() raises:
    comptime N = 200
    var ctr = _ctr_new()
    var ml = TcpListener.bind(SocketAddr.localhost(0))
    var mport = ml.local_addr().port
    var mock = _MuxMock(ml^, N, 23)
    var mt = ThreadHandle.spawn_os[_mux_mock_entry](
        _Opaque(unsafe_from_address=Int(Pointer[_MuxMock, _](to=mock)))
    )
    var mp = alloc(Layout[_Mux](count=1)).unsafe_leak()
    mp.unsafe_write(_Mux(mport))
    var srv = HttpServer.bind(SocketAddr.localhost(0))
    var addr = srv.local_addr()
    var run = _Run[_MuxApp](
        Int(Pointer[HttpServer, _](to=srv)), _MuxApp(ctr, Int(mp))
    )
    var th = _start(run)
    var conns = List[TcpStream]()
    for i in range(N):
        conns.append(_send(addr, String("/mux/") + String(i)))
    var good = 0
    for i in range(N):
        var carry = List[UInt8]()
        var r = _read_resp(conns[i], carry)
        if r.status == 200 and r.body == _mux_value(i):
            good += 1
        conns[i].close()
    _ = _wait_ctr(ctr, C_REL, N)
    _stop(srv, th)
    mt.join()
    if mock.conn:
        mock.conn.value().close()
    var st = srv.park_stats()
    assert_equal(good, N, "a multiplexed reply reached the wrong request")
    assert_equal(mp[].stray_false, 0, "a wake on a live owner returned False")
    assert_equal(_ld(ctr, C_REL_NONE), N)
    assert_equal(_ld(ctr, C_VIOL), 0)
    assert_equal(st.completed, N)
    assert_equal(st.parked, 0)
    _assert_conserved(st)


# ── Fail closed ──────────────────────────────────────────────────────────────


def test_deferred_raising_poll_is_a_sanitized_500() raises:
    var ctr = _ctr_new()
    var srv = HttpServer.bind(SocketAddr.localhost(0))
    var addr = srv.local_addr()
    var run = _Run[_App](Int(Pointer[HttpServer, _](to=srv)), _app(ctr))
    var th = _start(run)
    var r = _get(addr, "/d/raise/0")
    _ = _wait_ctr(ctr, C_REL, 1)
    _stop(srv, th)
    var st = srv.park_stats()
    assert_equal(r.status, 500)
    assert_false(_SECRET in r.body, "poll's error text reached the peer")
    assert_false(_SECRET in r.head, "poll's error text reached the peer")
    assert_equal(_id_releases(ctr, 0), 1)
    assert_equal(_id_reason(ctr, 0), CancelReason.REJECTED)
    assert_equal(st.released_error, 1)
    assert_equal(st.parked, 0)
    _assert_conserved(st)


def test_deferred_invalid_wait_fd_is_500() raises:
    var ctr = _ctr_new()
    var srv = HttpServer.bind(SocketAddr.localhost(0))
    var addr = srv.local_addr()
    var run = _Run[_App](Int(Pointer[HttpServer, _](to=srv)), _app(ctr))
    var th = _start(run)
    var r = _get(addr, "/d/badfd/0")
    _ = _wait_ctr(ctr, C_REL, 1)
    var plain = _get(addr, "/plain")
    _stop(srv, th)
    var st = srv.park_stats()
    assert_equal(r.status, 500)
    assert_equal(_id_releases(ctr, 0), 1)
    assert_equal(_id_reason(ctr, 0), CancelReason.REJECTED)
    assert_equal(st.released_error, 1)
    assert_equal(st.parked, 0)
    _assert_conserved(st)
    assert_equal(plain.status, 200)


def test_deferred_disabled_handler_timeout_refuses_deferral() raises:
    """A ``handler_timeout_ms`` of 0 would make a park unbounded: refuse it."""
    var ctr = _ctr_new()
    var tbl = _fd_table_new()
    var p = _pipe()
    _fd_table_set(tbl, 0, p[0])
    var srv = HttpServer.bind(
        SocketAddr.localhost(0), ServerConfig(handler_timeout_ms=0)
    )
    var addr = srv.local_addr()
    var run = _Run[_App](Int(Pointer[HttpServer, _](to=srv)), _app(ctr, tbl))
    var th = _start(run)
    var r = _get(addr, "/d/pipe/0")
    _ = _wait_ctr(ctr, C_REL, 1)
    var plain = _get(addr, "/plain")
    _stop(srv, th)
    _fd_close(p[1])
    var st = srv.park_stats()
    assert_equal(r.status, 500)
    assert_equal(_id_polls(ctr, 0), 0)
    assert_equal(_id_releases(ctr, 0), 1)
    assert_equal(_id_reason(ctr, 0), CancelReason.REJECTED)
    assert_equal(st.parked, 0)
    _assert_conserved(st)
    assert_equal(plain.status, 200)


def test_deferred_serve_cancellable_fails_closed() raises:
    """A loop that cannot park answers 500 and releases once (REJECTED)."""
    var ctr = _ctr_new()
    var tbl = _fd_table_new()
    var p = _pipe()
    _fd_table_set(tbl, 0, p[0])
    var srv = HttpServer.bind(SocketAddr.localhost(0))
    var addr = srv.local_addr()
    var run = _Run[_App](
        Int(Pointer[HttpServer, _](to=srv)), _app(ctr, tbl), 1, True
    )
    var th = _start(run)
    var r = _get(addr, "/d/pipe/0")
    var released = _wait_ctr(ctr, C_REL, 1, 5_000)
    _ = libc_nanosleep_ms(50)
    _stop(srv, th)
    _fd_close(p[1])
    assert_equal(r.status, 500)
    assert_true(released)
    assert_equal(_id_polls(ctr, 0), 0)
    assert_equal(_id_releases(ctr, 0), 1)
    assert_equal(_id_reason(ctr, 0), CancelReason.REJECTED)
    assert_equal(_ld(ctr, C_REL), 1)


# ── Composition with middleware ──────────────────────────────────────────────


def test_deferred_middleware_headers_merge_into_final_response() raises:
    var ctr = _ctr_new()
    var tbl = _fd_table_new()
    var p = _pipe()
    _fd_table_set(tbl, 0, p[0])
    var srv = HttpServer.bind(SocketAddr.localhost(0))
    var addr = srv.local_addr()
    var stack = RequestId(_TagHeaders(_app(ctr, tbl)))
    var run = _Run[RequestId[_TagHeaders[_App]]](
        Int(Pointer[HttpServer, _](to=srv)), stack^
    )
    var th = _start(run)
    var c = _send(addr, "/d/merge/0", "X-Request-Id: rid-777\r\n")
    _ = _wait_parked(srv, 1)
    _fd_write(p[1], "merged")
    _fd_close(p[1])
    var carry = List[UInt8]()
    var r = _read_resp(c, carry)
    c.close()
    _ = _wait_ctr(ctr, C_REL, 1)
    _stop(srv, th)
    assert_equal(r.status, 200)
    assert_equal(r.body, "merged")
    assert_equal(r.header("x-request-id"), "rid-777")
    assert_equal(r.header("x-tag"), "outer")
    assert_equal(r.header("x-saw-deferred"), "1")
    # The final response's own header wins and is not duplicated.
    assert_equal(r.header_count("x-both"), 1)
    assert_equal(r.header("x-both"), "inner")
    assert_equal(_id_reason(ctr, 0), CancelReason.NONE)


def test_deferred_placeholder_body_set_by_middleware_is_500() raises:
    var ctr = _ctr_new()
    var srv = HttpServer.bind(SocketAddr.localhost(0))
    var addr = srv.local_addr()
    var run = _Run[_StuffBody[_App]](
        Int(Pointer[HttpServer, _](to=srv)), _StuffBody(_app(ctr))
    )
    var th = _start(run)
    var r = _get(addr, "/d/now/0")
    _ = _wait_ctr(ctr, C_REL, 1)
    _stop(srv, th)
    assert_equal(r.status, 500)
    assert_false("junk-body" in r.body)
    assert_equal(_id_releases(ctr, 0), 1)
    assert_equal(_id_reason(ctr, 0), CancelReason.REJECTED)


# ── N workers ────────────────────────────────────────────────────────────────


def test_deferred_multiworker_stats_sum_over_workers() raises:
    comptime N = 32
    var ctr = _ctr_new()
    var tbl = _fd_table_new()
    var wfds = List[Int]()
    for i in range(N):
        var p = _pipe()
        _fd_table_set(tbl, i, p[0])
        wfds.append(p[1])
    var srv = HttpServer.bind(SocketAddr.localhost(0))
    var addr = srv.local_addr()
    var run = _Run[_App](Int(Pointer[HttpServer, _](to=srv)), _app(ctr, tbl), 2)
    var th = _start(run)
    _ = libc_nanosleep_ms(150)
    var conns = List[TcpStream]()
    for i in range(N):
        conns.append(_send(addr, String("/d/pipe/") + String(i)))
    var parked = _wait_parked(srv, N)
    var order = _perm(N, 3)
    for k in range(N):
        _fd_write(wfds[order[k]], _value_for(order[k]))
        _fd_close(wfds[order[k]])
    var good = 0
    for i in range(N):
        var carry = List[UInt8]()
        var r = _read_resp(conns[i], carry)
        if r.status == 200 and r.body == _value_for(i):
            good += 1
        conns[i].close()
    _ = _wait_ctr(ctr, C_REL, N)
    var st = srv.park_stats()
    _stop(srv, th)
    assert_true(parked, "park_stats().parked is not summed over workers")
    assert_equal(good, N)
    assert_equal(st.completed, N)
    assert_equal(st.admitted, N)
    assert_equal(st.parked, 0)
    _assert_conserved(st)


# ── Property style: seeded random completions and peer FINs ─────────────────


def test_deferred_random_completion_and_fin_orders_release_once() raises:
    comptime N = 24
    comptime SEEDS = 4
    var ctr = _ctr_new()
    var tbl = _fd_table_new()
    var wfds = List[Int]()
    for i in range(N * SEEDS):
        var p = _pipe()
        _fd_table_set(tbl, i, p[0])
        wfds.append(p[1])
    var srv = HttpServer.bind(SocketAddr.localhost(0))
    var addr = srv.local_addr()
    var run = _Run[_App](Int(Pointer[HttpServer, _](to=srv)), _app(ctr, tbl))
    var th = _start(run)
    var expect_done = 0
    var expect_fin = 0
    var good = 0
    var bad = 0
    var fin_ids = List[Int]()
    for s in range(SEEDS):
        var base = s * N
        var conns = List[TcpStream]()
        for i in range(N):
            conns.append(_send(addr, String("/d/pipe/") + String(base + i)))
        _ = _wait_parked(srv, N)
        # seed 0: in order; seed 1: reverse; others: shuffled.
        var order = _perm(N, 100 + s)
        if s == 0:
            for i in range(N):
                order[i] = i
        elif s == 1:
            for i in range(N):
                order[i] = N - 1 - i
        var fin = List[Bool]()
        var mix = _perm(N, 200 + s)
        for i in range(N):
            fin.append(mix[i] % 3 == 0)
        for k in range(N):
            var i = order[k]
            if fin[i]:
                conns[i].close()
                fin_ids.append(base + i)
                expect_fin += 1
            else:
                _fd_write(wfds[base + i], _value_for(base + i))
                _fd_close(wfds[base + i])
                wfds[base + i] = -1
                expect_done += 1
        for i in range(N):
            if fin[i]:
                continue
            var carry = List[UInt8]()
            var r = _read_resp(conns[i], carry)
            if r.status == 200 and r.body == _value_for(base + i):
                good += 1
            else:
                bad += 1
            conns[i].close()
        _ = _wait_ctr(ctr, C_REL, expect_done + expect_fin)
        var mid = srv.park_stats()
        _assert_conserved(mid)
    _stop(srv, th)
    for i in range(len(wfds)):
        _fd_close(wfds[i])
    var st = srv.park_stats()
    assert_equal(bad, 0)
    assert_equal(good, expect_done)
    assert_equal(st.completed, expect_done)
    assert_equal(st.released_peer, expect_fin)
    assert_equal(st.parked, 0)
    _assert_conserved(st)
    assert_equal(_ld(ctr, C_VIOL), 0)
    assert_equal(_ld(ctr, C_REL), N * SEEDS)
    for i in range(N * SEEDS):
        assert_equal(_id_releases(ctr, i), 1)
    for j in range(len(fin_ids)):
        assert_equal(_id_reason(ctr, fin_ids[j]), CancelReason.PEER_CLOSED)


# ── h2 (prior knowledge) with a hand-rolled frame client ────────────────────


struct _H2(Movable):
    var conn: TcpStream
    var buf: List[UInt8]
    var dec: HpackDecoder
    var status: Dict[Int, Int]
    var bodies: Dict[Int, String]
    var done: Dict[Int, Bool]
    var retry_after: Dict[Int, String]
    var goaway: Bool

    def __init__(out self, addr: SocketAddr) raises:
        self.conn = _connect(addr, recv_ms=200)
        self.buf = List[UInt8]()
        self.dec = HpackDecoder()
        self.status = Dict[Int, Int]()
        self.bodies = Dict[Int, String]()
        self.done = Dict[Int, Bool]()
        self.retry_after = Dict[Int, String]()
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

    def rst(mut self, sid: Int) raises:
        var f = Frame()
        f.header.type = FrameType.RST_STREAM()
        f.header.stream_id = sid
        f.payload = [0, 0, 0, 8]  # CANCEL
        self.conn.write_all(Span[UInt8, _](encode_frame(f)))

    def pump(mut self, ms: Int) raises:
        """Read and process frames for about ``ms`` milliseconds."""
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
                elif h.name == "retry-after":
                    self.retry_after[sid] = h.value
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

    def wait_done(mut self, sids: List[Int], ms: Int = 10_000) raises -> Bool:
        var waited = 0
        while waited < ms:
            var all = True
            for s in sids:
                if s not in self.done:
                    all = False
            if all:
                return True
            if self.goaway:
                return False
            self.pump(200)
            waited += 200
        return False


def test_deferred_h2_rst_stream_releases_one_stream() raises:
    comptime N = 4
    var ctr = _ctr_new()
    var tbl = _fd_table_new()
    var wfds = List[Int]()
    for i in range(N):
        var p = _pipe()
        _fd_table_set(tbl, i, p[0])
        wfds.append(p[1])
    var srv = HttpServer.bind(SocketAddr.localhost(0))
    var addr = srv.local_addr()
    var run = _Run[_App](Int(Pointer[HttpServer, _](to=srv)), _app(ctr, tbl))
    var th = _start(run)
    var h2 = _H2(addr)
    for i in range(N):
        h2.get(1 + 2 * i, String("/d/pipe/") + String(i))  # streams 1,3,5,7
    h2.get(9, "/plain")
    var parked = _wait_parked(srv, N)
    var plain_ok = h2.wait_done([9])
    h2.rst(1)  # cancel stream 1 (id 0)
    var released = _wait_ctr(ctr, C_REL, 1)
    for k in range(N - 1, 0, -1):  # complete 7,5,3 in reverse
        _fd_write(wfds[k], _value_for(k))
        _fd_close(wfds[k])
    var siblings = h2.wait_done([3, 5, 7])
    _ = _wait_ctr(ctr, C_REL, N)
    h2.pump(200)
    h2.conn.close()
    _stop(srv, th)
    _fd_close(wfds[0])
    var st = srv.park_stats()
    assert_true(parked)
    assert_true(plain_ok, "plain stream blocked by parked siblings")
    assert_equal(h2.status.get(9, 0), 200)
    assert_true(released, "RST_STREAM did not release the parked stream")
    assert_true(siblings, "sibling streams did not complete after RST")
    assert_false(1 in h2.status, "a response was sent on the reset stream")
    for k in range(1, N):
        assert_equal(h2.status.get(1 + 2 * k, 0), 200)
        assert_equal(h2.bodies.get(1 + 2 * k, String("")), _value_for(k))
        assert_equal(_id_reason(ctr, k), CancelReason.NONE)
    assert_equal(_id_releases(ctr, 0), 1)
    assert_equal(_id_reason(ctr, 0), CancelReason.PEER_CLOSED)
    assert_equal(st.released_peer, 1)
    assert_equal(st.completed, N - 1)
    assert_equal(st.parked, 0)
    _assert_conserved(st)
    assert_equal(_ld(ctr, C_VIOL), 0)


def test_deferred_h2_per_connection_limit_503_siblings_unaffected() raises:
    var ctr = _ctr_new()
    var tbl = _fd_table_new()
    var wfds = List[Int]()
    for i in range(3):
        var p = _pipe()
        _fd_table_set(tbl, i, p[0])
        wfds.append(p[1])
    var srv = HttpServer.bind(
        SocketAddr.localhost(0), ServerConfig(max_parked_per_conn=2)
    )
    var addr = srv.local_addr()
    var run = _Run[_App](Int(Pointer[HttpServer, _](to=srv)), _app(ctr, tbl))
    var th = _start(run)
    var h2 = _H2(addr)
    h2.get(1, "/d/pipe/0")
    h2.get(3, "/d/pipe/1")
    h2.get(5, "/d/pipe/2")  # third park on one connection: over the limit
    h2.get(7, "/plain")
    var refused = h2.wait_done([5, 7])
    var mid = srv.park_stats()
    for k in range(2):
        _fd_write(wfds[k], _value_for(k))
        _fd_close(wfds[k])
    var done = h2.wait_done([1, 3])
    _ = _wait_ctr(ctr, C_REL, 3)
    h2.conn.close()
    _stop(srv, th)
    _fd_close(wfds[2])
    var st = srv.park_stats()
    assert_true(refused)
    assert_equal(h2.status.get(5, 0), 503)
    assert_equal(h2.retry_after.get(5, String("")), "1")
    assert_equal(h2.bodies.get(5, String("?")), "")
    assert_equal(h2.status.get(7, 0), 200)
    assert_equal(mid.parked, 2)
    assert_true(done, "admitted siblings did not complete")
    assert_equal(h2.status.get(1, 0), 200)
    assert_equal(h2.status.get(3, 0), 200)
    assert_equal(h2.bodies.get(3, String("")), _value_for(1))
    assert_equal(_id_polls(ctr, 2), 0)
    assert_equal(_id_releases(ctr, 2), 1)
    assert_equal(_id_reason(ctr, 2), CancelReason.REJECTED)
    assert_equal(st.rejected, 1)
    assert_equal(st.completed, 2)
    _assert_conserved(st)


def test_deferred_h2_connection_close_releases_every_parked_stream() raises:
    var ctr = _ctr_new()
    var tbl = _fd_table_new()
    var wfds = List[Int]()
    for i in range(3):
        var p = _pipe()
        _fd_table_set(tbl, i, p[0])
        wfds.append(p[1])
    var srv = HttpServer.bind(SocketAddr.localhost(0))
    var addr = srv.local_addr()
    var run = _Run[_App](Int(Pointer[HttpServer, _](to=srv)), _app(ctr, tbl))
    var th = _start(run)
    var h2 = _H2(addr)
    for i in range(3):
        h2.get(1 + 2 * i, String("/d/pipe/") + String(i))
    var parked = _wait_parked(srv, 3)
    h2.conn.close()
    var released = _wait_ctr(ctr, C_REL, 3)
    _ = libc_nanosleep_ms(100)
    _stop(srv, th)
    for i in range(3):
        _fd_close(wfds[i])
    var st = srv.park_stats()
    assert_true(parked)
    assert_true(released)
    assert_equal(_ld(ctr, C_REL), 3)
    for i in range(3):
        assert_equal(_id_releases(ctr, i), 1)
        assert_equal(_id_reason(ctr, i), CancelReason.PEER_CLOSED)
    assert_equal(st.released_peer, 3)
    assert_equal(st.parked, 0)
    _assert_conserved(st)


def _alpn_h2() -> List[String]:
    var a = List[String]()
    a.append("h2")
    return a^


def test_deferred_tls_h2_completes() raises:
    var ctr = _ctr_new()
    var tbl = _fd_table_new()
    var p = _pipe()
    _fd_table_set(tbl, 0, p[0])
    # Readable before the first poll: still a park, registration, event.
    _fd_write(p[1], "over-tls")
    _fd_close(p[1])
    var srv = HttpServer.bind_tls(
        SocketAddr.localhost(0),
        "tests/certs/server.crt",
        "tests/certs/server.key",
        alpn=_alpn_h2(),
    )
    var port = srv.local_addr().port
    var run = _Run[_App](Int(Pointer[HttpServer, _](to=srv)), _app(ctr, tbl))
    var th = _start(run)
    var client = HttpClient(TlsConfig(ca_bundle="tests/certs/ca.crt"))
    var base = String("https://localhost:") + String(port)
    var a = client.get(base + "/d/pipe/0")
    var b = client.get(base + "/d/now/1")
    _ = _wait_ctr(ctr, C_REL, 2)
    _stop(srv, th)
    var st = srv.park_stats()
    assert_equal(a.status, 200)
    assert_equal(a.text(), "over-tls")
    assert_equal(b.status, 200)
    assert_equal(b.text(), "now-1")
    assert_equal(st.completed, 2)
    assert_equal(st.parked, 0)
    _assert_conserved(st)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
