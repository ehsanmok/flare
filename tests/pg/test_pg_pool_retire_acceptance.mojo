"""G9 acceptance: idle timeout and max lifetime for pooled Postgres
connections (story S023).

Locked acceptance tests, written before the feature. There is no API
sketch, so these tests fix the public API:

- ``PgConfig.idle_timeout_ms: Int`` and ``PgConfig.max_lifetime_ms: Int``:
  keyword arguments of ``PgConfig.__init__`` and fields of the same name.
  0 disables each. The defaults are >= 0 and pass ``PgConfig.check``; a
  negative or absurd (``1 << 62``) value raises in ``PgConfig.check`` and
  so in ``PgPool(cfg)``. The exact defaults and upper bounds are the
  builder's (documented in docs/features.md#postgresql-configuration,
  checked by the E2E).
- ``PgPoolStats.closed_idle: Int`` and ``PgPoolStats.closed_lifetime: Int``:
  connections retired for each reason, counted in ``closed`` too, so
  ``open == idle + leased`` and ``opened - closed == open`` keep holding.

The pool ledger's API is deliberately not pinned: how the retirements go
through ``PgPoolLedger`` is the builder's choice. The ledger property test
of the outcome runs here through the real pool (``test_prop_*``) and, in
the E2E, as ``fuzz/prop_pg_pool_ledger.mojo``, which must change and stay
clean.

A forked child plays the PostgreSQL server (SCRAM, then statements chosen
by the statement's one text parameter), as in ``test_pg_driver.mojo``, but
self-contained here so the locked file does not depend on a file the
builder may edit. Every backend connection leaves a witness file: ``open``
while it lives, then ``X`` (the client sent Terminate), ``EOF`` (the
client closed without Terminate) or ``SRV`` (the backend closed it). The
``pid`` verb answers ``<backend pid>:<ms since this connection sent
ReadyForQuery the first time>``, measured when the statement arrives.

Standalone: it forks.
"""

from std.atomic import Atomic
from std.ffi import c_int, c_uint, external_call
from std.memory import Layout, Pointer, alloc
from std.os import mkdir, remove, rmdir
from std.pathlib import Path
from std.testing import TestSuite, assert_equal, assert_false, assert_true
from std.time import perf_counter_ns

from flare.http import (
    HttpClient,
    HttpServer,
    Request,
    Response,
    ServerConfig,
    ok,
)
from flare.http.deferred import Park, Pending, Poll, defer
from flare.http.handler import Handler
from flare.net import SocketAddr
from flare.net._libc import _close, _poll
from flare.net._libc_event import _pipe
from flare.pg import (
    PgCall,
    PgConfig,
    PgErrorKind,
    PgParams,
    PgPool,
    PgStatement,
)
from flare.pg.wire import find_nul, get_i16, get_i32
from flare.runtime._libc_time import libc_nanosleep_ms
from flare.runtime._thread import ThreadHandle
from flare.tcp import TcpListener, TcpStream
from flare.testing.pg_backend import (
    ScramServer,
    be_command,
    be_empty,
    be_error,
    be_ready,
    be_ready_tail,
    be_row_description,
    be_sasl_mechanisms,
    be_text_row,
)
from flare.utils import SIGKILL, exit, fork, getpid, kill, usleep

comptime _PASSWORD = "g9-retire-pw"
comptime _SLACK_MS = 150
"""Allowed between the pool's handout and the statement reaching the
backend, on a loaded CI host."""


def _now_ms() -> Int:
    return Int(perf_counter_ns() // 1_000_000)


# ── The scripted backend (runs in forked children) ──────────────────────────


struct _Chan(Movable):
    var tcp: TcpStream

    def __init__(out self, var tcp: TcpStream):
        self.tcp = tcp^

    def read_exact(mut self, n: Int) raises -> List[UInt8]:
        var buf = List[UInt8](length=n, fill=0)
        var got = 0
        while got < n:
            var r = self.tcp.read(buf.unsafe_ptr().unsafe_offset(got), n - got)
            if r <= 0:
                raise Error("backend: client went away")
            got += r
        return buf^

    def write_all(mut self, data: List[UInt8]) raises:
        self.tcp.write_all(Span[UInt8, _](data))

    def read_startup(mut self) raises -> List[UInt8]:
        var head = self.read_exact(4)
        return self.read_exact(get_i32(Span[UInt8, _](head), 0) - 4)

    def read_message(mut self) raises -> List[UInt8]:
        var msg = self.read_exact(5)
        var body = self.read_exact(get_i32(Span[UInt8, _](msg), 1) - 4)
        msg.extend(Span[UInt8, _](body))
        return msg^


def _bind_param(msg: List[UInt8]) raises -> String:
    var b = Span[UInt8, _](msg)
    var i = find_nul(b, 5, len(b)) + 1  # portal
    i = find_nul(b, i, len(b)) + 1  # statement
    i += 2 + 2 * get_i16(b, i)  # parameter formats
    if get_i16(b, i) < 1:
        raise Error("backend: Bind without a parameter")
    var n = get_i32(b, i + 2)
    return String(unsafe_from_utf8=b[i + 6 : i + 6 + n])


def _answer(
    mut chan: _Chan, cmd: String, parse: Bool, ready_at: Int
) raises -> Bool:
    """Reply to one statement; False when the backend closes.

    ``ok-V`` -> V; ``pid`` -> ``pid:age``; ``sleep-N-V`` sleeps N ms first
    (V may be ``pid``, its age taken before the sleep); ``error`` is a
    statement error (connection kept); ``eof`` closes the connection.
    """
    var age = _now_ms() - ready_at
    var parts = cmd.split("-")
    var verb = String(parts[0])
    var m = List[UInt8]()
    if parse:
        be_empty("1", m)
    be_empty("2", m)
    if verb == "eof":
        return False
    if verb == "error":
        be_error("E", "ERROR", "22P02", "invalid input MOCKTEXT", m)
        be_ready("I", m)
        chan.write_all(m)
        return True
    var value = String(parts[len(parts) - 1])
    if value == "pid":
        value = String(getpid()) + ":" + String(age)
    if verb == "sleep":
        usleep(atol(String(parts[1])) * 1000)
    be_row_description(["v"], m)
    be_text_row([value], m)
    be_command("SELECT 1", m)
    be_ready("I", m)
    chan.write_all(m)
    return True


def _serve_conn(var tcp: TcpStream, witness: String) raises:
    tcp.set_recv_timeout(30_000)  # an orphaned child must not linger
    var chan = _Chan(tcp^)
    _ = chan.read_startup()
    var m = List[UInt8]()
    var scram = ScramServer(_PASSWORD)
    be_sasl_mechanisms(m)
    chan.write_all(m)
    m.clear()
    var initial = chan.read_message()
    scram.on_initial(Span[UInt8, _](initial), m)
    chan.write_all(m)
    m.clear()
    var final = chan.read_message()
    scram.on_final(Span[UInt8, _](final), m)
    be_ready_tail(m)
    chan.write_all(m)
    var ready_at = _now_ms()
    var parse = False
    var cmd = String("")
    while True:
        var msg: List[UInt8]
        try:
            msg = chan.read_message()
        except:
            Path(witness).write_text("EOF")
            return
        var tag = chr(Int(msg[0]))
        if tag == "X":
            Path(witness).write_text("X")
            return
        if tag == "P":
            parse = True
        elif tag == "B":
            cmd = _bind_param(msg)
        elif tag == "S":
            if not _answer(chan, cmd, parse, ready_at):
                Path(witness).write_text("SRV")
                return
            parse = False


comptime _WNOHANG = 1


def _wait(pid: Int, options: Int) -> Int:
    return Int(external_call["waitpid", c_int](c_int(pid), 0, c_int(options)))


def _signal_group(pgid: Int, sig: Int) -> Int:
    if pgid <= 1:
        return -1
    return Int(external_call["kill", c_int](c_int(-pgid), c_int(sig)))


def _accept_loop(listener: TcpListener, dir: String, life: c_int):
    """One child per connection until ``life``'s write end closes, then
    kill and reap every child still running."""
    var kids = List[Int]()
    var pfd = List[Int32](length=4, fill=0)
    while True:
        pfd[0] = Int32(listener.as_raw_fd())
        pfd[1] = 1  # POLLIN
        pfd[2] = Int32(life)
        pfd[3] = 1
        var n = _poll(
            pfd.unsafe_ptr().unsafe_bitcast[UInt8](), c_uint(2), c_int(200)
        )
        while True:
            var done = _wait(-1, _WNOHANG)
            if done <= 0:
                break
            for i in range(len(kids)):
                if kids[i] == done:
                    _ = kids.pop(i)
                    break
        if n < 0 or Int(pfd[3]) >> 16 != 0:
            break
        if Int(pfd[1]) >> 16 == 0:
            continue
        try:
            var tcp = listener.accept()
            var kid = fork()
            if kid == 0:
                var w = dir + "/" + String(getpid())
                try:
                    Path(w).write_text("open")
                    _serve_conn(tcp^, w)
                except:
                    try:
                        Path(w).write_text("EOF")
                    except:
                        pass
                exit()
            else:
                tcp.close()
                if kid > 0:
                    kids.append(kid)
        except:
            break
    for i in range(len(kids)):
        _ = kill(kids[i], SIGKILL)
        _ = _wait(kids[i], 0)


struct _Backend(Movable):
    """The forked accept loop, in a process group of its own; it ends
    when its life pipe's write end closes (stop, drop, or test death)."""

    var pid: Int
    var life: Int

    def __init__(out self, listener: TcpListener, dir: String) raises:
        var fds = List[c_int](length=2, fill=c_int(-1))
        if _pipe(fds.unsafe_ptr()) != 0:
            raise Error("g9 test: pipe failed")
        var pid = fork()
        if pid < 0:
            _ = _close(fds[0])
            _ = _close(fds[1])
            raise Error("g9 test: fork failed")
        if pid == 0:
            _ = external_call["setpgid", c_int](c_int(0), c_int(0))
            _ = _close(fds[1])
            _accept_loop(listener, dir, fds[0])
            exit()
        _ = external_call["setpgid", c_int](c_int(pid), c_int(pid))
        _ = _close(fds[0])
        self.pid = pid
        self.life = Int(fds[1])

    def stop(mut self) raises:
        if self.pid <= 0:
            return
        var pid = self.pid
        self.pid = 0
        _ = _close(c_int(self.life))
        var reaped = 0
        for _ in range(500):
            reaped = _wait(pid, _WNOHANG)
            if reaped != 0:
                break
            usleep(10_000)
        if reaped == 0:
            _ = _signal_group(pid, SIGKILL)
            _ = _wait(pid, 0)
            raise Error("g9 test: the backend did not end when stopped")
        if _signal_group(pid, 0) == 0:
            _ = _signal_group(pid, SIGKILL)
            raise Error("g9 test: a backend process outlived its test")

    def __deinit__(deinit self):
        try:
            self.stop()
        except e:
            print(e)


# ── Witnesses ───────────────────────────────────────────────────────────────


@fieldwise_init
struct _Wit(Copyable, ImplicitlyCopyable):
    var total: Int
    """Connections the backend accepted."""
    var live: Int
    var term: Int
    """Ended by a Terminate from the client."""
    var eof: Int
    var srv: Int


def _witness(dir: String) raises -> _Wit:
    var w = _Wit(0, 0, 0, 0, 0)
    var entries = Path(dir).listdir()
    for i in range(len(entries)):
        var s = (Path(dir) / entries[i]).read_text()
        w.total += 1
        if s == "X":
            w.term += 1
        elif s == "EOF":
            w.eof += 1
        elif s == "SRV":
            w.srv += 1
        else:
            w.live += 1  # "open", or caught mid-write
    return w


def _ended(dir: String, pid: Int) raises -> String:
    """How the connection served by backend ``pid`` ended (or ``open``)."""
    var p = Path(dir) / String(pid)
    if not p.exists():
        return String("missing")
    return p.read_text()


def _await_ended(dir: String, pid: Int, want: String) raises:
    var got = _ended(dir, pid)
    var waited = 0
    while got != want and waited < 2_000:
        _ = libc_nanosleep_ms(10)
        waited += 10
        got = _ended(dir, pid)
    assert_equal(got, want, "backend " + String(pid) + " ended as")


# ── The app ─────────────────────────────────────────────────────────────────


struct Query(Pending):
    var call: PgCall

    def __init__(out self, var call: PgCall):
        self.call = call^

    def poll(mut self, mut park: Park) raises -> Poll:
        var done = False
        var kind = 0
        var text = String()
        try:
            done = self.call.poll(park)
        except e:
            kind = e.kind
            text = String(e)
        if kind == PgErrorKind.UNAVAILABLE or kind == PgErrorKind.LIMIT:
            return Poll.ready(
                Response(status=503, reason="Service Unavailable")
            )
        if kind == PgErrorKind.PROTOCOL:
            return Poll.ready(Response(status=502, reason="Bad Gateway"))
        if kind != 0:
            raise Error("pg failed: " + text)  # -> sanitized 500
        if not done:
            return self.call.wait()
        var res = self.call.take_result()
        if res.rows() == 0:
            return Poll.ready(ok("none"))
        return Poll.ready(ok(String(res.text(0, 0))))

    def release(mut self, reason: Int):
        pass


@fieldwise_init
struct App(Copyable, Handler):
    var pool: PgPool
    var stmt: PgStatement

    def serve(self, req: Request) raises -> Response:
        if req.url.endswith("/stats"):
            var st = self.pool.stats()
            var f = [
                st.open,
                st.idle,
                st.leased,
                st.waiting,
                st.opened,
                st.closed,
                st.calls_ok,
                st.calls_failed,
                st.broken,
                st.peak_open,
                st.closed_idle,
                st.closed_lifetime,
            ]
            var s = String()
            for v in f:
                s += String(v) + " "
            return ok(s)
        var parts = req.url.split("/")
        var p = PgParams()
        p.add(String(parts[len(parts) - 1]))
        return defer(Query(self.pool.call(self.stmt, p^)))


def _app(
    port: UInt16, k: Int, idle_ms: Int, life_ms: Int, max_wait_ms: Int
) raises -> App:
    var cfg = PgConfig(
        addr=SocketAddr.localhost(port),
        user="app",
        password=_PASSWORD,
        database="appdb",
        max_connections=k,
    )
    cfg.max_wait_ms = max_wait_ms
    cfg.idle_timeout_ms = idle_ms
    cfg.max_lifetime_ms = life_ms
    var pool = PgPool(cfg^)
    var stmt = pool.prepare("SELECT $1")
    return App(pool^, stmt)


# ── An HttpServer on an OS thread ───────────────────────────────────────────

comptime _Opaque = Pointer[UInt8, MutUntrackedOrigin]


struct _Run(Movable):
    var srv: Int
    var app: App
    var started: Int

    def __init__(out self, srv: Int, var app: App):
        self.srv = srv
        self.app = app^
        var p = alloc(Layout[Int64](count=1)).unsafe_leak()
        p[] = Int64(0)
        self.started = Int(p)


def _flag(addr: Int) -> Pointer[Scalar[DType.int64], MutUntrackedOrigin]:
    return Pointer[Scalar[DType.int64], MutUntrackedOrigin](
        unsafe_from_address=addr
    )


def _serve_entry(arg: _Opaque) -> _Opaque:
    var run = arg.unsafe_bitcast[_Run]()
    var srv = Pointer[HttpServer, MutUntrackedOrigin](
        unsafe_from_address=run[].srv
    )
    var app = run[].app.copy()
    Atomic[Int64].store(_flag(run[].started), Int64(1))
    try:
        srv[].serve(app^)
    except e:
        print("g9 test: serve raised:", e)
    var z = 0
    return _Opaque(unsafe_from_address=z)


def _start(mut run: _Run) raises -> ThreadHandle:
    var th = ThreadHandle.spawn_os[_serve_entry](
        _Opaque(unsafe_from_address=Int(Pointer[_Run, _](to=run)))
    )
    for _ in range(5_000):
        if Int(Atomic[Int64].load(_flag(run.started))) == 1:
            _ = libc_nanosleep_ms(100)
            return th^
        _ = libc_nanosleep_ms(1)
    raise Error("serve thread did not start")


@fieldwise_init
struct _St(Copyable, ImplicitlyCopyable):
    var open: Int
    var idle: Int
    var leased: Int
    var waiting: Int
    var opened: Int
    var closed: Int
    var calls_ok: Int
    var calls_failed: Int
    var broken: Int
    var peak_open: Int
    var closed_idle: Int
    var closed_lifetime: Int


def _stats(base: String, k: Int) raises -> _St:
    """One /stats read, with the invariants checked on it."""
    var r = HttpClient().get(base + "/stats")
    assert_equal(r.status, 200, "/stats")
    var f = r.text().split(" ")
    var v = List[Int]()
    for i in range(12):
        v.append(atol(String(f[i])))
    var st = _St(
        v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7], v[8], v[9], v[10], v[11]
    )
    assert_equal(st.open, st.idle + st.leased, "open == idle + leased")
    assert_equal(st.opened - st.closed, st.open, "opened - closed == open")
    assert_true(st.open <= k and st.peak_open <= k, "cap")
    assert_true(
        st.closed_idle >= 0 and st.closed_lifetime >= 0, "retire counters"
    )
    assert_true(
        st.closed_idle + st.closed_lifetime <= st.closed,
        "retirements are counted in closed",
    )
    if st.waiting > 0:
        assert_equal(st.idle, 0, "idle while waiting")
    return st


def _get(base: String, path: String) raises -> Response:
    return HttpClient().get(base + "/q/" + path)


def _raw(port: UInt16, path: String) raises -> TcpStream:
    var c = TcpStream.connect(SocketAddr.localhost(port))
    c.write_all(
        (
            "GET /q/"
            + path
            + " HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
        ).as_bytes()
    )
    return c^


def _raw_reply(mut c: TcpStream) raises -> String:
    """``"200 body"`` of a ``Connection: close`` reply."""
    var buf = List[UInt8](length=4096, fill=0)
    var got = List[UInt8]()
    while True:
        var n: Int
        try:
            n = c.read(buf.unsafe_ptr(), 4096)
        except:
            break
        if n <= 0:
            break
        got.extend(Span[UInt8, _](buf)[0:n])
    var s = String(unsafe_from_utf8=Span[UInt8, _](got))
    var cut = s.find("\r\n\r\n")
    if s.byte_length() < 12 or cut < 0:
        return s
    return String(s[byte=9:12]) + " " + String(s[byte = cut + 4 :])


@fieldwise_init
struct _Pid(Copyable, ImplicitlyCopyable):
    var pid: Int
    var age: Int


def _parse_pid(body: String) raises -> _Pid:
    var parts = body.split(":")
    assert_equal(len(parts), 2, "pid reply: " + body)
    return _Pid(atol(String(parts[0])), atol(String(parts[1])))


def _pid(base: String, path: String = "pid") raises -> _Pid:
    var r = _get(base, path)
    assert_equal(r.status, 200, path + ": no call may fail on a retirement")
    return _parse_pid(r.text())


struct _Env(Movable):
    """One scripted backend plus one server whose pool points at it."""

    var backend: _Backend
    var dir: String
    var serving: Bool
    var srv: HttpServer
    var run: _Run
    var th: ThreadHandle
    var base: String
    var port: UInt16
    var k: Int

    def __init__(
        out self,
        k: Int,
        idle_ms: Int,
        life_ms: Int,
        max_wait_ms: Int = 5_000,
    ) raises:
        var listener = TcpListener.bind(SocketAddr.localhost(0))
        var db_port = listener.local_addr().port
        self.dir = (
            "/tmp/flare_pg_g9_" + String(getpid()) + "_" + String(db_port)
        )
        mkdir(self.dir)
        # fork before any thread exists in this test
        self.backend = _Backend(listener, self.dir)
        listener.close()
        self.serving = False
        self.k = k
        self.srv = HttpServer.bind(
            SocketAddr.localhost(0), ServerConfig(handler_timeout_ms=10_000)
        )
        self.run = _Run(
            Int(Pointer[HttpServer, _](to=self.srv)),
            _app(db_port, k, idle_ms, life_ms, max_wait_ms),
        )
        self.th = _start(self.run)
        self.serving = True
        self.base = "http://127.0.0.1:" + String(self.srv.local_addr().port)
        self.port = self.srv.local_addr().port

    def stats(self) raises -> _St:
        """Stats once no call is leased or waiting (a lease may end just
        after its reply is sent)."""
        var st = _stats(self.base, self.k)
        var waited = 0
        while (st.leased != 0 or st.waiting != 0) and waited < 5_000:
            _ = libc_nanosleep_ms(10)
            waited += 10
            st = _stats(self.base, self.k)
        assert_equal(st.leased, 0, "a lease never ended")
        assert_equal(st.waiting, 0, "a waiter never left")
        return st

    def stop(mut self) raises:
        try:
            if self.serving:
                self.serving = False
                _ = self.srv.drain(timeout_ms=0)
                self.th.join()
        finally:
            self.backend.stop()
            try:
                var entries = Path(self.dir).listdir()
                for i in range(len(entries)):
                    remove(Path(self.dir) / entries[i])
                rmdir(self.dir)
            except:
                pass

    def __deinit__(deinit self):
        try:
            self.stop()
        except e:
            print(e)


# ═════════════════════════════════════════════════════════════════════════════
# Configuration
# ═════════════════════════════════════════════════════════════════════════════


def _cfg() -> PgConfig:
    return PgConfig(
        addr=SocketAddr.localhost(5432),
        user="app",
        password="pw",
        database="appdb",
    )


def _pool_ok(var c: PgConfig) -> Bool:
    try:
        _ = PgPool(c^)
        return True
    except:
        return False


def _check_ok(c: PgConfig) -> Bool:
    try:
        c.check()
        return True
    except:
        return False


def test_config_fields_defaults_and_bounds() raises:
    var d = _cfg()
    assert_true(d.idle_timeout_ms >= 0, "idle_timeout_ms default")
    assert_true(d.max_lifetime_ms >= 0, "max_lifetime_ms default")
    assert_true(_check_ok(d), "the defaults pass check")
    assert_true(_pool_ok(d.copy()), "PgPool accepts the defaults")
    var kw = PgConfig(
        addr=SocketAddr.localhost(5432),
        user="app",
        password="pw",
        database="appdb",
        idle_timeout_ms=500,
        max_lifetime_ms=1000,
    )
    assert_equal(kw.idle_timeout_ms, 500)
    assert_equal(kw.max_lifetime_ms, 1000)
    assert_true(_pool_ok(kw^))
    for v in [0, 100, 500, 1000, 3_600_000]:
        var a = _cfg()
        a.idle_timeout_ms = v
        assert_true(_check_ok(a), "idle_timeout_ms " + String(v))
        assert_true(_pool_ok(a^), "idle_timeout_ms " + String(v))
        var b = _cfg()
        b.max_lifetime_ms = v
        assert_true(_check_ok(b), "max_lifetime_ms " + String(v))
        assert_true(_pool_ok(b^), "max_lifetime_ms " + String(v))
    for v in [-1, -1000, 1 << 62, Int.MAX]:
        var a = _cfg()
        a.idle_timeout_ms = v
        assert_false(_check_ok(a), "idle_timeout_ms " + String(v))
        assert_false(_pool_ok(a^), "idle_timeout_ms " + String(v))
        var b = _cfg()
        b.max_lifetime_ms = v
        assert_false(_check_ok(b), "max_lifetime_ms " + String(v))
        assert_false(_pool_ok(b^), "max_lifetime_ms " + String(v))


# ═════════════════════════════════════════════════════════════════════════════
# Idle timeout
# ═════════════════════════════════════════════════════════════════════════════


def test_idle_timeout_closes_with_terminate_after_quiet_second() raises:
    """The acceptance criterion as written: idle_timeout_ms=500, one call,
    1 s with no traffic at all, then stats show open == 0 and the server
    saw a Terminate."""
    var e = _Env(1, 500, 0)
    var p = _pid(e.base)
    _ = libc_nanosleep_ms(1_000)  # nothing touches the pool meanwhile
    var st = e.stats()
    assert_equal(st.open, 0, "the idle connection was retired")
    assert_equal(st.idle, 0)
    assert_equal(st.opened, 1)
    assert_equal(st.closed, 1)
    assert_equal(st.closed_idle, 1)
    assert_equal(st.closed_lifetime, 0)
    assert_equal(st.calls_ok, 1)
    assert_equal(st.calls_failed, 0)
    _await_ended(e.dir, p.pid, "X")
    var w = _witness(e.dir)
    assert_equal(w.total, 1)
    assert_equal(w.term, 1)
    e.stop()


def test_idle_timeout_zero_disables() raises:
    var e = _Env(1, 0, 0)
    var p1 = _pid(e.base)
    _ = libc_nanosleep_ms(1_200)
    var st = e.stats()
    assert_equal(st.open, 1, "0 disables the idle timeout")
    assert_equal(st.closed, 0)
    assert_equal(st.closed_idle, 0)
    var p2 = _pid(e.base)
    assert_equal(p2.pid, p1.pid, "the same connection is reused")
    assert_equal(_ended(e.dir, p1.pid), "open")
    e.stop()


def test_idle_timeout_never_reaps_a_leased_connection() raises:
    var e = _Env(1, 300, 0)
    var p1 = _pid(e.base)
    # leased for 800 ms, well past the idle timeout
    var p2 = _pid(e.base, "sleep-800-pid")
    assert_equal(p2.pid, p1.pid, "a leased connection is not idle")
    var p3 = _pid(e.base)
    assert_equal(p3.pid, p1.pid, "idle time restarts when it is returned")
    var st = e.stats()
    assert_equal(st.closed_idle, 0)
    assert_equal(st.opened, 1)
    assert_equal(st.calls_failed, 0)
    e.stop()


def test_idle_expired_connection_is_not_handed_out() raises:
    """The next call after the timeout gets a fresh connection and does
    not fail; the old one ends with a Terminate."""
    var e = _Env(1, 300, 0)
    var p1 = _pid(e.base)
    _ = libc_nanosleep_ms(700)
    var p2 = _pid(e.base)
    assert_true(p2.pid != p1.pid, "an expired idle connection was reused")
    _await_ended(e.dir, p1.pid, "X")
    var st = e.stats()
    assert_equal(st.opened, 2)
    assert_equal(st.closed_idle, 1)
    assert_equal(st.calls_failed, 0)
    assert_equal(st.open, 1)
    e.stop()


# ═════════════════════════════════════════════════════════════════════════════
# Max lifetime
# ═════════════════════════════════════════════════════════════════════════════


def test_max_lifetime_steady_stream_rotates_without_failures() raises:
    """With max_lifetime_ms=1000 under a steady stream, no connection serves a
    call more than 1000 ms after it was opened (the backend pid changes),
    and no call fails because of a retirement."""
    var e = _Env(1, 0, 1000)
    var pids = List[Int]()
    var calls = 0
    var t0 = _now_ms()
    while _now_ms() - t0 < 3_500:
        var p = _pid(e.base)
        calls += 1
        assert_true(
            p.age <= 1000 + _SLACK_MS,
            "backend " + String(p.pid) + " served at age " + String(p.age),
        )
        if len(pids) == 0 or pids[len(pids) - 1] != p.pid:
            for q in pids:
                assert_true(q != p.pid, "a retired connection came back")
            pids.append(p.pid)
        _ = libc_nanosleep_ms(20)
    assert_true(len(pids) >= 3, "the pid changed " + String(len(pids)) + "x")
    var st = e.stats()
    assert_equal(st.calls_ok, calls)
    assert_equal(st.calls_failed, 0)
    assert_true(st.closed_lifetime >= len(pids) - 1, "lifetime retirements")
    assert_equal(st.closed_idle, 0, "idle timeout is disabled")
    for i in range(len(pids) - 1):
        _await_ended(e.dir, pids[i], "X")
    var w = _witness(e.dir)
    assert_equal(w.eof, 0, "a retirement closed without Terminate")
    assert_equal(w.srv, 0)
    e.stop()


def test_max_lifetime_never_cuts_a_statement() raises:
    """A statement that runs past the lifetime completes; the connection
    is closed when it returns to the pool, with a Terminate."""
    var e = _Env(1, 0, 500)
    var p1 = _pid(e.base, "sleep-1200-pid")
    var st = e.stats()
    assert_equal(st.calls_ok, 1)
    assert_equal(st.calls_failed, 0)
    assert_equal(st.open, 0, "closed when it returned to the pool")
    assert_equal(st.closed_lifetime, 1)
    _await_ended(e.dir, p1.pid, "X")
    var p2 = _pid(e.base)
    assert_true(p2.pid != p1.pid)
    assert_true(p2.age <= 500 + _SLACK_MS)
    e.stop()


def test_max_lifetime_waiter_gets_a_fresh_connection() raises:
    """With a waiter queued behind a connection that outlives its
    lifetime, the returned connection is not handed to the waiter; the
    waiter gets a new one and does not fail."""
    var e = _Env(1, 0, 500, max_wait_ms=10_000)
    var hold = _raw(e.port, "sleep-900-pid")
    _ = libc_nanosleep_ms(200)
    var waiter = _raw(e.port, "pid")
    var a = _raw_reply(hold)
    var b = _raw_reply(waiter)
    assert_true(a.startswith("200 "), "holder: " + a)
    assert_true(b.startswith("200 "), "waiter: " + b)
    var pa = _parse_pid(String(a[byte=4:]))
    var pb = _parse_pid(String(b[byte=4:]))
    assert_true(pb.pid != pa.pid, "the expired connection went to the waiter")
    assert_true(pb.age <= 500 + _SLACK_MS)
    var st = e.stats()
    assert_equal(st.calls_failed, 0)
    assert_equal(st.closed_lifetime, 1)
    assert_equal(st.opened, 2)
    _await_ended(e.dir, pa.pid, "X")
    e.stop()


# ═════════════════════════════════════════════════════════════════════════════
# Property: random lease / return / idle / lifetime / break events
# ═════════════════════════════════════════════════════════════════════════════


struct _Rng(Movable):
    var s: UInt64

    def __init__(out self, seed: UInt64):
        self.s = seed

    def next(mut self, n: Int) -> Int:
        self.s ^= self.s << 13
        self.s ^= self.s >> 7
        self.s ^= self.s << 17
        return Int(self.s % UInt64(n))


def _prop_run(seed: UInt64, steps: Int) raises:
    comptime K = 2
    comptime IDLE = 150
    comptime LIFE = 400
    var e = _Env(K, IDLE, LIFE, max_wait_ms=5_000)
    var rng = _Rng(seed)
    var srv_closes = 0
    for step in range(steps):
        var op = rng.next(7)
        var what = "seed " + String(seed) + " step " + String(step) + ": "
        if op == 0 or op == 1:
            var p = _pid(e.base)
            assert_true(
                p.age <= LIFE + _SLACK_MS, what + "age " + String(p.age)
            )
        elif op == 2:
            var p = _pid(e.base, "sleep-" + String(50 + rng.next(250)) + "-pid")
            assert_true(
                p.age <= LIFE + _SLACK_MS, what + "age " + String(p.age)
            )
        elif op == 3:
            assert_equal(_get(e.base, "error").status, 500, what + "error")
        elif op == 4:
            assert_equal(_get(e.base, "eof").status, 503, what + "eof")
            srv_closes += 1
        elif op == 5:
            _ = libc_nanosleep_ms(rng.next(450))
        else:
            var a = _raw(e.port, "sleep-" + String(rng.next(200)) + "-pid")
            var b = _raw(e.port, "pid")
            var ra = _raw_reply(a)
            var rb = _raw_reply(b)
            assert_true(ra.startswith("200 "), what + "pair a: " + ra)
            assert_true(rb.startswith("200 "), what + "pair b: " + rb)
            assert_true(
                _parse_pid(String(ra[byte=4:])).age <= LIFE + _SLACK_MS, what
            )
            assert_true(
                _parse_pid(String(rb[byte=4:])).age <= LIFE + _SLACK_MS, what
            )
        _ = e.stats()  # the invariants, after every event
    # past both timeouts, with no traffic: everything is retired
    _ = libc_nanosleep_ms(LIFE + 300)
    var st = e.stats()
    assert_equal(st.open, 0, "seed " + String(seed) + ": all retired")
    assert_equal(st.leased, 0)
    assert_equal(st.broken, 0)
    # every connection was opened once and closed exactly once
    var w = _witness(e.dir)
    var waited = 0
    while w.live > 0 and waited < 3_000:
        _ = libc_nanosleep_ms(20)
        waited += 20
        w = _witness(e.dir)
    assert_equal(w.live, 0, "a connection the pool counts closed is open")
    assert_equal(w.total, st.opened, "one backend connection per open")
    assert_equal(w.total, st.closed, "closed once each")
    assert_equal(w.srv, srv_closes, "only the eof calls closed server-side")
    assert_equal(
        w.term,
        st.closed_idle + st.closed_lifetime,
        "each retirement is one Terminate",
    )
    assert_equal(w.eof, 0, "a connection closed without Terminate")
    e.stop()


def test_prop_retire_ledger_random_events() raises:
    for seed in [UInt64(0x9E3779B97F4A7C15), UInt64(42), UInt64(20261201)]:
        _prop_run(seed, 40)


def test_no_forked_child_is_left() raises:
    """Last on purpose: every forked child has been reaped."""
    assert_equal(_wait(-1, _WNOHANG), -1, "a forked child outlived its test")


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
