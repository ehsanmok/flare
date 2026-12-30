"""``flare.pg`` driver against a scripted backend in this repo.

A forked child plays the PostgreSQL server on a loopback socket (plain or
TLS) using ``flare.testing.pg_backend``; what it does for a statement is
chosen by the statement's one text parameter. The app is served by a real
``HttpServer`` on an OS thread and driven by real clients, so the whole
path runs: deferred handler, pool, non-blocking connect, TLS, SCRAM,
statement, return or close.

Covers reuse and Parse-once, statement errors, a connection lost
mid-statement, release while leased by peer close, deadline and
drain, the wait limit and the waiter cap, reconnect backoff, and TLS:
verified, wrong CA, wrong name, unverified, and a server that refuses
TLS. A host name: looked up again for each new
connection and never for a literal, a failed lookup backed off, shared
and abandoned lookups, and TLS verified against the host. Standalone: it
forks.

No forked process outlives the test: a backend ends, with its
per-connection children killed and reaped, when its ``_Backend`` is
stopped or dropped, and also when the test process dies with no chance
to clean up (``test_no_backend_outlives_a_killed_test_process``).
The last test checks that no child is left.
"""

from std.atomic import Atomic
from std.ffi import OwnedDLHandle, c_int, c_uint, external_call
from std.memory import Layout, Pointer, alloc
from std.os import remove
from std.pathlib import Path
from std.testing import TestSuite, assert_equal, assert_false, assert_true
from std.time import perf_counter_ns

import libc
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
from flare.net.socket import _find_flare_lib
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
from flare.tls import TlsConfig, TlsVerify
from flare.tls._server_ffi import _do_ssl_read_ex, _do_ssl_write_ex
from flare.tls.acceptor import TlsAcceptor, TlsServerConfig
from flare.utils import SIGKILL, exit, fork, getpid, kill, usleep

comptime _PASSWORD = "driver-test-pw"
comptime _CA = "tests/certs/ca.crt"
comptime _CERT = "tests/certs/server.crt"
comptime _KEY = "tests/certs/server.key"

comptime M_PLAIN = 0
comptime M_TLS = 1
comptime M_REFUSE_TLS = 2
"""Answers SSLRequest with 'N', then records any byte that follows."""
comptime M_FIRST_EOF = 3
"""Closes the first connection at once; serves the rest."""
comptime M_TRUST = 4
"""``trust`` in pg_hba: AuthenticationOk straight after the StartupMessage."""


# ── The scripted backend (runs in forked children) ──────────────────────────


struct _Chan(Movable):
    """A blocking byte channel to the client: plain, or TLS after
    ``ssl`` is set."""

    var tcp: TcpStream
    var ssl: Int
    var lib: OwnedDLHandle

    def __init__(out self, var tcp: TcpStream) raises:
        self.tcp = tcp^
        self.ssl = 0
        self.lib = OwnedDLHandle(_find_flare_lib())

    def read_exact(mut self, n: Int) raises -> List[UInt8]:
        var buf = List[UInt8](length=n, fill=0)
        var got = 0
        while got < n:
            var r: Int
            if self.ssl != 0:
                r = _do_ssl_read_ex(
                    self.lib,
                    self.ssl,
                    Int(buf.unsafe_ptr().unsafe_offset(got)),
                    n - got,
                )
            else:
                r = self.tcp.read(buf.unsafe_ptr().unsafe_offset(got), n - got)
            if r <= 0:
                raise Error("backend: client went away")
            got += r
        return buf^

    def write_all(mut self, data: List[UInt8]) raises:
        if self.ssl == 0:
            self.tcp.write_all(Span[UInt8, _](data))
            return
        var sent = 0
        while sent < len(data):
            var w = _do_ssl_write_ex(
                self.lib,
                self.ssl,
                Int(data.unsafe_ptr().unsafe_offset(sent)),
                len(data) - sent,
            )
            if w <= 0:
                raise Error("backend: TLS write failed")
            sent += w

    def read_startup(mut self) raises -> List[UInt8]:
        """An untagged message (StartupMessage, SSLRequest): its body."""
        var head = self.read_exact(4)
        return self.read_exact(get_i32(Span[UInt8, _](head), 0) - 4)

    def read_message(mut self) raises -> List[UInt8]:
        """A tagged frontend message, whole (tag, length, body)."""
        var msg = self.read_exact(5)
        var body = self.read_exact(get_i32(Span[UInt8, _](msg), 1) - 4)
        msg.extend(Span[UInt8, _](body))
        return msg^


def _bind_param(msg: List[UInt8]) raises -> String:
    """The first parameter of a Bind message, as text."""
    var b = Span[UInt8, _](msg)
    var i = find_nul(b, 5, len(b)) + 1  # portal
    i = find_nul(b, i, len(b)) + 1  # statement
    i += 2 + 2 * get_i16(b, i)  # parameter formats
    if get_i16(b, i) < 1:
        raise Error("backend: Bind without a parameter")
    var n = get_i32(b, i + 2)
    return String(unsafe_from_utf8=b[i + 6 : i + 6 + n])


def _answer(mut chan: _Chan, cmd: String, parse: Bool) raises -> Bool:
    """Reply to one statement; False to close the connection."""
    var parts = cmd.split("-")
    var verb = String(parts[0])
    var m = List[UInt8]()
    if parse:
        be_empty("1", m)
    be_empty("2", m)
    if verb == "eof":
        return False
    if verb == "fatal":
        be_error("E", "FATAL", "57P01", "terminating connection MOCKTEXT", m)
        chan.write_all(m)
        return False
    if verb == "error":
        be_error("E", "ERROR", "22P02", "invalid input MOCKTEXT", m)
        be_ready("I", m)
        chan.write_all(m)
        return True
    if verb == "txn":
        be_empty("n", m)
        be_command("BEGIN", m)
        be_ready("T", m)
        chan.write_all(m)
        return True
    var value = String(parts[len(parts) - 1])
    if verb == "sleep":
        usleep(atol(String(parts[1])) * 1000)
    be_row_description(["v"], m)
    be_text_row([value], m)
    be_command("SELECT 1", m)
    be_ready("I", m)
    chan.write_all(m)
    if verb == "garbage":
        # bytes pushed into a connection that sits idle in the pool
        usleep(250_000)
        var g = List[UInt8]()
        be_error("E", "FATAL", "57P01", "admin shutdown MOCKTEXT", g)
        chan.write_all(g)
        return False
    return True


def _serve_conn(var tcp: TcpStream, mode: Int, marker: String) raises:
    var fd = Int(tcp.fd())
    tcp.set_recv_timeout(15_000)  # an orphaned child must not linger
    var chan = _Chan(tcp^)
    var body = chan.read_startup()
    if get_i32(Span[UInt8, _](body), 0) == 80877103:
        if mode == M_REFUSE_TLS:
            chan.write_all(List[UInt8]("N".as_bytes()))
            chan.tcp.set_recv_timeout(400)
            var seen = False
            try:
                _ = chan.read_exact(1)
                seen = True
            except:
                pass
            if seen:
                Path(marker).write_text("plaintext after N")
            return
        chan.write_all(List[UInt8]("S".as_bytes()))
        var acc = TlsAcceptor(TlsServerConfig(_CERT, _KEY))
        chan.ssl = acc.handshake_fd(fd)[0]
        body = chan.read_startup()
        Path(marker).write_text("startup over TLS")
    var m = List[UInt8]()
    if mode != M_TRUST:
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
    var parsed = List[String]()
    var parse = False
    var cmd = String("")
    while True:
        var msg = chan.read_message()
        var tag = chr(Int(msg[0]))
        if tag == "X":
            return
        if tag == "P":
            var z = find_nul(Span[UInt8, _](msg), 5, len(msg))
            var name = String(unsafe_from_utf8=Span[UInt8, _](msg)[5:z])
            if name in parsed:
                # a second Parse of one name is a driver bug
                var e = List[UInt8]()
                be_error("E", "ERROR", "42P05", "already prepared", e)
                be_ready("I", e)
                chan.write_all(e)
                return
            parsed.append(name)
            parse = True
        elif tag == "B":
            cmd = _bind_param(msg)
        elif tag == "S":
            if not _answer(chan, cmd, parse):
                return
            parse = False


comptime _WNOHANG = 1


def _wait(pid: Int, options: Int) -> Int:
    """``waitpid(2)``: the reaped pid, 0 when ``_WNOHANG`` found a child
    still running, -1 with no such child. ``pid`` -1 is any child."""
    var status: c_int = 0
    return Int(libc.waitpid(c_int(pid), Pointer(to=status), c_int(options)))


def _signal_group(pgid: Int, sig: Int) -> Int:
    """``kill(2)`` on a process group; ``sig`` 0 only asks whether any
    process is left in it. Refuses ``pgid <= 1``: negated, 0 and 1 name
    the caller's own group and every process it may signal."""
    if pgid <= 1:
        return -1
    return Int(external_call["kill", c_int](c_int(-pgid), c_int(sig)))


def _accept_loop(listener: TcpListener, mode: Int, marker: String, life: c_int):
    """Serve each connection in a child until ``life`` reports that its
    write end closed, then kill and reap every child still running."""
    var kids = List[Int]()
    var first = True
    # two pollfd: {int fd; short events; short revents}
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
            if mode == M_FIRST_EOF and first:
                first = False
                tcp.close()
                continue
            var kid = fork()
            if kid == 0:
                try:
                    _serve_conn(tcp^, mode, marker)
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
    """The forked scripted backend: an accept loop with one child per
    connection, in a process group of its own.

    It ends when the write end of its life pipe closes: at ``stop``,
    when this value is dropped (a test that raised), and when the test
    process dies in any way, since the test process holds the only
    write end."""

    var pid: Int
    var life: Int

    def __init__(
        out self, listener: TcpListener, mode: Int, marker: String
    ) raises:
        var fds = List[c_int](length=2, fill=c_int(-1))
        if _pipe(fds.unsafe_ptr()) != 0:
            raise Error("pg driver test: pipe failed")
        var pid = fork()
        if pid < 0:
            _ = _close(fds[0])
            _ = _close(fds[1])
            raise Error("pg driver test: fork failed")
        if pid == 0:
            _ = external_call["setpgid", c_int](c_int(0), c_int(0))
            _ = _close(fds[1])
            _accept_loop(listener, mode, marker, fds[0])
            exit()
        # also set here: the group exists as soon as fork returns
        _ = external_call["setpgid", c_int](c_int(pid), c_int(pid))
        _ = _close(fds[0])
        self.pid = pid
        self.life = Int(fds[1])

    def stop(mut self) raises:
        """End the backend, reap it and check that none of its processes
        is left. Does nothing the second time."""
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
            raise Error("pg driver test: the backend did not end when stopped")
        if _signal_group(pid, 0) == 0:
            _ = _signal_group(pid, SIGKILL)
            raise Error("pg driver test: a backend process outlived its test")

    def __deinit__(deinit self):
        try:
            self.stop()
        except e:
            print(e)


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
    """``/stats``, else the last path segment is the statement's
    parameter (the backend's script)."""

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
                st.lookups,
                st.lookups_failed,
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
    port: UInt16,
    k: Int,
    tls: Optional[TlsConfig] = None,
    max_wait_ms: Int = 5_000,
    max_waiters: Int = 64,
    allow_trust: Bool = False,
    host: String = "",
    pipeline_depth: Int = 1,
) raises -> App:
    """``host`` empty: ``addr=``; else ``host=`` and ``port=``."""
    var cfg = PgConfig(
        addr=SocketAddr.localhost(port),
        user="app",
        password=_PASSWORD,
        database="appdb",
        tls=tls.copy(),
        max_connections=k,
        max_result_bytes=1 << 20,
        allow_trust=allow_trust,
        pipeline_depth=pipeline_depth,
    )
    if host.byte_length() > 0:
        cfg = PgConfig(
            host=host,
            port=port,
            user="app",
            password=_PASSWORD,
            database="appdb",
            tls=tls.copy(),
            max_connections=k,
            max_result_bytes=1 << 20,
            allow_trust=allow_trust,
            pipeline_depth=pipeline_depth,
        )
    cfg.max_wait_ms = max_wait_ms
    cfg.max_waiters = max_waiters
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
        var p = alloc(Layout[Int64](length=1)).unsafe_leak()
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
        print("pg driver test: serve raised:", e)
    return _Opaque(unsafe_from_address=1)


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


def _stop(mut srv: HttpServer, mut th: ThreadHandle) raises:
    _ = srv.drain(timeout_ms=0)
    th.join()


def _base(srv: HttpServer) -> String:
    return "http://127.0.0.1:" + String(srv.local_addr().port)


def _now_ms() -> Int:
    return Int(perf_counter_ns() // 1_000_000)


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
    var lookups: Int
    var lookups_failed: Int


def _stats(base: String, k: Int) raises -> _St:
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
    if st.waiting > 0:
        assert_equal(st.idle, 0, "idle while waiting")
    return st


def _settle(
    base: String, k: Int, leased: Int = 0, waiting: Int = 0
) raises -> _St:
    """Poll /stats until ``leased`` and ``waiting`` are reached."""
    var st = _stats(base, k)
    var waited = 0
    while (st.leased != leased or st.waiting != waiting) and waited < 5_000:
        _ = libc_nanosleep_ms(10)
        waited += 10
        st = _stats(base, k)
    assert_equal(st.leased, leased, "leased never reached")
    assert_equal(st.waiting, waiting, "waiting never reached")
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
    """Status and body of a ``Connection: close`` reply: ``"200 body"``."""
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
    var cut = s.find("\r\n\r\n").or_else(-1)
    if s.byte_length() < 12 or cut < 0:
        return s
    return String(s[byte=9:12]) + " " + String(s[byte = cut + 4 :])


def _marker(port: UInt16) -> String:
    return "/tmp/flare_pg_driver_" + String(getpid()) + "_" + String(port)


struct _Env(Movable):
    """One scripted backend plus one server whose pool points at it."""

    var backend: _Backend
    var marker: String
    var serving: Bool
    var srv: HttpServer
    var run: _Run
    var th: ThreadHandle
    var base: String
    var port: UInt16

    def __init__(
        out self,
        mode: Int,
        k: Int,
        tls: Optional[TlsConfig] = None,
        max_wait_ms: Int = 5_000,
        max_waiters: Int = 64,
        timeout_ms: Int = 5_000,
        allow_trust: Bool = False,
        host: String = "",
        pipeline_depth: Int = 1,
        use_uring: Bool = False,
    ) raises:
        var listener = TcpListener.bind(SocketAddr.localhost(0))
        var db_port = listener.local_addr().port
        self.marker = _marker(db_port)
        # fork before any thread exists in this test
        self.backend = _Backend(listener, mode, self.marker)
        listener.close()
        self.serving = False
        var scfg = ServerConfig(handler_timeout_ms=timeout_ms)
        scfg.use_uring_unified = use_uring
        self.srv = HttpServer.bind(SocketAddr.localhost(0), scfg^)
        self.run = _Run(
            Int(Pointer[HttpServer, _](to=self.srv)),
            _app(
                db_port,
                k,
                tls.copy(),
                max_wait_ms,
                max_waiters,
                allow_trust,
                host,
                pipeline_depth,
            ),
        )
        self.th = _start(self.run)
        self.serving = True
        self.base = _base(self.srv)
        self.port = self.srv.local_addr().port

    def stop(mut self) raises:
        try:
            if self.serving:
                self.serving = False
                _stop(self.srv, self.th)
        finally:
            self.backend.stop()

    def __deinit__(deinit self):
        # a test that raised never reached stop()
        try:
            self.stop()
        except e:
            print(e)


# ═════════════════════════════════════════════════════════════════════════════
# Statements, reuse, errors
# ═════════════════════════════════════════════════════════════════════════════


def test_statements_reuse_one_connection_and_parse_once() raises:
    var e = _Env(M_PLAIN, 1)
    for i in range(4):
        var r = _get(e.base, "ok-" + String(i))
        assert_equal(r.status, 200)
        assert_equal(r.text(), String(i))
    var st = _settle(e.base, 1)
    assert_equal(st.opened, 1, "one connection for sequential calls")
    assert_equal(st.idle, 1)
    assert_equal(st.calls_ok, 4)
    assert_equal(st.calls_failed, 0)
    e.stop()


def test_statement_error_is_500_and_keeps_the_connection() raises:
    var e = _Env(M_PLAIN, 1)
    var r = _get(e.base, "error")
    assert_equal(r.status, 500, "SERVER -> sanitized 500")
    assert_false(
        Bool(r.text().find("MOCKTEXT")), "server text reached the peer"
    )
    assert_equal(_get(e.base, "ok-5").text(), "5")
    var st = _settle(e.base, 1)
    assert_equal(st.opened, 1, "the connection was reused")
    assert_equal(st.closed, 0)
    assert_equal(st.calls_failed, 1)
    e.stop()


def test_connection_lost_mid_statement_is_discarded() raises:
    var e = _Env(M_PLAIN, 1)
    assert_equal(_get(e.base, "ok-1").text(), "1")
    var st0 = _settle(e.base, 1)
    assert_equal(st0.idle, 1)
    # ErrorResponse FATAL 57P01, then the server closes
    var r = _get(e.base, "fatal")
    assert_equal(r.status, 503, "retryable loss, not a statement error")
    assert_false(Bool(r.text().find("MOCKTEXT")))
    assert_false(Bool(r.text().find("57P01")))
    var st = _settle(e.base, 1)
    assert_equal(st.open, 0, "the broken connection is discarded")
    assert_equal(st.closed - st0.closed, 1)
    assert_equal(st.broken, 0, "nothing left marked broken")
    # the next checkout opens exactly one new connection, at once
    assert_equal(_get(e.base, "ok-2").text(), "2")
    st = _settle(e.base, 1)
    assert_equal(st.opened - st0.opened, 1)
    assert_equal(st.open, 1)
    # EOF with no message at all
    assert_equal(_get(e.base, "eof").status, 503)
    st = _settle(e.base, 1)
    assert_equal(st.open, 0)
    assert_equal(st.broken, 0)
    assert_equal(_get(e.base, "ok-3").text(), "3")
    e.stop()


def test_open_transaction_closes_the_connection() raises:
    var e = _Env(M_PLAIN, 1)
    var r = _get(e.base, "txn")
    assert_equal(r.status, 200, "the statement itself succeeded")
    var st = _settle(e.base, 1)
    assert_equal(st.open, 0, "a connection inside a transaction is not pooled")
    assert_equal(st.closed, 1)
    assert_equal(_get(e.base, "ok-1").text(), "1")
    e.stop()


def test_dirty_idle_connection_is_replaced_without_failing() raises:
    var e = _Env(M_PLAIN, 1)
    assert_equal(_get(e.base, "garbage-9").text(), "9")
    var st0 = _settle(e.base, 1)
    assert_equal(st0.idle, 1)
    _ = libc_nanosleep_ms(600)  # the backend pushes bytes, then closes
    var r = _get(e.base, "ok-3")
    assert_equal(r.status, 200, "the idle check must replace it")
    assert_equal(r.text(), "3")
    var st = _settle(e.base, 1)
    assert_equal(st.closed - st0.closed, 1)
    assert_equal(st.opened - st0.opened, 1)
    assert_equal(st.calls_failed, 0, "no call failed")
    assert_equal(st.broken, 0)
    e.stop()


# ═════════════════════════════════════════════════════════════════════════════
# Release while a statement runs
# ═════════════════════════════════════════════════════════════════════════════


def test_peer_close_and_deadline_close_the_connection() raises:
    var e = _Env(M_PLAIN, 1, timeout_ms=400)
    comptime N = 4
    for i in range(N):
        # peer FIN mid-statement
        var c = _raw(e.port, "sleep-3000-111")
        _ = _settle(e.base, 1, leased=1)
        c.close()
        var st = _settle(e.base, 1)
        assert_equal(st.open, 0, "an abandoned statement closes its connection")
        # the next statement gets its own row, never the abandoned one's
        var r = _get(e.base, "ok-" + String(i))
        assert_equal(r.status, 200)
        assert_equal(r.text(), String(i))
        # deadline mid-statement
        assert_equal(_get(e.base, "sleep-3000-222").status, 504)
        st = _settle(e.base, 1)
        assert_equal(st.open, 0)
        assert_equal(_get(e.base, "ok-7").text(), "7")
    var st = _settle(e.base, 1)
    assert_equal(st.closed, 2 * N, "one close per abandoned statement")
    assert_equal(st.opened, 2 * N + 1, "one replacement per close")
    assert_equal(st.idle, 1)
    assert_equal(st.calls_failed, 2 * N)
    assert_equal(st.calls_ok, 2 * N)
    assert_true(st.peak_open <= 1)
    var ps = e.srv.park_stats()
    assert_equal(ps.released_peer, N)
    assert_equal(ps.released_timeout, N)
    assert_equal(ps.parked, 0)
    e.stop()


def test_drain_releases_leased_and_queued() raises:
    var e = _Env(M_PLAIN, 1, timeout_ms=20_000)
    var a = _raw(e.port, "sleep-3000-1")
    _ = _settle(e.base, 1, leased=1)
    var q = _raw(e.port, "sleep-3000-2")
    _ = _settle(e.base, 1, leased=1, waiting=1)
    _ = e.srv.drain(timeout_ms=300)
    e.th.join()
    var ps = e.srv.park_stats()
    assert_equal(ps.parked, 0)
    assert_true(ps.released_shutdown >= 2, "both parked calls released")
    a.close()
    q.close()
    e.serving = False
    e.stop()


# ═════════════════════════════════════════════════════════════════════════════
# Wait limit, waiter cap, handoff
# ═════════════════════════════════════════════════════════════════════════════


def test_wait_limit_and_waiter_cap() raises:
    var e = _Env(M_PLAIN, 1, max_wait_ms=150, max_waiters=1)
    var hold = _raw(e.port, "sleep-900-1")
    _ = _settle(e.base, 1, leased=1)
    var w = _raw(e.port, "ok-2")
    _ = _settle(e.base, 1, leased=1, waiting=1)
    # the queue is full: refused at once, never queued
    var t0 = _now_ms()
    var r = _get(e.base, "ok-3")
    assert_equal(r.status, 503, "waiter max_waiters + 1")
    assert_true(_now_ms() - t0 < 120, "the waiter-cap 503 must not wait")
    assert_equal(r.text().byte_length(), 0, "empty 503 body")
    # the queued call expires after max_wait_ms with a 503
    assert_equal(_raw_reply(w), "503 ")
    assert_true(_now_ms() - t0 >= 100, "the queued call did wait")
    var st = _settle(e.base, 1, leased=1)
    assert_equal(st.opened, 1, "no waiter ever opened a connection")
    assert_equal(_raw_reply(hold), "200 1", "the holder is unaffected")
    st = _settle(e.base, 1)
    assert_equal(st.idle, 1)
    assert_equal(e.srv.park_stats().parked, 0)
    e.stop()


def test_freed_connection_goes_to_the_oldest_live_waiter() raises:
    var e = _Env(M_PLAIN, 1, max_wait_ms=10_000)
    var hold = _raw(e.port, "sleep-500-1")
    _ = _settle(e.base, 1, leased=1)
    var w1 = _raw(e.port, "sleep-300-2")
    _ = _settle(e.base, 1, leased=1, waiting=1)
    var wx = _raw(e.port, "ok-3")
    _ = _settle(e.base, 1, leased=1, waiting=2)
    var w3 = _raw(e.port, "ok-4")
    _ = _settle(e.base, 1, leased=1, waiting=3)
    wx.close()  # leaves the queue; never leases
    _ = _settle(e.base, 1, leased=1, waiting=2)
    assert_equal(_raw_reply(hold), "200 1")
    assert_equal(_raw_reply(w1), "200 2")
    assert_equal(_raw_reply(w3), "200 4")
    var st = _settle(e.base, 1)
    assert_equal(st.opened, 1, "every waiter reused the one connection")
    assert_equal(st.calls_ok, 3)
    assert_equal(st.calls_failed, 1, "the cancelled waiter")
    assert_equal(st.idle, 1)
    e.stop()


# ═════════════════════════════════════════════════════════════════════════════
# Reconnect backoff
# ═════════════════════════════════════════════════════════════════════════════


def test_backoff_then_reconnect_on_demand() raises:
    var e = _Env(M_FIRST_EOF, 2)
    # the database drops the first connection during setup
    assert_equal(_get(e.base, "ok-1").status, 503)
    var st = _settle(e.base, 2)
    assert_equal(st.opened, 1)
    assert_equal(st.open, 0)
    # inside the backoff window: fail fast, no connection attempt
    var t0 = _now_ms()
    assert_equal(_get(e.base, "ok-2").status, 503)
    if _now_ms() - t0 < 40:
        assert_equal(_stats(e.base, 2).opened, 1, "no attempt in the window")
    # after it, the next call connects (SCRAM again) without a restart
    _ = libc_nanosleep_ms(120)
    assert_equal(_get(e.base, "ok-3").text(), "3")
    st = _settle(e.base, 2)
    assert_equal(st.open, 1)
    assert_equal(st.broken, 0)
    e.stop()


def test_trust_server_is_refused_by_default() raises:
    var e = _Env(M_TRUST, 1)
    assert_equal(_get(e.base, "ok-1").status, 500, "AUTH -> sanitized 500")
    var st = _settle(e.base, 1)
    assert_equal(st.opened, 1)
    assert_equal(st.closed, 1)
    assert_equal(st.open, 0)
    assert_equal(st.calls_ok, 0)
    # AUTH opens no backoff window: the next call tries again and fails
    assert_equal(_get(e.base, "ok-2").status, 500)
    assert_equal(_settle(e.base, 1).opened, 2)
    e.stop()


def test_trust_server_with_allow_trust_runs_statements() raises:
    var e = _Env(M_TRUST, 1, allow_trust=True)
    for i in range(4):
        var r = _get(e.base, "ok-" + String(i))
        assert_equal(r.status, 200)
        assert_equal(r.text(), String(i))
    var st = _settle(e.base, 1)
    assert_equal(st.opened, 1, "one connection, Parse once")
    assert_equal(st.calls_ok, 4)
    assert_equal(st.calls_failed, 0)
    e.stop()


def test_scram_server_with_allow_trust_still_runs_scram() raises:
    var e = _Env(M_PLAIN, 1, allow_trust=True)
    assert_equal(_get(e.base, "ok-7").text(), "7")
    assert_equal(_settle(e.base, 1).calls_ok, 1)
    e.stop()


def test_connect_refused_is_503() raises:
    var l = TcpListener.bind(SocketAddr.localhost(0))
    var dead = l.local_addr().port
    l.close()
    var srv = HttpServer.bind(
        SocketAddr.localhost(0), ServerConfig(handler_timeout_ms=3_000)
    )
    var run = _Run(Int(Pointer[HttpServer, _](to=srv)), _app(dead, 1))
    var th = _start(run)
    var t0 = _now_ms()
    assert_equal(_get(_base(srv), "ok-1").status, 503)
    assert_true(_now_ms() - t0 < 1_000, "a refused connect fails fast")
    var st = _settle(_base(srv), 1)
    assert_equal(st.open, 0)
    assert_equal(st.closed, st.opened)
    _stop(srv, th)


# ═════════════════════════════════════════════════════════════════════════════
# A host name: looked up off the worker for every new connection
# ═════════════════════════════════════════════════════════════════════════════


def _refused_name() -> String:
    """A name ``resolve`` refuses before libc sees it (a 64-byte label):
    a failed lookup with no network."""
    var label = String()
    for _ in range(64):
        label += "a"
    return label + ".invalid"


def test_host_name_is_looked_up_again_for_each_new_connection() raises:
    # localhost may resolve to ::1 first while the backend listens on
    # 127.0.0.1 only: the call then goes on down the list
    var e = _Env(M_PLAIN, 1, host="localhost")
    assert_equal(_get(e.base, "ok-1").text(), "1")
    assert_equal(_get(e.base, "ok-2").text(), "2")
    var st = _settle(e.base, 1)
    assert_equal(st.lookups, 1, "a pooled connection needs no lookup")
    assert_equal(st.lookups_failed, 0)
    # the connection is lost: the next one starts with a new lookup
    assert_equal(_get(e.base, "eof").status, 503)
    assert_equal(_get(e.base, "ok-3").text(), "3")
    st = _settle(e.base, 1)
    assert_equal(st.lookups, 2)
    assert_equal(st.opened, 2)
    assert_equal(st.broken, 0)
    e.stop()


def test_literal_host_is_never_looked_up() raises:
    var e = _Env(M_PLAIN, 1, host="127.0.0.1")
    assert_equal(_get(e.base, "ok-1").text(), "1")
    assert_equal(_get(e.base, "eof").status, 503)
    assert_equal(_get(e.base, "ok-2").text(), "2")
    var st = _settle(e.base, 1)
    assert_equal(st.opened, 2)
    assert_equal(st.lookups, 0)
    e.stop()


def test_failed_lookup_is_503_and_backs_off() raises:
    var e = _Env(M_PLAIN, 2, host=_refused_name())
    var r = _get(e.base, "ok-1")
    assert_equal(r.status, 503)
    assert_equal(r.text().byte_length(), 0, "empty 503 body")
    var st = _settle(e.base, 2)
    assert_equal(st.lookups, 1)
    assert_equal(st.lookups_failed, 1)
    assert_equal(st.open, 0)
    # calls inside the backoff window fail fast with no lookup
    var n = 0
    var t0 = _now_ms()
    while _now_ms() - t0 < 300:
        assert_equal(_get(e.base, "ok-2").status, 503)
        n += 1
    st = _settle(e.base, 2)
    assert_equal(st.lookups_failed, st.lookups, "every lookup failed")
    assert_true(st.lookups <= 5, "lookups are backed off")
    assert_true(n > st.lookups, "most calls made no lookup")
    assert_equal(st.open, 0)
    assert_equal(st.calls_ok, 0)
    e.stop()


def test_concurrent_new_connections_through_a_name() raises:
    var e = _Env(M_PLAIN, 4, host="localhost")
    var cs = List[TcpStream]()
    for i in range(4):
        cs.append(_raw(e.port, "sleep-200-" + String(i)))
    for i in range(4):
        assert_equal(_raw_reply(cs[i]), "200 " + String(i))
    var st = _settle(e.base, 4)
    assert_equal(st.calls_ok, 4)
    assert_true(st.lookups >= 1, "a lookup ran")
    assert_true(st.lookups <= st.opened, "at most one per new connection")
    assert_equal(st.lookups_failed, 0)
    e.stop()


def test_call_dropped_during_a_lookup_leaves_nothing_behind() raises:
    var e = _Env(M_PLAIN, 1, host="localhost")
    for i in range(3):
        # the peer leaves at once: the call ends wherever it is, a
        # lookup included
        var c = _raw(e.port, "ok-" + String(i))
        c.close()
        _ = _settle(e.base, 1)
    assert_equal(_get(e.base, "ok-9").text(), "9")
    var st = _settle(e.base, 1)
    assert_equal(st.open, 1)
    assert_equal(st.broken, 0)
    assert_equal(st.lookups_failed, 0)
    assert_equal(e.srv.park_stats().parked, 0)
    e.stop()


def test_lookup_waiter_makes_no_attempt_inside_the_backoff_window() raises:
    # two calls wait for one lookup; the first fails its connect, so the
    # second, polled inside the window, fails fast with no attempt
    var l = TcpListener.bind(SocketAddr.localhost(0))
    var dead = l.local_addr().port
    l.close()
    var pool = PgPool(
        PgConfig(
            host="localhost",
            port=dead,
            user="app",
            password="pw",
            database="appdb",
            max_connections=2,
        )
    )
    var stmt = pool.prepare("SELECT $1")
    var park = Park(0, 0, 0, 0)
    var a = pool.call(stmt, PgParams())
    var b = pool.call(stmt, PgParams())
    assert_false(a.poll(park))
    assert_false(b.poll(park))
    assert_equal(pool.stats().lookups, 1)
    _ = libc_nanosleep_ms(300)
    var a_msg = String()
    for _ in range(400):
        var done = False
        try:
            done = a.poll(park)
        except err:
            a_msg = err.message
            break
        assert_false(done, "a closed port never connects")
        _ = libc_nanosleep_ms(5)
    assert_equal(a_msg, "cannot connect to the database")
    var b_msg = String("parked on a connection attempt")
    try:
        _ = b.poll(park)
    except err:
        b_msg = err.message
    assert_equal(b_msg, "database unreachable")
    assert_equal(pool.stats().open, 0)


def test_tls_verifies_the_host_name_by_default() raises:
    # server_name unset: the certificate (for localhost) is checked
    # against the configured host
    var tls = TlsConfig(verify=TlsVerify.REQUIRED, ca_bundle=_CA)
    var e = _Env(M_TLS, 1, Optional[TlsConfig](tls^), host="localhost")
    assert_equal(_get(e.base, "ok-1").text(), "1")
    assert_true(Path(e.marker).exists(), "startup went over TLS")
    remove(e.marker)
    e.stop()


# ═════════════════════════════════════════════════════════════════════════════
# TLS to the database
# ═════════════════════════════════════════════════════════════════════════════


def _verified(name: String = "localhost") -> TlsConfig:
    return TlsConfig(verify=TlsVerify.REQUIRED, ca_bundle=_CA, server_name=name)


def test_verified_tls_runs_statements_and_reuses() raises:
    var e = _Env(M_TLS, 1, Optional[TlsConfig](_verified()))
    assert_equal(_get(e.base, "ok-1").text(), "1")
    assert_equal(_get(e.base, "ok-2").text(), "2")
    var st = _settle(e.base, 1)
    assert_equal(st.opened, 1, "the TLS connection passed the idle check")
    assert_true(Path(e.marker).exists(), "startup went over TLS")
    remove(e.marker)
    e.stop()


def test_wrong_ca_or_name_fails_before_any_startup() raises:
    # the default bundle does not hold the test CA
    var bad_ca = TlsConfig(verify=TlsVerify.REQUIRED, server_name="localhost")
    var bad_name = _verified("not-the-db.example")
    var cfgs = List[TlsConfig]()
    cfgs.append(bad_ca^)
    cfgs.append(bad_name^)
    for i in range(len(cfgs)):
        var e = _Env(M_TLS, 1, Optional[TlsConfig](cfgs[i].copy()))
        var r = _get(e.base, "ok-1")
        assert_equal(r.status, 503, "verification failure " + String(i))
        var st = _settle(e.base, 1)
        assert_equal(st.open, 0)
        assert_true(st.closed >= 1)
        _ = libc_nanosleep_ms(100)
        assert_false(
            Path(e.marker).exists(),
            "a StartupMessage was sent to an unverified server",
        )
        e.stop()


def test_unverified_tls_connects() raises:
    var e = _Env(M_TLS, 1, Optional[TlsConfig](TlsConfig.insecure()))
    assert_equal(_get(e.base, "ok-1").text(), "1")
    assert_true(Path(e.marker).exists(), "startup went over TLS")
    remove(e.marker)
    e.stop()


def test_tls_refused_sends_no_plaintext_startup() raises:
    var e = _Env(M_REFUSE_TLS, 1, Optional[TlsConfig](_verified()))
    var r = _get(e.base, "ok-1")
    assert_equal(r.status, 503, "'N' with TLS required: no fallback")
    var st = _settle(e.base, 1)
    assert_equal(st.open, 0)
    assert_true(st.closed >= 1)
    _ = libc_nanosleep_ms(600)  # the backend watches for more bytes
    assert_false(
        Path(e.marker).exists(), "plaintext was sent after TLS was refused"
    )
    e.stop()


def test_pipeline_concurrent_queries_and_error_isolation() raises:
    var e = _Env(M_PLAIN, 1, pipeline_depth=8)
    assert_equal(_get(e.base, "ok-0").text(), "0")
    var c0 = _raw(e.port, "sleep-120-h")
    _ = libc_nanosleep_ms(20)
    var c1 = _raw(e.port, "ok-1")
    var c2 = _raw(e.port, "ok-2")
    var c3 = _raw(e.port, "error")
    var c4 = _raw(e.port, "ok-3")
    var c5 = _raw(e.port, "ok-4")
    assert_equal(_raw_reply(c0), "200 h")
    assert_equal(_raw_reply(c1), "200 1")
    assert_equal(_raw_reply(c2), "200 2")
    var r3 = _raw_reply(c3)
    assert_true(r3.startswith("500 "), "pipelined server error is 500: " + r3)
    assert_equal(_raw_reply(c4), "200 3")
    assert_equal(_raw_reply(c5), "200 4")
    var st = _settle(e.base, 1)
    assert_equal(st.opened, 1, "all pipelined queries shared 1 PG connection")
    assert_equal(st.closed, 0, "server error kept the pipelined connection")
    assert_equal(st.calls_ok, 6)
    assert_equal(st.calls_failed, 1)
    e.stop()


def test_pipeline_follower_cancel_preserves_siblings() raises:
    var e = _Env(M_PLAIN, 1, pipeline_depth=8)
    assert_equal(_get(e.base, "ok-0").text(), "0")
    var c0 = _raw(e.port, "sleep-150-h")
    _ = libc_nanosleep_ms(20)
    var c1 = _raw(e.port, "ok-drop")
    var c2 = _raw(e.port, "ok-keep")
    _ = libc_nanosleep_ms(20)
    c1.close()
    assert_equal(_raw_reply(c0), "200 h")
    assert_equal(_raw_reply(c2), "200 keep")
    var st = _settle(e.base, 1)
    assert_equal(st.opened, 1)
    assert_equal(st.closed, 0, "cancelled follower did not drop connection")
    e.stop()


def test_pipeline_on_unified_uring() raises:
    var e = _Env(M_PLAIN, 1, pipeline_depth=8, use_uring=True)
    assert_equal(_get(e.base, "ok-0").text(), "0")
    var c0 = _raw(e.port, "sleep-120-h")
    _ = libc_nanosleep_ms(20)
    var c1 = _raw(e.port, "ok-1")
    var c2 = _raw(e.port, "error")
    var c3 = _raw(e.port, "ok-2")
    var c4 = _raw(e.port, "ok-3")
    assert_equal(_raw_reply(c0), "200 h")
    assert_equal(_raw_reply(c1), "200 1")
    var r2 = _raw_reply(c2)
    assert_true(r2.startswith("500 "), "uring pipelined server error: " + r2)
    assert_equal(_raw_reply(c3), "200 2")
    assert_equal(_raw_reply(c4), "200 3")
    var st = _settle(e.base, 1)
    assert_equal(st.opened, 1, "uring pipeline shared 1 PG connection")
    assert_equal(st.closed, 0, "uring pipeline kept connection clean")
    assert_equal(st.calls_ok, 5)
    assert_equal(st.calls_failed, 1)
    e.stop()


# ═════════════════════════════════════════════════════════════════════════════
# Forked children
# ═════════════════════════════════════════════════════════════════════════════


def _stand_in(note: String):
    """Plays a test process that starts a backend and is then killed."""
    try:
        var listener = TcpListener.bind(SocketAddr.localhost(0))
        var port = listener.local_addr().port
        var b = _Backend(listener, M_TLS, note + "_tls")
        listener.close()
        Path(note).write_text(String(port) + " " + String(b.pid) + "\n")
        usleep(30_000_000)
        b.stop()
    except:
        pass
    exit()


def test_no_backend_outlives_a_killed_test_process() raises:
    var note = _marker(0)
    var standin = fork()
    if standin == 0:
        _stand_in(note)
    assert_true(standin > 0, "fork failed")
    var port = 0
    var group = 0
    try:
        for _ in range(1_000):
            if Path(note).exists():
                var text = Path(note).read_text()
                if text.endswith("\n"):
                    var parts = text.strip().split(" ")
                    port = Int(parts[0])
                    group = Int(parts[1])
                    break
            usleep(10_000)
        assert_true(port > 0 and group > 1, "the stand-in started no backend")
        var c = TcpStream.connect(SocketAddr.localhost(UInt16(port)))
        c.set_recv_timeout(10_000)
        # SSLRequest: the 'S' shows a per-connection child is serving; it
        # then waits for a TLS handshake that never comes
        var hello: List[UInt8] = [0, 0, 0, 8, 4, 210, 22, 47]
        c.write_all(Span[UInt8, _](hello))
        var buf = List[UInt8](length=8, fill=0)
        assert_equal(c.read(buf.unsafe_ptr(), 1), 1)
        assert_equal(Int(buf[0]), 83)
        # the test process dies with no cleanup at all
        _ = kill(standin, SIGKILL)
        _ = _wait(standin, 0)
        standin = 0
        var t0 = _now_ms()
        var n = 0
        try:
            n = c.read(buf.unsafe_ptr(), 8)
        except:
            pass
        assert_equal(n, 0, "the per-connection child was not killed")
        assert_true(
            _now_ms() - t0 < 2_000,
            "the per-connection child outlived the test process",
        )
        var refused = False
        for _ in range(200):
            try:
                var again = TcpStream.connect(
                    SocketAddr.localhost(UInt16(port))
                )
                again.close()
            except:
                refused = True
                break
            usleep(10_000)
        assert_true(refused, "the accept loop outlived the test process")
    finally:
        if standin > 0:
            _ = kill(standin, SIGKILL)
            _ = _wait(standin, 0)
        _ = _signal_group(group, SIGKILL)
        if Path(note).exists():
            remove(note)


def test_no_forked_child_is_left() raises:
    """Last on purpose (tests run in file order): whatever the tests
    above did, pass or fail, each forked child has been reaped."""
    assert_equal(_wait(-1, _WNOHANG), -1, "a forked child outlived its test")


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
