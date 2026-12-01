"""G10 acceptance: Postgres by host name, re-resolved on reconnect.

Locked acceptance tests, written before the feature (story S024). There is
no API sketch, so these tests fix only this much API:

- ``PgConfig(host=String, port=UInt16, user=..., ...)``: keyword arguments
  accepted as an alternative to ``addr=SocketAddr``. ``port`` is a
  ``UInt16``, like ``SocketAddr.port``. ``PgConfig(addr=...)`` keeps
  working unchanged.
- With ``tls`` set and ``tls.server_name`` empty, a host *name* is the name
  the certificate is verified against, so ``PgPool`` accepts that config.

Hermetic part, against the host's own resolver (``localhost``) and a
forked scripted backend (one process group per backend, reaped at the
end). What it checks:

- the constructor and its fail-closed limits (empty host, NUL, > 1024
  bytes are refused at ``PgPool.__init__``); ``addr=`` still works;
- a literal IPv4 and IPv6 host connects;
- ``localhost`` resolves to two loopback addresses here; with the backend
  only on the *last* one, calls succeed: the driver tries the returned
  addresses in order instead of giving up on the first;
- with backend A on the first address and B on the last (same port),
  calls reach A (the first address is tried first); once A is gone,
  calls reach B within the backoff window, with no restart. This shows
  the address list is walked again on reconnect; it does not show that
  the name is looked up again (a resolve-once driver also passes). The re-resolution itself, the lookup
  failures, the non-blocking lookup and a certificate for another name are
  proved by ``acceptance/G10/e2e.sh`` with a stub DNS server;
- verified TLS with ``host="localhost"`` and ``server_name`` unset runs
  statements over TLS (the certificate is for ``localhost``).

Excluded from the aggregates: it forks per test and serves from an OS
thread. ``acceptance/G10/e2e.sh`` builds and runs it.
"""

from std.atomic import Atomic
from std.ffi import OwnedDLHandle, c_int, c_uint, external_call
from std.memory import Layout, Pointer, alloc
from std.os import remove
from std.pathlib import Path
from std.testing import TestSuite, assert_equal, assert_false, assert_true
from std.time import perf_counter_ns

from flare.dns import resolve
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
from flare.net import IpAddr, SocketAddr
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

comptime _PASSWORD = "g10-test-pw"
comptime _CA = "tests/certs/ca.crt"
comptime _CERT = "tests/certs/server.crt"  # SAN: localhost
comptime _KEY = "tests/certs/server.key"

comptime M_PLAIN = 0
comptime M_TLS = 1

comptime _BACKOFF_MAX_MS = 1_000
"""The pool's longest reconnect backoff window."""


# ── The scripted backend (runs in forked children) ──────────────────────────


struct _Chan(Movable):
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


def _serve_conn(
    var tcp: TcpStream, mode: Int, marker: String, tag: String
) raises:
    """SCRAM, then each statement answers one row: ``tag:param``."""
    var fd = Int(tcp.fd())
    tcp.set_recv_timeout(15_000)  # an orphaned child must not linger
    var chan = _Chan(tcp^)
    var body = chan.read_startup()
    if get_i32(Span[UInt8, _](body), 0) == 80877103:
        if mode != M_TLS:
            chan.write_all(List[UInt8]("N".as_bytes()))
            return
        chan.write_all(List[UInt8]("S".as_bytes()))
        var acc = TlsAcceptor(TlsServerConfig(_CERT, _KEY))
        chan.ssl = acc.handshake_fd(fd)[0]
        body = chan.read_startup()
        Path(marker).write_text("startup over TLS")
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
    var parse = False
    var cmd = String("")
    while True:
        var msg = chan.read_message()
        var t = chr(Int(msg[0]))
        if t == "X":
            return
        if t == "P":
            parse = True
        elif t == "B":
            cmd = _bind_param(msg)
        elif t == "S":
            var r = List[UInt8]()
            if parse:
                be_empty("1", r)
            be_empty("2", r)
            be_row_description(["v"], r)
            be_text_row([tag + ":" + cmd], r)
            be_command("SELECT 1", r)
            be_ready("I", r)
            chan.write_all(r)
            parse = False


comptime _WNOHANG = 1


def _wait(pid: Int, options: Int) -> Int:
    return Int(external_call["waitpid", c_int](c_int(pid), 0, c_int(options)))


def _signal_group(pgid: Int, sig: Int) -> Int:
    if pgid <= 1:
        return -1
    return Int(external_call["kill", c_int](c_int(-pgid), c_int(sig)))


def _accept_loop(
    listener: TcpListener, mode: Int, marker: String, tag: String, life: c_int
):
    """One child per connection until ``life``'s write end closes; then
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
                try:
                    _serve_conn(tcp^, mode, marker, tag)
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
    """A forked scripted backend in a process group of its own. It ends
    at ``stop``, when dropped, and when the test process dies (the test
    holds the only write end of its life pipe)."""

    var pid: Int
    var life: Int

    def __init__(
        out self, listener: TcpListener, mode: Int, marker: String, tag: String
    ) raises:
        var fds = List[c_int](length=2, fill=c_int(-1))
        if _pipe(fds.unsafe_ptr()) != 0:
            raise Error("g10 test: pipe failed")
        var pid = fork()
        if pid < 0:
            _ = _close(fds[0])
            _ = _close(fds[1])
            raise Error("g10 test: fork failed")
        if pid == 0:
            _ = external_call["setpgid", c_int](c_int(0), c_int(0))
            # keep only the listener and this backend's own life pipe: an
            # inherited write end of another backend's pipe would keep that
            # backend alive after its stop()
            var keep_a = Int(listener.as_raw_fd())
            var keep_b = Int(fds[0])
            for fd in range(3, 1024):
                if fd != keep_a and fd != keep_b:
                    _ = _close(c_int(fd))
            _accept_loop(listener, mode, marker, tag, fds[0])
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
            raise Error("g10 test: the backend did not end when stopped")
        if _signal_group(pid, 0) == 0:
            _ = _signal_group(pid, SIGKILL)
            raise Error("g10 test: a backend process outlived its test")

    def __deinit__(deinit self):
        try:
            self.stop()
        except e:
            print(e)


def _backend_on(
    addr: SocketAddr, mode: Int, marker: String, tag: String
) raises -> _Backend:
    """Listen on ``addr`` (fork before any thread exists), then hand the
    socket to the forked backend."""
    var listener = TcpListener.bind(addr)
    var b = _Backend(listener, mode, marker, tag)
    listener.close()
    return b^


# ── The app ─────────────────────────────────────────────────────────────────


struct Query(Pending):
    var call: PgCall

    def __init__(out self, var call: PgCall):
        self.call = call^

    def poll(mut self, mut park: Park) raises -> Poll:
        var done = False
        var kind = 0
        try:
            done = self.call.poll(park)
        except e:
            kind = e.kind
        if kind == PgErrorKind.UNAVAILABLE or kind == PgErrorKind.LIMIT:
            return Poll.ready(
                Response(status=503, reason="Service Unavailable")
            )
        if kind != 0:
            return Poll.ready(
                Response(status=500, reason="Internal Server Error")
            )
        if not done:
            return self.call.wait()
        var res = self.call.take_result()
        return Poll.ready(ok(String(res.text(0, 0))))

    def release(mut self, reason: Int):
        pass


@fieldwise_init
struct App(Copyable, Handler):
    """``/stats``, else the last path segment is the statement parameter."""

    var pool: PgPool
    var stmt: PgStatement

    def serve(self, req: Request) raises -> Response:
        if req.url.endswith("/stats"):
            var st = self.pool.stats()
            return ok(
                String(st.open)
                + " "
                + String(st.opened)
                + " "
                + String(st.closed)
                + " "
                + String(st.calls_ok)
            )
        var parts = req.url.split("/")
        var p = PgParams()
        p.add(String(parts[len(parts) - 1]))
        return defer(Query(self.pool.call(self.stmt, p^)))


def _cfg(
    host: String, port: UInt16, tls: Optional[TlsConfig] = None
) -> PgConfig:
    return PgConfig(
        host=host,
        port=port,
        user="app",
        password=_PASSWORD,
        database="appdb",
        tls=tls.copy(),
        max_connections=1,
    )


def _app(
    host: String, port: UInt16, tls: Optional[TlsConfig] = None
) raises -> App:
    var pool = PgPool(_cfg(host, port, tls))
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
        print("g10 test: serve raised:", e)
    var z = 0
    return _Opaque(unsafe_from_address=z)


struct _Srv(Movable):
    """An ``HttpServer`` serving ``App`` from an OS thread."""

    var srv: HttpServer
    var run: _Run
    var th: ThreadHandle
    var serving: Bool
    var base: String

    def __init__(out self, var app: App) raises:
        self.srv = HttpServer.bind(
            SocketAddr.localhost(0), ServerConfig(handler_timeout_ms=5_000)
        )
        self.run = _Run(Int(Pointer[HttpServer, _](to=self.srv)), app^)
        self.th = ThreadHandle.spawn_os[_serve_entry](
            _Opaque(unsafe_from_address=Int(Pointer[_Run, _](to=self.run)))
        )
        self.serving = True
        self.base = "http://127.0.0.1:" + String(self.srv.local_addr().port)
        for _ in range(5_000):
            if Int(Atomic[Int64].load(_flag(self.run.started))) == 1:
                _ = libc_nanosleep_ms(100)
                return
            _ = libc_nanosleep_ms(1)
        raise Error("serve thread did not start")

    def stop(mut self) raises:
        if self.serving:
            self.serving = False
            _ = self.srv.drain(timeout_ms=0)
            self.th.join()

    def get(self, path: String) raises -> Response:
        return HttpClient().get(self.base + "/q/" + path)

    def __deinit__(deinit self):
        try:
            self.stop()
        except e:
            print(e)


def _now_ms() -> Int:
    return Int(perf_counter_ns() // 1_000_000)


def _marker(port: UInt16) -> String:
    return "/tmp/flare_pg_g10_" + String(getpid()) + "_" + String(port)


def _free_port(ip: IpAddr) raises -> UInt16:
    var l = TcpListener.bind(SocketAddr(ip, 0))
    var p = l.local_addr().port
    l.close()
    return p


def _localhost_addrs() raises -> List[IpAddr]:
    """What the host resolver returns for ``localhost``, in its order."""
    var addrs = resolve("localhost")
    assert_true(
        len(addrs) >= 2,
        (
            "RIG: localhost must resolve to two loopback addresses (127.0.0.1"
            " and ::1) for the address-order checks"
        ),
    )
    assert_true(
        String(addrs[0]) != String(addrs[len(addrs) - 1]),
        "RIG: localhost's addresses must differ",
    )
    return addrs^


# ═════════════════════════════════════════════════════════════════════════════
# The configuration
# ═════════════════════════════════════════════════════════════════════════════


def _refused(var c: PgConfig) -> Bool:
    try:
        _ = PgPool(c^)
    except:
        return True
    return False


def test_config_takes_host_and_port_and_fails_closed() raises:
    # a name and a port, instead of a SocketAddr
    var pool = PgPool(_cfg("localhost", 5432))
    _ = pool.prepare("SELECT 1")
    # the SocketAddr form is unchanged
    _ = PgPool(
        PgConfig(
            addr=SocketAddr.localhost(5432),
            user="app",
            password=_PASSWORD,
            database="appdb",
        )
    )
    assert_true(_refused(_cfg("", 5432)), "empty host")
    assert_true(_refused(_cfg("db" + chr(0) + "evil", 5432)), "host with NUL")
    var long = String()
    for _ in range(1025):
        long += "a"
    assert_true(_refused(_cfg(long, 5432)), "host over 1024 bytes")
    # verified TLS with a host name and no server_name: the name is the
    # name to verify, so the config is accepted
    var tls = TlsConfig(verify=TlsVerify.REQUIRED, ca_bundle=_CA)
    _ = PgPool(_cfg("localhost", 5432, Optional[TlsConfig](tls^)))


# ═════════════════════════════════════════════════════════════════════════════
# Literal IPs
# ═════════════════════════════════════════════════════════════════════════════


def test_literal_ipv4_and_ipv6_hosts_connect() raises:
    var hosts = List[String]()
    hosts.append("127.0.0.1")
    hosts.append("::1")
    for i in range(len(hosts)):
        var ip = IpAddr.parse(hosts[i])
        var port = _free_port(ip)
        var b = _backend_on(SocketAddr(ip, port), M_PLAIN, _marker(port), "L")
        var s = _Srv(_app(hosts[i], port))
        for k in range(3):
            var r = s.get("ok" + String(k))
            assert_equal(r.status, 200, hosts[i])
            assert_equal(r.text(), "L:ok" + String(k), hosts[i])
        s.stop()
        b.stop()


# ═════════════════════════════════════════════════════════════════════════════
# A name: the returned addresses, in order
# ═════════════════════════════════════════════════════════════════════════════


def test_name_falls_through_the_returned_addresses_in_order() raises:
    var addrs = _localhost_addrs()
    var last = addrs[len(addrs) - 1]
    var port = _free_port(last)
    # nothing listens on the first address: only a driver that goes on
    # down the list reaches the backend
    var b = _backend_on(SocketAddr(last, port), M_PLAIN, _marker(port), "A")
    var s = _Srv(_app("localhost", port))
    for k in range(3):
        var r = s.get("n" + String(k))
        assert_equal(r.status, 200, "call " + String(k))
        assert_equal(r.text(), "A:n" + String(k))
    s.stop()
    b.stop()


def test_reconnect_walks_the_list_again_without_a_restart() raises:
    var addrs = _localhost_addrs()
    var first = addrs[0]
    var last = addrs[len(addrs) - 1]
    var port = _free_port(first)
    # A on the first address, B on the last, same port, both forked
    # before any thread exists
    var a = _backend_on(SocketAddr(first, port), M_PLAIN, _marker(port), "A")
    var b = _backend_on(
        SocketAddr(last, port), M_PLAIN, _marker(port) + "_b", "B"
    )
    var s = _Srv(_app("localhost", port))
    # in order: the first address answers, so B is never asked
    assert_equal(s.get("a1").text(), "A:a1")
    assert_equal(s.get("a2").text(), "A:a2")
    a.stop()
    # the pooled connection to A is dead and nothing listens on the first
    # address any more: the next connect has to go down the list to B
    var t0 = _now_ms()
    var got = String()
    var i = 0
    while _now_ms() - t0 < _BACKOFF_MAX_MS + 2_000:
        var r = s.get("b" + String(i))
        if r.status == 200:
            got = r.text()
            break
        assert_equal(r.status, 503, "a lost database is 503, never 500")
        _ = libc_nanosleep_ms(50)
        i += 1
    assert_equal(got, "B:b" + String(i), "no call reached B in time")
    assert_equal(s.get("b-again").text(), "B:b-again")
    s.stop()
    b.stop()


# ═════════════════════════════════════════════════════════════════════════════
# TLS: the host name is the name verified
# ═════════════════════════════════════════════════════════════════════════════


def test_tls_server_name_defaults_to_the_host_name() raises:
    var addrs = _localhost_addrs()
    var port = _free_port(addrs[0])
    var marker = _marker(port)
    var b = _backend_on(SocketAddr(addrs[0], port), M_TLS, marker, "T")
    # server_name unset: verified against "localhost", the configured host
    var tls = TlsConfig(verify=TlsVerify.REQUIRED, ca_bundle=_CA)
    var s = _Srv(_app("localhost", port, Optional[TlsConfig](tls^)))
    var r = s.get("t1")
    assert_equal(r.status, 200, "verified TLS by host name")
    assert_equal(r.text(), "T:t1")
    assert_true(Path(marker).exists(), "the startup went over TLS")
    remove(marker)
    s.stop()
    b.stop()


# ═════════════════════════════════════════════════════════════════════════════
# Forked children
# ═════════════════════════════════════════════════════════════════════════════


def test_no_forked_child_is_left() raises:
    """Last on purpose: every forked child has been reaped."""
    assert_equal(_wait(-1, _WNOHANG), -1, "a forked child outlived its test")


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
