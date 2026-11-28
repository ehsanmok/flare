"""G2 acceptance: the Postgres client against a real postgres:18.

Locked acceptance tests, written against the G2 API sketch before
``flare.pg`` (and G1, which it builds on) exists. Run by
``acceptance/G2/e2e.sh``, which starts two ``postgres:18`` containers
(plaintext and ``ssl=on``, both ``scram-sha-256`` only, with
``client_connection_check_interval`` set so a backend notices a closed
client), seeds ``items`` and exports the ``PG_*`` variables read below.
A missing variable is a failure, never a skip. This file is excluded from
the aggregates (``tests/tools/gen_test_aggregates.py``) because it needs
the database.

Each test serves the sketch section 6 app (``defer`` + ``PgCall``) from an
in-process ``HttpServer`` on an OS thread and drives it with real clients:

- SELECT and UPDATE with parameters return the right rows over h1, h2c,
  TLS h2 and ``serve_http3``; a non-ASCII value round-trips; a NULL read
  through ``text`` is a 500 carrying no server text; a missing id is 404, a
  non-integer 400; SQL never sees a parameter as text to splice;
- TLS to the database (verified, ``server_name``) works, and a required TLS
  against a plaintext-only server fails closed (503, no fallback);
- a wrong password is ``AUTH``: a fixed 500, the connection counted closed;
- the pool cap under load: k per worker, N workers, many more concurrent
  clients, the same pool mounted on two routes and in an ``Extracted``
  handler via ``State``: every response is its own echo value, every
  ``/stats`` sample satisfies the section 2 invariants with
  ``peak_open <= k``, and the server never had more than k x N backends
  (checked by the observer server reading ``pg_stat_activity``);
- reuse: one connection serves sequential calls; a backend the server
  terminated while idle is detected by the idle check and replaced, and
  the request still succeeds; a statement that leaves a transaction open
  closes its connection instead of returning it;
- release paths: deadline while leased (504), peer FIN while leased, peer
  FIN while queued, drain while leased and queued. Afterwards
  ``leased == 0``, ``waiting == 0``, the invariants hold, and
  ``pg_stat_activity`` shows no lingering active backend.

The ``Extracted`` mount uses ``State[_PoolBox]`` (a test struct holding
``Optional[PgPool]``): ``State[T]`` needs ``T: Defaultable`` and the sketch
gives ``PgPool`` no default constructor, so the test does not require one.
"""

from std.atomic import Atomic
from std.memory import Layout, Pointer, alloc
from std.os import getenv
from std.pathlib import Path
from std.testing import TestSuite, assert_equal, assert_false, assert_true

from flare.http import (
    Extracted,
    HttpClient,
    HttpServer,
    Request,
    Response,
    Router,
    ServerConfig,
    State,
    ok,
)
from flare.http.deferred import Park, Pending, Poll, defer
from flare.http.handler import Handler
from flare.http3 import Http3ClientConnection, Http3Response
from flare.net import IpAddr, SocketAddr
from flare.pg import (
    PgCall,
    PgConfig,
    PgErrorKind,
    PgParams,
    PgPool,
    PgPoolStats,
    PgStatement,
)
from flare.qpack import QpackHeader
from flare.quic.client import QuicClientConnection
from flare.quic.server import QuicServerConfig
from flare.runtime._libc_time import libc_nanosleep_ms
from flare.runtime._thread import ThreadHandle
from flare.tcp import TcpStream
from flare.tls import RustlsQuicConnector, TlsConfig, TlsVerify


comptime _I64P = Pointer[Scalar[DType.int64], MutUntrackedOrigin]
comptime _Opaque = Pointer[UInt8, MutUntrackedOrigin]
comptime _FIXDIR = "tests/tls/fixtures/rustls-quic-client/"

comptime K_ITEM = 0
comptime K_UPDATE = 1
comptime K_ECHO = 2
comptime K_SLEEP = 3
comptime K_COUNT = 4
comptime K_PLAIN = 5  # any statement: 200 "done"


# ── Environment (set by acceptance/G2/e2e.sh) ───────────────────────────────


def _env(name: String) raises -> String:
    var v = getenv(name, "")
    if v.byte_length() == 0:
        raise Error(
            "G2 live acceptance needs $"
            + name
            + " (run acceptance/G2/e2e.sh); refusing to skip"
        )
    return v


def _cfg(
    k: Int,
    password: String = "",
    tls: Optional[TlsConfig] = None,
    tls_port: Bool = False,
    max_result_bytes: Int = 1 << 20,
) raises -> PgConfig:
    var port = _env("PG_TLS_PORT") if tls_port else _env("PG_PORT")
    var pw = password if password.byte_length() > 0 else _env("PG_PASSWORD")
    return PgConfig(
        addr=SocketAddr.parse("127.0.0.1:" + port),
        user=_env("PG_USER"),
        password=pw,
        database=_env("PG_DB"),
        tls=tls.copy(),
        max_connections=k,
        max_result_bytes=max_result_bytes,
    )


def _db_tls() raises -> TlsConfig:
    return TlsConfig(
        verify=TlsVerify.REQUIRED,
        ca_bundle=_env("PG_TLS_CA"),
        server_name=_env("PG_TLS_NAME"),
    )


# ── Counters shared across threads ───────────────────────────────────────────


def _ctr_new(n: Int = 16) -> Int:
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


def _null() -> _Opaque:
    var z = 0
    return _Opaque(unsafe_from_address=z)


# ── The section 6 app ───────────────────────────────────────────────────────


def _strict_int(s: String) -> Optional[Int]:
    if s.byte_length() == 0 or s.byte_length() > 18:
        return None
    var v = 0
    for b in s.as_bytes():
        if b < UInt8(ord("0")) or b > UInt8(ord("9")):
            return None
        v = v * 10 + Int(b - UInt8(ord("0")))
    return v


def _stats_text(st: PgPoolStats) -> String:
    return (
        String(st.open)
        + " "
        + String(st.idle)
        + " "
        + String(st.leased)
        + " "
        + String(st.waiting)
        + " "
        + String(st.peak_open)
        + " "
        + String(st.opened)
        + " "
        + String(st.closed)
        + " "
        + String(st.calls_ok)
        + " "
        + String(st.calls_failed)
    )


struct DbQuery(Pending):
    """One statement. Owns its PgCall; borrows nothing from the request."""

    var call: PgCall
    var kind: Int

    def __init__(out self, var call: PgCall, kind: Int):
        self.call = call^
        self.kind = kind

    def poll(mut self, mut park: Park) raises -> Poll:
        var done = False
        var ek = 0
        var etext = String()
        try:
            done = self.call.poll(park)
        except e:
            ek = e.kind
            etext = String(e)
        if ek == PgErrorKind.UNAVAILABLE or ek == PgErrorKind.LIMIT:
            return Poll.ready(
                Response(status=503, reason="Service Unavailable")
            )
        if ek == PgErrorKind.PROTOCOL:
            return Poll.ready(Response(status=502, reason="Bad Gateway"))
        if ek != 0:
            # SERVER / AUTH: G1 maps the raise to a sanitized 500; the
            # server text inside must never reach the peer.
            raise Error("pg failed: " + etext)
        if not done:
            return self.call.wait()
        var res = self.call.take_result()
        if self.kind == K_UPDATE:
            if res.rows_affected() == 0:
                return Poll.ready(Response(status=404, reason="Not Found"))
            return Poll.ready(Response(status=204, reason="No Content"))
        if self.kind == K_ITEM:
            if res.rows() == 0:
                return Poll.ready(Response(status=404, reason="Not Found"))
            return Poll.ready(
                ok(
                    String(res.int(0, 0))
                    + ","
                    + String(res.text(0, 1))  # NULL raises -> sanitized 500
                    + ","
                    + String(res.int(0, 2))
                )
            )
        if self.kind == K_ECHO:
            return Poll.ready(ok(String(res.int(0, 1))))
        if self.kind == K_SLEEP:
            return Poll.ready(ok("slept"))
        if self.kind == K_COUNT:
            return Poll.ready(ok(String(res.int(0, 0))))
        return Poll.ready(ok("done"))

    def release(mut self, reason: Int):
        pass  # dropping `call` returns or closes its connection exactly once


@fieldwise_init
struct Stmts(Copyable, ImplicitlyCopyable):
    var item: PgStatement
    var update: PgStatement
    var echo: PgStatement
    var sleep: PgStatement
    var active: PgStatement
    var kill: PgStatement
    var begin: PgStatement


def _prepare(mut pool: PgPool) raises -> Stmts:
    return Stmts(
        pool.prepare("SELECT id, name, price FROM items WHERE id = $1"),
        pool.prepare("UPDATE items SET price = $1 WHERE id = $2"),
        pool.prepare("SELECT pg_sleep(0.01), $1::int"),
        pool.prepare("SELECT pg_sleep($1::int / 1000.0)"),
        pool.prepare(
            "SELECT count(*) FROM pg_stat_activity WHERE usename ="
            " current_user AND state = 'active' AND pid <> pg_backend_pid()"
        ),
        pool.prepare(
            "SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity"
            " WHERE usename = current_user AND pid <> pg_backend_pid()"
            " AND backend_type = 'client backend'"
        ),
        pool.prepare("BEGIN"),
    )


@fieldwise_init
struct App(Copyable, Handler):
    """Routes, by the last two path segments:
    ``/stats``, ``items/<id>`` (GET, POST body = price), ``echo/<v>``,
    ``sleep/<ms>``, ``active/x``, ``kill/x``, ``begin/x``."""

    var pool: PgPool
    var s: Stmts

    def serve(self, req: Request) raises -> Response:
        if req.url.endswith("/stats"):
            return ok(_stats_text(self.pool.stats()))
        var parts = req.url.split("/")
        if len(parts) < 3:
            return Response(status=404, reason="Not Found")
        var verb = String(parts[len(parts) - 2])
        var arg = String(parts[len(parts) - 1])
        var p = PgParams()
        if verb == "items":
            var id = _strict_int(arg)
            if not id:
                return Response(status=400, reason="Bad Request")
            if req.method == "POST":
                var price = _strict_int(req.text())
                if not price:
                    return Response(status=400, reason="Bad Request")
                p.add(price.value())  # bound as $1, never spliced into SQL
                p.add(id.value())
                return defer(
                    DbQuery(self.pool.call(self.s.update, p^), K_UPDATE)
                )
            p.add(id.value())
            return defer(DbQuery(self.pool.call(self.s.item, p^), K_ITEM))
        if verb == "echo":
            var v = _strict_int(arg)
            if not v:
                return Response(status=400, reason="Bad Request")
            p.add(v.value())
            return defer(DbQuery(self.pool.call(self.s.echo, p^), K_ECHO))
        if verb == "sleep":
            var ms = _strict_int(arg)
            if not ms:
                return Response(status=400, reason="Bad Request")
            p.add(ms.value())
            return defer(DbQuery(self.pool.call(self.s.sleep, p^), K_SLEEP))
        if verb == "active":
            return defer(DbQuery(self.pool.call(self.s.active, p^), K_COUNT))
        if verb == "kill":
            return defer(DbQuery(self.pool.call(self.s.kill, p^), K_PLAIN))
        if verb == "begin":
            return defer(DbQuery(self.pool.call(self.s.begin, p^), K_PLAIN))
        if verb == "text":  # raw text param echo through ::text
            p.add(arg)
            return defer(DbQuery(self.pool.call(self.s.item, p^), K_ITEM))
        return Response(status=404, reason="Not Found")


@fieldwise_init
struct _PoolBox(Copyable, Defaultable):
    var pool: Optional[PgPool]
    var echo: Optional[PgStatement]

    def __init__(out self):
        self.pool = None
        self.echo = None


struct ExEcho(Copyable, Defaultable, Handler):
    """``Extracted`` mount: the pool rides in ``State`` and is copied
    into every per-request prototype copy."""

    var st: State[_PoolBox]

    def __init__(out self):
        self.st = State[_PoolBox]()

    def __init__(out self, var b: _PoolBox):
        self.st = State[_PoolBox](b^)

    def serve(self, req: Request) raises -> Response:
        if not self.st.value.pool or not self.st.value.echo:
            return Response(status=500, reason="Internal Server Error")
        var parts = req.url.split("/")
        var v = _strict_int(String(parts[len(parts) - 1]))
        if not v:
            return Response(status=400, reason="Bad Request")
        var p = PgParams()
        p.add(v.value())
        return defer(
            DbQuery(
                self.st.value.pool.value().call(self.st.value.echo.value(), p^),
                K_ECHO,
            )
        )


def _app(var cfg: PgConfig) raises -> App:
    var pool = PgPool(cfg^)
    var s = _prepare(pool)  # while `pool` is the only reference
    return App(pool^, s)


# ── In-process servers on OS threads ─────────────────────────────────────────


struct _Run[H: Handler & Copyable](Movable):
    var srv: Int
    var handler: Self.H
    var workers: Int
    var mode: Int  # 0 serve, 1 serve_http3
    var started: Int

    def __init__(
        out self, srv: Int, var handler: Self.H, workers: Int = 1, mode: Int = 0
    ):
        self.srv = srv
        self.handler = handler^
        self.workers = workers
        self.mode = mode
        self.started = _ctr_new()


def _serve_entry[H: Handler & Copyable](arg: _Opaque) -> _Opaque:
    var run = arg.unsafe_bitcast[_Run[H]]()
    var srv = Pointer[HttpServer, MutUntrackedOrigin](
        unsafe_from_address=run[].srv
    )
    var handler = run[].handler.copy()
    var workers = run[].workers
    var mode = run[].mode
    Atomic[Int64].store(_cell(run[].started, 0), Int64(1))
    try:
        if mode == 1:
            srv[].serve_http3[H](handler^)
        elif workers > 1:
            srv[].serve(handler^, num_workers=workers, pin_cores=False)
        else:
            srv[].serve(handler^)
    except e:
        print("pg live acceptance: serve raised:", e)
    return _null()


def _start[H: Handler & Copyable](mut run: _Run[H]) raises -> ThreadHandle:
    var th = ThreadHandle.spawn_os[_serve_entry[H]](
        _Opaque(unsafe_from_address=Int(Pointer[_Run[H], _](to=run)))
    )
    for _ in range(5_000):
        if _ld(run.started, 0) == 1:
            _ = libc_nanosleep_ms(100)
            return th^
        _ = libc_nanosleep_ms(1)
    raise Error("serve thread did not start")


def _stop(mut srv: HttpServer, mut th: ThreadHandle) raises:
    _ = srv.drain(timeout_ms=0)
    th.join()


def _base(srv: HttpServer) -> String:
    return "http://127.0.0.1:" + String(srv.local_addr().port)


# ── Stats ────────────────────────────────────────────────────────────────────


@fieldwise_init
struct _St(Copyable, ImplicitlyCopyable):
    var open: Int
    var idle: Int
    var leased: Int
    var waiting: Int
    var peak_open: Int
    var opened: Int
    var closed: Int
    var calls_ok: Int
    var calls_failed: Int


def _parse_stats(body: String) raises -> _St:
    var f = body.split(" ")
    if len(f) != 9:
        raise Error("bad /stats body: " + body)
    var v = List[Int]()
    for x in f:
        v.append(atol(String(x)))
    return _St(v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7], v[8])


def _check_inv(st: _St, k: Int, what: String) raises:
    assert_equal(st.open, st.idle + st.leased, what + ": open == idle + leased")
    assert_equal(st.opened - st.closed, st.open, what + ": opened - closed")
    assert_true(st.peak_open <= k, what + ": peak_open > max_connections")
    assert_true(st.open <= k, what + ": open > max_connections")
    if st.waiting > 0:
        assert_equal(st.idle, 0, what + ": idle while waiting")
    assert_true(
        st.open >= 0 and st.idle >= 0 and st.leased >= 0 and st.waiting >= 0
    )


def _stats(c: HttpClient, base: String, k: Int) raises -> _St:
    var r = c.get(base + "/stats")
    assert_equal(r.status, 200, "/stats")
    var st = _parse_stats(r.text())
    _check_inv(st, k, "/stats")
    return st


def _settle(c: HttpClient, base: String, k: Int, ms: Int = 5_000) raises -> _St:
    """Wait until nothing is leased or waiting (the /stats call itself does
    not use the pool)."""
    var st = _stats(c, base, k)
    var waited = 0
    while (st.leased != 0 or st.waiting != 0) and waited < ms:
        _ = libc_nanosleep_ms(20)
        waited += 20
        st = _stats(c, base, k)
    assert_equal(st.leased, 0, "leased after settle")
    assert_equal(st.waiting, 0, "waiting after settle")
    return st


def _await(
    c: HttpClient,
    base: String,
    k: Int,
    leased: Int,
    waiting: Int,
    ms: Int = 5_000,
) raises -> _St:
    """Poll /stats until ``leased`` and ``waiting`` are reached (bounded)."""
    var st = _stats(c, base, k)
    var waited = 0
    while (st.leased != leased or st.waiting != waiting) and waited < ms:
        _ = libc_nanosleep_ms(10)
        waited += 10
        st = _stats(c, base, k)
    assert_equal(st.leased, leased, "leased never reached")
    assert_equal(st.waiting, waiting, "waiting never reached")
    return st


# The observer is a second in-process server with its own pool (k = 1)
# serving the same App; it reads and edits pg_stat_activity. Each test keeps
# its HttpServer as a function local (the serve thread holds its address).


def _observer_bind() raises -> HttpServer:
    return HttpServer.bind(
        SocketAddr.localhost(0), ServerConfig(handler_timeout_ms=10_000)
    )


def _active(ob: String) raises -> Int:
    var r = HttpClient().get(ob + "/active/x")
    assert_equal(r.status, 200, "observer /active")
    return atol(r.text())


def _wait_no_active(ob: String, ms: Int = 6_000) raises:
    var waited = 0
    var n = _active(ob)
    while n != 0 and waited < ms:
        _ = libc_nanosleep_ms(50)
        waited += 50
        n = _active(ob)
    assert_equal(n, 0, "lingering active backend in pg_stat_activity")


def _kill_others(ob: String) raises:
    var r = HttpClient().get(ob + "/kill/x")
    assert_equal(r.status, 200, "observer /kill")


# ── Raw h1 helpers (for peer FIN while parked) ──────────────────────────────


def _raw_get(port: UInt16, path: String) raises -> TcpStream:
    var c = TcpStream.connect(SocketAddr.localhost(port))
    c.write_all(("GET " + path + " HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes())
    return c^


def _raw_status(mut c: TcpStream) raises -> String:
    var buf = List[UInt8](length=4096, fill=0)
    var got = List[UInt8]()
    while len(got) < 12:
        var n = c.read(buf.unsafe_ptr(), 4096)
        if n <= 0:
            break
        for i in range(n):
            got.append(buf[i])
    var s = String(unsafe_from_utf8=Span[UInt8, _](got))
    return String(s[byte=9:12]) if s.byte_length() >= 12 else s


# ═════════════════════════════════════════════════════════════════════════════
# SELECT / UPDATE over every wire
# ═════════════════════════════════════════════════════════════════════════════


def _check_items(c: HttpClient, base: String, upd_id: Int) raises:
    var r = c.get(base + "/items/1")
    assert_equal(r.status, 200)
    assert_equal(r.text(), "1,widget é世,250", "seeded row 1")
    r = c.get(base + "/items/2")
    assert_equal(r.text(), "2,gadget,100")
    r = c.get(base + "/items/999")
    assert_equal(r.status, 404, "missing id")
    r = c.get(base + "/items/abc")
    assert_equal(r.status, 400, "non-integer id")
    # NULL name through text(): sanitized 500, no server or flare text
    r = c.get(base + "/items/3")
    assert_equal(r.status, 500, "NULL through text")
    var body = r.text()
    assert_false(body.find("NULL") >= 0 or body.find("null") >= 0, body)
    assert_false(body.find("pg") >= 0, body)
    # UPDATE with parameters, then the new value is read back
    var newp = 700 + upd_id
    r = c.post(base + "/items/" + String(upd_id), String(newp))
    assert_equal(r.status, 204, "UPDATE 1")
    r = c.get(base + "/items/" + String(upd_id))
    assert_equal(r.status, 200)
    assert_equal(r.text(), String(upd_id) + ",upd," + String(newp))
    r = c.post(base + "/items/998", "5")
    assert_equal(r.status, 404, "UPDATE 0")
    r = c.post(base + "/items/" + String(upd_id), "5;DROP")
    assert_equal(r.status, 400)
    # a text parameter is bound, never spliced: the injection is just a
    # value that fails the int cast server-side (SERVER -> 500)
    r = c.get(base + "/text/1%20OR%201=1")
    assert_equal(r.status, 500)
    assert_false(r.text().find("invalid input") >= 0, "server text leaked")
    r = c.get(base + "/items/1")
    assert_equal(r.status, 200, "connection reusable after a SERVER error")


def test_live_h1_select_update() raises:
    var srv = HttpServer.bind(
        SocketAddr.localhost(0), ServerConfig(handler_timeout_ms=5_000)
    )
    var run = _Run[App](Int(Pointer[HttpServer, _](to=srv)), _app(_cfg(2)))
    var th = _start(run)
    var c = HttpClient()
    _check_items(c, _base(srv), 10)
    var st = _settle(c, _base(srv), 2)
    assert_true(st.opened >= 1 and st.opened <= 2)
    assert_true(st.calls_ok >= 6)
    assert_true(st.calls_failed >= 1, "the SERVER error is a failed call")
    _stop(srv, th)


def test_live_h2c_select_update() raises:
    var srv = HttpServer.bind(
        SocketAddr.localhost(0), ServerConfig(handler_timeout_ms=5_000)
    )
    var run = _Run[App](Int(Pointer[HttpServer, _](to=srv)), _app(_cfg(2)))
    var th = _start(run)
    var c = HttpClient(prefer_h2c=True)
    _check_items(c, _base(srv), 11)
    _ = _settle(HttpClient(), _base(srv), 2)
    _stop(srv, th)


def _alpn_h2() -> List[String]:
    var a = List[String]()
    a.append("h2")
    return a^


def test_live_tls_h2_select_update() raises:
    var srv = HttpServer.bind_tls(
        SocketAddr.localhost(0),
        "tests/certs/server.crt",
        "tests/certs/server.key",
        alpn=_alpn_h2(),
        config=ServerConfig(handler_timeout_ms=5_000),
    )
    var run = _Run[App](Int(Pointer[HttpServer, _](to=srv)), _app(_cfg(2)))
    var th = _start(run)
    var c = HttpClient(TlsConfig(ca_bundle="tests/certs/ca.crt"))
    _check_items(c, "https://localhost:" + String(srv.local_addr().port), 12)
    _stop(srv, th)


def _alpn_h3() -> List[String]:
    var a = List[String]()
    a.append(String("h3"))
    return a^


def _h3_get(
    mut h3: Http3ClientConnection, path: String
) raises -> Http3Response:
    var sid = h3.request(
        "GET", "https", "localhost", path, List[QpackHeader](), List[UInt8]()
    )
    for _ in range(1500):
        _ = h3.poll_responses(10)
        var r = h3.take_if_complete(sid)
        if r:
            return r.value().copy()
    raise Error("h3 response for " + path + " never completed")


def test_live_http3_select() raises:
    var q = QuicServerConfig()
    q.host = String("127.0.0.1")
    q.port = UInt16(0)
    q.rustls_config.cert_chain_pem = Path(_FIXDIR + "cert.pem").read_text()
    q.rustls_config.private_key_pem = Path(_FIXDIR + "key.pem").read_text()
    q.rustls_config.alpn_protocols = _alpn_h3()
    var srv = HttpServer.bind_with_http3(
        SocketAddr(IpAddr.localhost(), UInt16(0)),
        q^,
        ServerConfig(handler_timeout_ms=5_000),
    )
    var run = _Run[App](
        Int(Pointer[HttpServer, _](to=srv)), _app(_cfg(2)), mode=1
    )
    var th = _start(run)
    var addr = srv.local_http3_addr()
    var connector = RustlsQuicConnector(
        Path(_FIXDIR + "ca.pem").read_text(), _alpn_h3()
    )
    var quic = QuicClientConnection.start(addr, connector, String("localhost"))
    for _ in range(250):
        _ = quic.poll(timeout_ms=20)
        if quic.is_established():
            break
    assert_true(quic.is_established(), "h3 handshake")
    var h3 = Http3ClientConnection(quic^)
    var r = _h3_get(h3, "/items/1")
    assert_equal(r.status, 200)
    assert_equal(
        String(unsafe_from_utf8=Span[UInt8, _](r.body)),
        "1,widget é世,250",
    )
    r = _h3_get(h3, "/items/999")
    assert_equal(r.status, 404)
    r = _h3_get(h3, "/items/3")
    assert_equal(r.status, 500)
    h3.close()
    _stop(srv, th)


# ═════════════════════════════════════════════════════════════════════════════
# Database TLS, auth
# ═════════════════════════════════════════════════════════════════════════════


def test_live_database_tls() raises:
    # verified TLS to the ssl=on instance (hostssl only)
    var srv = HttpServer.bind(
        SocketAddr.localhost(0), ServerConfig(handler_timeout_ms=5_000)
    )
    var run = _Run[App](
        Int(Pointer[HttpServer, _](to=srv)),
        _app(_cfg(2, tls=_db_tls(), tls_port=True)),
    )
    var th = _start(run)
    var c = HttpClient()
    var r = c.get(_base(srv) + "/items/100")
    assert_equal(r.status, 200, "query over database TLS")
    assert_equal(r.text(), "100,tls-row,42")
    r = c.post(_base(srv) + "/items/13", "1313")
    assert_equal(r.status, 204)
    var st = _settle(c, _base(srv), 2)
    assert_equal(st.opened, 1, "one TLS connection reused")
    _stop(srv, th)
    # TLS required, plaintext-only server answers 'N': 503, no fallback
    var srv2 = HttpServer.bind(
        SocketAddr.localhost(0), ServerConfig(handler_timeout_ms=5_000)
    )
    var run2 = _Run[App](
        Int(Pointer[HttpServer, _](to=srv2)),
        _app(_cfg(2, tls=_db_tls(), tls_port=False)),
    )
    var th2 = _start(run2)
    r = c.get(_base(srv2) + "/items/1")
    assert_equal(r.status, 503, "TLS refused must not fall back")
    st = _settle(c, _base(srv2), 2)
    assert_equal(st.open, 0)
    assert_true(st.closed >= 1 and st.calls_failed >= 1)
    _stop(srv2, th2)
    # wrong CA name: verification failure, 503
    var bad = TlsConfig(
        verify=TlsVerify.REQUIRED,
        ca_bundle=_env("PG_TLS_CA"),
        server_name="not-the-db.example",
    )
    var srv3 = HttpServer.bind(
        SocketAddr.localhost(0), ServerConfig(handler_timeout_ms=5_000)
    )
    var run3 = _Run[App](
        Int(Pointer[HttpServer, _](to=srv3)),
        _app(_cfg(2, tls=bad^, tls_port=True)),
    )
    var th3 = _start(run3)
    r = c.get(_base(srv3) + "/items/1")
    assert_equal(r.status, 503, "certificate name mismatch")
    _stop(srv3, th3)


def test_live_wrong_password_is_auth() raises:
    var srv = HttpServer.bind(
        SocketAddr.localhost(0), ServerConfig(handler_timeout_ms=5_000)
    )
    var run = _Run[App](
        Int(Pointer[HttpServer, _](to=srv)),
        _app(_cfg(2, password="definitely-wrong-pw")),
    )
    var th = _start(run)
    var c = HttpClient()
    var r = c.get(_base(srv) + "/items/1")
    assert_equal(r.status, 500, "AUTH -> sanitized 500")
    var body = r.text()
    assert_false(body.find("password") >= 0, body)
    assert_false(body.find("authentication") >= 0, body)
    assert_false(body.find("definitely-wrong-pw") >= 0, body)
    var st = _settle(c, _base(srv), 2)
    assert_equal(st.open, 0)
    assert_true(st.closed >= 1 and st.calls_failed >= 1)
    _stop(srv, th)


# ═════════════════════════════════════════════════════════════════════════════
# The cap under load
# ═════════════════════════════════════════════════════════════════════════════


struct _LoadArg(Movable):
    var port: Int
    var tid: Int
    var n: Int
    var ctr: Int  # [0] ok, [1] bad, [2] done threads

    def __init__(out self, port: Int, tid: Int, n: Int, ctr: Int):
        self.port = port
        self.tid = tid
        self.n = n
        self.ctr = ctr


def _load_entry(arg: _Opaque) -> _Opaque:
    var a = arg.unsafe_bitcast[_LoadArg]()
    var port = a[].port
    var tid = a[].tid
    var n = a[].n
    var ctr = a[].ctr
    try:
        var c = HttpClient()
        var mounts: List[String] = ["/a/echo/", "/b/echo/", "/c/echo/"]
        for i in range(n):
            var v = tid * 1000 + i
            var url = (
                "http://127.0.0.1:"
                + String(port)
                + mounts[(tid + i) % 3]
                + String(v)
            )
            var r = c.get(url)
            if r.status == 200 and r.text() == String(v):
                _ = _add(ctr, 0)
            else:
                _ = _add(ctr, 1)
    except:
        _ = _add(ctr, 1)
    _ = _add(ctr, 2)
    return _null()


def test_live_pool_cap_under_load() raises:
    comptime K = 2
    comptime WORKERS = 4
    comptime THREADS = 32
    comptime PER = 12
    var app = _app(_cfg(K))
    var box = _PoolBox(app.pool.copy(), app.s.echo)
    var r = Router()
    r.get("/a/echo/:v", app.copy())
    r.get("/b/echo/:v", app.copy())
    r.get("/c/echo/:v", Extracted[ExEcho](ExEcho(box^)))
    r.get("/stats", app^)
    var srv = HttpServer.bind(
        SocketAddr.localhost(0), ServerConfig(handler_timeout_ms=20_000)
    )
    var run = _Run[Router](
        Int(Pointer[HttpServer, _](to=srv)), r^, workers=WORKERS
    )
    var th = _start(run)
    var osrv = _observer_bind()
    var orun = _Run[App](Int(Pointer[HttpServer, _](to=osrv)), _app(_cfg(1)))
    var oth = _start(orun)
    var ob = _base(osrv)
    var port = Int(srv.local_addr().port)
    var ctr = _ctr_new()
    var args = List[_LoadArg]()
    for t in range(THREADS):
        args.append(_LoadArg(port, t, PER, ctr))
    var ths = List[ThreadHandle]()
    for t in range(THREADS):
        ths.append(
            ThreadHandle.spawn_os[_load_entry](
                _Opaque(
                    unsafe_from_address=Int(Pointer[_LoadArg, _](to=args[t]))
                )
            )
        )
    var c = HttpClient()
    var samples = 0
    var max_active = 0
    while _ld(ctr, 2) < THREADS:
        var st = _stats(c, _base(srv), K)  # invariants checked inside
        samples += 1
        max_active = max(max_active, _active(ob))
        assert_true(
            max_active <= K * WORKERS,
            "server-side backends " + String(max_active) + " > k x N",
        )
        _ = st
        _ = libc_nanosleep_ms(5)
    for i in range(len(ths)):
        ths[i].join()
    assert_equal(_ld(ctr, 1), 0, "wrong or failed echo responses")
    assert_equal(_ld(ctr, 0), THREADS * PER)
    assert_true(samples >= 3, "too few /stats samples to mean anything")
    assert_true(max_active >= 1, "load never reached the database")
    for _ in range(3 * WORKERS):
        var st = _settle(c, _base(srv), K)
        assert_true(st.peak_open <= K)
        assert_equal(st.idle, st.open)
    _stop(srv, th)
    _wait_no_active(ob)
    _stop(osrv, oth)


# ═════════════════════════════════════════════════════════════════════════════
# Reuse, idle check, transaction state
# ═════════════════════════════════════════════════════════════════════════════


def test_live_reuse_idle_check_and_open_transaction() raises:
    var srv = HttpServer.bind(
        SocketAddr.localhost(0), ServerConfig(handler_timeout_ms=5_000)
    )
    var run = _Run[App](Int(Pointer[HttpServer, _](to=srv)), _app(_cfg(1)))
    var th = _start(run)
    var osrv = _observer_bind()
    var orun = _Run[App](Int(Pointer[HttpServer, _](to=osrv)), _app(_cfg(1)))
    var oth = _start(orun)
    var ob = _base(osrv)
    var c = HttpClient()
    var b = _base(srv)
    for _ in range(5):
        assert_equal(c.get(b + "/items/2").status, 200)
    var st = _settle(c, b, 1)
    assert_equal(st.opened, 1, "sequential calls reuse one connection")
    assert_equal(st.idle, 1)
    # the server terminates the idle backend (FATAL 57P01 then close)
    _kill_others(ob)
    _ = libc_nanosleep_ms(500)
    var r = c.get(b + "/items/2")
    assert_equal(r.status, 200, "idle check must replace a dead connection")
    st = _settle(c, b, 1)
    assert_equal(st.opened, 2)
    assert_equal(st.closed, 1)
    # a statement that leaves a transaction open: not returned to idle
    r = c.get(b + "/begin/x")
    assert_equal(r.status, 200)
    st = _settle(c, b, 1)
    assert_equal(st.closed, 2, "connection in a transaction must be closed")
    assert_equal(st.open, 0)
    assert_equal(c.get(b + "/items/2").status, 200)
    _stop(srv, th)
    _stop(osrv, oth)


# ═════════════════════════════════════════════════════════════════════════════
# Release paths
# ═════════════════════════════════════════════════════════════════════════════


def test_live_release_deadline_while_leased() raises:
    var srv = HttpServer.bind(
        SocketAddr.localhost(0), ServerConfig(handler_timeout_ms=600)
    )
    var run = _Run[App](Int(Pointer[HttpServer, _](to=srv)), _app(_cfg(1)))
    var th = _start(run)
    var osrv = _observer_bind()
    var orun = _Run[App](Int(Pointer[HttpServer, _](to=osrv)), _app(_cfg(1)))
    var oth = _start(orun)
    var ob = _base(osrv)
    var c = HttpClient()
    var b = _base(srv)
    # deadline while leased: G1 answers 504; the lease is closed
    var r = c.get(b + "/sleep/3000")
    assert_equal(r.status, 504, "parked deadline")
    var st = _settle(c, b, 1)
    assert_equal(st.open, 0, "mid-statement lease closed")
    assert_true(st.closed >= 1)
    _wait_no_active(ob)
    # the slot is free again
    assert_equal(c.get(b + "/items/2").status, 200)
    _stop(srv, th)
    _stop(osrv, oth)


def test_live_release_fin_leased_and_queued() raises:
    var srv = HttpServer.bind(
        SocketAddr.localhost(0), ServerConfig(handler_timeout_ms=20_000)
    )
    var run = _Run[App](Int(Pointer[HttpServer, _](to=srv)), _app(_cfg(1)))
    var th = _start(run)
    var osrv = _observer_bind()
    var orun = _Run[App](Int(Pointer[HttpServer, _](to=osrv)), _app(_cfg(1)))
    var oth = _start(orun)
    var ob = _base(osrv)
    var c = HttpClient()
    var b = _base(srv)
    var port = srv.local_addr().port
    # peer FIN while leased
    var a = _raw_get(port, "/sleep/5000")
    _ = _await(c, b, 1, leased=1, waiting=0)
    a.close()
    var st = _settle(c, b, 1)
    assert_equal(st.open, 0, "mid-statement lease closed on FIN")
    _wait_no_active(ob)
    # peer FIN while queued (k = 1): the waiter leaves the queue, the
    # leaseholder is unaffected
    var hold = _raw_get(port, "/sleep/2000")
    _ = _await(c, b, 1, leased=1, waiting=0)
    var queued = _raw_get(port, "/sleep/10")
    st = _await(c, b, 1, leased=1, waiting=1)
    assert_equal(st.idle, 0)
    queued.close()
    st = _await(c, b, 1, leased=1, waiting=0)
    assert_equal(_raw_status(hold), "200", "leaseholder still completes")
    hold.close()
    st = _settle(c, b, 1)
    assert_equal(st.idle, 1, "clean lease returned to idle")
    # three queued behind a holder all complete, under the cap
    var h2 = _raw_get(port, "/sleep/2000")
    _ = _await(c, b, 1, leased=1, waiting=0)
    var q1 = _raw_get(port, "/echo/1")
    var q2 = _raw_get(port, "/echo/2")
    var q3 = _raw_get(port, "/echo/3")
    _ = _await(c, b, 1, leased=1, waiting=3)
    assert_equal(_raw_status(h2), "200")
    assert_equal(_raw_status(q1), "200")
    assert_equal(_raw_status(q2), "200")
    assert_equal(_raw_status(q3), "200")
    st = _settle(c, b, 1)
    assert_true(st.peak_open <= 1)
    _stop(srv, th)
    _stop(osrv, oth)


def test_live_release_drain_while_leased_and_queued() raises:
    var srv = HttpServer.bind(
        SocketAddr.localhost(0), ServerConfig(handler_timeout_ms=20_000)
    )
    var run = _Run[App](Int(Pointer[HttpServer, _](to=srv)), _app(_cfg(1)))
    var th = _start(run)
    var osrv = _observer_bind()
    var orun = _Run[App](Int(Pointer[HttpServer, _](to=osrv)), _app(_cfg(1)))
    var oth = _start(orun)
    var ob = _base(osrv)
    var c = HttpClient()
    var b = _base(srv)
    var port = srv.local_addr().port
    var a = _raw_get(port, "/sleep/8000")
    _ = _await(c, b, 1, leased=1, waiting=0)
    var q = _raw_get(port, "/sleep/8000")
    _ = _await(c, b, 1, leased=1, waiting=1)
    _ = srv.drain(timeout_ms=300)
    th.join()
    var ps = srv.park_stats()
    assert_equal(ps.parked, 0, "nothing parked after drain")
    assert_true(ps.released_shutdown >= 2, "both parked calls released")
    a.close()
    q.close()
    _wait_no_active(ob)
    _stop(osrv, oth)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
