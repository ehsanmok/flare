"""The Redis client against a real redis:7-alpine and a scripted Redis.

Needs two pinned ``redis:7-alpine`` instances (plaintext and TLS-only, both
with ``requirepass`` and an ACL user ``app`` limited to GET/SET/DEL), a
scripted Redis with a control port, and the ``REDIS_*`` variables read
below. A missing variable is a failure, never a skip. This file is
excluded from the aggregates (``tests/tools/gen_test_aggregates.py``)
because it needs those servers; ``tests/redis/test_redis_driver.mojo``
covers the scripted cases with a forked in-process server.

Each test serves a small cache app (``defer`` + ``RedisCall``) from
an in-process ``HttpServer`` on an OS thread and drives it with real
clients.

Against real Redis:

- over h1, h2c, TLS h2 and ``serve_http3``: PUT ``?ttl_ms=500`` is 204, GET
  returns the value, GET after 600 ms is 404; PUT, DELETE (204), GET (404),
  a second DELETE (404); an empty value is a 200 with an empty body; a bad
  TTL is 400 before any Redis work; sequential calls reuse one connection;
- two servers with separate pools share one Redis: a DELETE on A makes the
  next GET on B a miss;
- verified TLS to Redis works; TLS against a plaintext port and a wrong
  server name fail closed (503, no fallback);
- a wrong password, and no password at all, are ``AUTH``: a 500 with no
  server text, the connection counted closed;
- the cap under load with 60 KB values: k per worker, N workers, many more
  concurrent clients, the pool mounted on two routes and in an
  ``Extracted`` handler via ``State``: every response is its own value,
  every ``/stats`` sample keeps the pool invariants with
  ``peak_open <= k``.

Against the scripted Redis (the key picks the behaviour):

- every malformed, truncated and oversized reply, and every illegal cell
  of the legal-reply table, maps to its pinned status (502 for
  ``PROTOCOL``, 503 for ``LIMIT`` / ``UNAVAILABLE``, 500 for ``SERVER`` /
  ``AUTH``), no server text reaches the peer, a failed connection is
  closed and the next request opens exactly one new one, a ``SERVER``
  error keeps the connection; ``broken == 0`` throughout;
- AUTH runs once per new connection; bytes pushed into an idle connection
  make the idle check replace it;
- release: deadline while leased and while queued, peer FIN while leased
  and while queued, drain while leased, queued and handed off. Afterwards
  ``park_stats`` balances, nothing is leased or waiting, and the mock saw
  every connection with a command in flight closed, never reused;
- ``max_wait_ms`` expiry and the ``max_waiters`` cap are sanitized 503s;
- TLS required against a plaintext server: 503, and AUTH never sent;
- under load the mock's own count of concurrent connections never
  exceeds k x N, agreeing with ``/stats``, and the queue was used.

The ``Extracted`` mount uses ``State[_PoolBox]`` (a test struct holding
``Optional[RedisPool]``): ``State[T]`` needs ``T: Defaultable`` and
``RedisPool`` has no default constructor.
"""

from std.atomic import Atomic
from std.memory import Layout, Pointer, alloc
from std.os import getenv
from std.pathlib import Path
from std.testing import TestSuite, assert_equal, assert_false, assert_true
from std.time import perf_counter_ns

from flare.http import (
    Extracted,
    HttpClient,
    HttpServer,
    Request,
    Response,
    Router,
    ServerConfig,
    State,
    bad_request,
    not_found,
    ok,
)
from flare.http.deferred import Park, Pending, Poll, defer
from flare.http.handler import Handler
from flare.http3 import Http3ClientConnection, Http3Response
from flare.net import IpAddr, SocketAddr
from flare.qpack import QpackHeader
from flare.quic.client import QuicClientConnection
from flare.quic.server import QuicServerConfig
from flare.redis import (
    RedisCall,
    RedisConfig,
    RedisErrorKind,
    RedisPool,
    RedisPoolStats,
)
from flare.runtime._libc_time import libc_nanosleep_ms
from flare.runtime._thread import ThreadHandle
from flare.tcp import TcpStream
from flare.tls import RustlsQuicConnector, TlsConfig, TlsVerify


comptime _I64P = Pointer[Scalar[DType.int64], MutUntrackedOrigin]
comptime _Opaque = Pointer[UInt8, MutUntrackedOrigin]
comptime _FIXDIR = "tests/tls/fixtures/rustls-quic-client/"

comptime T_PLAIN = 0
comptime T_TLS = 1
comptime T_MOCK = 2


# ── Environment ──────────────────────────────────────────────────────────────


def _env(name: String) raises -> String:
    var v = getenv(name, "")
    if v.byte_length() == 0:
        raise Error("the live Redis test needs $" + name + "; refusing to skip")
    return v


def _redis_tls() raises -> TlsConfig:
    return TlsConfig(
        verify=TlsVerify.REQUIRED,
        ca_bundle=_env("REDIS_TLS_CA"),
        server_name=_env("REDIS_TLS_NAME"),
    )


def _cfg(
    k: Int,
    target: Int = T_PLAIN,
    password: String = "",
    no_auth: Bool = False,
    tls: Optional[TlsConfig] = None,
    max_reply_bytes: Int = 1 << 20,
    max_wait_ms: Int = 10_000,
    max_waiters: Int = 1024,
) raises -> RedisConfig:
    """``target`` picks the port: plain Redis, TLS Redis or the mock.
    ``tls`` overrides the TLS setting (default: TLS iff ``T_TLS``)."""
    var port = _env("REDIS_PORT")
    var pw = _env("REDIS_PASSWORD")
    if target == T_TLS:
        port = _env("REDIS_TLS_PORT")
    elif target == T_MOCK:
        port = _env("REDIS_MOCK_PORT")
        pw = _env("REDIS_MOCK_PASSWORD")
    if password.byte_length() > 0:
        pw = password
    var t: Optional[TlsConfig] = tls.copy()
    if not t and target == T_TLS:
        t = _redis_tls()
    return RedisConfig(
        addr=SocketAddr.parse("127.0.0.1:" + port),
        user="" if no_auth else "app",
        password="" if no_auth else pw,
        tls=t^,
        max_connections=k,
        max_reply_bytes=max_reply_bytes,
        max_wait_ms=max_wait_ms,
        max_waiters=max_waiters,
    )


# ── Counters shared across threads ───────────────────────────────────────────


def _ctr_new(n: Int = 16) -> Int:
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


def _null() -> _Opaque:
    return _Opaque(unsafe_from_address=1)


def _now_ms() -> Int:
    return Int(perf_counter_ns() // 1_000_000)


def _uniq() -> String:
    """A per-run key prefix: Redis state outlives a test."""
    return "t-" + String(Int(perf_counter_ns() % 1_000_000_000_000)) + "-"


# ── The cache app ────────────────────────────────────────────────────────────


def _strict_ms(s: String) -> Optional[Int]:
    if s.byte_length() == 0 or s.byte_length() > 12:
        return None
    var v = 0
    for b in s.as_bytes():
        if b < UInt8(ord("0")) or b > UInt8(ord("9")):
            return None
        v = v * 10 + Int(b - UInt8(ord("0")))
    return v


struct CacheOp(Pending):
    """One GET, SET or DEL. Owns its RedisCall; borrows nothing from the
    request."""

    var call: RedisCall
    var op: Int  # 0 get, 1 set, 2 del

    def __init__(out self, var call: RedisCall, op: Int):
        self.call = call^
        self.op = op

    def poll(mut self, mut park: Park) raises -> Poll:
        var done = False
        var kind = 0
        var text = String()
        try:
            done = self.call.poll(park)
        except e:
            kind = e.kind
            text = String(e)
        if kind == RedisErrorKind.UNAVAILABLE or kind == RedisErrorKind.LIMIT:
            return Poll.ready(
                Response(status=503, reason="Service Unavailable")
            )
        if kind == RedisErrorKind.PROTOCOL:
            return Poll.ready(Response(status=502, reason="Bad Gateway"))
        if kind != 0:
            raise Error("redis failed: " + text)  # logged; the peer gets a 500
        if not done:
            return self.call.wait()
        var r = self.call.take_reply()
        if self.op == 1:
            return Poll.ready(Response(status=204, reason="No Content"))
        if self.op == 2:
            if r.deleted() == 0:
                return Poll.ready(not_found())
            return Poll.ready(Response(status=204, reason="No Content"))
        if r.is_nil():
            return Poll.ready(not_found())
        return Poll.ready(ok(String(r.text())))

    def release(mut self, reason: Int):
        pass  # dropping `call` returns or closes its connection exactly once


def _key_of(req: Request) -> String:
    """The last path segment (works with or without router params)."""
    var parts = req.url.split("?")[0].split("/")
    return String(parts[len(parts) - 1])


@fieldwise_init
struct Cache(Copyable, Handler):
    var pool: RedisPool

    def serve(self, req: Request) raises -> Response:
        var key = req.param("key")
        if key.byte_length() == 0 or key.byte_length() > 256:
            return bad_request()
        if req.method == "GET":
            return defer(CacheOp(self.pool.get(key), 0))
        if req.method == "DELETE":
            return defer(CacheOp(self.pool.delete(key), 2))
        var ttl = _strict_ms(req.query_param("ttl_ms"))
        if not ttl or ttl.value() == 0 or len(req.body) > 64 * 1024:
            return bad_request()
        return defer(
            CacheOp(self.pool.set(key, req.body, px_ms=ttl.value()), 1)
        )


def _stats_text(st: RedisPoolStats) -> String:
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
        + " "
        + String(st.broken)
    )


@fieldwise_init
struct Stats(Copyable, Handler):
    """``/stats``: the serving worker's sub-pool, "open idle leased waiting
    peak_open opened closed calls_ok calls_failed broken"."""

    var pool: RedisPool

    def serve(self, req: Request) raises -> Response:
        return ok(_stats_text(self.pool.stats()))


@fieldwise_init
struct _PoolBox(Copyable, Defaultable):
    var pool: Optional[RedisPool]

    def __init__(out self):
        self.pool = None


struct ExCache(Copyable, Defaultable, Handler):
    """``Extracted`` mount: the pool rides in ``State`` and is copied into
    every per-request prototype copy. GET only."""

    var st: State[_PoolBox]

    def __init__(out self):
        self.st = State[_PoolBox]()

    def __init__(out self, var b: _PoolBox):
        self.st = State[_PoolBox](b^)

    def serve(self, req: Request) raises -> Response:
        if not self.st.value.pool:
            return Response(status=500, reason="Internal Server Error")
        var key = _key_of(req)
        if key.byte_length() == 0 or key.byte_length() > 256:
            return bad_request()
        return defer(CacheOp(self.st.value.pool.value().get(key), 0))


def _health(req: Request) raises -> Response:
    return ok("up")


def _router(var cfg: RedisConfig) raises -> Router:
    """``/cache/:key`` and ``/b/cache/:key`` (GET, PUT, DELETE: two mounts
    of one pool), ``/c/cache/:key`` (GET via ``Extracted``/``State``),
    ``/stats`` and ``/health``."""
    var pool = RedisPool(cfg^)
    var r = Router()
    r.get("/health", _health)
    r.get("/cache/:key", Cache(pool.copy()))
    r.put("/cache/:key", Cache(pool.copy()))
    r.delete("/cache/:key", Cache(pool.copy()))
    r.get("/b/cache/:key", Cache(pool.copy()))
    r.put("/b/cache/:key", Cache(pool.copy()))
    r.delete("/b/cache/:key", Cache(pool.copy()))
    r.get("/c/cache/:key", Extracted[ExCache](ExCache(_PoolBox(pool.copy()))))
    r.get("/stats", Stats(pool^))
    return r^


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
        print("redis live test: serve raised:", e)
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


def _bind(timeout_ms: Int) raises -> HttpServer:
    return HttpServer.bind(
        SocketAddr.localhost(0), ServerConfig(handler_timeout_ms=timeout_ms)
    )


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
    var broken: Int


def _parse_stats(body: String) raises -> _St:
    var f = body.split(" ")
    if len(f) != 10:
        raise Error("bad /stats body: " + body)
    var v = List[Int]()
    for x in f:
        v.append(atol(String(x)))
    return _St(v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7], v[8], v[9])


def _check_inv(st: _St, k: Int, what: String) raises:
    assert_equal(st.open, st.idle + st.leased, what + ": open == idle + leased")
    assert_equal(st.opened - st.closed, st.open, what + ": opened - closed")
    assert_true(st.peak_open <= k, what + ": peak_open > max_connections")
    assert_true(st.open <= k, what + ": open > max_connections")
    if st.waiting > 0:
        assert_equal(st.idle, 0, what + ": idle while waiting")
    assert_true(
        st.open >= 0
        and st.idle >= 0
        and st.leased >= 0
        and st.waiting >= 0
        and st.broken >= 0
    )


def _stats(c: HttpClient, base: String, k: Int) raises -> _St:
    var r = c.get(base + "/stats")
    assert_equal(r.status, 200, "/stats")
    var st = _parse_stats(r.text())
    _check_inv(st, k, "/stats")
    return st


def _settle(c: HttpClient, base: String, k: Int, ms: Int = 5_000) raises -> _St:
    """Wait until nothing is leased or waiting (``/stats`` itself does not
    use the pool); then ``broken`` must be 0 and ``open == idle``."""
    var st = _stats(c, base, k)
    var waited = 0
    while (st.leased != 0 or st.waiting != 0) and waited < ms:
        _ = libc_nanosleep_ms(20)
        waited += 20
        st = _stats(c, base, k)
    assert_equal(st.leased, 0, "leased after settle")
    assert_equal(st.waiting, 0, "waiting after settle")
    assert_equal(st.broken, 0, "broken when no call runs")
    assert_equal(st.open, st.idle, "open == idle at rest")
    return st


def _await(
    c: HttpClient,
    base: String,
    k: Int,
    leased: Int,
    waiting: Int,
    ms: Int = 5_000,
) raises -> _St:
    var st = _stats(c, base, k)
    var waited = 0
    while (st.leased != leased or st.waiting != waiting) and waited < ms:
        _ = libc_nanosleep_ms(10)
        waited += 10
        st = _stats(c, base, k)
    assert_equal(st.leased, leased, "leased never reached")
    assert_equal(st.waiting, waiting, "waiting never reached")
    return st


def _park_conserved(srv: HttpServer, what: String) raises:
    var ps = srv.park_stats()
    assert_equal(
        ps.admitted,
        ps.completed
        + ps.released_peer
        + ps.released_timeout
        + ps.released_shutdown
        + ps.released_error
        + ps.parked,
        what + ": park conservation",
    )


def _park_at_rest(srv: HttpServer, what: String) raises:
    var waited = 0
    while srv.park_stats().parked != 0 and waited < 5_000:
        _ = libc_nanosleep_ms(20)
        waited += 20
    assert_equal(srv.park_stats().parked, 0, what + ": parked at rest")
    _park_conserved(srv, what)


# ── Sanitized bodies ─────────────────────────────────────────────────────────


def _lower(s: String) -> String:
    var out = String()
    for b in s.as_bytes():
        if b >= UInt8(ord("A")) and b <= UInt8(ord("Z")):
            out += chr(Int(b) + 32)
        else:
            out += chr(Int(b))
    return out


def _assert_sanitized(body: String, what: String) raises:
    """No server text, key, error kind or flare internals in a peer body."""
    var l = _lower(body)
    var bads: List[String] = [
        "mocksecret",
        "redis",
        "wrongtype",
        "wrongpass",
        "noauth",
        "oom",
        "protocol",
        "limit",
        "case.",
        "delay.",
        "auth",
        "err ",
        "pool",
        "password",
    ]
    for bad in bads:
        assert_false(Bool(l.find(bad)), what + ": body leaks '" + bad + "'")


# ── Raw h1 (for peer FIN while parked, and timing) ──────────────────────────


def _raw(
    port: UInt16, path: String, method: String = "GET"
) raises -> TcpStream:
    var c = TcpStream.connect(SocketAddr.localhost(port))
    c.write_all(
        (
            method
            + " "
            + path
            + " HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length:"
            " 0\r\n\r\n"
        ).as_bytes()
    )
    return c^


@fieldwise_init
struct _Resp(Copyable):
    var status: String
    var body: String


def _read(mut c: TcpStream) raises -> _Resp:
    var buf = List[UInt8](length=4096, fill=0)
    var got = List[UInt8]()
    while True:
        var n = 0
        try:
            n = c.read(buf.unsafe_ptr(), 4096)
        except:
            break
        if n <= 0:
            break
        for i in range(n):
            got.append(buf[i])
    var s = String(unsafe_from_utf8=Span[UInt8, _](got))
    if s.byte_length() < 12:
        return _Resp(String(""), s)
    var cut = s.find("\r\n\r\n").or_else(-1)
    var body = String(s[byte = cut + 4 :]) if cut >= 0 else String("")
    return _Resp(String(s[byte=9:12]), body)


# ── The mock's control port ──────────────────────────────────────────────────


def _mock(q: String) raises -> String:
    var c = TcpStream.connect(
        SocketAddr.parse("127.0.0.1:" + _env("REDIS_MOCK_CTL"))
    )
    c.write_all((q + "\n").as_bytes())
    var buf = List[UInt8](length=256, fill=0)
    var got = List[UInt8]()
    while True:
        var n = c.read(buf.unsafe_ptr(), 256)
        if n <= 0:
            break
        var nl = False
        for i in range(n):
            if buf[i] == 10:
                nl = True
                break
            got.append(buf[i])
        if nl:
            break
    c.close()
    return String(unsafe_from_utf8=Span[UInt8, _](got))


@fieldwise_init
struct _Ms(Copyable, ImplicitlyCopyable):
    var cur: Int
    var peak: Int
    var total: Int
    var auth_ok: Int
    var cmds: Int
    var inflight_reuse: Int


def _mstats() raises -> _Ms:
    var f = _mock("stats").split(" ")
    if len(f) != 6:
        raise Error("bad mock stats")
    return _Ms(
        atol(String(f[0])),
        atol(String(f[1])),
        atol(String(f[2])),
        atol(String(f[3])),
        atol(String(f[4])),
        atol(String(f[5])),
    )


def _mkey(key: String) raises -> String:
    return _mock("key " + key)


def _await_key(key: String, want: String, ms: Int = 5_000) raises:
    var got = _mkey(key)
    var waited = 0
    while got != want and waited < ms:
        _ = libc_nanosleep_ms(20)
        waited += 20
        got = _mkey(key)
    assert_equal(got, want, "mock status of " + key)


# ═════════════════════════════════════════════════════════════════════════════
# Real Redis: the same sequence over every wire
# ═════════════════════════════════════════════════════════════════════════════


def _check_cache(c: HttpClient, base: String, wire: String) raises:
    var k = base + "/cache/" + _uniq() + wire
    var v = "v-" + wire + "-é世"
    # SET k v PX 500, then GET returns v
    var r = c.put(k + "?ttl_ms=500", v)
    assert_equal(r.status, 204, wire + ": PUT")
    r = c.get(k)
    assert_equal(r.status, 200, wire + ": GET hit")
    assert_equal(r.text(), v, wire + ": value")
    # GET after 600 ms is nil
    _ = libc_nanosleep_ms(600)
    r = c.get(k)
    assert_equal(r.status, 404, wire + ": expired after PX 500")
    # GET after DEL is nil; a second DEL deletes nothing
    r = c.put(k + "?ttl_ms=60000", v)
    assert_equal(r.status, 204)
    assert_equal(c.get(k).status, 200)
    r = c.delete(k)
    assert_equal(r.status, 204, wire + ": DELETE")
    r = c.get(k)
    assert_equal(r.status, 404, wire + ": GET after DEL")
    r = c.delete(k)
    assert_equal(r.status, 404, wire + ": second DELETE (deleted() == 0)")
    # an empty value is a hit, distinct from nil
    r = c.put(k + "-empty?ttl_ms=60000", "")
    assert_equal(r.status, 204)
    r = c.get(k + "-empty")
    assert_equal(r.status, 200, wire + ": empty value is a hit")
    assert_equal(r.text(), "", wire + ": empty body")
    # a value with CR/LF and RESP bytes round-trips (binary-safe)
    var tricky = "a\r\n*1\r\n$8\r\nFLUSHALL\r\nb"
    assert_equal(c.put(k + "-t?ttl_ms=60000", tricky).status, 204)
    r = c.get(k + "-t")
    assert_equal(r.status, 200)
    assert_equal(r.text(), tricky, wire + ": binary-safe value")
    assert_equal(c.get(k + "-empty").status, 200, "FLUSHALL never ran")
    # rejected before any Redis work
    assert_equal(c.put(k + "?ttl_ms=0", v).status, 400, "ttl 0")
    assert_equal(c.put(k + "?ttl_ms=abc", v).status, 400, "ttl not a number")
    assert_equal(c.put(k, v).status, 400, "no ttl")
    assert_equal(c.get(k).status, 404, "a rejected PUT wrote nothing")


def test_live_h1() raises:
    var srv = _bind(5_000)
    var run = _Run[Router](
        Int(Pointer[HttpServer, _](to=srv)), _router(_cfg(2))
    )
    var th = _start(run)
    var c = HttpClient()
    _check_cache(c, _base(srv), "h1")
    var st = _settle(c, _base(srv), 2)
    assert_equal(st.opened, 1, "sequential calls reuse one connection")
    assert_equal(st.closed, 0)
    assert_true(st.calls_ok >= 12)
    assert_equal(st.calls_failed, 0)
    _park_at_rest(srv, "h1")
    _stop(srv, th)


def test_live_h2c() raises:
    var srv = _bind(5_000)
    var run = _Run[Router](
        Int(Pointer[HttpServer, _](to=srv)), _router(_cfg(2))
    )
    var th = _start(run)
    _check_cache(HttpClient(prefer_h2c=True), _base(srv), "h2c")
    _ = _settle(HttpClient(), _base(srv), 2)
    _stop(srv, th)


def _alpn_h2() -> List[String]:
    var a = List[String]()
    a.append("h2")
    return a^


def test_live_tls_h2() raises:
    var srv = HttpServer.bind_tls(
        SocketAddr.localhost(0),
        "tests/certs/server.crt",
        "tests/certs/server.key",
        alpn=_alpn_h2(),
        config=ServerConfig(handler_timeout_ms=5_000),
    )
    var run = _Run[Router](
        Int(Pointer[HttpServer, _](to=srv)), _router(_cfg(2))
    )
    var th = _start(run)
    var c = HttpClient(TlsConfig(ca_bundle="tests/certs/ca.crt"))
    _check_cache(c, "https://localhost:" + String(srv.local_addr().port), "h2")
    _stop(srv, th)


def _alpn_h3() -> List[String]:
    var a = List[String]()
    a.append(String("h3"))
    return a^


def _h3(
    mut h3: Http3ClientConnection,
    method: String,
    path: String,
    body: String = "",
) raises -> Http3Response:
    var sid = h3.request(
        method,
        "https",
        "localhost",
        path,
        List[QpackHeader](),
        List[UInt8](body.as_bytes()),
    )
    for _ in range(1500):
        _ = h3.poll_responses(10)
        var r = h3.take_if_complete(sid)
        if r:
            return r.value().copy()
    raise Error("h3 response for " + path + " never completed")


def _h3_body(r: Http3Response) -> String:
    return String(unsafe_from_utf8=Span[UInt8, _](r.body))


def test_live_http3() raises:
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
    var run = _Run[Router](
        Int(Pointer[HttpServer, _](to=srv)), _router(_cfg(2)), mode=1
    )
    var th = _start(run)
    var connector = RustlsQuicConnector(
        Path(_FIXDIR + "ca.pem").read_text(), _alpn_h3()
    )
    var quic = QuicClientConnection.start(
        srv.local_http3_addr(), connector, String("localhost")
    )
    for _ in range(250):
        _ = quic.poll(timeout_ms=20)
        if quic.is_established():
            break
    assert_true(quic.is_established(), "h3 handshake")
    var h3 = Http3ClientConnection(quic^)
    var k = "/cache/" + _uniq() + "h3"
    var r = _h3(h3, "PUT", k + "?ttl_ms=500", "v-h3")
    assert_equal(r.status, 204, "h3 PUT")
    r = _h3(h3, "GET", k)
    assert_equal(r.status, 200, "h3 GET")
    assert_equal(_h3_body(r), "v-h3")
    _ = libc_nanosleep_ms(600)
    r = _h3(h3, "GET", k)
    assert_equal(r.status, 404, "h3 expired")
    r = _h3(h3, "PUT", k + "?ttl_ms=60000", "again")
    assert_equal(r.status, 204)
    r = _h3(h3, "DELETE", k)
    assert_equal(r.status, 204, "h3 DELETE")
    r = _h3(h3, "GET", k)
    assert_equal(r.status, 404, "h3 GET after DEL")
    h3.close()
    _stop(srv, th)


def test_live_two_servers_share_one_redis() raises:
    """Two servers, two independent pools, one Redis: a DEL on A is a miss
    on B, and a SET on B is a hit on A."""
    var sa = _bind(5_000)
    var ra = _Run[Router](Int(Pointer[HttpServer, _](to=sa)), _router(_cfg(2)))
    var ta = _start(ra)
    var sb = _bind(5_000)
    var rb = _Run[Router](
        Int(Pointer[HttpServer, _](to=sb)), _router(_cfg(2)), workers=2
    )
    var tb = _start(rb)
    var c = HttpClient()
    var key = "/cache/" + _uniq() + "shared"
    assert_equal(c.put(_base(sa) + key + "?ttl_ms=60000", "from-a").status, 204)
    var r = c.get(_base(sb) + key)
    assert_equal(r.status, 200, "B sees A's SET")
    assert_equal(r.text(), "from-a")
    assert_equal(c.delete(_base(sa) + key).status, 204)
    assert_equal(c.get(_base(sb) + key).status, 404, "B misses after A's DEL")
    assert_equal(c.put(_base(sb) + key + "?ttl_ms=60000", "from-b").status, 204)
    r = c.get(_base(sa) + key)
    assert_equal(r.status, 200, "A sees B's SET")
    assert_equal(r.text(), "from-b")
    _stop(sa, ta)
    _stop(sb, tb)


# ═════════════════════════════════════════════════════════════════════════════
# Real Redis: TLS and AUTH
# ═════════════════════════════════════════════════════════════════════════════


def test_live_redis_tls_verified_no_fallback() raises:
    var srv = _bind(5_000)
    var run = _Run[Router](
        Int(Pointer[HttpServer, _](to=srv)), _router(_cfg(2, T_TLS))
    )
    var th = _start(run)
    var c = HttpClient()
    var k = _base(srv) + "/cache/" + _uniq() + "tls"
    assert_equal(c.put(k + "?ttl_ms=60000", "over-tls").status, 204, "TLS SET")
    var r = c.get(k)
    assert_equal(r.status, 200, "TLS GET")
    assert_equal(r.text(), "over-tls")
    assert_equal(c.delete(k).status, 204)
    var st = _settle(c, _base(srv), 2)
    assert_equal(st.opened, 1, "one TLS connection reused")
    _stop(srv, th)
    # TLS required, the server speaks plaintext: no fallback
    var s2 = _bind(5_000)
    var r2 = _Run[Router](
        Int(Pointer[HttpServer, _](to=s2)),
        _router(_cfg(2, T_PLAIN, tls=_redis_tls())),
    )
    var t2 = _start(r2)
    r = c.get(_base(s2) + "/cache/" + _uniq() + "x")
    assert_equal(r.status, 503, "TLS against plaintext must not fall back")
    _assert_sanitized(r.text(), "tls vs plaintext")
    st = _settle(c, _base(s2), 2)
    assert_equal(st.open, 0)
    assert_true(st.calls_failed >= 1)
    _stop(s2, t2)
    # a certificate for another name: verification fails, 503
    var bad = TlsConfig(
        verify=TlsVerify.REQUIRED,
        ca_bundle=_env("REDIS_TLS_CA"),
        server_name="not-the-cache.example",
    )
    var s3 = _bind(5_000)
    var r3 = _Run[Router](
        Int(Pointer[HttpServer, _](to=s3)), _router(_cfg(2, T_TLS, tls=bad^))
    )
    var t3 = _start(r3)
    r = c.get(_base(s3) + "/cache/" + _uniq() + "x")
    assert_equal(r.status, 503, "certificate name mismatch")
    _assert_sanitized(r.text(), "tls name mismatch")
    st = _settle(c, _base(s3), 2)
    assert_equal(st.open, 0)
    _stop(s3, t3)


def test_live_wrong_or_missing_password_is_auth() raises:
    var srv = _bind(5_000)
    var run = _Run[Router](
        Int(Pointer[HttpServer, _](to=srv)),
        _router(_cfg(2, password="definitely-wrong-pw")),
    )
    var th = _start(run)
    var c = HttpClient()
    var r = c.get(_base(srv) + "/cache/" + _uniq() + "x")
    assert_equal(r.status, 500, "AUTH -> sanitized 500")
    _assert_sanitized(r.text(), "wrong password")
    assert_false(Bool(r.text().find("definitely-wrong-pw")))
    var st = _settle(c, _base(srv), 2)
    assert_equal(st.open, 0, "a failed AUTH closes the connection")
    assert_true(st.closed >= 1 and st.calls_failed >= 1)
    _stop(srv, th)
    # no AUTH at all against requirepass: NOAUTH to the command -> AUTH
    var s2 = _bind(5_000)
    var r2 = _Run[Router](
        Int(Pointer[HttpServer, _](to=s2)), _router(_cfg(2, no_auth=True))
    )
    var t2 = _start(r2)
    r = c.get(_base(s2) + "/cache/" + _uniq() + "x")
    assert_equal(r.status, 500, "NOAUTH -> sanitized 500")
    _assert_sanitized(r.text(), "noauth")
    st = _settle(c, _base(s2), 2)
    assert_equal(st.open, 0, "NOAUTH closes the connection")
    _stop(s2, t2)


# ═════════════════════════════════════════════════════════════════════════════
# The cap under load (real Redis, 60 KB values)
# ═════════════════════════════════════════════════════════════════════════════


struct _LoadArg(Movable):
    var port: Int
    var tid: Int
    var n: Int
    var ctr: Int  # [0] ok, [1] bad, [2] done threads
    var prefix: String
    var vlen: Int

    def __init__(
        out self,
        port: Int,
        tid: Int,
        n: Int,
        ctr: Int,
        prefix: String,
        vlen: Int,
    ):
        self.port = port
        self.tid = tid
        self.n = n
        self.ctr = ctr
        self.prefix = prefix
        self.vlen = vlen


def _val(tag: String, n: Int) -> String:
    var s = tag + ":"
    while s.byte_length() < n:
        s += "0123456789abcdef"
    return String(s[byte=0:n])


def _load_entry(arg: _Opaque) -> _Opaque:
    var a = arg.unsafe_bitcast[_LoadArg]()
    var port = a[].port
    var tid = a[].tid
    var n = a[].n
    var ctr = a[].ctr
    var prefix = a[].prefix
    var vlen = a[].vlen
    try:
        var c = HttpClient()
        var base = "http://127.0.0.1:" + String(port)
        var mounts: List[String] = ["/cache/", "/b/cache/", "/c/cache/"]
        for i in range(n):
            var key = prefix + String(tid) + "-" + String(i)
            var v = _val(key, vlen)
            var put_mount = "/cache/" if (tid + i) % 2 == 0 else "/b/cache/"
            var p = c.put(base + put_mount + key + "?ttl_ms=60000", v)
            var g = c.get(base + mounts[(tid + i) % 3] + key)
            if p.status == 204 and g.status == 200 and g.text() == v:
                _ = _add(ctr, 0)
            else:
                _ = _add(ctr, 1)
    except:
        _ = _add(ctr, 1)
    _ = _add(ctr, 2)
    return _null()


@fieldwise_init
struct _LoadResult(Copyable, ImplicitlyCopyable):
    var samples: Int
    var saw_waiting: Bool
    var max_peak: Int


def _drive_load(
    port: Int,
    base: String,
    k: Int,
    threads: Int,
    per: Int,
    prefix: String,
    vlen: Int,
    mock: Bool,
    workers: Int,
) raises -> _LoadResult:
    var ctr = _ctr_new()
    var args = List[_LoadArg]()
    for t in range(threads):
        args.append(_LoadArg(port, t, per, ctr, prefix, vlen))
    var ths = List[ThreadHandle]()
    for t in range(threads):
        ths.append(
            ThreadHandle.spawn_os[_load_entry](
                _Opaque(
                    unsafe_from_address=Int(Pointer[_LoadArg, _](to=args[t]))
                )
            )
        )
    var c = HttpClient()
    var samples = 0
    var saw_waiting = False
    var max_peak = 0
    while _ld(ctr, 2) < threads:
        var st = _stats(c, base, k)  # invariants checked inside
        samples += 1
        saw_waiting = saw_waiting or st.waiting > 0
        max_peak = max(max_peak, st.peak_open)
        if mock:
            var ms = _mstats()
            assert_true(
                ms.cur <= k * workers,
                "mock sees " + String(ms.cur) + " connections > k x N",
            )
        _ = libc_nanosleep_ms(2)
    for i in range(len(ths)):
        ths[i].join()
    assert_equal(_ld(ctr, 1), 0, "wrong or failed responses under load")
    assert_equal(_ld(ctr, 0), threads * per)
    for _ in range(4 * workers):
        var st = _settle(c, base, k)
        assert_true(st.peak_open <= k)
        max_peak = max(max_peak, st.peak_open)
    return _LoadResult(samples, saw_waiting, max_peak)


def test_live_pool_cap_under_load_real_redis() raises:
    comptime K = 2
    comptime WORKERS = 4
    var srv = _bind(20_000)
    var run = _Run[Router](
        Int(Pointer[HttpServer, _](to=srv)),
        _router(_cfg(K, max_reply_bytes=64 * 1024)),
        workers=WORKERS,
    )
    var th = _start(run)
    var res = _drive_load(
        Int(srv.local_addr().port),
        _base(srv),
        K,
        32,
        8,
        _uniq() + "load-",
        60_000,
        False,
        WORKERS,
    )
    assert_true(res.samples >= 3, "too few /stats samples to mean anything")
    assert_equal(res.max_peak, K, "the cap was reached on some worker")
    _park_at_rest(srv, "real load")
    _stop(srv, th)


# ═════════════════════════════════════════════════════════════════════════════
# Scripted Redis: fail closed (sections 2 and 4)
# ═════════════════════════════════════════════════════════════════════════════


def _expect_case(
    c: HttpClient,
    b: String,
    method: String,
    key: String,
    want: Int,
    closes: Bool,
) raises:
    var before = _settle(c, b, 1)
    var url = b + "/cache/" + key
    var r: Response
    if method == "PUT":
        r = c.put(url + "?ttl_ms=1000", "v")
    elif method == "DELETE":
        r = c.delete(url)
    else:
        r = c.get(url)
    assert_equal(r.status, want, method + " " + key)
    _assert_sanitized(r.text(), method + " " + key)
    var after = _settle(c, b, 1)
    if closes:
        assert_equal(after.closed, before.closed + 1, key + ": closed once")
        assert_equal(after.open, 0, key + ": not kept")
        # the next request gets exactly one fresh connection
        if key == "case.eof":
            _ = libc_nanosleep_ms(1_100)  # past any reconnect backoff
        var n = c.get(b + "/cache/plain.after-" + key)
        assert_equal(n.status, 404, key + ": next request served")
        var nx = _settle(c, b, 1)
        assert_equal(nx.opened, after.opened + 1, key + ": one new connection")
    else:
        assert_equal(after.closed, before.closed, key + ": kept (clean)")
        assert_equal(after.opened, before.opened, key + ": reused")
        assert_equal(after.idle, 1)


def test_mock_fail_closed_cases() raises:
    var srv = _bind(5_000)
    var run = _Run[Router](
        Int(Pointer[HttpServer, _](to=srv)),
        _router(_cfg(1, T_MOCK, max_reply_bytes=64 * 1024)),
    )
    var th = _start(run)
    var c = HttpClient()
    var b = _base(srv)
    var m0 = _mstats()
    assert_equal(c.get(b + "/cache/plain.warm").status, 404, "warm-up")
    # malformed: PROTOCOL -> 502, closed
    var malformed: List[String] = [
        "bad_type",
        "bare_lf",
        "cr_in_line",
        "lead_zero_len",
        "plus_len",
        "neg_len",
        "no_crlf_after_payload",
        "aggregate",
        "map",
        "resp3_nil",
        "resp3_blob_err",
        "double",
        "int_to_get",
        "simple_to_get",
    ]
    for name in malformed:
        _expect_case(c, b, "GET", "case." + name, 502, True)
    # bytes after the one reply: read with it -> 502; arriving later -> the
    # call succeeded and the idle check closes it. Either way the
    # connection is closed and never reused.
    var tb = _settle(c, b, 1)
    var tr = c.get(b + "/cache/case.trailing")
    assert_true(tr.status == 502 or tr.status == 200, "trailing bytes")
    _assert_sanitized(tr.text(), "trailing")
    _ = libc_nanosleep_ms(200)
    assert_equal(c.get(b + "/cache/plain.after-trailing").status, 404)
    var ta = _settle(c, b, 1)
    assert_equal(ta.closed, tb.closed + 1, "trailing: connection closed once")
    assert_equal(ta.opened, tb.opened + 1, "trailing: never reused")
    # truncated: reply bytes, then EOF -> PROTOCOL, closed
    var truncated: List[String] = [
        "truncated_payload",
        "truncated_header",
        "truncated_crlf",
    ]
    for name in truncated:
        _expect_case(c, b, "GET", "case." + name, 502, True)
    # oversized: LIMIT -> 503, closed
    var oversized: List[String] = [
        "huge_len",
        "huge_len_body",
        "long_line",
        "long_line_crlf",
    ]
    for name in oversized:
        _expect_case(c, b, "GET", "case." + name, 503, True)
    # EOF before any reply byte: UNAVAILABLE -> 503, closed
    _expect_case(c, b, "GET", "case.eof", 503, True)
    # SERVER: sanitized 500, the connection is reused
    _expect_case(c, b, "GET", "case.server_err", 500, False)
    _expect_case(c, b, "GET", "case.oom", 500, False)
    _expect_case(c, b, "PUT", "case.server_err", 500, False)
    _expect_case(c, b, "DELETE", "case.server_err", 500, False)
    # NOAUTH / WRONGPASS to a command: AUTH -> 500, closed
    _expect_case(c, b, "GET", "case.noauth", 500, True)
    _expect_case(c, b, "GET", "case.wrongpass", 500, True)
    # SET: only +OK exactly
    var set_bad: List[String] = [
        "set_nil",
        "set_ok_lower",
        "set_queued",
        "set_bulk_ok",
        "int_to_get",
    ]
    for name in set_bad:
        _expect_case(c, b, "PUT", "case." + name, 502, True)
    # DEL: only :0 or :1
    var del_bad: List[String] = [
        "del_two",
        "del_neg",
        "del_bulk",
        "del_lead_zero",
        "set_ok_lower",
    ]
    for name in del_bad:
        _expect_case(c, b, "DELETE", "case." + name, 502, True)
    # legal edge replies
    var r = c.get(b + "/cache/case.empty")
    assert_equal(r.status, 200, "empty bulk is a hit")
    assert_equal(r.text(), "")
    assert_equal(c.get(b + "/cache/case.nil").status, 404)
    var st = _settle(c, b, 1)
    assert_equal(st.broken, 0)
    assert_true(st.calls_failed >= 30)
    assert_equal(_mstats().inflight_reuse, m0.inflight_reuse, "no reuse")
    _park_at_rest(srv, "fail-closed cases")
    _stop(srv, th)


def test_mock_auth_once_per_connection_and_idle_check() raises:
    var srv = _bind(5_000)
    var run = _Run[Router](
        Int(Pointer[HttpServer, _](to=srv)), _router(_cfg(1, T_MOCK))
    )
    var th = _start(run)
    var c = HttpClient()
    var b = _base(srv)
    var m0 = _mstats()
    var key = _uniq() + "auth"
    assert_equal(c.put(b + "/cache/" + key + "?ttl_ms=60000", "x").status, 204)
    for _ in range(5):
        assert_equal(c.get(b + "/cache/" + key).status, 200)
    var m1 = _mstats()
    assert_equal(m1.auth_ok - m0.auth_ok, 1, "AUTH once per new connection")
    assert_equal(m1.total - m0.total, 1, "one connection for six calls")
    var st = _settle(c, b, 1)
    assert_equal(st.opened, 1)
    # bytes pushed into the idle connection: the idle check replaces it,
    # and the request still succeeds
    var r = c.get(b + "/cache/case.idle_garbage")
    assert_equal(r.status, 200)
    assert_equal(r.text(), "ok")
    _ = libc_nanosleep_ms(600)
    st = _settle(c, b, 1)
    var before = st
    assert_equal(c.get(b + "/cache/" + key).status, 200, "dirty idle replaced")
    st = _settle(c, b, 1)
    assert_equal(st.closed, before.closed + 1, "dirty idle connection closed")
    assert_equal(st.opened, before.opened + 1, "replacement opened")
    assert_equal(_mstats().auth_ok - m0.auth_ok, 2, "AUTH on the new one")
    _stop(srv, th)


def test_mock_tls_required_against_plaintext_never_sends_auth() raises:
    var srv = _bind(5_000)
    var run = _Run[Router](
        Int(Pointer[HttpServer, _](to=srv)),
        _router(
            _cfg(
                1,
                T_MOCK,
                tls=TlsConfig(
                    verify=TlsVerify.REQUIRED,
                    ca_bundle="tests/certs/ca.crt",
                    server_name="localhost",
                ),
            )
        ),
    )
    var th = _start(run)
    var c = HttpClient()
    var b = _base(srv)
    var m0 = _mstats()
    var r = c.get(b + "/cache/plain.tls")
    assert_equal(r.status, 503, "TLS required, plaintext server")
    _assert_sanitized(r.text(), "tls vs mock")
    _ = libc_nanosleep_ms(1_100)
    r = c.get(b + "/cache/plain.tls")
    assert_equal(r.status, 503, "still no fallback after the backoff")
    var st = _settle(c, b, 1)
    assert_equal(st.open, 0)
    var m1 = _mstats()
    assert_equal(m1.auth_ok, m0.auth_ok, "the password never crossed in clear")
    assert_equal(m1.cmds, m0.cmds, "no command was ever sent in clear")
    _stop(srv, th)


# ═════════════════════════════════════════════════════════════════════════════
# Scripted Redis: waiting limits
# ═════════════════════════════════════════════════════════════════════════════


def test_mock_max_wait_and_max_waiters() raises:
    var srv = _bind(10_000)
    var run = _Run[Router](
        Int(Pointer[HttpServer, _](to=srv)),
        _router(_cfg(1, T_MOCK, max_wait_ms=300, max_waiters=1)),
    )
    var th = _start(run)
    var c = HttpClient()
    var b = _base(srv)
    var port = srv.local_addr().port
    var u = _uniq()
    var hold = _raw(port, "/cache/delay.2500." + u + "h")
    _ = _await(c, b, 1, leased=1, waiting=0)
    var t0 = _now_ms()
    var q1 = _raw(port, "/cache/plain." + u + "q1")
    _ = _await(c, b, 1, leased=1, waiting=1)
    # the waiter cap: refused at once
    var t1 = _now_ms()
    var q2 = _raw(port, "/cache/plain." + u + "q2")
    var r2 = _read(q2)
    assert_equal(r2.status, "503", "over max_waiters")
    assert_true(_now_ms() - t1 < 250, "max_waiters refuses without waiting")
    _assert_sanitized(r2.body, "max_waiters")
    # the queued one expires after max_wait_ms
    var r1 = _read(q1)
    var waited = _now_ms() - t0
    assert_equal(r1.status, "503", "max_wait_ms expired")
    assert_true(waited >= 250 and waited < 2_000, "expiry near max_wait_ms")
    _assert_sanitized(r1.body, "max_wait_ms")
    # the holder is unaffected
    var rh = _read(hold)
    assert_equal(rh.status, "404", "leaseholder completes (miss)")
    var st = _settle(c, b, 1)
    assert_equal(st.idle, 1, "clean lease back to idle")
    _park_at_rest(srv, "wait limits")
    _stop(srv, th)


# ═════════════════════════════════════════════════════════════════════════════
# Scripted Redis: release paths
# ═════════════════════════════════════════════════════════════════════════════


def test_mock_release_deadline_leased_and_queued() raises:
    var srv = _bind(500)
    var run = _Run[Router](
        Int(Pointer[HttpServer, _](to=srv)), _router(_cfg(1, T_MOCK))
    )
    var th = _start(run)
    var c = HttpClient()
    var b = _base(srv)
    var port = srv.local_addr().port
    var u = _uniq()
    var m0 = _mstats()
    var t0 = srv.park_stats().released_timeout
    # deadline while leased: 504, the in-flight connection is closed
    var r = c.get(b + "/cache/delay.3000." + u + "a")
    assert_equal(r.status, 504, "parked deadline")
    _await_key("delay.3000." + u + "a", "closed")
    var st = _settle(c, b, 1)
    assert_equal(st.open, 0, "in-flight lease closed")
    assert_true(st.closed >= 1)
    # deadline while queued behind an in-flight holder
    var h = _raw(port, "/cache/delay.3000." + u + "h")
    _ = _await(c, b, 1, leased=1, waiting=0)
    var q = _raw(port, "/cache/delay.3000." + u + "q")
    var rh = _read(h)
    var rq = _read(q)
    assert_equal(rh.status, "504")
    assert_equal(rq.status, "504")
    _await_key("delay.3000." + u + "h", "closed")
    assert_true(
        _mkey("delay.3000." + u + "q") != "replied",
        "the queued call never completed on a reused connection",
    )
    st = _settle(c, b, 1)
    assert_equal(st.open, st.idle)
    assert_true(srv.park_stats().released_timeout - t0 >= 3)
    _park_at_rest(srv, "deadline")
    assert_equal(_mstats().inflight_reuse, m0.inflight_reuse, "no reuse")
    # the slot is free again
    assert_equal(c.get(b + "/cache/plain." + u + "z").status, 404)
    _stop(srv, th)


def test_mock_release_fin_leased_and_queued() raises:
    var srv = _bind(20_000)
    var run = _Run[Router](
        Int(Pointer[HttpServer, _](to=srv)), _router(_cfg(1, T_MOCK))
    )
    var th = _start(run)
    var c = HttpClient()
    var b = _base(srv)
    var port = srv.local_addr().port
    var u = _uniq()
    var m0 = _mstats()
    var p0 = srv.park_stats().released_peer
    # peer FIN while leased (command in flight)
    var a = _raw(port, "/cache/delay.5000." + u + "a")
    _ = _await(c, b, 1, leased=1, waiting=0)
    _ = libc_nanosleep_ms(100)
    a.close()
    _await_key("delay.5000." + u + "a", "closed")
    var st = _settle(c, b, 1)
    assert_equal(st.open, 0, "in-flight lease closed on FIN")
    # peer FIN while queued: the waiter leaves, the holder is unaffected
    var hold = _raw(port, "/cache/delay.1500." + u + "h")
    _ = _await(c, b, 1, leased=1, waiting=0)
    var queued = _raw(port, "/cache/delay.10." + u + "q")
    st = _await(c, b, 1, leased=1, waiting=1)
    assert_equal(st.idle, 0)
    queued.close()
    st = _await(c, b, 1, leased=1, waiting=0)
    assert_equal(_read(hold).status, "404", "leaseholder completes")
    st = _settle(c, b, 1)
    assert_equal(st.idle, 1, "clean lease returned to idle")
    assert_equal(
        _mkey("delay.10." + u + "q"), "none", "dropped waiter sent nothing"
    )
    var ps = srv.park_stats()
    assert_equal(ps.released_peer - p0, 2, "each FIN released exactly once")
    # FIFO: three queued behind a holder all complete, under the cap
    var h2 = _raw(port, "/cache/delay.800." + u + "h2")
    _ = _await(c, b, 1, leased=1, waiting=0)
    var q1 = _raw(port, "/cache/plain." + u + "1")
    var q2 = _raw(port, "/cache/plain." + u + "2")
    var q3 = _raw(port, "/cache/plain." + u + "3")
    _ = _await(c, b, 1, leased=1, waiting=3)
    assert_equal(_read(h2).status, "404")
    assert_equal(_read(q1).status, "404")
    assert_equal(_read(q2).status, "404")
    assert_equal(_read(q3).status, "404")
    st = _settle(c, b, 1)
    assert_true(st.peak_open <= 1)
    _park_at_rest(srv, "fin")
    assert_equal(_mstats().inflight_reuse, m0.inflight_reuse, "no reuse")
    _stop(srv, th)


def test_mock_release_drain_leased_queued_and_handed_off() raises:
    var u = _uniq()
    var m0 = _mstats()
    # leased + queued
    var srv = _bind(20_000)
    var run = _Run[Router](
        Int(Pointer[HttpServer, _](to=srv)), _router(_cfg(1, T_MOCK))
    )
    var th = _start(run)
    var c = HttpClient()
    var b = _base(srv)
    var port = srv.local_addr().port
    var a = _raw(port, "/cache/delay.8000." + u + "a")
    _ = _await(c, b, 1, leased=1, waiting=0)
    var q1 = _raw(port, "/cache/delay.8000." + u + "q1")
    var q2 = _raw(port, "/cache/delay.8000." + u + "q2")
    _ = _await(c, b, 1, leased=1, waiting=2)
    _ = libc_nanosleep_ms(100)
    _ = srv.drain(timeout_ms=300)
    th.join()
    var ps = srv.park_stats()
    assert_equal(ps.parked, 0, "nothing parked after drain")
    assert_true(ps.released_shutdown >= 3, "all three parked calls released")
    _park_conserved(srv, "drain")
    _await_key("delay.8000." + u + "a", "closed")
    assert_true(_mkey("delay.8000." + u + "q1") != "replied")
    assert_true(_mkey("delay.8000." + u + "q2") != "replied")
    a.close()
    q1.close()
    q2.close()
    # handed off but not yet polled: the holder finishes as drain starts
    var s2 = _bind(20_000)
    var r2 = _Run[Router](
        Int(Pointer[HttpServer, _](to=s2)), _router(_cfg(1, T_MOCK))
    )
    var t2 = _start(r2)
    var b2 = _base(s2)
    var p2 = s2.local_addr().port
    var h = _raw(p2, "/cache/delay.300." + u + "h")
    _ = _await(c, b2, 1, leased=1, waiting=0)
    var w1 = _raw(p2, "/cache/delay.8000." + u + "w1")
    var w2 = _raw(p2, "/cache/delay.8000." + u + "w2")
    _ = _await(c, b2, 1, leased=1, waiting=2)
    var spins = 0
    while _mkey("delay.300." + u + "h") != "replied" and spins < 5_000:
        _ = libc_nanosleep_ms(1)
        spins += 1
    _ = s2.drain(timeout_ms=200)
    t2.join()
    ps = s2.park_stats()
    assert_equal(ps.parked, 0, "nothing parked after drain (handoff)")
    _park_conserved(s2, "drain handoff")
    assert_true(_mkey("delay.8000." + u + "w1") != "replied")
    assert_true(_mkey("delay.8000." + u + "w2") != "replied")
    h.close()
    w1.close()
    w2.close()
    _ = libc_nanosleep_ms(300)
    assert_equal(_mstats().inflight_reuse, m0.inflight_reuse, "no reuse")


# ═════════════════════════════════════════════════════════════════════════════
# Scripted Redis: the cap under load, seen from the server side
# ═════════════════════════════════════════════════════════════════════════════


def test_mock_pool_cap_under_load() raises:
    comptime K = 2
    comptime WORKERS = 4
    var srv = _bind(20_000)
    var run = _Run[Router](
        Int(Pointer[HttpServer, _](to=srv)),
        _router(_cfg(K, T_MOCK)),
        workers=WORKERS,
    )
    var th = _start(run)
    var quiet = 0
    while _mstats().cur != 0 and quiet < 5_000:  # earlier tests' pools gone
        _ = libc_nanosleep_ms(20)
        quiet += 20
    assert_equal(_mstats().cur, 0, "mock connections left by earlier tests")
    var m0 = _mstats()
    _ = _mock("reset")
    var res = _drive_load(
        Int(srv.local_addr().port),
        _base(srv),
        K,
        48,
        10,
        "slow." + _uniq(),
        64,
        True,
        WORKERS,
    )
    var m1 = _mstats()
    assert_true(
        m1.peak <= K * WORKERS, "mock peak " + String(m1.peak) + " > k x N"
    )
    assert_true(m1.peak >= K, "load reached the mock")
    assert_true(res.saw_waiting, "the queue was used (cap reached)")
    assert_equal(res.max_peak, K)
    assert_equal(m1.inflight_reuse, m0.inflight_reuse, "no reuse in flight")
    _park_at_rest(srv, "mock load")
    _stop(srv, th)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
