"""G2 acceptance, user stories S001 and S002, against a real postgres:18.

Locked acceptance tests for the two owner-accepted stories, on top of the
sketch. They pin three additions the sketch does not have yet:

- ``PgConfig.max_wait_ms: Int``: the longest a ``PgCall`` waits in its
  sub-pool's queue for a connection. It has a finite default
  (``5_000 <= default <= 60_000``); a negative value fails
  ``PgPool.__init__``.
- ``PgConfig.max_waiters: Int``: how many calls may wait in one sub-pool's
  queue. Finite default (``>= 256``); a negative value fails
  ``PgPool.__init__``. A call that would be waiter ``max_waiters + 1``
  fails at once, with no wait.
- ``PgPoolStats.broken: Int``: a gauge of connections the pool has seen
  break (EOF, RST, FATAL/PANIC, ``57P01``) but not yet closed. A broken
  connection is never handed out, so it is 0 at rest.

Pool-wait expiry and waiter-cap overflow raise a retryable ``PgError``
(``UNAVAILABLE`` or ``LIMIT``), which the section 6 handler maps to a
sanitized 503. A connection lost mid-statement is ``UNAVAILABLE`` (503),
distinct from a statement error, ``SERVER`` (500, connection kept).

Run by ``acceptance/G2/e2e.sh`` (built with ``-I tests/pg``: it reuses the
section 6 app and helpers of ``test_pg_live_acceptance``), which also covers
the parts that need the whole database to go away: ``docker restart`` under
load and the 10k-request cap check. Excluded from the aggregates because it
needs the database; a missing ``PG_*`` variable fails, never skips.
"""

from std.os import getenv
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
from flare.http.handler import Handler
from flare.net import SocketAddr
from flare.pg import PgConfig, PgParams, PgPool
from flare.runtime._libc_time import libc_nanosleep_ms
from flare.tcp import TcpStream

from test_pg_live_acceptance import (
    App,
    _Run,
    _app,
    _await,
    _base,
    _cfg,
    _kill_others,
    _observer_bind,
    _settle,
    _start,
    _stats,
    _stop,
    _wait_no_active,
)


# ── The app: section 6 plus a /broken gauge ─────────────────────────────────


@fieldwise_init
struct StoryApp(Copyable, Handler):
    """``App`` plus ``/broken``: this worker's ``PgPoolStats.broken``."""

    var app: App

    def serve(self, req: Request) raises -> Response:
        if req.url.endswith("/broken"):
            return ok(String(self.app.pool.stats().broken))
        return self.app.serve(req)


def _story(var cfg: PgConfig) raises -> StoryApp:
    return StoryApp(_app(cfg^))


def _now_ms() -> Int:
    return Int(perf_counter_ns() // 1_000_000)


# ── Raw h1 with Connection: close, so a response is read to EOF ─────────────


def _raw(port: UInt16, path: String) raises -> TcpStream:
    var c = TcpStream.connect(SocketAddr.localhost(port))
    c.write_all(
        (
            "GET " + path + " HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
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
    var cut = s.find("\r\n\r\n")
    var body = String(s[byte = cut + 4 :]) if cut >= 0 else String("")
    return _Resp(String(s[byte=9:12]), body)


def _lower(s: String) -> String:
    var out = String()
    for b in s.as_bytes():
        if b >= UInt8(ord("A")) and b <= UInt8(ord("Z")):
            out += chr(Int(b) + 32)
        else:
            out += chr(Int(b))
    return out


def _assert_sanitized(body: String, what: String) raises:
    """No database, pool or SQL detail in a peer-visible body."""
    var l = _lower(body)
    var bads: List[String] = [
        "postgres",
        "pool",
        "select",
        "pg_sleep",
        "fatal",
        "terminat",
        "sqlstate",
        "57p01",
        "connection",
    ]
    for bad in bads:
        assert_false(l.find(bad) >= 0, what + ": body leaks '" + bad + "'")


def _broken(c: HttpClient, base: String) raises -> Int:
    var r = c.get(base + "/broken")
    assert_equal(r.status, 200, "/broken")
    return atol(r.text())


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


# ═════════════════════════════════════════════════════════════════════════════
# S001: configuration
# ═════════════════════════════════════════════════════════════════════════════


def _plain_cfg() raises -> PgConfig:
    return PgConfig(
        addr=SocketAddr.parse("127.0.0.1:5432"),
        user="app",
        password="secret",
        database="app",
        tls=None,
        max_connections=2,
        max_result_bytes=1 << 20,
    )


def test_s001_wait_limits_have_finite_defaults_and_fail_closed() raises:
    var cfg = _plain_cfg()
    # Floors: the locked live/E2E load and release tests queue behind 2 s
    # holders and run up to 256 concurrent streams with default settings
    # and expect no 503.
    assert_true(
        cfg.max_wait_ms >= 5_000 and cfg.max_wait_ms <= 60_000,
        "max_wait_ms default must be finite, in [5000, 60000]",
    )
    assert_true(cfg.max_waiters >= 256, "max_waiters default must be >= 256")
    assert_true(
        cfg.max_waiters <= 1_000_000, "max_waiters default must be bounded"
    )
    # configurable
    var c2 = _plain_cfg()
    c2.max_wait_ms = 250
    c2.max_waiters = 3
    var p = PgPool(c2^)  # no I/O at construction
    _ = p.stats()
    # negative values fail at construction, never at first use
    var bad_wait = _plain_cfg()
    bad_wait.max_wait_ms = -1
    var raised = False
    try:
        _ = PgPool(bad_wait^)
    except:
        raised = True
    assert_true(raised, "negative max_wait_ms must be rejected")
    var bad_waiters = _plain_cfg()
    bad_waiters.max_waiters = -1
    raised = False
    try:
        _ = PgPool(bad_waiters^)
    except:
        raised = True
    assert_true(raised, "negative max_waiters must be rejected")
    # broken is part of the stats and 0 on a fresh pool
    assert_equal(PgPool(_plain_cfg()).stats().broken, 0)


# ═════════════════════════════════════════════════════════════════════════════
# S001: max wait, waiter cap, cancel while waiting, FIFO
# ═════════════════════════════════════════════════════════════════════════════


def test_s001_max_wait_expires_with_sanitized_503() raises:
    var cfg = _cfg(2)
    cfg.max_wait_ms = 100
    cfg.max_waiters = 16
    var srv = HttpServer.bind(
        SocketAddr.localhost(0), ServerConfig(handler_timeout_ms=10_000)
    )
    var run = _Run[StoryApp](Int(Pointer[HttpServer, _](to=srv)), _story(cfg^))
    var th = _start(run)
    var c = HttpClient()
    var b = _base(srv)
    var port = srv.local_addr().port
    # the cap (2) is held by two pg_sleep(2) statements
    var h1 = _raw(port, "/sleep/2000")
    _ = _await(c, b, 2, leased=1, waiting=0)
    var h2 = _raw(port, "/sleep/2000")
    _ = _await(c, b, 2, leased=2, waiting=0)
    var t0 = _now_ms()
    var r = c.get(b + "/echo/7")
    var dt = _now_ms() - t0
    assert_equal(r.status, 503, "no connection within max_wait_ms")
    assert_true(dt <= 300, "503 took " + String(dt) + " ms (> 300)")
    assert_true(dt >= 80, "503 after " + String(dt) + " ms: it never waited")
    _assert_sanitized(r.text(), "max-wait 503")
    assert_false(r.headers.contains("x-pg"), "detail header x-pg")
    assert_false(r.headers.contains("x-pool"), "detail header x-pool")
    var st = _stats(c, b, 2)
    assert_equal(st.waiting, 0, "the expired waiter left the queue")
    assert_equal(st.leased, 2, "the holders are unaffected")
    # the holders still complete
    var a1 = _read(h1)
    var a2 = _read(h2)
    assert_equal(a1.status, "200")
    assert_equal(a2.status, "200")
    st = _settle(c, b, 2)
    assert_equal(st.leased, 0, "checked-out count back to 0")
    assert_equal(st.opened, 2, "the expired waiter never opened a connection")
    assert_equal(srv.park_stats().parked, 0)
    _park_conserved(srv, "max wait")
    assert_equal(c.get(b + "/echo/8").text(), "8", "pool healthy afterwards")
    _stop(srv, th)


def test_s001_waiter_cap_rejects_immediately() raises:
    comptime W = 2
    var cfg = _cfg(1)
    cfg.max_wait_ms = 10_000
    cfg.max_waiters = W
    var srv = HttpServer.bind(
        SocketAddr.localhost(0), ServerConfig(handler_timeout_ms=20_000)
    )
    var run = _Run[StoryApp](Int(Pointer[HttpServer, _](to=srv)), _story(cfg^))
    var th = _start(run)
    var c = HttpClient()
    var b = _base(srv)
    var port = srv.local_addr().port
    var hold = _raw(port, "/sleep/1500")
    _ = _await(c, b, 1, leased=1, waiting=0)
    var w1 = _raw(port, "/echo/1")
    _ = _await(c, b, 1, leased=1, waiting=1)
    var w2 = _raw(port, "/echo/2")
    _ = _await(c, b, 1, leased=1, waiting=W)
    # request W+1: 503 at once, no wait
    var t0 = _now_ms()
    var r = c.get(b + "/echo/3")
    var dt = _now_ms() - t0
    assert_equal(r.status, 503, "waiter W+1")
    assert_true(dt <= 150, "waiter-cap 503 waited " + String(dt) + " ms")
    _assert_sanitized(r.text(), "waiter-cap 503")
    var st = _stats(c, b, 1)
    assert_equal(st.waiting, W, "the rejected call never joined the queue")
    # the admitted waiters are served
    assert_equal(_read(hold).status, "200")
    var r1 = _read(w1)
    var r2 = _read(w2)
    assert_equal(r1.status, "200")
    assert_equal(r1.body, "1")
    assert_equal(r2.status, "200")
    assert_equal(r2.body, "2")
    st = _settle(c, b, 1)
    assert_equal(st.opened, 1)
    assert_equal(srv.park_stats().parked, 0)
    _park_conserved(srv, "waiter cap")
    _stop(srv, th)


def test_s001_cancelled_waiter_released_once_never_leases() raises:
    var cfg = _cfg(1)
    cfg.max_wait_ms = 10_000
    cfg.max_waiters = 8
    var srv = HttpServer.bind(
        SocketAddr.localhost(0), ServerConfig(handler_timeout_ms=20_000)
    )
    var run = _Run[StoryApp](Int(Pointer[HttpServer, _](to=srv)), _story(cfg^))
    var th = _start(run)
    var c = HttpClient()
    var b = _base(srv)
    var port = srv.local_addr().port
    var hold = _raw(port, "/sleep/1500")
    var st0 = _await(c, b, 1, leased=1, waiting=0)
    var w = _raw(port, "/echo/5")
    _ = _await(c, b, 1, leased=1, waiting=1)
    var peer0 = srv.park_stats().released_peer
    w.close()  # client disconnects while waiting
    _ = _await(c, b, 1, leased=1, waiting=0)
    var waited = 0
    while srv.park_stats().released_peer == peer0 and waited < 3_000:
        _ = libc_nanosleep_ms(10)
        waited += 10
    assert_equal(
        srv.park_stats().released_peer - peer0, 1, "released exactly once"
    )
    assert_equal(_read(hold).status, "200", "holder unaffected")
    var st = _settle(c, b, 1)
    _ = libc_nanosleep_ms(200)
    assert_equal(
        srv.park_stats().released_peer - peer0, 1, "never released again"
    )
    assert_equal(st.leased, 0, "checked-out count back to 0")
    assert_equal(st.idle, 1, "the freed connection went idle, not to the dead")
    assert_equal(st.opened, 1, "the cancelled waiter never opened one")
    assert_equal(st.closed, 0)
    assert_equal(
        st.calls_ok - st0.calls_ok, 1, "only the holder ran a statement"
    )
    assert_equal(srv.park_stats().parked, 0)
    _park_conserved(srv, "cancelled waiter")
    _stop(srv, th)


def test_s001_freed_connection_goes_to_oldest_live_waiter() raises:
    var cfg = _cfg(1)
    cfg.max_wait_ms = 20_000
    cfg.max_waiters = 8
    var srv = HttpServer.bind(
        SocketAddr.localhost(0), ServerConfig(handler_timeout_ms=30_000)
    )
    var run = _Run[StoryApp](Int(Pointer[HttpServer, _](to=srv)), _story(cfg^))
    var th = _start(run)
    var c = HttpClient()
    var b = _base(srv)
    var port = srv.local_addr().port
    var hold = _raw(port, "/sleep/800")
    _ = _await(c, b, 1, leased=1, waiting=0)
    var w1 = _raw(port, "/sleep/400")  # oldest
    _ = _await(c, b, 1, leased=1, waiting=1)
    var wx = _raw(port, "/sleep/400")  # cancelled before the handoff
    _ = _await(c, b, 1, leased=1, waiting=2)
    var w3 = _raw(port, "/sleep/400")  # youngest
    _ = _await(c, b, 1, leased=1, waiting=3)
    wx.close()
    _ = _await(c, b, 1, leased=1, waiting=2)
    assert_equal(_read(hold).status, "200")
    var r1 = _read(w1)
    var t1 = _now_ms()
    var r3 = _read(w3)
    var t3 = _now_ms()
    assert_equal(r1.status, "200")
    assert_equal(r3.status, "200")
    # one connection: w3's 400 ms statement runs only after w1's finished
    assert_true(
        t3 - t1 >= 300,
        "youngest waiter finished "
        + String(t3 - t1)
        + " ms after the oldest: not FIFO",
    )
    var st = _settle(c, b, 1)
    assert_equal(st.opened, 1)
    assert_true(st.peak_open <= 1)
    _park_conserved(srv, "fifo")
    _stop(srv, th)


# ═════════════════════════════════════════════════════════════════════════════
# S002: a connection broken mid-statement
# ═════════════════════════════════════════════════════════════════════════════


def test_s002_connection_lost_mid_query_is_503_and_replaced() raises:
    var srv = HttpServer.bind(
        SocketAddr.localhost(0), ServerConfig(handler_timeout_ms=10_000)
    )
    var run = _Run[StoryApp](
        Int(Pointer[HttpServer, _](to=srv)), _story(_cfg(1))
    )
    var th = _start(run)
    var osrv = _observer_bind()
    var orun = _Run[App](Int(Pointer[HttpServer, _](to=osrv)), _app(_cfg(1)))
    var oth = _start(orun)
    var ob = _base(osrv)
    var c = HttpClient()
    var b = _base(srv)
    var port = srv.local_addr().port
    assert_equal(c.get(b + "/items/2").status, 200)
    var st0 = _settle(c, b, 1)
    assert_equal(st0.opened, 1)
    # a statement in flight when the server terminates its backend
    # (ErrorResponse FATAL 57P01, then close)
    var hold = _raw(port, "/sleep/5000")
    _ = _await(c, b, 1, leased=1, waiting=0)
    var t0 = _now_ms()
    _kill_others(ob)
    var r = _read(hold)
    var dt = _now_ms() - t0
    assert_equal(r.status, "503", "in-flight statement on a lost connection")
    assert_true(dt <= 2_000, "lost connection noticed after " + String(dt))
    _assert_sanitized(r.body, "lost-connection 503")
    var st = _settle(c, b, 1)
    assert_equal(st.open, 0, "the broken connection is closed")
    assert_equal(st.closed - st0.closed, 1)
    assert_equal(_broken(c, b), 0, "no connection left marked broken")
    # never handed out again: the next checkout opens a new one
    var g = c.get(b + "/items/2")
    assert_equal(g.status, 200)
    assert_equal(g.text(), "2,gadget,100")
    st = _settle(c, b, 1)
    assert_equal(st.opened - st0.opened, 1, "a fresh connection was opened")
    assert_equal(st.open, 1)
    # a statement error is a different kind: 500, connection kept
    var e = c.get(b + "/text/abc")
    assert_equal(e.status, 500, "SERVER error")
    _assert_sanitized(e.text(), "SERVER 500")
    var st2 = _settle(c, b, 1)
    assert_equal(st2.closed, st.closed, "a SERVER error keeps the connection")
    assert_equal(st2.opened, st.opened)
    assert_equal(_broken(c, b), 0)
    _wait_no_active(ob)
    _stop(srv, th)
    _stop(osrv, oth)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
