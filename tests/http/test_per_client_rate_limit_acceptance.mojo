"""Acceptance tests for G7: a per-client rate limit enforced across workers.

Contract these tests lock (the builder implements it verbatim)
---------------------------------------------------------------

Import path: ``from flare.http import PerClientRateLimit, peer_ip_key``.

```mojo
def peer_ip_key(req: Request) raises -> String
    # The default key: the text of the peer IP only (no port), e.g.
    # "203.0.113.7" for a peer 203.0.113.7:5555.

struct PerClientRateLimit[Inner: Handler & Copyable](Copyable, Handler):
    def __init__(
        out self,
        var inner: Self.Inner,
        *,
        rate_per_sec: Int,
        burst: Int = 0,            # <= 0 means burst = rate_per_sec
        max_keys: Int = 10_000,
        key: def(Request) raises thin -> String = peer_ip_key,
    ) raises
    def serve(self, req: Request) raises -> Response
    def key_count(self) -> Int
        # Buckets currently held. Always <= max_keys, at every instant,
        # including while other threads are inside serve().
```

Semantics:

- One token bucket per key (``key(req)``), refilled at ``rate_per_sec``
  up to ``burst``. A request that finds a token is passed to the inner
  handler; one that does not is answered ``429`` with an empty body and
  a ``Retry-After`` header holding an integer number of seconds ``>= 1``,
  and the inner handler is not called.
- The handler is a handle: every copy (``.copy()``, or the per-worker
  ``H.copy()`` that ``HttpServer.serve(h, num_workers=N)`` makes) shares
  one bucket table, so the limit holds across all workers of a server.
  ``serve`` and ``key_count`` take ``self`` (read-only).
- The table never holds more than ``max_keys`` buckets. A full table
  may evict least-recently-used or refilled (expired) buckets; a bucket
  that has fully refilled must be evictable, so once every bucket has
  refilled a new key is admitted. When nothing can be evicted the
  request fails closed with ``429`` or ``503`` (empty body) and is
  never admitted. Which buckets count as evictable beyond that, sharding,
  and 429-vs-503 on that path are the builder's choice.
- ``max_keys <= 0`` fails closed: either the constructor raises, or no
  request is ever admitted.

Timing bounds use measured elapsed time: a key never gets more than
``burst + ceil(rate * elapsed) + SKEW`` admissions, ``SKEW = 2`` (one
token of clock rounding plus one in flight across workers).

The e2e script ``acceptance/G7/e2e.sh`` builds this file with
``-D ASSERT=all`` and runs it, so the stress tests run under full
assertions.
"""

from std.atomic import Atomic
from std.ffi import c_int, c_size_t, c_uint
from std.memory import Layout, Pointer, alloc, stack_allocation
from std.sys.info import CompilationTarget
from std.testing import assert_equal, assert_false, assert_true
from std.testing import TestSuite
from std.time import perf_counter_ns

from flare.http import (
    Handler,
    HttpServer,
    PerClientRateLimit,
    Request,
    Response,
    ok,
    peer_ip_key,
)
from flare.net import IpAddr, SocketAddr
from flare.net._libc import (
    AF_INET,
    MSG_NOSIGNAL,
    SOCK_STREAM,
    _bind,
    _close,
    _connect,
    _fill_sockaddr_in,
    _recv,
    _send,
    _socket,
    _strerror,
    get_errno,
)
from flare.runtime import libc_nanosleep_ms
from flare.runtime._thread import (
    ThreadHandle,
    _OpaquePtr,
    _null_ptr,
    current_thread_id,
)
from flare.utils import SIGKILL, exit, fork, kill, waitpid


comptime SKEW = 2


# ── Helpers ──────────────────────────────────────────────────────────────────


def _new_counters(n: Int) -> Int:
    var p = alloc(Layout[Int64](count=n)).unsafe_leak()
    for i in range(n):
        p.unsafe_offset(i).unsafe_write(Int64(0))
    return Int(p)


def _bump(counters: Int, idx: Int, n: Int = 1):
    if n == 0:
        return
    var cells = Pointer[Int64, MutUntrackedOrigin](unsafe_from_address=counters)
    var slot = cells.unsafe_offset(idx).unsafe_bitcast[Scalar[DType.int64]]()
    _ = Atomic[Int64].fetch_add(slot, Int64(n))


def _read(counters: Int, idx: Int) -> Int:
    var cells = Pointer[Int64, MutUntrackedOrigin](unsafe_from_address=counters)
    var slot = cells.unsafe_offset(idx).unsafe_bitcast[Scalar[DType.int64]]()
    return Int(Atomic[Int64].load(slot))


def _max_into(counters: Int, idx: Int, v: Int):
    var cells = Pointer[Int64, MutUntrackedOrigin](unsafe_from_address=counters)
    var slot = cells.unsafe_offset(idx).unsafe_bitcast[Scalar[DType.int64]]()
    while True:
        var cur = Atomic[Int64].load(slot)
        if Int64(v) <= cur:
            return
        if Atomic[Int64].compare_exchange(slot, cur, Int64(v)):
            return


def _ceil_div(a: Int, b: Int) -> Int:
    return (a + b - 1) // b


def _upper(burst: Int, rate: Int, elapsed_ns: Int) -> Int:
    """burst + ceil(rate * elapsed) + SKEW."""
    return burst + _ceil_div(rate * elapsed_ns, 1_000_000_000) + SKEW


def _is_digits(s: String) -> Bool:
    if s.byte_length() == 0:
        return False
    for b in s.as_bytes():
        if b < UInt8(ord("0")) or b > UInt8(ord("9")):
            return False
    return True


def _assert_clean_429(resp: Response) raises:
    """429, empty body, Retry-After = integer seconds >= 1."""
    assert_equal(resp.status, 429)
    assert_equal(len(resp.body), 0, "429 body must be empty")
    var ra = resp.headers.get("Retry-After")
    assert_true(_is_digits(ra), "Retry-After must be delta-seconds: " + ra)
    assert_true(Int(ra) >= 1, "Retry-After must be >= 1, got " + ra)


def _peer(ip: String, port: Int = 40000) raises -> SocketAddr:
    return SocketAddr(IpAddr(ip, False), UInt16(port))


def _req(peer: SocketAddr) -> Request:
    return Request(method=String("GET"), url=String("/"), peer=peer)


def _keyed(key: String) raises -> Request:
    """A request from one fixed peer whose limiter key comes from the
    ``x-client`` header (see ``_header_key``)."""
    var r = Request(
        method=String("GET"), url=String("/"), peer=_peer("192.0.2.1")
    )
    r.headers.set("x-client", key)
    return r^


def _header_key(req: Request) raises -> String:
    return req.headers.get("x-client")


struct _Counting(Copyable, Handler):
    """Inner handler: bumps a shared atomic counter, answers 200."""

    var calls: Int  # address of an Int64 cell

    def __init__(out self, calls: Int):
        self.calls = calls

    def serve(self, req: Request) raises -> Response:
        _bump(self.calls, 0)
        return ok("inner")


# ── Basic contract ───────────────────────────────────────────────────────────


def test_burst_then_429_without_running_inner() raises:
    """With burst=3 at 1/s: three 200s from the inner handler, then 429s with an
    empty body and Retry-After >= 1, and the inner handler never runs for
    a 429 (its counter stays at 3)."""
    var calls = _new_counters(1)
    var rl = PerClientRateLimit(
        _Counting(calls), rate_per_sec=1, burst=3, max_keys=1024
    )
    var p = _peer("203.0.113.7")
    for _ in range(3):
        var r = rl.serve(_req(p))
        assert_equal(r.status, 200)
        assert_equal(String(unsafe_from_utf8=r.body), "inner")
    for _ in range(5):
        _assert_clean_429(rl.serve(_req(p)))
    assert_equal(_read(calls, 0), 3, "inner ran for a rejected request")


def test_retry_after_is_honoured() raises:
    """At 10/s with burst 1 the next token is 100 ms away, so Retry-After
    is 1 (ceil to whole seconds, never 0) and waiting that long admits."""
    var calls = _new_counters(1)
    var rl = PerClientRateLimit(
        _Counting(calls), rate_per_sec=10, burst=1, max_keys=1024
    )
    var p = _peer("203.0.113.8")
    assert_equal(rl.serve(_req(p)).status, 200)
    var r = rl.serve(_req(p))
    _assert_clean_429(r)
    var ra = Int(r.headers.get("Retry-After"))
    assert_true(
        ra <= 2, "Retry-After far beyond the refill time: " + String(ra)
    )
    _ = libc_nanosleep_ms(ra * 1000)
    assert_equal(
        rl.serve(_req(p)).status, 200, "not admitted after Retry-After"
    )


def test_copies_share_buckets() raises:
    """A copy (what each worker gets) spends from the same bucket."""
    var calls = _new_counters(1)
    var rl = PerClientRateLimit(
        _Counting(calls), rate_per_sec=1, burst=2, max_keys=1024
    )
    var w2 = rl.copy()
    var p = _peer("203.0.113.9")
    assert_equal(rl.serve(_req(p)).status, 200)
    assert_equal(w2.serve(_req(p)).status, 200)
    _assert_clean_429(rl.serve(_req(p)))
    _assert_clean_429(w2.serve(_req(p)))
    assert_equal(_read(calls, 0), 2)


def test_default_key_is_peer_ip_text() raises:
    assert_equal(peer_ip_key(_req(_peer("203.0.113.7", 5555))), "203.0.113.7")
    assert_equal(peer_ip_key(_req(_peer("198.51.100.9", 1))), "198.51.100.9")


def test_two_peers_each_get_their_own_budget() raises:
    """Default key: draining one peer IP leaves another's burst intact."""
    var calls = _new_counters(1)
    var rl = PerClientRateLimit(
        _Counting(calls), rate_per_sec=1, burst=5, max_keys=1024
    )
    var a = _peer("203.0.113.7")
    var b = _peer("198.51.100.9")
    var ok_a = 0
    for _ in range(8):
        if rl.serve(_req(a)).status == 200:
            ok_a += 1
    var ok_b = 0
    for _ in range(8):
        if rl.serve(_req(b)).status == 200:
            ok_b += 1
    assert_true(ok_a >= 5 and ok_a <= 6, "peer a admitted " + String(ok_a))
    assert_true(ok_b >= 5 and ok_b <= 6, "peer b admitted " + String(ok_b))


def test_default_key_ignores_peer_port() raises:
    """New connections from one IP (new source ports) share one bucket."""
    var calls = _new_counters(1)
    var rl = PerClientRateLimit(
        _Counting(calls), rate_per_sec=1, burst=2, max_keys=1024
    )
    assert_equal(rl.serve(_req(_peer("203.0.113.7", 1001))).status, 200)
    assert_equal(rl.serve(_req(_peer("203.0.113.7", 1002))).status, 200)
    _assert_clean_429(rl.serve(_req(_peer("203.0.113.7", 1003))))


def test_custom_key_function() raises:
    """A key function (here: a header) splits one peer into two clients,
    each with its own full budget."""
    var calls = _new_counters(1)
    var rl = PerClientRateLimit(
        _Counting(calls),
        rate_per_sec=1,
        burst=3,
        max_keys=1024,
        key=_header_key,
    )
    for _ in range(3):
        assert_equal(rl.serve(_keyed("alice")).status, 200)
    _assert_clean_429(rl.serve(_keyed("alice")))
    for _ in range(3):
        assert_equal(rl.serve(_keyed("bob")).status, 200)
    _assert_clean_429(rl.serve(_keyed("bob")))
    assert_equal(_read(calls, 0), 6)


def test_max_keys_zero_fails_closed() raises:
    """``max_keys=0`` can hold no bucket: the constructor raises, or every
    request is refused (429/503, empty body) without running the inner."""
    var calls = _new_counters(1)
    var violation = String("")
    var constructed = False
    try:
        var rl = PerClientRateLimit(
            _Counting(calls), rate_per_sec=100, burst=100, max_keys=0
        )
        constructed = True
        for i in range(20):
            var r = rl.serve(_req(_peer("203.0.113." + String(i + 1))))
            if r.status != 429 and r.status != 503:
                violation = "max_keys=0 admitted: " + String(r.status)
            elif len(r.body) != 0:
                violation = "max_keys=0 refusal has a body"
            elif rl.key_count() > 0:
                violation = "max_keys=0 holds a bucket"
    except e:
        if constructed:
            violation = "serve raised with max_keys=0: " + String(e)
    assert_equal(violation, "", violation)
    assert_equal(_read(calls, 0), 0, "inner ran with max_keys=0")


# ── Bucket-table cap ─────────────────────────────────────────────────────────


struct _Rng(Movable):
    var s: UInt64

    def __init__(out self, seed: UInt64):
        self.s = seed * 0x9E3779B97F4A7C15 + 0x2545F4914F6CDD1D

    def next(mut self) -> Int:
        self.s ^= self.s << 13
        self.s ^= self.s >> 7
        self.s ^= self.s << 17
        return Int(self.s >> 1)


def test_prop_key_count_never_exceeds_max_keys() raises:
    """Property over random key streams (6 seeds, several caps): after
    every request ``key_count() <= max_keys``; every answer is 200, 429 or
    503; every non-200 has an empty body; the inner ran exactly once per
    200. Non-vacuity: the table fills to at least half the cap."""
    var caps = [1, 3, 8, 32]
    for ci in range(len(caps)):
        var cap = caps[ci]
        for seed in range(6):
            var calls = _new_counters(1)
            var rl = PerClientRateLimit(
                _Counting(calls),
                rate_per_sec=1,
                burst=1 + seed % 3,
                max_keys=cap,
                key=_header_key,
            )
            var rng = _Rng(UInt64(seed * 97 + cap))
            var admitted = 0
            var max_seen = 0
            for _ in range(600):
                var k = rng.next() % (cap * 8 + 5)
                var r = rl.serve(_keyed(String("k", k)))
                if r.status == 200:
                    admitted += 1
                else:
                    assert_true(
                        r.status == 429 or r.status == 503,
                        "unexpected status " + String(r.status),
                    )
                    assert_equal(len(r.body), 0, "non-200 must be empty")
                var n = rl.key_count()
                assert_true(
                    n <= cap,
                    String("key_count ", n, " > max_keys ", cap),
                )
                if n > max_seen:
                    max_seen = n
            assert_equal(_read(calls, 0), admitted, "inner calls != 200s")
            assert_true(
                max_seen * 2 >= cap, "table never filled: " + String(max_seen)
            )


def test_full_table_admits_new_keys_once_buckets_refill() raises:
    """32 keys into an 8-bucket table fill it with drained buckets (each
    answer 200, 429 or 503). Once every bucket has refilled (50/s, burst
    1: 20 ms; we wait 60 ms before each new key) refilled buckets are
    evictable, so each of 8 brand-new keys is admitted and the cap holds.
    The wait is per key, so it holds for a sharded table too."""
    var calls = _new_counters(1)
    var rl = PerClientRateLimit(
        _Counting(calls), rate_per_sec=50, burst=1, max_keys=8, key=_header_key
    )
    for i in range(32):
        var s = rl.serve(_keyed(String("old", i))).status
        assert_true(s == 200 or s == 429 or s == 503, String("status ", s))
        assert_true(rl.key_count() <= 8)
    for i in range(8):
        _ = libc_nanosleep_ms(60)
        var r = rl.serve(_keyed(String("new", i)))
        assert_equal(r.status, 200, String("new key ", i, " not admitted"))
        assert_true(rl.key_count() <= 8, "cap exceeded on eviction")


def test_full_table_of_drained_buckets_never_over_admits() raises:
    """A 4-key table at 1/s, burst 1. Four keys drain; a stream of new keys
    may each be admitted at most once (evicting an LRU bucket) or refused
    (fail closed, 429/503); the cap holds throughout and a key that is
    refused never reaches the inner handler."""
    var calls = _new_counters(1)
    var rl = PerClientRateLimit(
        _Counting(calls), rate_per_sec=1, burst=1, max_keys=4, key=_header_key
    )
    var admitted = 0
    for i in range(4):
        if rl.serve(_keyed(String("d", i))).status == 200:
            admitted += 1
    for i in range(64):
        var r = rl.serve(_keyed(String("n", i)))
        if r.status == 200:
            admitted += 1
        else:
            assert_true(r.status == 429 or r.status == 503)
            assert_equal(len(r.body), 0)
        assert_true(rl.key_count() <= 4)
    assert_equal(_read(calls, 0), admitted)


# ── Concurrency (8 OS threads on copies of one limiter) ─────────────────────

comptime _T = 8
comptime _CHURN_OPS = 4000
comptime _CHURN_CAP = 64
comptime _CHURN_KEYS = 1000

# counters: [0] inner calls, [1] 200s, [2] 429s, [3] 503s, [4] failures,
# [5] max key_count seen, [6..] per-hot-key 200s.
comptime _C_INNER = 0
comptime _C_OK = 1
comptime _C_429 = 2
comptime _C_503 = 3
comptime _C_FAIL = 4
comptime _C_MAX = 5
comptime _C_HOT = 6


struct _StressArg(Movable):
    var rl: PerClientRateLimit[_Counting]
    var tid: Int
    var counters: Int
    var keys: Int
    var ops: Int
    var deadline_ns: Int
    var cap: Int

    def __init__(
        out self,
        var rl: PerClientRateLimit[_Counting],
        tid: Int,
        counters: Int,
        keys: Int,
        ops: Int,
        deadline_ns: Int,
        cap: Int,
    ):
        self.rl = rl^
        self.tid = tid
        self.counters = counters
        self.keys = keys
        self.ops = ops
        self.deadline_ns = deadline_ns
        self.cap = cap


def _stress_worker(arg: _OpaquePtr) -> _OpaquePtr:
    """Random keys on a shared limiter until ``ops`` requests are done or
    ``deadline_ns`` passes (whichever is first; 0 = no deadline). Takes
    ownership of its copy, so the copy is dropped on this thread."""
    var p = Pointer[UInt8, MutUntrackedOrigin](
        unsafe_from_address=Int(arg)
    ).unsafe_bitcast[_StressArg]()
    var a = p.unsafe_take_pointee()
    p.unsafe_free()
    var rng = _Rng(UInt64(500 + a.tid))
    var i = 0
    while i < a.ops:
        if a.deadline_ns > 0 and Int(perf_counter_ns()) >= a.deadline_ns:
            break
        i += 1
        var k = rng.next() % a.keys
        try:
            var r = a.rl.serve(_keyed(String("c", k)))
            if r.status == 200:
                _bump(a.counters, _C_OK)
                _bump(a.counters, _C_HOT + k)
            elif r.status == 429 and len(r.body) == 0:
                _bump(a.counters, _C_429)
            elif r.status == 503 and len(r.body) == 0:
                _bump(a.counters, _C_503)
            else:
                _bump(a.counters, _C_FAIL)
        except:
            _bump(a.counters, _C_FAIL)
        var n = a.rl.key_count()
        _max_into(a.counters, _C_MAX, n)
        if n > a.cap or n < 0:
            _bump(a.counters, _C_FAIL)
    return _null_ptr()


def _run_threads(
    rl: PerClientRateLimit[_Counting],
    counters: Int,
    keys: Int,
    ops: Int,
    deadline_ns: Int,
    cap: Int,
) raises:
    var hs = List[ThreadHandle]()
    for t in range(_T):
        var arg = alloc(Layout[_StressArg](count=1)).unsafe_leak()
        arg.unsafe_write(
            _StressArg(rl.copy(), t, counters, keys, ops, deadline_ns, cap)
        )
        hs.append(
            ThreadHandle.spawn_os[_stress_worker](
                _OpaquePtr(unsafe_from_address=Int(arg))
            )
        )
    for i in range(len(hs)):
        hs[i].join()


def test_stress_key_churn_cap_holds_no_corruption() raises:
    """8 threads x 4000 requests over 1000 keys into a 64-bucket table
    (constant eviction). No request raises or gets a malformed answer,
    key_count() never exceeds 64 at any sample, the inner ran exactly once
    per 200, and once the buckets have refilled (20/s, burst 2: 100 ms;
    we wait 200 ms) the limiter admits and limits a fresh key."""
    var counters = _new_counters(_C_HOT + _CHURN_KEYS)
    var rl = PerClientRateLimit(
        _Counting(counters),  # inner counts into slot 0
        rate_per_sec=20,
        burst=2,
        max_keys=_CHURN_CAP,
        key=_header_key,
    )
    _run_threads(rl, counters, _CHURN_KEYS, _CHURN_OPS, 0, _CHURN_CAP)
    var oks = _read(counters, _C_OK)
    var rejected = _read(counters, _C_429) + _read(counters, _C_503)
    assert_equal(_read(counters, _C_FAIL), 0, "raise, bad answer or cap breach")
    assert_equal(oks + rejected, _T * _CHURN_OPS, "lost requests")
    assert_equal(_read(counters, _C_INNER), oks, "inner calls != 200s")
    assert_true(oks > 0 and rejected > 0, "stress must see both outcomes")
    assert_true(_read(counters, _C_MAX) <= _CHURN_CAP)
    assert_true(rl.key_count() <= _CHURN_CAP)
    # Still usable: a fresh key drains as expected.
    _ = libc_nanosleep_ms(200)
    assert_equal(rl.serve(_keyed("after")).status, 200)
    assert_equal(rl.serve(_keyed("after")).status, 200)
    _assert_clean_429(rl.serve(_keyed("after")))


def test_stress_hot_keys_no_double_spend() raises:
    """8 threads hammer 4 keys (table far from full) for 300 ms at 100/s,
    burst 10. Each key is admitted at least ``burst`` times and at most
    ``burst + ceil(rate * elapsed) + SKEW``: a lost update would over-admit,
    a stuck bucket under-admit."""
    comptime KEYS = 4
    comptime RATE = 100
    comptime BURST = 10
    var counters = _new_counters(_C_HOT + KEYS)
    var rl = PerClientRateLimit(
        _Counting(counters),
        rate_per_sec=RATE,
        burst=BURST,
        max_keys=1024,
        key=_header_key,
    )
    var start = Int(perf_counter_ns())
    _run_threads(rl, counters, KEYS, 1 << 40, start + 300_000_000, 1024)
    var elapsed = Int(perf_counter_ns()) - start
    assert_equal(_read(counters, _C_FAIL), 0)
    assert_equal(_read(counters, _C_INNER), _read(counters, _C_OK))
    var hi = _upper(BURST, RATE, elapsed)
    for k in range(KEYS):
        var n = _read(counters, _C_HOT + k)
        assert_true(n >= BURST, String("key ", k, " under-admitted: ", n))
        assert_true(
            n <= hi, String("key ", k, " admitted ", n, " > bound ", hi)
        )


# ── Multi-worker server: one client over 16 connections ──────────────────────

comptime _WORKERS = 8
comptime _RATE = 10
comptime _BURST = 10


struct _WorkerInner(Copyable, Handler):
    def __init__(out self):
        pass

    def serve(self, req: Request) raises -> Response:
        return ok(String("ok|", Int(current_thread_id())))


struct _App(Copyable, Handler):
    """``/who`` skips the limiter and names the worker; anything else goes
    through ``PerClientRateLimit`` keyed by the default peer IP."""

    var limited: PerClientRateLimit[_WorkerInner]

    def __init__(out self) raises:
        self.limited = PerClientRateLimit(
            _WorkerInner(), rate_per_sec=_RATE, burst=_BURST, max_keys=1024
        )

    def serve(self, req: Request) raises -> Response:
        if req.url == "/who":
            return ok(String("who|", Int(current_thread_id())))
        return self.limited.serve(req)


struct _Conn(Movable):
    """A keep-alive HTTP/1.1 connection with a carry-over read buffer."""

    var fd: c_int
    var buf: List[UInt8]

    def __init__(out self, port: UInt16, src_last_octet: Int = 1) raises:
        self.fd = _socket(AF_INET, SOCK_STREAM, c_int(0))
        self.buf = List[UInt8]()
        if self.fd < c_int(0):
            raise Error("socket() failed: " + _strerror(get_errno().value))
        var ip = stack_allocation[4, UInt8]()
        (ip.unsafe_offset(0)).unsafe_write(UInt8(127))
        (ip.unsafe_offset(1)).unsafe_write(UInt8(0))
        (ip.unsafe_offset(2)).unsafe_write(UInt8(0))
        var sa = stack_allocation[16, UInt8]()
        for i in range(16):
            (sa.unsafe_offset(i)).unsafe_write(UInt8(0))
        if src_last_octet != 1:
            (ip.unsafe_offset(3)).unsafe_write(UInt8(src_last_octet))
            _fill_sockaddr_in(sa, UInt16(0), ip)
            if _bind(self.fd, sa, c_uint(16)) < c_int(0):
                var m = _strerror(get_errno().value)
                _ = _close(self.fd)
                raise Error("bind source failed: " + m)
        (ip.unsafe_offset(3)).unsafe_write(UInt8(1))
        _fill_sockaddr_in(sa, port, ip)
        if _connect(self.fd, sa, c_uint(16)) < c_int(0):
            var m = _strerror(get_errno().value)
            _ = _close(self.fd)
            raise Error("connect failed: " + m)

    def __deinit__(deinit self):
        _ = _close(self.fd)

    def get(mut self, target: String) raises -> Tuple[Int, String, String]:
        """Send one GET, return (status, raw head, body)."""
        var req = String("GET ", target, " HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        var rc = _send(
            self.fd,
            req.unsafe_ptr(),
            c_size_t(req.byte_length()),
            c_int(MSG_NOSIGNAL),
        )
        if Int(rc) != req.byte_length():
            raise Error("send() short-write")
        var head_end = -1
        while head_end < 0:
            head_end = self._find_crlf2()
            if head_end < 0:
                self._fill()
        var head = String(unsafe_from_utf8=self.buf[:head_end])
        var lower = head.lower()
        var clen = 0
        var ci = lower.find("content-length:")
        if ci >= 0:
            var e = lower.find("\r\n", ci)
            if e < 0:
                e = lower.byte_length()
            clen = Int(String(lower[byte = ci + 15 : e]).strip())
        var total = head_end + 4 + clen
        while len(self.buf) < total:
            self._fill()
        var body = String(unsafe_from_utf8=self.buf[head_end + 4 : total])
        var rest = List[UInt8]()
        for i in range(total, len(self.buf)):
            rest.append(self.buf[i])
        self.buf = rest^
        var status = Int(String(head[byte=9:12]))
        return (status, head^, body^)

    def _find_crlf2(self) -> Int:
        for i in range(len(self.buf) - 3):
            if (
                self.buf[i] == 13
                and self.buf[i + 1] == 10
                and self.buf[i + 2] == 13
                and self.buf[i + 3] == 10
            ):
                return i
        return -1

    def _fill(mut self) raises:
        var tmp = stack_allocation[4096, UInt8]()
        var n = _recv(self.fd, tmp, c_size_t(4096), c_int(0))
        if Int(n) <= 0:
            raise Error("connection closed mid-response")
        for i in range(Int(n)):
            self.buf.append(tmp[unsafe_offset=i])


def _wait_ready(port: UInt16) raises:
    for _ in range(200):
        try:
            var c = _Conn(port)
            if c.get("/who")[0] == 200:
                return
        except:
            _ = libc_nanosleep_ms(30)
    raise Error("multi-worker server never became ready")


def _assert_raw_429(head: String, body: String) raises:
    var lower = head.lower()
    assert_equal(body.byte_length(), 0, "429 body must be empty")
    assert_true(lower.find("content-length: 0") >= 0, "429 needs CL: 0")
    var ri = lower.find("retry-after:")
    assert_true(ri >= 0, "429 without Retry-After")
    var e = lower.find("\r\n", ri)
    if e < 0:
        e = lower.byte_length()
    var v = String(String(lower[byte = ri + 12 : e]).strip())
    assert_true(_is_digits(v) and Int(v) >= 1, "bad Retry-After: " + v)
    assert_true(head.find("127.0.0.1") < 0, "429 leaks the client key")


def test_multi_worker_one_client_16_connections_shares_one_budget() raises:
    """8 workers, rate 10/s, burst 10, default (peer IP) key. 16 keep-alive
    connections are shown to land on >= 2 workers (via the unlimited
    ``/who``), then one client sends 200 requests paced over ~1 s across
    them. Non-429 answers are between ``burst + rate*elapsed/2`` and
    ``burst + ceil(rate*elapsed) + SKEW`` (about 20); per-worker buckets
    would admit far more. Every 429 is clean on the wire. Afterwards a
    second client (source 127.0.0.2) still gets its own full burst."""
    comptime if not CompilationTarget.is_linux():
        return
    var srv = HttpServer.bind(SocketAddr.localhost(0))
    var port = UInt16(srv.local_addr().port)
    var pid = fork()
    if pid == 0:
        try:
            srv.serve(_App(), num_workers=_WORKERS, pin_cores=False)
        except:
            pass
        exit()
    try:
        _wait_ready(port)
        var conns = List[_Conn]()
        var workers = List[String]()
        for _ in range(16):
            conns.append(_Conn(port))
            var r = conns[len(conns) - 1].get("/who")
            assert_equal(r[0], 200)
            if r[2] not in workers:
                workers.append(r[2])
        assert_true(len(workers) >= 2, "16 connections hit a single worker")

        var admitted = 0
        var admitted_workers = List[String]()
        var start = Int(perf_counter_ns())
        for i in range(200):
            var due = start + i * 5_000_000
            while Int(perf_counter_ns()) < due:
                _ = libc_nanosleep_ms(1)
            var r = conns[i % 16].get("/limited")
            if r[0] == 429:
                _assert_raw_429(r[1], r[2])
            else:
                assert_equal(r[0], 200, "unexpected status")
                admitted += 1
                if r[2] not in admitted_workers:
                    admitted_workers.append(r[2])
        var elapsed = Int(perf_counter_ns()) - start
        var hi = _upper(_BURST, _RATE, elapsed)
        var lo = _BURST + (_RATE * elapsed) // 2_000_000_000
        assert_true(
            admitted <= hi,
            String("admitted ", admitted, " > bound ", hi, " (per-worker?)"),
        )
        assert_true(
            admitted >= lo, String("admitted ", admitted, " < floor ", lo)
        )
        assert_true(
            len(admitted_workers) >= 2,
            "admissions all came from one worker; not cross-worker",
        )

        # Second client, different peer IP: its own full burst.
        var c2 = _Conn(port, src_last_octet=2)
        var ok2 = 0
        for _ in range(_BURST):
            if c2.get("/limited")[0] == 200:
                ok2 += 1
        assert_equal(ok2, _BURST, "second client did not get its own budget")
    finally:
        _ = kill(pid, SIGKILL)
        waitpid(pid)
        srv.close()


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
