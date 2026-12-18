"""Tests for a cross-worker TTL cache (``SharedCache``).

Contract these tests pin
------------------------

Import path: ``from flare.runtime import SharedCache``.

``SharedCache`` is a *handle*: ``Copyable``, and every copy (``.copy()``,
or the per-worker ``H.copy()`` that ``HttpServer.serve(h, num_workers=N)``
makes of a handler that holds one) shares one store. The store lives
until the last copy is dropped, from whichever thread drops it.

```mojo
SharedCache(*, max_entries: Int, max_bytes: Int) raises
    # raises when max_entries <= 0 or max_bytes <= 0 (fail closed)
def put(self, key: String, value: <List[UInt8] or Span[UInt8, _]>,
        ttl_ms: Int) [raises] -> Bool
    # True: stored (replacing any previous value for key).
    # False: rejected, nothing stored -- ttl_ms <= 0, or the value alone
    #        is larger than max_bytes. A rejected put leaves an older
    #        value for the key unreadable too (it does not resurrect it).
def get(self, key: String, mut out: List[UInt8]) [raises] -> Bool
    # True on a hit: ``out`` holds exactly the stored value (anything
    # ``out`` held before is replaced, never appended to or leaked).
    # False on a miss (absent, expired, invalidated or evicted).
def invalidate(self, key: String) [raises]
    # After it returns, get(key) misses on every copy / worker until
    # the next put. The return value (if any) is not asserted.
```

All three operations take ``self`` (read-only), because a ``Handler``
only gets ``serve(self, ...)``. Values are copied in and copied out;
no Mojo-managed object crosses threads (docs/concurrency.md).

Bounds: at every instant the number of retrievable entries is
``<= max_entries`` and the sum of their value lengths is
``<= max_bytes``. A put that fits evicts as needed and is then a hit
for the same thread (the newest entry is never the one dropped). How
the store is sharded, and whether caps are split per shard, is left
to the implementation: tests only use ``max_entries >= 16`` and values no
larger than ``max_bytes / 16``.

TTL is in milliseconds against a monotonic clock: once ``ttl_ms`` (plus
a 2 ms clock-granularity allowance) has elapsed since ``put`` returned,
``get`` misses.

What each test proves is in its docstring. Build it with
``-D ASSERT=all`` so the stress test runs under full assertions.
"""

from std.atomic import Atomic
from std.ffi import c_int, c_size_t, c_uint
from std.memory import Layout, Pointer, alloc, stack_allocation
from std.testing import assert_equal, assert_false, assert_raises, assert_true
from std.testing import TestSuite

from flare.http import HttpServer, Handler, Request, Response, ok
from flare.net import SocketAddr
from flare.net._libc import (
    AF_INET,
    MSG_NOSIGNAL,
    SOCK_STREAM,
    _close,
    _connect,
    _fill_sockaddr_in,
    _recv,
    _send,
    _socket,
    _strerror,
    get_errno,
)
from flare.runtime import SharedCache, libc_nanosleep_ms, monotonic_now_ms
from flare.runtime._thread import (
    ThreadHandle,
    _OpaquePtr,
    _null_ptr,
    current_thread_id,
)
from flare.utils import SIGKILL, exit, fork, kill, waitpid


# ── Helpers ──────────────────────────────────────────────────────────────────


def _bytes(s: String) -> List[UInt8]:
    var out = List[UInt8](capacity=s.byte_length())
    for b in s.as_bytes():
        out.append(b)
    return out^


def _filled(n: Int, seed: Int) -> List[UInt8]:
    var out = List[UInt8](capacity=n)
    for i in range(n):
        out.append(UInt8((seed * 31 + i * 7) & 0xFF))
    return out^


def _same(a: List[UInt8], b: List[UInt8]) -> Bool:
    if len(a) != len(b):
        return False
    for i in range(len(a)):
        if a[i] != b[i]:
            return False
    return True


def _sleep_until(deadline_ms: Int):
    while monotonic_now_ms() < deadline_ms:
        _ = libc_nanosleep_ms(1)


struct _Rng(Movable):
    var s: UInt64

    def __init__(out self, seed: UInt64):
        self.s = seed * 0x9E3779B97F4A7C15 + 0x2545F4914F6CDD1D

    def next(mut self) -> Int:
        self.s ^= self.s << 13
        self.s ^= self.s >> 7
        self.s ^= self.s << 17
        return Int(self.s >> 1)


# ── Basic contract (non-vacuity) ─────────────────────────────────────────────


def test_put_then_get_hits_with_exact_value() raises:
    """A put that fits is immediately a hit carrying exactly the value; a
    never-put key misses. Rules out a cache that never stores anything."""
    var c = SharedCache(max_entries=64, max_bytes=64 * 1024)
    var out = List[UInt8]()
    assert_false(c.get("absent", out), "never-put key must miss")
    assert_true(c.put("row:1", _bytes("hello, world"), 60_000))
    assert_true(c.get("row:1", out), "fresh put must hit")
    assert_true(_same(out, _bytes("hello, world")))


def test_get_replaces_out_buffer_contents() raises:
    """A reused ``out`` buffer never exposes its previous bytes: a hit
    replaces them with exactly the stored value (constraint 3)."""
    var c = SharedCache(max_entries=16, max_bytes=4096)
    assert_true(c.put("k", _bytes("abc"), 60_000))
    var out = _filled(200, 9)
    assert_true(c.get("k", out))
    assert_equal(len(out), 3)
    assert_true(_same(out, _bytes("abc")))


def test_put_replaces_previous_value() raises:
    """A second put for the same key replaces the value (no stale read)."""
    var c = SharedCache(max_entries=16, max_bytes=4096)
    assert_true(c.put("k", _bytes("first-value"), 60_000))
    assert_true(c.put("k", _bytes("v2"), 60_000))
    var out = List[UInt8]()
    assert_true(c.get("k", out))
    assert_true(_same(out, _bytes("v2")))


def test_empty_value_is_a_hit() raises:
    """An empty value is data, not absence."""
    var c = SharedCache(max_entries=16, max_bytes=4096)
    assert_true(c.put("e", List[UInt8](), 60_000))
    var out = _filled(4, 1)
    assert_true(c.get("e", out))
    assert_equal(len(out), 0)


def test_invalid_config_is_rejected() raises:
    """Zero/negative caps fail closed at construction."""
    with assert_raises():
        _ = SharedCache(max_entries=0, max_bytes=1024)
    with assert_raises():
        _ = SharedCache(max_entries=16, max_bytes=0)
    with assert_raises():
        _ = SharedCache(max_entries=-1, max_bytes=-1)


def test_nonpositive_ttl_is_rejected() raises:
    """``ttl_ms <= 0`` is rejected and stores nothing; it also does not
    leave an older value readable."""
    var c = SharedCache(max_entries=16, max_bytes=4096)
    var out = List[UInt8]()
    assert_false(c.put("z", _bytes("x"), 0))
    assert_false(c.get("z", out))
    assert_false(c.put("z", _bytes("x"), -5))
    assert_false(c.get("z", out))


def test_oversized_value_is_rejected() raises:
    """A value larger than ``max_bytes`` is rejected (fail closed), is not
    retrievable, and does not resurrect an older value for the key."""
    var c = SharedCache(max_entries=16, max_bytes=1024)
    var out = List[UInt8]()
    assert_false(c.put("big", _filled(1025, 3), 60_000))
    assert_false(c.get("big", out))
    assert_true(c.put("big2", _bytes("small"), 60_000))
    assert_false(c.put("big2", _filled(4096, 4), 60_000))
    assert_false(c.get("big2", out), "rejected put must not leave old value")


def test_copies_share_one_store_and_outlive_original() raises:
    """Copies of the handle share a store, and the store survives the
    original handle being dropped."""
    var a = SharedCache(max_entries=16, max_bytes=4096)
    var b = a.copy()
    assert_true(a.put("shared", _bytes("1"), 60_000))
    var out = List[UInt8]()
    assert_true(b.get("shared", out), "put via one copy is a hit on another")
    _ = b.invalidate("shared")
    assert_false(a.get("shared", out), "invalidate via one copy is seen by all")
    assert_true(b.put("later", _bytes("2"), 60_000))
    _ = a^
    assert_true(b.get("later", out), "store must outlive the dropped copy")
    assert_true(_same(out, _bytes("2")))


# ── Property tests ───────────────────────────────────────────────────────────


def test_prop_entry_never_returned_after_ttl() raises:
    """Property: for random keys and TTLs, once ``ttl_ms + 2`` ms have
    elapsed since ``put`` returned, ``get`` misses. Long-TTL entries
    put at the same time are still hits (non-vacuity)."""
    var c = SharedCache(max_entries=256, max_bytes=256 * 1024)
    var rng = _Rng(7)
    var out = List[UInt8]()
    for round in range(6):
        var put_at = List[Int]()
        var ttls = List[Int]()
        for i in range(16):
            var ttl = 1 + rng.next() % 40
            var key = String("t", round, ":", i)
            assert_true(c.put(key, _filled(1 + i, i), ttl))
            put_at.append(monotonic_now_ms())
            ttls.append(ttl)
        assert_true(c.put(String("long", round), _bytes("L"), 60_000))
        # Probe repeatedly while entries expire one by one.
        var deadline = monotonic_now_ms() + 60
        while monotonic_now_ms() < deadline:
            for i in range(16):
                var key = String("t", round, ":", i)
                var before = monotonic_now_ms()
                var hit = c.get(key, out)
                if hit and before >= put_at[i] + ttls[i] + 2:
                    raise Error(
                        String(
                            "entry ",
                            key,
                            " returned ",
                            before - put_at[i],
                            " ms after put with ttl_ms=",
                            ttls[i],
                        )
                    )
                if hit:
                    assert_true(_same(out, _filled(1 + i, i)))
            _ = libc_nanosleep_ms(1)
        for i in range(16):
            assert_false(c.get(String("t", round, ":", i), out))
        assert_true(c.get(String("long", round), out), "long TTL must survive")


def test_ttl_expiry_then_put_again_hits() raises:
    """An expired key can be put again and is a hit with the new value."""
    var c = SharedCache(max_entries=16, max_bytes=4096)
    var out = List[UInt8]()
    assert_true(c.put("tok", _bytes("old"), 5))
    var done = monotonic_now_ms()
    _sleep_until(done + 5 + 3)
    assert_false(c.get("tok", out))
    assert_true(c.put("tok", _bytes("new"), 60_000))
    assert_true(c.get("tok", out))
    assert_true(_same(out, _bytes("new")))


def _probe(
    c: SharedCache, nkeys: Int, max_entries: Int, max_bytes: Int
) raises -> Int:
    """Probe every key ever used; assert the caps on what is retrievable.
    Returns the number of hits."""
    var out = List[UInt8]()
    var hits = 0
    var total = 0
    for k in range(nkeys):
        if c.get(String("p", k), out):
            hits += 1
            total += len(out)
    if hits > max_entries:
        raise Error(String("entry cap exceeded: ", hits, " > ", max_entries))
    if total > max_bytes:
        raise Error(String("byte cap exceeded: ", total, " > ", max_bytes))
    return hits


def test_prop_entry_and_byte_caps_never_exceeded() raises:
    """Property: under a random put/get/invalidate sequence over more keys
    than fit (by count and by bytes), the retrievable set never exceeds
    either cap; each put that fits is immediately a hit; every hit carries
    the latest value put for that key (model check)."""
    comptime NKEYS = 96
    var configs = List[Tuple[Int, Int]]()
    configs.append((16, 1 << 20))  # entry cap binds
    configs.append((1024, 4096))  # byte cap binds
    configs.append((24, 3000))  # both near
    for ci in range(len(configs)):
        var max_entries = configs[ci][0]
        var max_bytes = configs[ci][1]
        var c = SharedCache(max_entries=max_entries, max_bytes=max_bytes)
        var rng = _Rng(UInt64(100 + ci))
        var latest = List[Int]()  # model: version of latest put, -1 = none
        for _ in range(NKEYS):
            latest.append(-1)
        var out = List[UInt8]()
        for step in range(3000):
            var k = rng.next() % NKEYS
            var key = String("p", k)
            var op = rng.next() % 10
            if op < 5:
                var ver = step
                var n = 1 + (k * 13 + ver) % 48
                assert_true(c.put(key, _filled(n, k * 100_003 + ver), 60_000))
                latest[k] = ver
                assert_true(c.get(key, out), "a put that fits must then hit")
            elif op < 9:
                if c.get(key, out):
                    if latest[k] < 0:
                        raise Error("hit on a key that is not live: " + key)
                    var ver = latest[k]
                    var n = 1 + (k * 13 + ver) % 48
                    if not _same(out, _filled(n, k * 100_003 + ver)):
                        raise Error("stale or corrupt value for " + key)
            else:
                _ = c.invalidate(key)
                latest[k] = -1
                assert_false(c.get(key, out), "get after invalidate must miss")
            if step % 50 == 0:
                _ = _probe(c, NKEYS, max_entries, max_bytes)
        var hits = _probe(c, NKEYS, max_entries, max_bytes)
        assert_true(hits > 0, "cache must retain something")


def test_prop_get_after_invalidate_misses() raises:
    """Property: for random keys, after ``invalidate`` the key misses until
    re-put, while other keys are unaffected."""
    var c = SharedCache(max_entries=128, max_bytes=128 * 1024)
    var rng = _Rng(42)
    var out = List[UInt8]()
    for k in range(64):
        assert_true(c.put(String("i", k), _filled(8, k), 60_000))
    var gone = List[Bool]()
    for _ in range(64):
        gone.append(False)
    for _ in range(200):
        var k = rng.next() % 64
        _ = c.invalidate(String("i", k))
        gone[k] = True
        assert_false(c.get(String("i", k), out))
        var j = rng.next() % 64
        if not gone[j]:
            assert_true(c.get(String("i", j), out), "other keys unaffected")
            assert_true(_same(out, _filled(8, j)))
    # Invalidating an absent key is harmless.
    _ = c.invalidate("never-put")
    assert_false(c.get("never-put", out))
    # Re-put after invalidate hits again.
    assert_true(c.put("i0", _bytes("back"), 60_000))
    assert_true(c.get("i0", out))


# ── Concurrent stress (meant for -D ASSERT=all) ─────────────────────────────

comptime _S_THREADS = 8
comptime _S_OPS = 20_000
comptime _S_KEYS = 48
comptime _S_MAX_ENTRIES = 40
comptime _S_MAX_BYTES = 1536


def _s_len(key_id: Int, ver: Int) -> Int:
    return 5 + (key_id * 37 + ver) % 75


def _s_value(key_id: Int, ver: Int) -> List[UInt8]:
    """Self-describing value: byte 0 = key id, bytes 1..4 = version (LE),
    the rest a pattern of (key, version). A torn, mixed or cross-key read
    fails ``_s_check``."""
    var n = _s_len(key_id, ver)
    var v = List[UInt8](capacity=n)
    v.append(UInt8(key_id))
    v.append(UInt8(ver & 0xFF))
    v.append(UInt8((ver >> 8) & 0xFF))
    v.append(UInt8((ver >> 16) & 0xFF))
    v.append(UInt8((ver >> 24) & 0xFF))
    for i in range(5, n):
        v.append(UInt8((key_id * 131 + ver * 7 + i) & 0xFF))
    return v^


def _s_writer(v: List[UInt8]) -> Int:
    """The stress thread that wrote ``v`` (versions are tid * 1e6 + op)."""
    var ver = (
        Int(v[1]) | (Int(v[2]) << 8) | (Int(v[3]) << 16) | (Int(v[4]) << 24)
    )
    return ver // 1_000_000


def _s_check(key_id: Int, v: List[UInt8]) -> Bool:
    if len(v) < 5 or Int(v[0]) != key_id:
        return False
    var ver = (
        Int(v[1]) | (Int(v[2]) << 8) | (Int(v[3]) << 16) | (Int(v[4]) << 24)
    )
    if len(v) != _s_len(key_id, ver):
        return False
    for i in range(5, len(v)):
        if v[i] != UInt8((key_id * 131 + ver * 7 + i) & 0xFF):
            return False
    return True


struct _StressArg(Movable):
    var cache: SharedCache
    var tid: Int
    var counters: Int  # address of 2 Int64 cells: [0] failures, [1] hits

    def __init__(out self, var cache: SharedCache, tid: Int, counters: Int):
        self.cache = cache^
        self.tid = tid
        self.counters = counters


def _bump(counters: Int, idx: Int, n: Int):
    if n == 0:
        return
    var cells = Pointer[Int64, MutUntrackedOrigin](unsafe_from_address=counters)
    var slot = cells.unsafe_offset(idx).unsafe_bitcast[Scalar[DType.int64]]()
    _ = Atomic[Int64].fetch_add(slot, Int64(n))


def _stress_worker(arg: _OpaquePtr) -> _OpaquePtr:
    """One worker: random put/get/invalidate on a shared store. Takes
    ownership of its handle copy, so the copy is dropped on this thread."""
    var p = Pointer[UInt8, MutUntrackedOrigin](
        unsafe_from_address=Int(arg)
    ).unsafe_bitcast[_StressArg]()
    var a = p.unsafe_take_pointee()
    p.unsafe_free()
    var rng = _Rng(UInt64(1000 + a.tid))
    var out = List[UInt8]()
    var failures = 0
    var hits = 0
    var cross = 0
    for i in range(_S_OPS):
        var k = rng.next() % _S_KEYS
        var key = String("s", k)
        var op = rng.next() % 10
        try:
            if op < 5:
                if a.cache.get(key, out):
                    hits += 1
                    if not _s_check(k, out):
                        failures += 1
                    elif _s_writer(out) != a.tid:
                        cross += 1
            elif op < 9:
                var ver = a.tid * 1_000_000 + i
                var ttl = (
                    60_000 if (rng.next() & 1) == 0 else 1 + rng.next() % 5
                )
                if not a.cache.put(key, _s_value(k, ver), ttl):
                    failures += 1  # every stress value fits; must store
            else:
                _ = a.cache.invalidate(key)
        except:
            failures += 1
    _bump(a.counters, 0, failures)
    _bump(a.counters, 1, hits)
    _bump(a.counters, 2, cross)
    return _null_ptr()


def test_stress_concurrent_put_get_invalidate_no_corruption() raises:
    """8 OS threads x 20k random put/get/invalidate on one store with tiny
    caps (constant eviction) and mixed short/long TTLs. Every hit must be
    an intact value of the requested key, no op may fail, and afterwards
    both caps still hold. Handle copies are dropped on the worker threads,
    so the shared-lifetime accounting is exercised concurrently too."""
    var c = SharedCache(max_entries=_S_MAX_ENTRIES, max_bytes=_S_MAX_BYTES)
    var counters = alloc(Layout[Int64](length=3)).unsafe_leak()
    for i in range(3):
        counters.unsafe_offset(i).unsafe_write(Int64(0))
    var hs = List[ThreadHandle]()
    for t in range(_S_THREADS):
        var arg = alloc(Layout[_StressArg](length=1)).unsafe_leak()
        arg.unsafe_write(_StressArg(c.copy(), t, Int(counters)))
        hs.append(
            ThreadHandle.spawn_os[_stress_worker](
                _OpaquePtr(unsafe_from_address=Int(arg))
            )
        )
    for i in range(len(hs)):
        hs[i].join()
    var failures = Int(counters[unsafe_offset=0])
    var hits = Int(counters[unsafe_offset=1])
    var cross = Int(counters[unsafe_offset=2])
    counters.unsafe_free()
    assert_equal(failures, 0, "corrupt read, failed put or raised op")
    assert_true(hits > 0, "stress must observe hits (non-vacuity)")
    assert_true(cross > 0, "no thread ever read another thread's put")
    # Caps hold after the storm; the store is still usable.
    var out = List[UInt8]()
    var n = 0
    var total = 0
    for k in range(_S_KEYS):
        if c.get(String("s", k), out):
            assert_true(_s_check(k, out), "corrupt value after stress")
            n += 1
            total += len(out)
    assert_true(n <= _S_MAX_ENTRIES, "entry cap exceeded after stress")
    assert_true(total <= _S_MAX_BYTES, "byte cap exceeded after stress")
    assert_true(c.put("after", _bytes("ok"), 60_000))
    assert_true(c.get("after", out))


# ── Multi-worker: MISS then HIT across workers of one server ─────────────────

comptime _WORKERS = 4


@fieldwise_init
struct _CacheHandler(Copyable, Handler):
    """``/get?k=``, ``/put?k=&v=``, ``/del?k=``. Body is
    ``<status>|<worker thread id>|<value>``; status is HIT, MISS, PUT,
    DEL or REJECT. Each worker gets its own ``copy()`` of this handler,
    and so of the cache handle."""

    var cache: SharedCache

    def serve(self, req: Request) raises -> Response:
        var tid = String(Int(current_thread_id()))
        var k = req.query_param("k")
        var q = req.url.find("?")
        var path = String(req.url[byte = : q.value()]) if q else req.url
        if path == "/put":
            var ok_put = self.cache.put(k, _bytes(req.query_param("v")), 60_000)
            return ok(String("PUT" if ok_put else "REJECT", "|", tid, "|"))
        if path == "/del":
            _ = self.cache.invalidate(k)
            return ok(String("DEL|", tid, "|"))
        var out = List[UInt8]()
        if self.cache.get(k, out):
            return ok(String("HIT|", tid, "|", String(unsafe_from_utf8=out)))
        return ok(String("MISS|", tid, "|"))


def _connect_loopback(port: UInt16) raises -> c_int:
    var c = _socket(AF_INET, SOCK_STREAM, c_int(0))
    if c < c_int(0):
        raise Error("client socket() failed: " + _strerror(get_errno().value))
    var sa = stack_allocation[16, UInt8]()
    for i in range(16):
        (sa.unsafe_offset(i)).unsafe_write(UInt8(0))
    var ip = stack_allocation[4, UInt8]()
    (ip.unsafe_offset(0)).unsafe_write(UInt8(127))
    (ip.unsafe_offset(1)).unsafe_write(UInt8(0))
    (ip.unsafe_offset(2)).unsafe_write(UInt8(0))
    (ip.unsafe_offset(3)).unsafe_write(UInt8(1))
    _fill_sockaddr_in(sa, port, ip)
    if _connect(c, sa, c_uint(16)) < c_int(0):
        var msg = _strerror(get_errno().value)
        _ = _close(c)
        raise Error("connect 127.0.0.1 failed: " + msg)
    return c


def _http(port: UInt16, target: String) raises -> Tuple[String, String, String]:
    """One ``Connection: close`` request on a fresh connection (so the
    kernel spreads requests over the workers). Returns (status, worker,
    value) parsed from the body."""
    var fd = _connect_loopback(port)
    var got = String("")
    try:
        var req = String(
            "GET ",
            target,
            " HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        )
        var rc = _send(
            fd,
            req.unsafe_ptr(),
            c_size_t(req.byte_length()),
            c_int(MSG_NOSIGNAL),
        )
        if Int(rc) != req.byte_length():
            raise Error("send() short-write")
        var buf = stack_allocation[4096, UInt8]()
        for _ in range(64):
            var n = _recv(fd, buf, c_size_t(4096), c_int(0))
            if Int(n) <= 0:
                break
            for i in range(Int(n)):
                got += chr(Int(buf[unsafe_offset=i]))
    finally:
        _ = _close(fd)
    if not got.startswith("HTTP/1.1 200"):
        raise Error("non-200 response: " + got)
    var head_end_opt = got.find("\r\n\r\n")
    if not head_end_opt:
        raise Error("response incomplete: " + got)
    var body = String(got[byte = head_end_opt.value() + 4 :])
    var p1_opt = body.find("|")
    if not p1_opt:
        raise Error("malformed body: " + body)
    var p1 = p1_opt.value()
    var p2_opt = body.find("|", p1 + 1)
    if not p2_opt:
        raise Error("malformed body: " + body)
    var p2 = p2_opt.value()
    return (
        String(body[byte=:p1]),
        String(body[byte = p1 + 1 : p2]),
        String(body[byte = p2 + 1 :]),
    )


def _wait_ready(port: UInt16) raises:
    for _ in range(100):
        try:
            _ = _http(port, "/get?k=__ready__")
            return
        except:
            _ = libc_nanosleep_ms(30)
    raise Error("multi-worker server never became ready")


def test_multi_worker_miss_then_hit_across_workers() raises:
    """A 4-worker server whose handler holds one ``SharedCache``: before
    the put every worker misses; a value put by worker W is a HIT on a
    different worker W' (fresh connections until one lands elsewhere,
    bounded -- not seeing a second worker fails the test); an invalidate
    on one worker makes every worker, including the one that put, miss."""
    var srv = HttpServer.bind(SocketAddr.localhost(0))
    var port = UInt16(srv.local_addr().port)
    assert_true(Int(port) > 0)
    var pid = fork()
    if pid == 0:
        try:
            var h = _CacheHandler(
                SharedCache(max_entries=1024, max_bytes=1 << 20)
            )
            srv.serve(h^, num_workers=_WORKERS, pin_cores=False)
        except:
            pass
        exit()
    try:
        _wait_ready(port)
        # MISS on several distinct workers before any put.
        var miss_workers = List[String]()
        for _ in range(64):
            var r = _http(port, "/get?k=user42")
            assert_equal(r[0], "MISS", "nothing put yet")
            if r[1] not in miss_workers:
                miss_workers.append(r[1])
        assert_true(len(miss_workers) >= 2, "requests never spread")

        var p = _http(port, "/put?k=user42&v=alice")
        assert_equal(p[0], "PUT")
        var put_worker = p[1]

        var cross_hit = False
        for _ in range(200):
            var r = _http(port, "/get?k=user42")
            assert_equal(r[0], "HIT", "every worker must see the put")
            assert_equal(r[2], "alice")
            if r[1] != put_worker:
                cross_hit = True
                break
        assert_true(cross_hit, "no HIT observed on a worker other than W")

        # Invalidate from some worker; every worker then misses.
        var d = _http(port, "/del?k=user42")
        assert_equal(d[0], "DEL")
        var seen_put_worker = False
        for _ in range(200):
            var r = _http(port, "/get?k=user42")
            assert_equal(r[0], "MISS", "get after invalidate must miss")
            if r[1] == put_worker:
                seen_put_worker = True
                break
        assert_true(seen_put_worker, "never re-checked the putting worker")
    finally:
        _ = kill(pid, SIGKILL)
        waitpid(pid)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
