"""``PerClientRateLimit[Inner]``: one token bucket per client, shared by every worker of a server."""

from std.atomic import Atomic
from std.memory import Layout, Pointer, alloc, unsafe_memcpy
from std.time import perf_counter_ns

from ..crypto.random import random_bytes
from ..runtime.handoff import (
    _MUTEX_BYTES,
    _mutex_destroy,
    _mutex_init,
    _mutex_lock,
    _mutex_unlock,
)
from ..runtime.shared_cache import _hash
from ._token_bucket import (
    TABLE_EVICT_INSERT,
    TABLE_REFUSE,
    bucket_is_full,
    bucket_step,
    retry_after_s,
    table_decide,
)
from .handler import Handler
from .request import Request
from .response import Response


comptime MAX_RATE_KEY_BYTES: Int = 128
"""Longest key the limiter accepts; a longer one is answered ``400``."""

comptime MAX_RATE_KEYS: Int = 1 << 20
"""Largest ``max_keys`` the constructor accepts."""

# Table header cells. Everything but _T_REFS is read and written under
# the mutex.
comptime _T_REFS: Int = 0
comptime _T_MUTEX: Int = 1  # address of the pthread_mutex_t blob
comptime _T_BUCKETS: Int = 2  # address of _T_NBUCKETS chain heads
comptime _T_SLAB: Int = 3  # address of max_keys fixed entries
comptime _T_NBUCKETS: Int = 4  # power of two
comptime _T_MAX: Int = 5
comptime _T_ENTRIES: Int = 6
comptime _T_OLDEST: Int = 7  # LRU head: next eviction candidate
comptime _T_NEWEST: Int = 8
comptime _T_FREE: Int = 9  # free entries, chained through _E_CHAIN
comptime _T_SEED: Int = 10
comptime _T_CELLS: Int = 11

# Entry cells, then MAX_RATE_KEY_BYTES of key bytes.
comptime _E_CHAIN: Int = 0  # next in the hash chain, or in the free list
comptime _E_PREV: Int = 1  # less recently used neighbour
comptime _E_NEXT: Int = 2  # more recently used neighbour
comptime _E_HASH: Int = 3
comptime _E_TOKENS: Int = 4  # milli-tokens
comptime _E_LAST: Int = 5  # ns up to which refill is credited
comptime _E_KLEN: Int = 6
comptime _E_DATA: Int = 7
comptime _E_CELLS: Int = _E_DATA + MAX_RATE_KEY_BYTES // 8

# Bounds under which the bucket arithmetic is exact (see _token_bucket).
comptime _MAX_RATE: Int = 1 << 62
comptime _MAX_BURST: Int = (1 << 62) // 1_000_000_000


@always_inline
def _cells(addr: Int) -> Pointer[Int, MutUntrackedOrigin]:
    return Pointer[Int, MutUntrackedOrigin](unsafe_from_address=addr)


@always_inline
def _key_at(e: Int) -> Pointer[UInt8, MutUntrackedOrigin]:
    return Pointer[UInt8, MutUntrackedOrigin](
        unsafe_from_address=e + _E_DATA * 8
    )


def _alloc_cells(n: Int) -> Int:
    var p = alloc(Layout[Int](count=n)).unsafe_leak()
    for i in range(n):
        p[unsafe_offset=i] = 0
    return Int(p)


def _key_is(e: Int, key: Span[UInt8, _]) -> Bool:
    var stored = _key_at(e)
    for i in range(len(key)):
        if stored[unsafe_offset=i] != key[i]:
            return False
    return True


struct _BucketTable(Copyable):
    """Handle to the bounded, shared bucket table (refcounted)."""

    var _t: Int
    """Address of the header cells; never 0."""

    def __init__(out self, max_keys: Int) raises:
        var seed_bytes = random_bytes(8)
        var seed = 0
        for i in range(8):
            seed = (seed << 8) | Int(seed_bytes[i])
        var nbuckets = 1
        while nbuckets < max_keys:
            nbuckets <<= 1
        var mu = alloc(Layout[UInt8](count=_MUTEX_BYTES)).unsafe_leak()
        for j in range(_MUTEX_BYTES):
            mu[unsafe_offset=j] = UInt8(0)
        if not _mutex_init(mu):
            mu.unsafe_free()
            raise Error("PerClientRateLimit: pthread_mutex_init failed")
        var t = _alloc_cells(_T_CELLS)
        var h = _cells(t)
        h[unsafe_offset=_T_REFS] = 1
        h[unsafe_offset=_T_MUTEX] = Int(mu)
        h[unsafe_offset=_T_BUCKETS] = _alloc_cells(nbuckets)
        var slab = _alloc_cells(max_keys * _E_CELLS)
        h[unsafe_offset=_T_SLAB] = slab
        h[unsafe_offset=_T_NBUCKETS] = nbuckets
        h[unsafe_offset=_T_MAX] = max_keys
        h[unsafe_offset=_T_SEED] = seed
        # Thread every slot onto the free list.
        var free = 0
        for i in range(max_keys - 1, -1, -1):
            var e = slab + i * _E_CELLS * 8
            _cells(e)[unsafe_offset=_E_CHAIN] = free
            free = e
        h[unsafe_offset=_T_FREE] = free
        self._t = t

    def __init__(out self, *, copy: Self):
        """Share ``copy``'s table (one more reference)."""
        self._t = copy._t
        _ = Atomic[Int64].fetch_add(self._refs(), Int64(1))

    def __deinit__(deinit self):
        """Drop one reference; the last one frees the table."""
        if Atomic[Int64].fetch_add(self._refs(), Int64(-1)) == Int64(1):
            var h = _cells(self._t)
            var mu = Pointer[UInt8, MutUntrackedOrigin](
                unsafe_from_address=h[unsafe_offset=_T_MUTEX]
            )
            _mutex_destroy(mu)
            mu.unsafe_free()
            _cells(h[unsafe_offset=_T_BUCKETS]).unsafe_free()
            _cells(h[unsafe_offset=_T_SLAB]).unsafe_free()
            h.unsafe_free()

    @always_inline
    def _refs(self) -> Pointer[Scalar[DType.int64], MutUntrackedOrigin]:
        return _cells(self._t).unsafe_bitcast[Scalar[DType.int64]]()

    @always_inline
    def _mutex(self) -> Pointer[UInt8, MutUntrackedOrigin]:
        return Pointer[UInt8, MutUntrackedOrigin](
            unsafe_from_address=_cells(self._t)[unsafe_offset=_T_MUTEX]
        )

    def count(self) -> Int:
        _mutex_lock(self._mutex())
        var n = _cells(self._t)[unsafe_offset=_T_ENTRIES]
        _mutex_unlock(self._mutex())
        return n

    def _chain_head(self, hash: Int) -> Pointer[Int, MutUntrackedOrigin]:
        var h = _cells(self._t)
        return _cells(h[unsafe_offset=_T_BUCKETS]).unsafe_offset(
            hash & (h[unsafe_offset=_T_NBUCKETS] - 1)
        )

    def _find(self, hash: Int, key: Span[UInt8, _]) -> Int:
        """The entry for ``key``, or 0. Caller holds the lock."""
        var e = self._chain_head(hash)[]
        var steps = 0
        while e != 0:
            steps += 1
            debug_assert(
                steps <= _cells(self._t)[unsafe_offset=_T_ENTRIES],
                "rate table: chain longer than the table",
            )
            var c = _cells(e)
            if (
                c[unsafe_offset=_E_HASH] == hash
                and c[unsafe_offset=_E_KLEN] == len(key)
                and _key_is(e, key)
            ):
                return e
            e = c[unsafe_offset=_E_CHAIN]
        return 0

    def _lru_unlink(self, e: Int):
        var h = _cells(self._t)
        var c = _cells(e)
        var prev = c[unsafe_offset=_E_PREV]
        var next = c[unsafe_offset=_E_NEXT]
        if prev != 0:
            _cells(prev)[unsafe_offset=_E_NEXT] = next
        else:
            h[unsafe_offset=_T_OLDEST] = next
        if next != 0:
            _cells(next)[unsafe_offset=_E_PREV] = prev
        else:
            h[unsafe_offset=_T_NEWEST] = prev

    def _lru_push(self, e: Int):
        var h = _cells(self._t)
        var c = _cells(e)
        var newest = h[unsafe_offset=_T_NEWEST]
        c[unsafe_offset=_E_PREV] = newest
        c[unsafe_offset=_E_NEXT] = 0
        if newest != 0:
            _cells(newest)[unsafe_offset=_E_NEXT] = e
        else:
            h[unsafe_offset=_T_OLDEST] = e
        h[unsafe_offset=_T_NEWEST] = e

    def _evict(self, e: Int):
        """Move the live entry ``e`` to the free list."""
        var h = _cells(self._t)
        var c = _cells(e)
        var link = self._chain_head(c[unsafe_offset=_E_HASH])
        while link[] != e:
            debug_assert(link[] != 0, "rate table: evicted entry not chained")
            link = _cells(link[]).unsafe_offset(_E_CHAIN)
        link[] = c[unsafe_offset=_E_CHAIN]
        self._lru_unlink(e)
        c[unsafe_offset=_E_CHAIN] = h[unsafe_offset=_T_FREE]
        h[unsafe_offset=_T_FREE] = e
        h[unsafe_offset=_T_ENTRIES] -= 1

    def take(self, rate: Int, burst: Int, key: Span[UInt8, _]) -> Int:
        """Spend one token from ``key``'s bucket."""
        var hash = _hash(_cells(self._t)[unsafe_offset=_T_SEED], key)
        var mu = self._mutex()
        # shortcut: one mutex for the whole table; shard it if a server
        # bench shows contention, keeping the max_keys cap exact.
        _mutex_lock(mu)
        # Read the clock under the lock so ``last <= now`` always holds.
        var out = self.step_at(rate, burst, key, hash, Int(perf_counter_ns()))
        _mutex_unlock(mu)
        return out

    def step_at(
        self, rate: Int, burst: Int, key: Span[UInt8, _], hash: Int, now: Int
    ) -> Int:
        """The body of ``take`` at clock ``now``; the caller holds the lock (or, in the difftest driver, is the only thread).
        """
        var h = _cells(self._t)
        var cap = burst * 1000
        var e = self._find(hash, key)
        if e != 0:
            self._lru_unlink(e)
        else:
            var head = h[unsafe_offset=_T_OLDEST]
            var head_full = head != 0 and bucket_is_full(
                rate,
                burst,
                _cells(head)[unsafe_offset=_E_TOKENS],
                _cells(head)[unsafe_offset=_E_LAST],
                now,
            )
            var act = table_decide(
                False,
                h[unsafe_offset=_T_ENTRIES],
                h[unsafe_offset=_T_MAX],
                head_full,
            )
            if act == TABLE_REFUSE:
                return -1
            if act == TABLE_EVICT_INSERT:
                self._evict(head)
            e = h[unsafe_offset=_T_FREE]
            debug_assert(e != 0, "rate table: no free slot after eviction")
            var c = _cells(e)
            h[unsafe_offset=_T_FREE] = c[unsafe_offset=_E_CHAIN]
            c[unsafe_offset=_E_HASH] = hash
            c[unsafe_offset=_E_TOKENS] = cap
            c[unsafe_offset=_E_LAST] = now
            c[unsafe_offset=_E_KLEN] = len(key)
            unsafe_memcpy(dest=_key_at(e), src=key.unsafe_ptr(), count=len(key))
            var chain = self._chain_head(hash)
            c[unsafe_offset=_E_CHAIN] = chain[]
            chain[] = e
            h[unsafe_offset=_T_ENTRIES] += 1
        self._lru_push(e)
        var c = _cells(e)
        var r = bucket_step(
            rate,
            burst,
            c[unsafe_offset=_E_TOKENS],
            c[unsafe_offset=_E_LAST],
            now,
        )
        c[unsafe_offset=_E_TOKENS] = r[0]
        c[unsafe_offset=_E_LAST] = r[1]
        debug_assert(
            0 <= r[0] and r[0] <= cap and r[1] <= now,
            "rate table: bucket out of range",
        )
        debug_assert(
            0 < h[unsafe_offset=_T_ENTRIES]
            and h[unsafe_offset=_T_ENTRIES] <= h[unsafe_offset=_T_MAX],
            "rate table: entry count out of range",
        )
        return 0 if r[2] else retry_after_s(rate, r[0], r[1], now)


def peer_ip_key(req: Request) raises -> String:
    """The default ``PerClientRateLimit`` key: the peer IP as text, without the port (``"203.0.113.7"`` for a peer ``203.0.113.7:5555``).
    """
    # shortcut: HTTP/3 and the io_uring buffer-ring loop leave req.peer at
    # 127.0.0.1:0, so their clients share one bucket; fix when those paths
    # populate the real peer address.
    return String(req.peer.ip)


struct PerClientRateLimit[Inner: Handler & Copyable](Copyable, Handler):
    """Per-client token-bucket rate limit shared by all workers."""

    var inner: Self.Inner
    var rate_per_sec: Int
    var burst: Int
    var _key: def(Request) raises thin -> String
    var _table: _BucketTable

    def __init__(
        out self,
        var inner: Self.Inner,
        *,
        rate_per_sec: Int,
        burst: Int = 0,
        max_keys: Int = 10_000,
        key: def(Request) raises thin -> String = peer_ip_key,
    ) raises:
        """Create the limiter and its bucket table."""
        var b = burst if burst > 0 else rate_per_sec
        if rate_per_sec <= 0 or rate_per_sec > _MAX_RATE:
            raise Error("PerClientRateLimit: rate_per_sec out of range")
        if b > _MAX_BURST:
            raise Error("PerClientRateLimit: burst out of range")
        if max_keys < 1 or max_keys > MAX_RATE_KEYS:
            raise Error("PerClientRateLimit: max_keys out of range")
        self._table = _BucketTable(max_keys)
        self.inner = inner^
        self.rate_per_sec = rate_per_sec
        self.burst = b
        self._key = key

    def key_count(self) -> Int:
        """Buckets currently held (always ``<= max_keys``)."""
        return self._table.count()

    def serve(self, req: Request) raises -> Response:
        var k = self._key(req)
        var kb = k.as_bytes()
        if len(kb) > MAX_RATE_KEY_BYTES:
            return Response(status=400, reason=String("Bad Request"))
        var d = self._table.take(self.rate_per_sec, self.burst, kb)
        if d == 0:
            return self.inner.serve(req).lower()
        if d < 0:
            var shed = Response(
                status=503, reason=String("Service Unavailable")
            )
            shed.headers.set("Retry-After", "1")
            return shed^
        var resp = Response(status=429, reason=String("Too Many Requests"))
        resp.headers.set("Retry-After", String(d))
        return resp^
