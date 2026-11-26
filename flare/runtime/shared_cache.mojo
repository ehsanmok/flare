"""Cross-worker TTL cache.

``SharedCache`` is an in-process byte cache that every worker of a
server can read and write: ``put(key, value, ttl_ms)``, ``get(key,
out)``, ``invalidate(key)``. It holds any bytes (rows, rendered
fragments, tokens) and knows nothing about HTTP.

## Sharing model

``SharedCache`` is a handle. Every copy -- including the per-worker
``H.copy()`` that ``HttpServer.serve(h, num_workers=N)`` makes of a
handler that holds one -- points at one store, and the store is freed
when the last copy is dropped, from whichever thread drops it (atomic
reference count).

The store follows ``docs/concurrency.md``: no Mojo-managed object
crosses threads. Keys and values are copied into heap blocks the store
owns and copied back out into the caller's ``out`` buffer, so a caller
never holds a pointer into the store.

## Locking

The store is split into up to ``_MAX_SHARDS`` shards, each guarded by
its own ``pthread_mutex_t``. An operation locks exactly one shard, for
one hash lookup plus one ``memcpy`` of the value; no lock is held
across I/O, a clock read, or an allocation of a new entry, and evicted
entries are freed after the unlock. The mutex is a real (sleeping)
lock rather than a spin, so a preempted holder does not burn the other
workers' cores.

## Bounds

``max_entries`` and ``max_bytes`` are split evenly over the shards, so
at every instant the store holds at most ``max_entries`` entries and
``max_bytes`` value bytes. Two consequences of the split:

- The largest value one ``put`` accepts is ``max_value_bytes()``
  (``max_bytes // shards``, at least ``max_bytes // 16``), not
  ``max_bytes``.
- A shard evicts its own oldest entries when it is full, so the store
  can evict before the global totals are reached.

Keys are not charged to ``max_bytes``; they are bounded by
``MAX_KEY_BYTES`` instead, and a longer key is rejected. The store's
memory is therefore at most ``max_bytes + max_entries *
(MAX_KEY_BYTES + 64)`` plus the fixed tables.

Eviction is oldest-written-first within a shard (a ``put`` for an
existing key counts as a new write). Expired entries are removed when
a ``get`` finds them, and otherwise age out through eviction.

Work per operation is one bucket-chain walk, bounded by the shard's
entry cap. The key hash is seeded per store but is not a keyed PRF, so
do not rely on it against a peer who chooses keys to collide; the
bound above is what holds.
"""

from std.atomic import Atomic
from std.memory import Layout, Pointer, alloc, unsafe_memcpy

from ._libc_time import monotonic_now_ms
from .handoff import (
    _MUTEX_BYTES,
    _mutex_destroy,
    _mutex_init,
    _mutex_lock,
    _mutex_unlock,
)


comptime MAX_KEY_BYTES: Int = 1024
"""Longest key ``put`` accepts. Longer keys are rejected (and miss)."""

comptime _MAX_SHARDS: Int = 16
comptime _MAX_BUCKETS: Int = 1 << 16  # per shard; chains absorb the rest

# Store block: ``_S_SHARDS + shards * _SH_CELLS`` Int cells.
comptime _S_REFS: Int = 0
comptime _S_NSHARDS: Int = 1
comptime _S_CAP_ENTRIES: Int = 2  # per shard
comptime _S_CAP_BYTES: Int = 3  # per shard
comptime _S_NBUCKETS: Int = 4  # per shard, power of two
comptime _S_SHARDS: Int = 5

# Shard cells. Everything but _SH_MUTEX is read and written under it.
comptime _SH_MUTEX: Int = 0  # address of the pthread_mutex_t blob
comptime _SH_BUCKETS: Int = 1  # address of _S_NBUCKETS chain heads
comptime _SH_OLDEST: Int = 2  # write-order list head (next to evict)
comptime _SH_NEWEST: Int = 3
comptime _SH_ENTRIES: Int = 4
comptime _SH_BYTES: Int = 5
comptime _SH_CELLS: Int = 6

# Entry block: _E_DATA Int cells, then key bytes, then value bytes.
comptime _E_CHAIN: Int = 0  # next entry in the bucket chain
comptime _E_PREV: Int = 1  # older neighbour in the write-order list
comptime _E_NEXT: Int = 2  # newer neighbour
comptime _E_HASH: Int = 3
comptime _E_DEADLINE: Int = 4  # monotonic ms; a get at or after it misses
comptime _E_KLEN: Int = 5
comptime _E_VLEN: Int = 6
comptime _E_DATA: Int = 7


@always_inline
def _cells(addr: Int) -> Pointer[Int, MutUntrackedOrigin]:
    return Pointer[Int, MutUntrackedOrigin](unsafe_from_address=addr)


@always_inline
def _bytes_at(addr: Int) -> Pointer[UInt8, MutUntrackedOrigin]:
    return Pointer[UInt8, MutUntrackedOrigin](unsafe_from_address=addr)


def _alloc_cells(n: Int) -> Int:
    """``n`` zeroed Int cells; returns the address."""
    var p = alloc(Layout[Int](count=n)).unsafe_leak()
    for i in range(n):
        p[unsafe_offset=i] = 0
    return Int(p)


@always_inline
def _free_cells(addr: Int):
    _cells(addr).unsafe_free()


@always_inline
def _entry_key(e: Int) -> Pointer[UInt8, MutUntrackedOrigin]:
    return _bytes_at(e + _E_DATA * 8)


@always_inline
def _entry_value(e: Int) -> Pointer[UInt8, MutUntrackedOrigin]:
    return _bytes_at(e + _E_DATA * 8 + _cells(e)[unsafe_offset=_E_KLEN])


def _key_is(e: Int, key: Span[UInt8, _]) -> Bool:
    """Whether entry ``e``, whose key is ``len(key)`` bytes long, has
    exactly the bytes of ``key``."""
    var stored = _entry_key(e)
    for i in range(len(key)):
        if stored[unsafe_offset=i] != key[i]:
            return False
    return True


def _hash(seed: Int, key: Span[UInt8, _]) -> Int:
    """Seeded FNV-1a, folded so the low bits depend on every byte."""
    var h = UInt64(0xCBF29CE484222325) ^ UInt64(seed)
    for b in key:
        h = (h ^ UInt64(b)) * UInt64(0x100000001B3)
    return Int((h ^ (h >> 32)) & UInt64(0x7FFFFFFFFFFFFFFF))


def _find(sh: Int, nbuckets: Int, h: Int, key: Span[UInt8, _]) -> Int:
    """The entry for ``key`` in the locked shard ``sh``, or 0."""
    var buckets = _cells(_cells(sh)[unsafe_offset=_SH_BUCKETS])
    var e = buckets[unsafe_offset=h & (nbuckets - 1)]
    while e != 0:
        var c = _cells(e)
        if (
            c[unsafe_offset=_E_HASH] == h
            and c[unsafe_offset=_E_KLEN] == len(key)
            and _key_is(e, key)
        ):
            return e
        e = c[unsafe_offset=_E_CHAIN]
    return 0


def _unlink(sh: Int, nbuckets: Int, e: Int):
    """Take ``e`` out of the locked shard ``sh`` (bucket chain, write-
    order list and both counters). The caller frees it after unlocking."""
    var s = _cells(sh)
    var c = _cells(e)
    var link = _cells(s[unsafe_offset=_SH_BUCKETS]).unsafe_offset(
        c[unsafe_offset=_E_HASH] & (nbuckets - 1)
    )
    while link[] != e:
        link = _cells(link[]).unsafe_offset(_E_CHAIN)
    link[] = c[unsafe_offset=_E_CHAIN]
    var prev = c[unsafe_offset=_E_PREV]
    var next = c[unsafe_offset=_E_NEXT]
    if prev != 0:
        _cells(prev)[unsafe_offset=_E_NEXT] = next
    else:
        s[unsafe_offset=_SH_OLDEST] = next
    if next != 0:
        _cells(next)[unsafe_offset=_E_PREV] = prev
    else:
        s[unsafe_offset=_SH_NEWEST] = prev
    s[unsafe_offset=_SH_ENTRIES] -= 1
    s[unsafe_offset=_SH_BYTES] -= c[unsafe_offset=_E_VLEN]


def _free_chain(first: Int):
    """Free unlinked entries chained through ``_E_CHAIN``."""
    var e = first
    while e != 0:
        var next = _cells(e)[unsafe_offset=_E_CHAIN]
        _free_cells(e)
        e = next


def _free_store(store: Int):
    """Free a store nobody else can reach: entries, tables, mutexes."""
    var s = _cells(store)
    for i in range(s[unsafe_offset=_S_NSHARDS]):
        var sh = s.unsafe_offset(_S_SHARDS + i * _SH_CELLS)
        var e = sh[unsafe_offset=_SH_OLDEST]
        while e != 0:
            var next = _cells(e)[unsafe_offset=_E_NEXT]
            _free_cells(e)
            e = next
        _free_cells(sh[unsafe_offset=_SH_BUCKETS])
        var mu = _bytes_at(sh[unsafe_offset=_SH_MUTEX])
        _mutex_destroy(mu)
        mu.unsafe_free()
    _free_cells(store)


struct SharedCache(Copyable):
    """Handle to a bounded TTL cache shared by every copy of the handle.

    Safe to use from any thread; see the module docstring for the
    sharing, locking and bounds rules.

    Example:
        ```mojo
        from flare.http import Handler, Request, Response, ok
        from flare.runtime import SharedCache

        @fieldwise_init
        struct Profile(Copyable, Handler):
            var cache: SharedCache

            def serve(self, req: Request) raises -> Response:
                var body = List[UInt8]()
                if not self.cache.get(req.url, body):
                    body = render_profile(req)  # the slow path
                    _ = self.cache.put(req.url, body, 5_000)
                return ok(String(unsafe_from_utf8=body))

        # srv.serve(Profile(SharedCache(max_entries=4096,
        #     max_bytes=8 << 20)), num_workers=4)
        ```
    """

    var _store: Int
    """Address of the store block; never 0."""

    def __init__(out self, *, max_entries: Int, max_bytes: Int) raises:
        """Create an empty store.

        Args:
            max_entries: Most entries the store holds at once.
            max_bytes: Most value bytes the store holds at once.

        Raises:
            Error: If either cap is not positive, or a shard lock
                cannot be created.
        """
        if max_entries <= 0 or max_bytes <= 0:
            raise Error("SharedCache: max_entries and max_bytes must be > 0")
        # At least 8 entries and 1 byte per shard, so small caches keep
        # their full capacity instead of losing it to hash skew.
        var shards = min(_MAX_SHARDS, max(1, max_entries // 8), max_bytes)
        var cap_entries = max_entries // shards
        var nbuckets = 1
        while nbuckets < cap_entries and nbuckets < _MAX_BUCKETS:
            nbuckets <<= 1
        var store = _alloc_cells(_S_SHARDS + shards * _SH_CELLS)
        var s = _cells(store)
        var locks_ok = True
        s[unsafe_offset=_S_REFS] = 1
        s[unsafe_offset=_S_NSHARDS] = shards
        s[unsafe_offset=_S_CAP_ENTRIES] = cap_entries
        s[unsafe_offset=_S_CAP_BYTES] = max_bytes // shards
        s[unsafe_offset=_S_NBUCKETS] = nbuckets
        for i in range(shards):
            var sh = s.unsafe_offset(_S_SHARDS + i * _SH_CELLS)
            var mu = alloc(Layout[UInt8](count=_MUTEX_BYTES)).unsafe_leak()
            for j in range(_MUTEX_BYTES):
                mu[unsafe_offset=j] = UInt8(0)
            locks_ok = _mutex_init(mu) and locks_ok
            sh[unsafe_offset=_SH_MUTEX] = Int(mu)
            sh[unsafe_offset=_SH_BUCKETS] = _alloc_cells(nbuckets)
        if not locks_ok:
            _free_store(store)
            raise Error("SharedCache: pthread_mutex_init failed")
        self._store = store

    def __init__(out self, *, copy: Self):
        """Share ``copy``'s store (one more reference)."""
        self._store = copy._store
        _ = Atomic[Int64].fetch_add(self._refs(), Int64(1))

    def __deinit__(deinit self):
        """Drop one reference; the last one frees the store."""
        if Atomic[Int64].fetch_add(self._refs(), Int64(-1)) == Int64(1):
            _free_store(self._store)

    @always_inline
    def _refs(self) -> Pointer[Scalar[DType.int64], MutUntrackedOrigin]:
        return _cells(self._store).unsafe_bitcast[Scalar[DType.int64]]()

    @always_inline
    def _shard(self, h: Int) -> Int:
        """Address of the shard cells that own hash ``h``."""
        var s = _cells(self._store)
        # The bucket index uses the low bits, so pick the shard from
        # the high ones.
        var i = (h >> 40) % s[unsafe_offset=_S_NSHARDS]
        return Int(s.unsafe_offset(_S_SHARDS + i * _SH_CELLS))

    def max_value_bytes(self) -> Int:
        """Largest value a single ``put`` accepts (``max_bytes`` split
        over the shards)."""
        return _cells(self._store)[unsafe_offset=_S_CAP_BYTES]

    def put(self, key: String, value: Span[UInt8, _], ttl_ms: Int) -> Bool:
        """Store a copy of ``value`` under ``key`` for ``ttl_ms``.

        Replaces any previous value for ``key``, evicting the shard's
        oldest entries as needed to stay within the caps.

        Args:
            key: Entry key, at most ``MAX_KEY_BYTES`` bytes.
            value: Bytes to copy in, at most ``max_value_bytes()``.
            ttl_ms: Lifetime in milliseconds, measured from this call
                on the monotonic clock.

        Returns:
            True when stored. False when rejected -- ``ttl_ms <= 0``,
            the key is too long, or the value is too large -- in which
            case nothing is stored and any previous value for ``key``
            is removed too.
        """
        var s = _cells(self._store)
        var k = key.as_bytes()
        var klen = len(k)
        var vlen = len(value)
        var now = monotonic_now_ms()
        var fits = (
            ttl_ms > 0
            and klen <= MAX_KEY_BYTES
            and vlen <= s[unsafe_offset=_S_CAP_BYTES]
        )
        var h = _hash(self._store, k)
        # Build the entry before taking the lock.
        var e = 0
        if fits:
            e = Int(
                alloc(
                    Layout[Int](count=_E_DATA + (klen + vlen + 7) // 8)
                ).unsafe_leak()
            )
            var c = _cells(e)
            c[unsafe_offset=_E_HASH] = h
            # Saturate: a huge ttl must not wrap into the past.
            c[unsafe_offset=_E_DEADLINE] = (
                now + ttl_ms if ttl_ms <= Int.MAX - now else Int.MAX
            )
            c[unsafe_offset=_E_KLEN] = klen
            c[unsafe_offset=_E_VLEN] = vlen
            unsafe_memcpy(dest=_entry_key(e), src=k.unsafe_ptr(), count=klen)
            unsafe_memcpy(
                dest=_entry_value(e), src=value.unsafe_ptr(), count=vlen
            )
        var nbuckets = s[unsafe_offset=_S_NBUCKETS]
        var shard = self._shard(h)
        var sh = _cells(shard)
        var dead = 0  # unlinked entries, chained through _E_CHAIN
        _mutex_lock(_bytes_at(sh[unsafe_offset=_SH_MUTEX]))
        var old = _find(shard, nbuckets, h, k)
        if old != 0:
            _unlink(shard, nbuckets, old)
            _cells(old)[unsafe_offset=_E_CHAIN] = dead
            dead = old
        if e != 0:
            while (
                sh[unsafe_offset=_SH_ENTRIES] >= s[unsafe_offset=_S_CAP_ENTRIES]
                or sh[unsafe_offset=_SH_BYTES] + vlen
                > s[unsafe_offset=_S_CAP_BYTES]
            ):
                var victim = sh[unsafe_offset=_SH_OLDEST]
                _unlink(shard, nbuckets, victim)
                _cells(victim)[unsafe_offset=_E_CHAIN] = dead
                dead = victim
            var c = _cells(e)
            var head = _cells(sh[unsafe_offset=_SH_BUCKETS]).unsafe_offset(
                h & (nbuckets - 1)
            )
            c[unsafe_offset=_E_CHAIN] = head[]
            head[] = e
            var newest = sh[unsafe_offset=_SH_NEWEST]
            c[unsafe_offset=_E_PREV] = newest
            c[unsafe_offset=_E_NEXT] = 0
            if newest != 0:
                _cells(newest)[unsafe_offset=_E_NEXT] = e
            else:
                sh[unsafe_offset=_SH_OLDEST] = e
            sh[unsafe_offset=_SH_NEWEST] = e
            sh[unsafe_offset=_SH_ENTRIES] += 1
            sh[unsafe_offset=_SH_BYTES] += vlen
        _mutex_unlock(_bytes_at(sh[unsafe_offset=_SH_MUTEX]))
        _free_chain(dead)
        return e != 0

    def put(self, key: String, value: List[UInt8], ttl_ms: Int) -> Bool:
        """``put`` for a ``List[UInt8]`` value."""
        return self.put(key, Span[UInt8, _](value), ttl_ms)

    def get(self, key: String, mut out: List[UInt8]) -> Bool:
        """Copy the live value for ``key`` into ``out``.

        ``out`` is cleared first, so it never carries bytes from an
        earlier use: on a hit it holds exactly the stored value, on a
        miss it is empty.

        Returns:
            True on a hit; False when ``key`` is absent, expired,
            invalidated or evicted.
        """
        out.clear()
        var s = _cells(self._store)
        var k = key.as_bytes()
        var now = monotonic_now_ms()
        var h = _hash(self._store, k)
        var nbuckets = s[unsafe_offset=_S_NBUCKETS]
        var shard = self._shard(h)
        var mu = _bytes_at(_cells(shard)[unsafe_offset=_SH_MUTEX])
        var hit = False
        var dead = 0
        _mutex_lock(mu)
        var e = _find(shard, nbuckets, h, k)
        if e != 0:
            var c = _cells(e)
            if now >= c[unsafe_offset=_E_DEADLINE]:
                _unlink(shard, nbuckets, e)
                c[unsafe_offset=_E_CHAIN] = 0
                dead = e
            else:
                var vlen = c[unsafe_offset=_E_VLEN]
                out.resize(unsafe_uninit_length=vlen)
                unsafe_memcpy(
                    dest=out.unsafe_ptr(), src=_entry_value(e), count=vlen
                )
                hit = True
        _mutex_unlock(mu)
        _free_chain(dead)
        return hit

    def invalidate(self, key: String) -> Bool:
        """Remove ``key``. After this returns, ``get(key)`` misses on
        every copy of the handle until the next ``put``.

        Returns:
            True when an entry (live or expired) was removed.
        """
        var k = key.as_bytes()
        var h = _hash(self._store, k)
        var nbuckets = _cells(self._store)[unsafe_offset=_S_NBUCKETS]
        var shard = self._shard(h)
        var mu = _bytes_at(_cells(shard)[unsafe_offset=_SH_MUTEX])
        _mutex_lock(mu)
        var e = _find(shard, nbuckets, h, k)
        if e != 0:
            _unlink(shard, nbuckets, e)
            _cells(e)[unsafe_offset=_E_CHAIN] = 0
        _mutex_unlock(mu)
        _free_chain(e)
        return e != 0
