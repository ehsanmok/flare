"""Cross-worker TTL cache."""

from std.atomic import Atomic
from std.collections import Optional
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
    var p = alloc(Layout[Int](length=n)).unsafe_leak()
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
    """Whether entry ``e``, whose key is ``len(key)`` bytes long, has exactly the bytes of ``key``.
    """
    var stored = _entry_key(e)
    for i in range(len(key)):
        if stored[unsafe_offset=i] != key[i]:
            return False
    return True


def _hash(seed: Int, key: Span[UInt8, _]) -> Int:
    var h = UInt64(0xCBF29CE484222325) ^ UInt64(seed)
    for b in key:
        h = (h ^ UInt64(b)) * UInt64(0x100000001B3)
    return Int((h ^ (h >> 32)) & UInt64(0x7FFFFFFFFFFFFFFF))


def _find(sh: Int, nbuckets: Int, h: Int, key: Span[UInt8, _]) -> Int:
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
    """Take ``e`` out of the locked shard ``sh`` (bucket chain, write- order list and both counters).
    """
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
    var e = first
    while e != 0:
        var next = _cells(e)[unsafe_offset=_E_CHAIN]
        _free_cells(e)
        e = next


def _free_store(store: Int):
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
    """Handle to a bounded TTL cache shared by every copy of the handle."""

    var _store: Int

    def __init__(out self, *, max_entries: Int, max_bytes: Int) raises:
        """Create an empty store."""
        if max_entries <= 0 or max_bytes <= 0:
            raise Error("SharedCache: max_entries and max_bytes must be > 0")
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
            var mu = alloc(Layout[UInt8](length=_MUTEX_BYTES)).unsafe_leak()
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
        var s = _cells(self._store)
        var i = (h >> 40) % s[unsafe_offset=_S_NSHARDS]
        return Int(s.unsafe_offset(_S_SHARDS + i * _SH_CELLS))

    def max_value_bytes(self) -> Int:
        """Largest value a single ``put`` accepts (``max_bytes`` split over the shards).
        """
        return _cells(self._store)[unsafe_offset=_S_CAP_BYTES]

    def put(self, key: String, value: Span[UInt8, _], ttl_ms: Int) -> Bool:
        """Store a copy of ``value`` under ``key`` for ``ttl_ms``."""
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
                    Layout[Int](length=_E_DATA + (klen + vlen + 7) // 8)
                ).unsafe_leak()
            )
            var c = _cells(e)
            c[unsafe_offset=_E_HASH] = h
            # Saturate: a huge ttl must not wrap into the past.
            c[unsafe_offset=_E_DEADLINE] = (
                now + ttl_ms if ttl_ms <= Int.max - now else Int.max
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

    def put(
        self, key: Span[UInt8, _], value: Span[UInt8, _], ttl_ms: Int
    ) -> Bool:
        """Store ``value`` under byte-span ``key`` for ``ttl_ms`` milliseconds.
        """
        var klen = len(key)
        var vlen = len(value)
        if klen == 0 or klen > MAX_KEY_BYTES or ttl_ms <= 0:
            return False
        var s = _cells(self._store)
        var cap_bytes = s[unsafe_offset=_S_CAP_BYTES]
        if vlen > cap_bytes:
            return False
        var now = monotonic_now_ms()
        var h = _hash(self._store, key)
        var total = _E_DATA * 8 + klen + vlen
        var p = alloc(Layout[UInt8](length=total)).unsafe_leak()
        var e = Int(p)
        var c = _cells(e)
        c[unsafe_offset=_E_CHAIN] = 0
        c[unsafe_offset=_E_PREV] = 0
        c[unsafe_offset=_E_NEXT] = 0
        c[unsafe_offset=_E_HASH] = h
        c[unsafe_offset=_E_DEADLINE] = now + ttl_ms
        c[unsafe_offset=_E_KLEN] = klen
        c[unsafe_offset=_E_VLEN] = vlen
        unsafe_memcpy(dest=_entry_key(e), src=key.unsafe_ptr(), count=klen)
        unsafe_memcpy(dest=_entry_value(e), src=value.unsafe_ptr(), count=vlen)
        var nbuckets = s[unsafe_offset=_S_NBUCKETS]
        var shard = self._shard(h)
        var sh = _cells(shard)
        var dead = 0
        _mutex_lock(_bytes_at(sh[unsafe_offset=_SH_MUTEX]))
        var old = _find(shard, nbuckets, h, key)
        if old != 0:
            _unlink(shard, nbuckets, old)
            _cells(old)[unsafe_offset=_E_CHAIN] = dead
            dead = old
        while (
            sh[unsafe_offset=_SH_ENTRIES] >= s[unsafe_offset=_S_CAP_ENTRIES]
            or sh[unsafe_offset=_SH_BYTES] + vlen > cap_bytes
        ):
            var victim = sh[unsafe_offset=_SH_OLDEST]
            _unlink(shard, nbuckets, victim)
            _cells(victim)[unsafe_offset=_E_CHAIN] = dead
            dead = victim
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
        return True

    def get(self, key: Span[UInt8, _], mut out: List[UInt8]) -> Bool:
        """Copy the live value for byte-span ``key`` into ``out``."""
        out.clear()
        if len(key) == 0 or len(key) > MAX_KEY_BYTES:
            return False
        var s = _cells(self._store)
        var now = monotonic_now_ms()
        var h = _hash(self._store, key)
        var nbuckets = s[unsafe_offset=_S_NBUCKETS]
        var shard = self._shard(h)
        var mu = _bytes_at(_cells(shard)[unsafe_offset=_SH_MUTEX])
        var hit = False
        var dead = 0
        _mutex_lock(mu)
        var e = _find(shard, nbuckets, h, key)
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

    def get_bytes(self, key: String) -> Optional[List[UInt8]]:
        """Return the cached bytes for ``key``, or ``None`` on miss / expiry."""
        var out = List[UInt8]()
        if self.get(key, out):
            return Optional[List[UInt8]](out^)
        return None

    def get_bytes(self, key: Span[UInt8, _]) -> Optional[List[UInt8]]:
        """Return the cached bytes for byte-span ``key``, or ``None`` on miss / expiry.
        """
        var out = List[UInt8]()
        if self.get(key, out):
            return Optional[List[UInt8]](out^)
        return None

    def invalidate(self, key: Span[UInt8, _]) -> Bool:
        """Remove byte-span ``key``."""
        if len(key) == 0 or len(key) > MAX_KEY_BYTES:
            return False
        var h = _hash(self._store, key)
        var nbuckets = _cells(self._store)[unsafe_offset=_S_NBUCKETS]
        var shard = self._shard(h)
        var mu = _bytes_at(_cells(shard)[unsafe_offset=_SH_MUTEX])
        _mutex_lock(mu)
        var e = _find(shard, nbuckets, h, key)
        if e != 0:
            _unlink(shard, nbuckets, e)
            _cells(e)[unsafe_offset=_E_CHAIN] = 0
        _mutex_unlock(mu)
        _free_chain(e)
        return e != 0

    def get(self, key: String, mut out: List[UInt8]) -> Bool:
        """Copy the live value for ``key`` into ``out``."""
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
        """Remove ``key``."""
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
