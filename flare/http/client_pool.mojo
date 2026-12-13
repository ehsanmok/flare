"""HTTP/1.1 client connection pool."""

from std.collections import Dict
from std.ffi import c_int, external_call
from std.memory import Layout, Pointer, alloc
from std.memory.alloc import unsafe_alloc
from std.sys.info import CompilationTarget

from flare.net._libc import _close

# CLOCK_MONOTONIC clock id: 1 on Linux, 6 on Darwin/macOS (id 1 is
# undefined there, so clock_gettime would fail and the clock read 0).
comptime _CLOCK_MONOTONIC: c_int = c_int(
    6
) if CompilationTarget.is_macos() else c_int(1)


# ── _ClientPoolState (heap-allocated) ────────────────────────────────────────


@fieldwise_init
struct _ClientPoolState(Movable):
    """The mutable state behind a :class:`ClientPool` handle."""

    var entries: Dict[String, List[Int]]
    """``key -> [fd, ...]``."""

    var insertion_ts_ms: Dict[Int, Int]
    """Per-fd insertion timestamp in milliseconds (CLOCK_MONOTONIC)."""

    var max_idle_per_host: Int
    """Maximum number of idle fds the pool keeps per origin."""

    var max_idle_total: Int
    """Maximum number of idle fds the pool keeps across all origins."""

    var idle_timeout_ms: Int
    """How long an fd may sit idle before being evicted on the next :meth:`ClientPool.acquire`."""


# ── ClientPool ───────────────────────────────────────────────────────────────


struct ClientPool(Copyable):
    """Idle-connection pool handle."""

    var _addr: Int
    """Heap address of the ``_ClientPoolState`` instance."""

    @staticmethod
    def disabled() -> ClientPool:
        """Return the no-op handle (``_addr == 0``)."""
        return ClientPool(0)

    @staticmethod
    def new(
        max_idle_per_host: Int = 8,
        max_idle_total: Int = 64,
        idle_timeout_ms: Int = 90_000,
    ) raises -> ClientPool:
        """Allocate a fresh pool with the given caps."""
        var p = unsafe_alloc[_ClientPoolState](1)
        p.unsafe_write(
            _ClientPoolState(
                Dict[String, List[Int]](),
                Dict[Int, Int](),
                max_idle_per_host,
                max_idle_total,
                idle_timeout_ms,
            )
        )
        return ClientPool(Int(p))

    @always_inline
    def __init__(out self, addr: Int):
        self._addr = addr

    @always_inline
    def enabled(imm self) -> Bool:
        """Return ``True`` when ``_addr != 0`` (pooling is on)."""
        return self._addr != 0

    def _state(
        imm self,
    ) -> Pointer[_ClientPoolState, MutUntrackedOrigin]:
        """Re-materialise a typed pointer from :attr:`_addr`."""
        return Pointer[UInt8, MutUntrackedOrigin](
            unsafe_from_address=self._addr
        ).unsafe_bitcast[_ClientPoolState]()

    @staticmethod
    def build_key(scheme: String, host: String, port: Int) -> String:
        """Canonicalise the origin into a single-string lookup key."""
        var key = scheme + "://" + host + ":" + String(port)
        return key^

    def acquire(imm self, key: String) raises -> Int:
        """Pop the most-recently-inserted idle fd for ``key``."""
        if not self.enabled():
            return -1
        var sp = self._state()
        if key not in sp[].entries:
            return -1
        var now_ms = _monotonic_ms()
        var deque = sp[].entries[key].copy()
        # LIFO with timeout-eviction: pop from the back; if it's
        # too old, ``_close`` it and try the next one. Any survivor
        # is the fd we hand out.
        while len(deque) > 0:
            var fd = deque[len(deque) - 1]
            deque.resize(len(deque) - 1, 0)
            var inserted = sp[].insertion_ts_ms[fd]
            _ = sp[].insertion_ts_ms.pop(fd)
            if (
                sp[].idle_timeout_ms > 0
                and (now_ms - inserted) > sp[].idle_timeout_ms
            ):
                _ = _close(c_int(fd))
                continue
            sp[].entries[key] = deque^
            return fd
        # Deque was drained empty -- remove the key so future
        # ``acquire`` calls don't pay for the empty-list lookup.
        _ = sp[].entries.pop(key)
        return -1

    def release(imm self, key: String, fd: Int) raises -> None:
        """Hand ``fd`` back to the pool for ``key``, or close it if the cap is reached.
        """
        if not self.enabled():
            _ = _close(c_int(fd))
            return
        var sp = self._state()
        if sp[].max_idle_per_host <= 0:
            _ = _close(c_int(fd))
            return
        if (
            sp[].max_idle_total > 0
            and self._total_idle() >= sp[].max_idle_total
        ):
            _ = _close(c_int(fd))
            return
        var deque: List[Int]
        if key in sp[].entries:
            deque = sp[].entries[key].copy()
        else:
            deque = List[Int]()
        if len(deque) >= sp[].max_idle_per_host:
            _ = _close(c_int(fd))
            sp[].entries[key] = deque^
            return
        deque.append(fd)
        sp[].entries[key] = deque^
        sp[].insertion_ts_ms[fd] = _monotonic_ms()

    def _total_idle(imm self) -> Int:
        """Return the sum of every per-origin deque length."""
        if not self.enabled():
            return 0
        var sp = self._state()
        var total = 0
        for entry in sp[].entries.items():
            total += len(entry.value)
        return total

    def total_idle(imm self) -> Int:
        """Public mirror of :meth:`_total_idle` for tests + the :meth:`HttpClient.idle_count` accessor.
        """
        return self._total_idle()

    def free(mut self) raises -> None:
        """Close every pooled fd and free the state."""
        if self._addr == 0:
            return
        var sp = self._state()
        for entry in sp[].entries.items():
            for i in range(len(entry.value)):
                _ = _close(c_int(entry.value[i]))
        sp.unsafe_deinit_pointee()
        sp.unsafe_free()
        self._addr = 0


# ── monotonic clock helper ──────────────────────────────────────────────────


def _monotonic_ms() -> Int:
    """Return ``CLOCK_MONOTONIC`` in milliseconds."""
    var ts_buf = alloc(Layout[Int](count=2)).unsafe_leak()
    ts_buf[unsafe_offset=0] = 0
    ts_buf[unsafe_offset=1] = 0
    var rc = external_call["clock_gettime", c_int](_CLOCK_MONOTONIC, ts_buf)
    if Int(rc) != 0:
        ts_buf.unsafe_free()
        return 0
    var sec = ts_buf[unsafe_offset=0]
    var nsec = ts_buf[unsafe_offset=1]
    ts_buf.unsafe_free()
    return sec * 1000 + nsec // 1_000_000
