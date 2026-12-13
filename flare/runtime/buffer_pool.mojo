"""Per-worker, size-class-bucketed buffer pool."""

from .pool import Pool


# ── Size class table ─────────────────────────────────────────────────────────


comptime _SIZE_CLASS_1K: Int = 1024
comptime _SIZE_CLASS_4K: Int = 4 * 1024
comptime _SIZE_CLASS_16K: Int = 16 * 1024
comptime _SIZE_CLASS_64K: Int = 64 * 1024
comptime _NUM_SIZE_CLASSES: Int = 4
comptime _OVERSIZE_CLASS: Int = -1
"""Sentinel size-class value for buffers larger than 64 KiB."""


@always_inline
def _class_index_for(min_capacity: Int) -> Int:
    """Return the index (0..3) of the smallest size class that fits ``min_capacity``, or ``_OVERSIZE_CLASS`` if none does.
    """
    if min_capacity <= _SIZE_CLASS_1K:
        return 0
    if min_capacity <= _SIZE_CLASS_4K:
        return 1
    if min_capacity <= _SIZE_CLASS_16K:
        return 2
    if min_capacity <= _SIZE_CLASS_64K:
        return 3
    return _OVERSIZE_CLASS


@always_inline
def _capacity_for_class(idx: Int) -> Int:
    """Inverse of :func:`_class_index_for` — return the buffer capacity for a size-class index.
    """
    if idx == 0:
        return _SIZE_CLASS_1K
    if idx == 1:
        return _SIZE_CLASS_4K
    if idx == 2:
        return _SIZE_CLASS_16K
    if idx == 3:
        return _SIZE_CLASS_64K
    return 0


# ── BufferHandle ─────────────────────────────────────────────────────────────


struct BufferHandle(Movable):
    """An owned byte buffer with a size-class tag."""

    var bytes: List[UInt8]
    var class_index: Int

    def __init__(out self, capacity: Int, class_index: Int):
        """Construct a fresh handle with the requested capacity."""
        self.bytes = List[UInt8]()
        self.bytes.reserve(capacity)
        self.class_index = class_index

    @staticmethod
    def for_class(class_index: Int) -> BufferHandle:
        """Construct a fresh handle for one of the standard size classes."""
        return BufferHandle(
            capacity=_capacity_for_class(class_index),
            class_index=class_index,
        )

    def reset(mut self):
        """Clear the buffer in place without releasing capacity."""
        self.bytes.clear()


# ── BufferPool ───────────────────────────────────────────────────────────────


struct BufferPool(Movable):
    """Per-worker bucketed buffer pool over four size classes."""

    var _buckets: List[List[Int]]
    var _class_capacity: Int

    def __init__(out self):
        """Construct an empty pool with the default per-class capacity (8)."""
        self._buckets = List[List[Int]]()
        for _ in range(_NUM_SIZE_CLASSES):
            self._buckets.append(List[Int]())
        self._class_capacity = 8

    def __deinit__(deinit self):
        """Free every retained cell across every bucket."""
        for ci in range(_NUM_SIZE_CLASSES):
            for j in range(len(self._buckets[ci])):
                Pool[BufferHandle].free(self._buckets[ci][j])

    @staticmethod
    def with_class_capacity(class_capacity: Int) -> BufferPool:
        """Construct an empty pool with a custom per-class cap."""
        var p = BufferPool()
        p._class_capacity = 1 if class_capacity < 1 else class_capacity
        return p^

    @staticmethod
    def size_for(min_capacity: Int) -> Int:
        """Return the canonical size-class capacity for a request, or ``min_capacity`` itself if the request exceeds the
        """
        var idx = _class_index_for(min_capacity)
        if idx == _OVERSIZE_CLASS:
            return min_capacity
        return _capacity_for_class(idx)

    def acquire(mut self, min_capacity: Int) raises -> BufferHandle:
        """Return a buffer with at least ``min_capacity`` bytes of capacity, drawn from the pool if available else
        """
        debug_assert[assert_mode="safe"](
            min_capacity >= 0,
            "BufferPool.acquire: min_capacity must be non-negative; got ",
            min_capacity,
        )
        var idx = _class_index_for(min_capacity)
        if idx == _OVERSIZE_CLASS:
            return BufferHandle(
                capacity=min_capacity, class_index=_OVERSIZE_CLASS
            )
        if len(self._buckets[idx]) > 0:
            var addr = self._buckets[idx].pop()
            var ptr = Pool[BufferHandle].get_ptr(addr)
            var h = ptr.unsafe_take_pointee()
            ptr.unsafe_free()
            h.reset()
            return h^
        return BufferHandle.for_class(idx)

    def release(mut self, var handle: BufferHandle) raises:
        """Return a buffer to its size-class bucket."""
        var idx = handle.class_index
        # Defense-in-depth: any class_index outside the documented
        # set is silently dropped rather than asserted. A
        # hand-constructed BufferHandle with a corrupt tag (e.g.
        # via FFI / unsafe code) shouldn't take the server down.
        # Under `-D ASSERT=all` the explicit invariant is exercised
        # in tests/test_safety_asserts.mojo. See
        # `.agent/rules/sanitizers-and-bounds-checking.mdc` §4.7
        # for when "fault-tolerant" beats "fail-fast" at API
        # boundaries.
        if idx == _OVERSIZE_CLASS:
            return
        if idx < 0 or idx >= _NUM_SIZE_CLASSES:
            return
        if len(self._buckets[idx]) >= self._class_capacity:
            return
        # ``bytes`` is public: a caller may have replaced or shrunk it. An
        # undersized buffer must not be recycled into its class, or a later
        # ``acquire`` would return less than ``min_capacity`` (RT-05).
        # Handles that grew past the class capacity are fine.
        if handle.bytes.capacity() < _capacity_for_class(idx):
            return
        var addr = Pool[BufferHandle].alloc_move(handle^)
        self._buckets[idx].append(addr)

    def size(self, class_index: Int) -> Int:
        """Return the number of recycled buffers in a class."""
        if class_index < 0 or class_index >= _NUM_SIZE_CLASSES:
            return 0
        return len(self._buckets[class_index])

    def class_capacity(self) -> Int:
        """Return the per-class capacity cap."""
        return self._class_capacity
