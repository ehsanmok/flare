"""Worker-local LIFO byte-buffer pool for H1 reactor connections.

Idle connections return drained ``read_buf`` / ``write_buf`` storage here
instead of pinning ~16-32 KiB per connection. At 16k concurrent connections
that keeps the active working set L2/L3-resident rather than spilling hundreds
of megabytes to DRAM.
"""

from std.collections import List
from std.memory import Layout, Pointer, alloc


comptime _BUF_POOL_MAX_SLOTS: Int = 256
comptime _BUF_POOL_MAX_CAP: Int = 131_072


struct BufferPool(Movable):
    """Fixed-bound LIFO pool of reusable ``List[UInt8]`` allocations."""

    var bufs: List[List[UInt8]]

    def __init__(out self):
        self.bufs = List[List[UInt8]](capacity=_BUF_POOL_MAX_SLOTS)

    @always_inline
    def acquire(mut self, mut buf: List[UInt8]):
        """Populate an unallocated ``buf`` from the hottest pooled buffer."""
        if buf.capacity() == 0 and len(self.bufs) > 0:
            buf = self.bufs.pop()

    @always_inline
    def release(mut self, mut buf: List[UInt8]):
        """Clear ``buf`` and return its heap capacity to the LIFO pool."""
        buf.clear()
        var cap = buf.capacity()
        if cap == 0:
            return
        if cap <= _BUF_POOL_MAX_CAP and len(self.bufs) < _BUF_POOL_MAX_SLOTS:
            var empty = List[UInt8]()
            swap(empty, buf)
            self.bufs.append(empty^)
        else:
            buf = List[UInt8]()


def buf_pool_new() -> Int:
    """Allocate a worker-local :struct:`BufferPool` and return its address."""
    var p = alloc(Layout[BufferPool](length=1)).unsafe_leak()
    p.unsafe_write(BufferPool())
    return Int(p)


def buf_pool_free(addr: Int):
    """Release a :struct:`BufferPool` created by :func:`buf_pool_new`."""
    if addr == 0:
        return
    var p = Pointer[BufferPool, MutUntrackedOrigin](unsafe_from_address=addr)
    p.unsafe_deinit_pointee()
    p.unsafe_free()


@always_inline
def buf_pool_acquire(addr: Int, mut buf: List[UInt8]):
    """Acquire a pooled buffer when ``addr != 0`` and ``buf`` has no capacity.
    """
    if addr == 0 or buf.capacity() > 0:
        return
    Pointer[BufferPool, MutUntrackedOrigin](unsafe_from_address=addr)[].acquire(
        buf
    )


@always_inline
def buf_pool_release(addr: Int, mut buf: List[UInt8]):
    """Release ``buf`` into the worker pool (or drop it if ``addr == 0``)."""
    buf.clear()
    if addr == 0 or buf.capacity() == 0:
        return
    Pointer[BufferPool, MutUntrackedOrigin](unsafe_from_address=addr)[].release(
        buf
    )
