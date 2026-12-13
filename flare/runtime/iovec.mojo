"""``writev(2)`` vectored-I/O primitive."""

from std.ffi import c_int, c_size_t, get_errno, ErrNo
from std.memory import Layout, Pointer, alloc

from ..net._libc import _writev, _strerror
from ..net.error import NetworkError, BrokenPipe, Timeout, ConnectionReset


comptime _IOVEC_BYTES: Int = 16
"""Size of a single C ``struct iovec`` cell on every 64-bit target this module supports (Linux + macOS / x86_64 + aarch64)."""


# ── IoVecBuf ─────────────────────────────────────────────────────────────────


struct IoVecBuf(Movable):
    """A heap-allocated ``struct iovec[n]`` array."""

    var _buf: Pointer[UInt8, MutUntrackedOrigin]
    var _n: Int

    def __init__(out self, n: Int):
        """Construct a buffer holding ``n`` iovec cells."""
        debug_assert[assert_mode="safe"](
            n > 0, "IoVecBuf: n must be positive; got ", n
        )
        var bytes = n * _IOVEC_BYTES
        var raw = alloc(Layout[UInt8](count=bytes)).unsafe_leak()
        # Zero-init so an unset cell behaves as { NULL, 0 } —
        # writev(2) treats { ptr, 0 } as "skip this cell".
        for i in range(bytes):
            (raw.unsafe_offset(i)).unsafe_write(UInt8(0))
        self._buf = Pointer[UInt8, MutUntrackedOrigin](
            unsafe_from_address=Int(raw)
        )
        self._n = n

    def __deinit__(deinit self):
        """Free the underlying buffer."""
        if Int(self._buf) != 0:
            self._buf.unsafe_free()

    @staticmethod
    @always_inline
    def size_for(n: Int) -> Int:
        """Return the byte size of an iovec array of ``n`` cells."""
        return n * _IOVEC_BYTES

    def base(self) -> Pointer[UInt8, MutUntrackedOrigin]:
        """Return the buffer's base pointer (suitable as the ``iov`` arg to ``writev_buf``).
        """
        return self._buf

    def count(self) -> Int:
        """Return the number of cells in the buffer."""
        return self._n

    def set(mut self, i: Int, ptr: Int, n: Int):
        """Write the i'th iovec cell."""
        debug_assert[assert_mode="safe"](
            i >= 0 and i < self._n,
            "IoVecBuf.set: index out of range; got ",
            i,
        )
        debug_assert[assert_mode="safe"](
            n >= 0, "IoVecBuf.set: iov_len must be non-negative; got ", n
        )
        debug_assert[assert_mode="safe"](
            n == 0 or ptr != 0,
            "IoVecBuf.set: iov_base must be non-NULL when iov_len > 0",
        )
        var off = i * _IOVEC_BYTES
        # Write the 8-byte iov_base pointer as a little-endian
        # Int. Mojo's Pointer assignment + unsafe_write(copy=...)
        # writes one byte at a time, so we manually pack.
        var p = self._buf.unsafe_offset(off)
        var ptr_u64 = UInt64(ptr)
        for k in range(8):
            (p.unsafe_offset(k)).unsafe_write(
                UInt8(Int((ptr_u64 >> UInt64(k * 8)) & UInt64(0xFF)))
            )
        var len_u64 = UInt64(n)
        var q = self._buf.unsafe_offset(off).unsafe_offset(8)
        for k in range(8):
            (q.unsafe_offset(k)).unsafe_write(
                UInt8(Int((len_u64 >> UInt64(k * 8)) & UInt64(0xFF)))
            )

    def cell_ptr(self, i: Int) -> Int:
        """Read back the i'th cell's ``iov_base``."""
        debug_assert[assert_mode="safe"](
            i >= 0 and i < self._n,
            "IoVecBuf.cell_ptr: index out of range; got ",
            i,
        )
        var off = i * _IOVEC_BYTES
        var p = self._buf.unsafe_offset(off)
        var v = UInt64(0)
        for k in range(8):
            v = v | (UInt64(Int(p[unsafe_offset=k])) << UInt64(k * 8))
        return Int(v)

    def cell_len(self, i: Int) -> Int:
        """Read back the i'th cell's ``iov_len``."""
        debug_assert[assert_mode="safe"](
            i >= 0 and i < self._n,
            "IoVecBuf.cell_len: index out of range; got ",
            i,
        )
        var off = i * _IOVEC_BYTES
        var q = self._buf.unsafe_offset(off).unsafe_offset(8)
        var v = UInt64(0)
        for k in range(8):
            v = v | (UInt64(Int(q[unsafe_offset=k])) << UInt64(k * 8))
        return Int(v)


# ── writev wrappers ──────────────────────────────────────────────────────────


def writev_buf(fd: Int, iov_base: Pointer[UInt8, _], iovcnt: Int) raises -> Int:
    """Single ``writev(2)`` call with EINTR retry."""
    debug_assert[assert_mode="safe"](
        fd >= 0, "writev_buf: fd must be non-negative; got ", fd
    )
    debug_assert[assert_mode="safe"](
        iovcnt >= 0, "writev_buf: iovcnt must be non-negative; got ", iovcnt
    )
    debug_assert[assert_mode="safe"](
        iovcnt == 0 or Int(iov_base) != 0,
        "writev_buf: iov_base must be non-NULL when iovcnt > 0",
    )
    while True:
        var n = _writev(c_int(fd), iov_base, c_int(iovcnt))
        if n >= 0:
            return Int(n)
        var e = get_errno()
        if e == ErrNo.EINTR:
            continue
        if e == ErrNo.EAGAIN or e == ErrNo.EWOULDBLOCK:
            raise Timeout("writev")
        if e == ErrNo.EPIPE:
            raise BrokenPipe(String("writev"), Int(e.value))
        if e == ErrNo.ECONNRESET:
            raise ConnectionReset(String("writev"), Int(e.value))
        raise NetworkError(_strerror(e.value) + " (writev)", Int(e.value))


def writev_buf_all(mut iov: IoVecBuf, fd: Int, total_bytes: Int) raises:
    """Write every byte across every cell, advancing through the iovec array on partial writes.
    """
    var remaining = total_bytes
    var n = iov.count()
    var first = 0
    while remaining > 0:
        var sent = writev_buf(
            fd, iov.base().unsafe_offset(first * _IOVEC_BYTES), n - first
        )
        if sent <= 0:
            # ``writev_buf`` already raised on -1, so this is ``writev``
            # making no progress (0) with bytes still owed. Returning
            # here told the caller everything was written (RT-02).
            raise NetworkError(
                "writev returned 0 with "
                + String(remaining)
                + " bytes unsent (writev_buf_all)"
            )
        remaining -= sent
        # Advance through the iovec list, consuming `sent` bytes.
        var consumed = sent
        var i = first
        while consumed > 0 and i < n:
            var cell_len = iov.cell_len(i)
            if cell_len <= consumed:
                consumed -= cell_len
                # Zero the cell so a future iteration sees
                # { NULL, 0 } and the kernel treats it as a
                # no-op.
                iov.set(i, 0, 0)
                first = i + 1
                i += 1
            else:
                # Partial write within cell i: advance ptr,
                # shrink len.
                var cell_ptr = iov.cell_ptr(i)
                iov.set(i, cell_ptr + consumed, cell_len - consumed)
                consumed = 0
