"""``io_uring`` SQ/CQ ring driver."""

from std.atomic import Atomic, Ordering
from std.ffi import external_call, c_int, c_uint, c_size_t, c_long, get_errno
from std.memory import Pointer
from std.sys.info import CompilationTarget

from flare.runtime.io_uring import (
    IoUringRing,
    io_uring_enter,
    io_uring_enter_timeout,
    _IO_URING_PARAMS_BYTES,
    _read_u32_le,
)
from flare.runtime.io_uring_sqe import (
    IO_URING_SQE_BYTES,
    IO_URING_CQE_BYTES,
    IoUringCqe,
    decode_cqe_at,
    prep_nop,
)


# ── mmap FFI ─────────────────────────────────────────────────────────────────


comptime PROT_READ: Int = 1
"""``mmap`` page-protection flag: pages may be read."""
comptime PROT_WRITE: Int = 2
"""``mmap`` page-protection flag: pages may be written."""
comptime MAP_SHARED: Int = 1
"""``mmap`` flag: changes are shared with backing store (required for io_uring's kernel-shared ring regions)."""
comptime MAP_POPULATE: Int = 0x8000
"""``mmap`` flag (Linux-only): pre-fault page tables to avoid the per-page minor-fault cost on first access; the io_uring"""

# (void*) -1, the sentinel mmap returns on failure. We compare
# against this as an unsigned 64-bit value.
comptime _MAP_FAILED_BITS: UInt64 = 0xFFFF_FFFF_FFFF_FFFF


# io_uring's three named mmap offsets.
comptime IORING_OFF_SQ_RING: UInt64 = 0
"""``mmap`` offset for the SQ ring control region (head, tail, ring_mask, ring_entries, flags, dropped, array)."""
comptime IORING_OFF_CQ_RING: UInt64 = 0x8000000
"""``mmap`` offset for the CQ ring control region (head, tail, ring_mask, ring_entries, overflow, cqes, flags)."""
comptime IORING_OFF_SQES: UInt64 = 0x10000000
"""``mmap`` offset for the SQE array (the actual 64-byte SQE slots; the SQ ring's ``array`` field is an indirection table of"""


@always_inline
def libc_mmap(
    length: Int, prot: Int, flags: Int, fd: Int, offset: UInt64
) -> Pointer[UInt8, MutUntrackedOrigin]:
    """Wrap ``mmap(2)`` via libc's ``mmap`` symbol."""
    debug_assert[assert_mode="safe"](
        length > 0, "libc_mmap: length must be positive; got ", length
    )
    # ``fd`` is only required to be a valid open fd for the
    # MAP_SHARED io_uring path; for anonymous mappings (the
    # IORING_REGISTER_PBUF_RING path), ``fd`` is conventionally
    # -1 and the kernel ignores it when MAP_ANONYMOUS is in
    # ``flags``. So accept fd >= -1.
    debug_assert[assert_mode="safe"](
        fd >= -1, "libc_mmap: fd must be >= -1; got ", fd
    )
    # Pointer is non-nullable; build C NULL from a runtime 0.
    var null_addr_int = 0
    var null_addr = Pointer[UInt8, MutUntrackedOrigin](
        unsafe_from_address=null_addr_int
    )
    var rc = external_call["mmap", Pointer[UInt8, MutUntrackedOrigin]](
        null_addr,
        c_size_t(length),
        c_int(prot),
        c_int(flags),
        c_int(fd),
        c_long(Int(offset)),
    )
    return rc


@always_inline
def libc_munmap(addr: Pointer[UInt8, MutUntrackedOrigin], length: Int) -> Int:
    """Wrap ``munmap(2)``. Returns 0 on success, ``-errno`` on failure."""
    var rc = external_call["munmap", c_int](addr, c_size_t(length))
    if Int(rc) < 0:
        return -Int(get_errno().value)
    return Int(rc)


# ── atomic head/tail accessors ───────────────────────────────────────────────


@always_inline
def _atomic_load_u32_acquire(
    ptr: Pointer[UInt8, MutUntrackedOrigin],
) -> UInt32:
    """Acquire-load a 32-bit value out of the kernel-shared SQ/CQ ring region.
    """
    debug_assert[assert_mode="safe"](
        Int(ptr) != 0, "_atomic_load_u32_acquire: ptr must be non-NULL"
    )
    var typed = ptr.unsafe_bitcast[Scalar[DType.uint32]]()
    return Atomic[UInt32].load[ordering=Ordering.ACQUIRE](typed)


@always_inline
def _atomic_load_u32_relaxed(
    ptr: Pointer[UInt8, MutUntrackedOrigin],
) -> UInt32:
    """Relaxed-load a 32-bit value (no ordering guarantees)."""
    debug_assert[assert_mode="safe"](
        Int(ptr) != 0, "_atomic_load_u32_relaxed: ptr must be non-NULL"
    )
    var typed = ptr.unsafe_bitcast[Scalar[DType.uint32]]()
    return Atomic[UInt32].load[ordering=Ordering.RELAXED](typed)


@always_inline
def _atomic_store_u32_release(
    ptr: Pointer[UInt8, MutUntrackedOrigin], value: UInt32
) -> None:
    """Release-store a 32-bit value into the kernel-shared SQ/CQ ring region."""
    debug_assert[assert_mode="safe"](
        Int(ptr) != 0, "_atomic_store_u32_release: ptr must be non-NULL"
    )
    var typed = ptr.unsafe_bitcast[Scalar[DType.uint32]]()
    Atomic[UInt32].store[ordering=Ordering.RELEASE](typed, value)


@always_inline
def _atomic_store_u32_relaxed(
    ptr: Pointer[UInt8, MutUntrackedOrigin], value: UInt32
) -> None:
    """Relaxed-store a 32-bit value (no ordering guarantees)."""
    debug_assert[assert_mode="safe"](
        Int(ptr) != 0, "_atomic_store_u32_relaxed: ptr must be non-NULL"
    )
    var typed = ptr.unsafe_bitcast[Scalar[DType.uint32]]()
    Atomic[UInt32].store[ordering=Ordering.RELAXED](typed, value)


# ── params-buffer field offsets (echoes io_uring.mojo IoUringParams) ────────
# These are the fixed byte offsets into the 120-byte
# io_uring_params buffer. Used by the driver to read the
# kernel-filled SQ / CQ region offsets after io_uring_setup.

comptime _SQ_OFF_HEAD_OFF: Int = 40  # u32
comptime _SQ_OFF_TAIL_OFF: Int = 44  # u32
comptime _SQ_OFF_RING_MASK_OFF: Int = 48  # u32
comptime _SQ_OFF_RING_ENTRIES_OFF: Int = 52  # u32
comptime _SQ_OFF_FLAGS_OFF: Int = 56  # u32
comptime _SQ_OFF_DROPPED_OFF: Int = 60  # u32
comptime _SQ_OFF_ARRAY_OFF: Int = 64  # u32

comptime _CQ_OFF_HEAD_OFF: Int = 80  # u32 (40 SQ + 40 CQ start)
comptime _CQ_OFF_TAIL_OFF: Int = 84  # u32
comptime _CQ_OFF_RING_MASK_OFF: Int = 88  # u32
comptime _CQ_OFF_RING_ENTRIES_OFF: Int = 92  # u32
comptime _CQ_OFF_OVERFLOW_OFF: Int = 96  # u32
comptime _CQ_OFF_CQES_OFF: Int = 100  # u32


# ── IoUringDriver ────────────────────────────────────────────────────────────


def _ring_distance(tail: UInt32, head: UInt32) -> Int:
    """Entries between ``head`` and ``tail`` on an io_uring ring."""
    return Int(tail - head)


struct IoUringDriver(Movable):
    """High-level driver for one io_uring ring (one fd, one SQ/CQ pair, one SQE array).
    """

    var _ring: IoUringRing
    var _sq_ring_ptr: Pointer[UInt8, MutUntrackedOrigin]
    var _sq_ring_len: Int
    var _cq_ring_ptr: Pointer[UInt8, MutUntrackedOrigin]
    var _cq_ring_len: Int
    var _sqes_ptr: Pointer[UInt8, MutUntrackedOrigin]
    var _sqes_len: Int

    var _sq_head_ptr: Pointer[UInt8, MutUntrackedOrigin]
    var _sq_tail_ptr: Pointer[UInt8, MutUntrackedOrigin]
    var _sq_array_ptr: Pointer[UInt8, MutUntrackedOrigin]
    var _sq_ring_mask: UInt32

    var _cq_head_ptr: Pointer[UInt8, MutUntrackedOrigin]
    var _cq_tail_ptr: Pointer[UInt8, MutUntrackedOrigin]
    var _cq_cqes_ptr: Pointer[UInt8, MutUntrackedOrigin]
    var _cq_ring_mask: UInt32

    var _sq_local_tail: UInt32

    def __init__(
        out self,
        entries: Int,
        setup_flags: UInt32 = UInt32(0),
        sq_thread_cpu: UInt32 = UInt32(0),
        sq_thread_idle: UInt32 = UInt32(0),
    ) raises:
        """Set up an io_uring with ``entries`` SQEs and mmap the three required regions (SQ ring, CQ ring, SQE array).
        """
        comptime if not CompilationTarget.is_linux():
            raise Error(
                "IoUringDriver is a Linux-only feature; this build is not Linux"
            )

        # Set up the underlying ring (raises on syscall failure).
        self._ring = IoUringRing(
            entries,
            setup_flags=setup_flags,
            sq_thread_cpu=sq_thread_cpu,
            sq_thread_idle=sq_thread_idle,
        )

        var fd = self._ring.fd()
        var params = self._ring._params_buf

        # Read kernel-filled offsets.
        #
        # NOTE: the ``ring_entries`` field of ``io_sqring_offsets`` /
        # ``io_cqring_offsets`` is a BYTE OFFSET into the mapped ring
        # where the entry-count lives -- it is NOT the count itself
        # (same contract as ``head`` / ``tail`` / ``ring_mask``). The
        # authoritative ring sizes are the top-level
        # ``params.sq_entries`` / ``params.cq_entries`` the kernel
        # rounded up to a power of two; read them straight off the
        # params buffer via the ring. Sizing the SQE / ring mmaps off
        # the raw offset (24) undersized the SQE array to 24 slots
        # while ``ring_mask`` reported 4095, so ``next_sqe`` handed out
        # slots past the one mapped page and faulted under churn.
        var sq_array_off = _read_u32_le(params, _SQ_OFF_ARRAY_OFF)
        var sq_ring_entries = self._ring.sq_entries()
        var sq_head_off = _read_u32_le(params, _SQ_OFF_HEAD_OFF)
        var sq_tail_off = _read_u32_le(params, _SQ_OFF_TAIL_OFF)
        var sq_ring_mask_off = _read_u32_le(params, _SQ_OFF_RING_MASK_OFF)

        var cq_cqes_off = _read_u32_le(params, _CQ_OFF_CQES_OFF)
        var cq_ring_entries = self._ring.cq_entries()
        var cq_head_off = _read_u32_le(params, _CQ_OFF_HEAD_OFF)
        var cq_tail_off = _read_u32_le(params, _CQ_OFF_TAIL_OFF)
        var cq_ring_mask_off = _read_u32_le(params, _CQ_OFF_RING_MASK_OFF)

        # SQ ring length: array offset + sq_entries * sizeof(__u32).
        var sq_ring_len = sq_array_off + sq_ring_entries * 4
        var cq_ring_len = cq_cqes_off + cq_ring_entries * IO_URING_CQE_BYTES
        var sqes_len = sq_ring_entries * IO_URING_SQE_BYTES

        # mmap SQ ring.
        var sq_ring_ptr = libc_mmap(
            sq_ring_len,
            PROT_READ | PROT_WRITE,
            MAP_SHARED | MAP_POPULATE,
            fd,
            IORING_OFF_SQ_RING,
        )
        if Int(sq_ring_ptr) == Int(_MAP_FAILED_BITS):
            raise Error(
                "mmap SQ_RING failed: errno=" + String(get_errno().value)
            )

        # mmap CQ ring.
        var cq_ring_ptr = libc_mmap(
            cq_ring_len,
            PROT_READ | PROT_WRITE,
            MAP_SHARED | MAP_POPULATE,
            fd,
            IORING_OFF_CQ_RING,
        )
        if Int(cq_ring_ptr) == Int(_MAP_FAILED_BITS):
            _ = libc_munmap(sq_ring_ptr, sq_ring_len)
            raise Error(
                "mmap CQ_RING failed: errno=" + String(get_errno().value)
            )

        # mmap SQE array.
        var sqes_ptr = libc_mmap(
            sqes_len,
            PROT_READ | PROT_WRITE,
            MAP_SHARED | MAP_POPULATE,
            fd,
            IORING_OFF_SQES,
        )
        if Int(sqes_ptr) == Int(_MAP_FAILED_BITS):
            _ = libc_munmap(sq_ring_ptr, sq_ring_len)
            _ = libc_munmap(cq_ring_ptr, cq_ring_len)
            raise Error("mmap SQES failed: errno=" + String(get_errno().value))

        self._sq_ring_ptr = sq_ring_ptr
        self._sq_ring_len = sq_ring_len
        self._cq_ring_ptr = cq_ring_ptr
        self._cq_ring_len = cq_ring_len
        self._sqes_ptr = sqes_ptr
        self._sqes_len = sqes_len

        self._sq_head_ptr = sq_ring_ptr.unsafe_offset(sq_head_off)
        self._sq_tail_ptr = sq_ring_ptr.unsafe_offset(sq_tail_off)
        self._sq_array_ptr = sq_ring_ptr.unsafe_offset(sq_array_off)
        # Read the ring mask once (kernel sets it on setup; never
        # changes for the lifetime of the ring).
        var mask_ptr = sq_ring_ptr.unsafe_offset(sq_ring_mask_off)
        self._sq_ring_mask = _atomic_load_u32_relaxed(mask_ptr)

        self._cq_head_ptr = cq_ring_ptr.unsafe_offset(cq_head_off)
        self._cq_tail_ptr = cq_ring_ptr.unsafe_offset(cq_tail_off)
        self._cq_cqes_ptr = cq_ring_ptr.unsafe_offset(cq_cqes_off)
        var cq_mask_ptr = cq_ring_ptr.unsafe_offset(cq_ring_mask_off)
        self._cq_ring_mask = _atomic_load_u32_relaxed(cq_mask_ptr)

        # Cached SQ tail: starts at the kernel-visible value
        # (typically 0 on a fresh ring).
        self._sq_local_tail = _atomic_load_u32_relaxed(self._sq_tail_ptr)

    def __deinit__(deinit self):
        """Unmap the three ring regions; the embedded ``IoUringRing.__deinit__`` then closes the ring fd.
        """
        if Int(self._sqes_ptr) != 0:
            _ = libc_munmap(self._sqes_ptr, self._sqes_len)
        if Int(self._cq_ring_ptr) != 0:
            _ = libc_munmap(self._cq_ring_ptr, self._cq_ring_len)
        if Int(self._sq_ring_ptr) != 0:
            _ = libc_munmap(self._sq_ring_ptr, self._sq_ring_len)

    # ── Accessors ─────────────────────────────────────────────────────────────

    def fd(self) -> Int:
        """Return the underlying ring fd."""
        return self._ring.fd()

    def sq_entries(self) -> Int:
        """Return the kernel-allocated SQ size."""
        return self._ring.sq_entries()

    def cq_entries(self) -> Int:
        """Return the kernel-allocated CQ size."""
        return self._ring.cq_entries()

    def sq_ring_mask(self) -> UInt32:
        """Return the SQ ring index mask (``sq_entries - 1``)."""
        return self._sq_ring_mask

    def cq_ring_mask(self) -> UInt32:
        """Return the CQ ring index mask (``cq_entries - 1``)."""
        return self._cq_ring_mask

    # ── Submit path ───────────────────────────────────────────────────────────

    def next_sqe(self) -> Pointer[UInt8, MutUntrackedOrigin]:
        """Return a writable 64-byte pointer to the next free SQE slot."""
        # SQ-full check: cached_tail - kernel_head must be < sq_entries.
        var k_head = _atomic_load_u32_acquire(self._sq_head_ptr)
        var pending = _ring_distance(self._sq_local_tail, k_head)
        if pending >= self.sq_entries():
            # Pointer is non-nullable; C NULL from a runtime 0.
            var null_addr = 0
            return Pointer[UInt8, MutUntrackedOrigin](
                unsafe_from_address=null_addr
            )
        var idx = Int(self._sq_local_tail & self._sq_ring_mask)
        return self._sqes_ptr.unsafe_offset(idx * IO_URING_SQE_BYTES)

    def commit_sqe(mut self) -> None:
        """Advance the cached SQ tail by one."""
        var idx = Int(self._sq_local_tail & self._sq_ring_mask)
        # The SQ array is an indirection table: array[i] = SQE
        # index. We always set array[i] = i so the kernel reads
        # the SQE at slot i. (Indirection lets you reuse the
        # SQE array for different ordering schemes; flare's
        # in-order submission uses identity.)
        _atomic_store_u32_relaxed(
            self._sq_array_ptr.unsafe_offset(idx * 4), UInt32(idx)
        )
        self._sq_local_tail = self._sq_local_tail + UInt32(1)

    def submit_and_wait(mut self, min_complete: Int) -> Int:
        """Flush the cached SQ tail to the kernel and call ``io_uring_enter``.
        """
        # release-store the new tail so the kernel sees the
        # SQEs we wrote.
        var k_tail = _atomic_load_u32_relaxed(self._sq_tail_ptr)
        var to_submit = _ring_distance(self._sq_local_tail, k_tail)
        if to_submit > 0:
            _atomic_store_u32_release(self._sq_tail_ptr, self._sq_local_tail)
        # IORING_ENTER_GETEVENTS = 0x1. Always set, even for
        # min_complete=0 calls. With ``IORING_SETUP_DEFER_TASKRUN``
        # the kernel runs deferred task work ONLY on
        # GETEVENTS-flagged enter calls -- without GETEVENTS,
        # multishot recv completions never surface to userspace
        # until the NEXT enter call gets the flag, which throttles
        # the dispatch to one CQE per two enter calls (= half
        # throughput on every poll round). Setting GETEVENTS
        # always means the kernel processes any ready completions
        # on every submit, regardless of whether we're blocking
        # waiting for more.
        var flags: Int = 1
        return io_uring_enter(self.fd(), to_submit, min_complete, flags)

    def submit_and_wait_timeout(
        mut self, min_complete: Int, timeout_ms: Int
    ) -> Int:
        """Like :meth:`submit_and_wait`, but waits at most ``timeout_ms``."""
        var k_tail = _atomic_load_u32_relaxed(self._sq_tail_ptr)
        var to_submit = _ring_distance(self._sq_local_tail, k_tail)
        if to_submit > 0:
            _atomic_store_u32_release(self._sq_tail_ptr, self._sq_local_tail)
        return io_uring_enter_timeout(
            self.fd(), to_submit, min_complete, 1, timeout_ms
        )

    # ── Reap path ─────────────────────────────────────────────────────────────

    def cqe_count(self) -> Int:
        """Return the number of pending CQEs (kernel-visible tail - userspace head).
        """
        var k_tail = _atomic_load_u32_acquire(self._cq_tail_ptr)
        var u_head = _atomic_load_u32_relaxed(self._cq_head_ptr)
        return _ring_distance(k_tail, u_head)

    def reap_cqe(mut self) -> Optional[IoUringCqe]:
        """Return the next pending CQE, or ``None`` if the CQ is empty."""
        var k_tail = _atomic_load_u32_acquire(self._cq_tail_ptr)
        var u_head = _atomic_load_u32_relaxed(self._cq_head_ptr)
        if u_head == k_tail:
            return None
        var idx = Int(u_head & self._cq_ring_mask)
        var slot = self._cq_cqes_ptr.unsafe_offset(idx * IO_URING_CQE_BYTES)
        var cqe = decode_cqe_at(slot)
        _atomic_store_u32_release(self._cq_head_ptr, u_head + UInt32(1))
        return cqe^

    # ── Convenience ───────────────────────────────────────────────────────────

    def submit_nop(mut self, user_data: UInt64) raises -> Int:
        """Submit a single ``IORING_OP_NOP`` SQE and return the result-code from ``io_uring_enter``.
        """
        var slot = self.next_sqe()
        if Int(slot) == 0:
            raise Error("submit_nop: SQ is full")
        prep_nop(slot, user_data)
        self.commit_sqe()
        return self.submit_and_wait(1)
