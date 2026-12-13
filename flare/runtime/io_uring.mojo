"""``io_uring`` backend substrate."""

from std.ffi import (
    external_call,
    c_int,
    c_uint,
    c_size_t,
    get_errno,
    ErrNo,
)
from std.memory import Layout, Pointer, alloc, stack_allocation
from std.sys.info import CompilationTarget


# ── syscall numbers ──────────────────────────────────────────────────────────
# These are stable across Linux kernels since 5.1 (May 2019).


comptime SYS_IO_URING_SETUP: Int = 425
"""``SYS_io_uring_setup`` syscall number on x86_64 + aarch64 Linux. Stable since Linux 5.1."""
comptime SYS_IO_URING_ENTER: Int = 426
"""``SYS_io_uring_enter`` syscall number. Stable since 5.1."""
comptime SYS_IO_URING_REGISTER: Int = 427
"""``SYS_io_uring_register`` syscall number. Stable since 5.1."""


# ── io_uring_params (Mojo mirror of the struct) ─────────────────────────────


@fieldwise_init
struct IoUringParams(Movable):
    """Mojo mirror of the kernel ``struct io_uring_params``."""

    var sq_entries: UInt32
    var cq_entries: UInt32
    var flags: UInt32
    var sq_thread_cpu: UInt32
    var sq_thread_idle: UInt32
    var features: UInt32
    var wq_fd: UInt32
    var resv0: UInt32
    var resv1: UInt32
    var resv2: UInt32
    # sq_off (40 bytes): head, tail, ring_mask, ring_entries,
    # flags, dropped, array, resv1, resv2 (5 fields × 4 bytes
    # + 5 × 4-byte resv = 40 bytes).
    var sq_off_head: UInt32
    var sq_off_tail: UInt32
    var sq_off_ring_mask: UInt32
    var sq_off_ring_entries: UInt32
    var sq_off_flags: UInt32
    var sq_off_dropped: UInt32
    var sq_off_array: UInt32
    var sq_off_resv1: UInt32
    var sq_off_user_addr_lo: UInt32
    var sq_off_user_addr_hi: UInt32
    # cq_off (40 bytes): head, tail, ring_mask, ring_entries,
    # overflow, cqes, flags, resv (8 fields × 4 bytes + 2 × 4
    # = 40 bytes).
    var cq_off_head: UInt32
    var cq_off_tail: UInt32
    var cq_off_ring_mask: UInt32
    var cq_off_ring_entries: UInt32
    var cq_off_overflow: UInt32
    var cq_off_cqes: UInt32
    var cq_off_flags: UInt32
    var cq_off_resv1: UInt32
    var cq_off_user_addr_lo: UInt32
    var cq_off_user_addr_hi: UInt32

    @staticmethod
    def empty() -> IoUringParams:
        """Construct an all-zeros ``IoUringParams`` for use as the ``params`` arg of :func:`io_uring_setup`.
        """
        return IoUringParams(
            UInt32(0),
            UInt32(0),
            UInt32(0),
            UInt32(0),
            UInt32(0),
            UInt32(0),
            UInt32(0),
            UInt32(0),
            UInt32(0),
            UInt32(0),
            UInt32(0),
            UInt32(0),
            UInt32(0),
            UInt32(0),
            UInt32(0),
            UInt32(0),
            UInt32(0),
            UInt32(0),
            UInt32(0),
            UInt32(0),
            UInt32(0),
            UInt32(0),
            UInt32(0),
            UInt32(0),
            UInt32(0),
            UInt32(0),
            UInt32(0),
            UInt32(0),
            UInt32(0),
            UInt32(0),
        )


# ── direct-syscall wrappers ──────────────────────────────────────────────────


@always_inline
def io_uring_setup(entries: Int, params: Pointer[UInt8, _]) -> Int:
    """Wrap ``SYS_io_uring_setup(2)`` via the libc ``syscall(2)`` multiplexer.
    """
    # Always pass 6 syscall arguments (padding with 0) so all
    # three io_uring syscall wrappers below share one
    # external_call signature against the libc ``syscall``
    # symbol. Mixing arities (3 / 5 / 7) on the same external
    # symbol triggers a Mojo "existing function with conflicting
    # signature" error during cross-module compilation.
    var rc = external_call["syscall", c_int](
        c_int(SYS_IO_URING_SETUP),
        c_size_t(entries),
        c_size_t(Int(params)),
        c_size_t(0),
        c_size_t(0),
        c_size_t(0),
        c_size_t(0),
    )
    if rc < 0:
        return -Int(get_errno().value)
    return Int(rc)


@always_inline
def io_uring_enter(
    fd: Int, to_submit: Int, min_complete: Int, flags: Int
) -> Int:
    """Wrap ``SYS_io_uring_enter(2)`` via ``syscall(2)``."""
    var rc = external_call["syscall", c_int](
        c_int(SYS_IO_URING_ENTER),
        c_size_t(fd),
        c_size_t(to_submit),
        c_size_t(min_complete),
        c_size_t(flags),
        c_size_t(0),
        c_size_t(0),
    )
    if rc < 0:
        return -Int(get_errno().value)
    return Int(rc)


comptime _IORING_ENTER_EXT_ARG: Int = 0x08
"""``IORING_ENTER_EXT_ARG`` (Linux 5.11+): the syscall's fifth argument is a ``struct io_uring_getevents_arg`` rather than a signal mask."""


def io_uring_enter_timeout(
    fd: Int, to_submit: Int, min_complete: Int, flags: Int, timeout_ms: Int
) -> Int:
    """``SYS_io_uring_enter(2)`` that waits at most ``timeout_ms``."""
    var ms = timeout_ms
    if ms < 0:
        ms = 0
    var ts = stack_allocation[2, Int64]()
    ts[unsafe_offset=0] = Int64(ms // 1000)
    ts[unsafe_offset=1] = Int64((ms % 1000) * 1_000_000)
    var arg = stack_allocation[3, UInt64]()
    arg[unsafe_offset=0] = UInt64(0)  # sigmask
    arg[unsafe_offset=1] = UInt64(0)  # sigmask_sz + pad
    arg[unsafe_offset=2] = UInt64(Int(ts))  # ts
    var rc = external_call["syscall", c_int](
        c_int(SYS_IO_URING_ENTER),
        c_size_t(fd),
        c_size_t(to_submit),
        c_size_t(min_complete),
        c_size_t(flags | _IORING_ENTER_EXT_ARG),
        c_size_t(Int(arg)),
        c_size_t(24),
    )
    if rc < 0:
        return -Int(get_errno().value)
    return Int(rc)


@always_inline
def io_uring_register(fd: Int, opcode: Int, arg: Int, nr_args: Int) -> Int:
    """Wrap ``SYS_io_uring_register(2)`` via ``syscall(2)``."""
    var rc = external_call["syscall", c_int](
        c_int(SYS_IO_URING_REGISTER),
        c_size_t(fd),
        c_size_t(opcode),
        c_size_t(arg),
        c_size_t(nr_args),
        c_size_t(0),
        c_size_t(0),
    )
    if rc < 0:
        return -Int(get_errno().value)
    return Int(rc)


# ── high-level IoUringRing ───────────────────────────────────────────────────


comptime _IO_URING_PARAMS_BYTES: Int = 120
"""Size of the kernel ``struct io_uring_params`` (10 × 4-byte fields + 40-byte sq_off + 40-byte cq_off = 120 bytes)."""


@always_inline
def _read_u32_le(buf: Pointer[UInt8, _], offset: Int) -> Int:
    """Read a 32-bit little-endian value out of the params buffer at ``offset``.
    """
    debug_assert[assert_mode="safe"](
        offset >= 0 and offset + 4 <= _IO_URING_PARAMS_BYTES,
        "_read_u32_le: offset out of range; got ",
        offset,
    )
    debug_assert[assert_mode="safe"](
        Int(buf) != 0, "_read_u32_le: buf must be non-NULL"
    )
    var v = UInt32(0)
    for k in range(4):
        v = v | (UInt32(Int(buf[unsafe_offset=offset + k])) << UInt32(k * 8))
    return Int(v)


struct IoUringRing(Movable):
    """Owning wrapper over an io_uring kernel ring."""

    var _fd: Int
    var _params_buf: Pointer[UInt8, MutUntrackedOrigin]

    def __init__(
        out self,
        entries: Int,
        setup_flags: UInt32 = UInt32(0),
        sq_thread_cpu: UInt32 = UInt32(0),
        sq_thread_idle: UInt32 = UInt32(0),
    ) raises:
        """Set up an io_uring with ``entries`` SQEs."""
        # Kernel hard-caps SQ at 32 768 entries (IORING_MAX_ENTRIES);
        # zero / negative is a programming error caught here so the
        # debug build aborts with a clear message instead of letting
        # the kernel return a generic EINVAL.
        debug_assert[assert_mode="safe"](
            entries > 0 and entries <= 32768,
            "IoUringRing: entries must be in 1..=32768; got ",
            entries,
        )
        comptime if not CompilationTarget.is_linux():
            raise Error(
                "io_uring is a Linux-only feature; this build is not Linux"
            )
        var raw = alloc(
            Layout[UInt8](count=_IO_URING_PARAMS_BYTES)
        ).unsafe_leak()
        for i in range(_IO_URING_PARAMS_BYTES):
            raw.unsafe_offset(i).unsafe_write(UInt8(0))
        # Write setup_flags (offset 8, u32 LE), sq_thread_cpu
        # (offset 12, u32 LE), sq_thread_idle (offset 16, u32 LE)
        # before io_uring_setup. Layout matches the kernel's
        # struct io_uring_params (see IoUringParams docstring).
        for i in range(4):
            raw.unsafe_offset(8 + i).unsafe_write(
                UInt8(Int((setup_flags >> UInt32(8 * i)) & 0xFF))
            )
            raw.unsafe_offset(12 + i).unsafe_write(
                UInt8(Int((sq_thread_cpu >> UInt32(8 * i)) & 0xFF))
            )
            raw.unsafe_offset(16 + i).unsafe_write(
                UInt8(Int((sq_thread_idle >> UInt32(8 * i)) & 0xFF))
            )
        var rc = io_uring_setup(entries, raw)
        if rc < 0:
            raw.unsafe_free()
            raise Error("io_uring_setup failed: errno=" + String(-rc))
        self._fd = rc
        self._params_buf = Pointer[UInt8, MutUntrackedOrigin](
            unsafe_from_address=Int(raw)
        )

    def __deinit__(deinit self):
        """Close the ring fd + free the params buffer."""
        if self._fd >= 0:
            _ = external_call["close", c_int](c_int(self._fd))
        if Int(self._params_buf) != 0:
            self._params_buf.unsafe_free()

    def fd(self) -> Int:
        """Return the ring file descriptor."""
        return self._fd

    def sq_entries(self) -> Int:
        """Return the kernel-allocated SQ size (≥ caller's request, rounded up to a power of two).
        """
        return _read_u32_le(self._params_buf, 0)

    def cq_entries(self) -> Int:
        """Return the kernel-allocated CQ size (default ``2 * sq_entries``)."""
        return _read_u32_le(self._params_buf, 4)

    def features(self) -> Int:
        """Return the kernel-reported ``IORING_FEAT_*`` flags."""
        return _read_u32_le(self._params_buf, 20)


# ── feature detection ────────────────────────────────────────────────────────


def is_io_uring_available() -> Bool:
    """Runtime check: does the host kernel expose io_uring?"""
    comptime if not CompilationTarget.is_linux():
        return False
    var raw = alloc(Layout[UInt8](count=_IO_URING_PARAMS_BYTES)).unsafe_leak()
    for i in range(_IO_URING_PARAMS_BYTES):
        raw.unsafe_offset(i).unsafe_write(UInt8(0))
    var rc = io_uring_setup(1, raw)
    raw.unsafe_free()
    if rc < 0:
        return False
    _ = external_call["close", c_int](c_int(rc))
    return True
