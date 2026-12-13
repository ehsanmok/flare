"""``flare.runtime.io_uring_abi`` -- io_uring ABI constants + byte codec."""

from std.memory import Pointer

# ── opcode constants (subset; full list in linux/io_uring.h) ─────────────────
# Stable since the kernel version listed; the numeric values must
# never change once shipped.

comptime IORING_OP_NOP: Int = 0
"""5.1+. No-op; useful for testing the SQ/CQ round-trip."""
comptime IORING_OP_READV: Int = 1
"""5.1+. Vectored read."""
comptime IORING_OP_WRITEV: Int = 2
"""5.1+."""
comptime IORING_OP_FSYNC: Int = 3
"""5.1+. fsync(2) async."""
comptime IORING_OP_READ_FIXED: Int = 4
"""5.1+. Read into a pre-registered buffer (file-serve fast path)."""
comptime IORING_OP_WRITE_FIXED: Int = 5
"""5.1+. Write from a pre-registered buffer."""
comptime IORING_OP_POLL_ADD: Int = 6
"""5.1+. Async poll on an fd."""
comptime IORING_OP_POLL_REMOVE: Int = 7
"""5.1+. Cancel a previous POLL_ADD."""
comptime IORING_OP_SENDMSG: Int = 9
"""5.3+. sendmsg(2) async."""
comptime IORING_OP_RECVMSG: Int = 10
"""5.3+. recvmsg(2) async."""
comptime IORING_OP_TIMEOUT: Int = 11
"""5.4+. Timeout on a CQE; useful for arming a wakeup."""
comptime IORING_OP_TIMEOUT_REMOVE: Int = 12
"""5.5+. Cancel a previous TIMEOUT."""
comptime IORING_OP_ACCEPT: Int = 13
"""5.5+. accept4(2) async — the listener-socket fast path."""
comptime IORING_OP_ASYNC_CANCEL: Int = 14
"""5.5+."""
comptime IORING_OP_LINK_TIMEOUT: Int = 15
"""5.5+. Linked timeout."""
comptime IORING_OP_CONNECT: Int = 16
"""5.5+. connect(2) async."""
comptime IORING_OP_CLOSE: Int = 19
"""5.6+."""
comptime IORING_OP_PROVIDE_BUFFERS: Int = 31
"""5.7+."""

# IORING_REGISTER_* opcodes used with the io_uring_register(2)
# syscall (NOT in SQE.opcode -- these go into the syscall's
# ``opcode`` arg directly). Numeric values match
# ``include/uapi/linux/io_uring.h``.
comptime IORING_REGISTER_BUFFERS: Int = 0
"""5.1+."""
comptime IORING_REGISTER_PBUF_RING: Int = 22
"""5.19+."""
comptime IORING_UNREGISTER_PBUF_RING: Int = 23
"""5.19+. Companion to :data:`IORING_REGISTER_PBUF_RING`."""

# IORING_SETUP_* flags passed in io_uring_params.flags at
# io_uring_setup() time. Numeric values match
# ``include/uapi/linux/io_uring.h``. flare's bufring path opts
# into the kernel-scheduler hints (COOP_TASKRUN, DEFER_TASKRUN,
# SINGLE_ISSUER, SUBMIT_ALL) to eliminate the ~16 ms / ~60 Hz
# throughput throttle observed when the dispatch loop blocks
# in io_uring_enter without batching.

comptime IORING_SETUP_IOPOLL: UInt32 = 0x01
"""5.1+. Block-IO polling instead of interrupt-driven completions. Not for network sockets."""

comptime IORING_SETUP_SQPOLL: UInt32 = 0x02
"""5.1+."""

comptime IORING_SETUP_SQ_AFF: UInt32 = 0x04
"""5.1+. Pin the SQPOLL thread to ``sq_thread_cpu``."""

comptime IORING_SETUP_CQSIZE: UInt32 = 0x08
"""5.1+. Use ``params.cq_entries`` to override the default ``2 * sq_entries`` CQ size."""

comptime IORING_SETUP_CLAMP: UInt32 = 0x10
"""5.6+. Clamp ``entries`` / ``cq_entries`` to the kernel max instead of failing with EINVAL."""

comptime IORING_SETUP_ATTACH_WQ: UInt32 = 0x20
"""5.6+. Share the io-wq workers with another ring (specified in ``params.wq_fd``)."""

comptime IORING_SETUP_R_DISABLED: UInt32 = 0x40
"""5.10+."""

comptime IORING_SETUP_SUBMIT_ALL: UInt32 = 0x80
"""5.18+."""

comptime IORING_SETUP_COOP_TASKRUN: UInt32 = 0x100
"""5.19+."""

comptime IORING_SETUP_TASKRUN_FLAG: UInt32 = 0x200
"""5.19+."""

comptime IORING_SETUP_SQE128: UInt32 = 0x400
"""5.19+. Doubles SQE size to 128 bytes. flare's SQE codecs still target 64-byte SQEs; not enabled."""

comptime IORING_SETUP_CQE32: UInt32 = 0x800
"""5.19+. Doubles CQE size to 32 bytes. flare's CQE codecs still target 16-byte CQEs; not enabled."""

comptime IORING_SETUP_SINGLE_ISSUER: UInt32 = 0x1000
"""6.0+."""

comptime IORING_SETUP_DEFER_TASKRUN: UInt32 = 0x2000
"""6.1+."""

comptime IORING_SETUP_NO_MMAP: UInt32 = 0x4000
"""6.5+. Userspace allocates the SQ/CQ rings; kernel mmaps into them. Not used by flare."""

comptime IORING_SETUP_REGISTERED_FD_ONLY: UInt32 = 0x8000
"""6.5+. Only registered fds can be passed to SQEs. Not used by flare."""
comptime IORING_OP_REMOVE_BUFFERS: Int = 32
"""5.7+. Drop a previously-provided buffer pool."""
comptime IORING_OP_SEND: Int = 26
"""5.6+. send(2) async."""
comptime IORING_OP_RECV: Int = 27
"""5.6+."""
comptime IORING_OP_READ: Int = 22
"""5.6+."""
comptime IORING_OP_WRITE: Int = 23
"""5.6+. write(2) / pwrite(2) async — companion to ``IORING_OP_READ``."""
comptime IORING_OP_OPENAT: Int = 18
"""5.6+. openat(2) async."""

# Highest valid opcode in the 6.x kernel line; used by the
# bounds check in :func:`_check_opcode`. Conservatively bumped
# every kernel release; flare doesn't actually emit opcodes >
# IORING_OP_REMOVE_BUFFERS today.
comptime _IORING_OP_MAX: Int = 63


# ── SQE flags (per-SQE) ──────────────────────────────────────────────────────

comptime IOSQE_FIXED_FILE: UInt8 = 0x01
"""5.1+."""
comptime IOSQE_IO_DRAIN: UInt8 = 0x02
"""5.2+. Drain the SQ before submitting this SQE."""
comptime IOSQE_IO_LINK: UInt8 = 0x04
"""5.3+."""
comptime IOSQE_IO_HARDLINK: UInt8 = 0x08
"""5.5+. Like ``IOSQE_IO_LINK`` but the next SQE runs even on this one's failure."""
comptime IOSQE_ASYNC: UInt8 = 0x10
"""5.6+. Force the operation to be processed by the kernel worker thread pool (vs. inline)."""
comptime IOSQE_BUFFER_SELECT: UInt8 = 0x20
"""5.7+."""
comptime IOSQE_CQE_SKIP_SUCCESS: UInt8 = 0x40
"""5.17+."""


# ── op-specific flags ────────────────────────────────────────────────────────

comptime IORING_RECV_MULTISHOT: UInt32 = 0x02
"""Kernel 6.0+."""

comptime IORING_RECVSEND_POLL_FIRST: UInt32 = 0x01
"""Kernel 5.19+."""

comptime IORING_ACCEPT_MULTISHOT: UInt32 = 0x01
"""5.19+."""

comptime IORING_POLL_ADD_MULTI: UInt32 = 0x01
"""5.13+."""

comptime IORING_POLL_UPDATE_EVENTS: UInt32 = 0x02
"""5.13+. Set in the SQE ``len`` field on ``IORING_OP_POLL_REMOVE`` to indicate the SQE is a"""

comptime IORING_POLL_UPDATE_USER_DATA: UInt32 = 0x04
"""5.13+. Set in the SQE ``len`` field on ``IORING_OP_POLL_REMOVE`` to indicate the SQE is a"""


# ── poll(2) event mask bits (matches sys/poll.h on Linux) ────────────────────
# These are the flags written into the ``op_flags`` (poll32_events)
# slot of an ``IORING_OP_POLL_ADD`` SQE. Numeric values are the
# Linux ABI; the kernel io_uring layer passes them through
# verbatim to ``vfs_poll``.

comptime POLLIN: UInt32 = 0x0001
"""Data ready to read (analog of ``EPOLLIN``)."""
comptime POLLPRI: UInt32 = 0x0002
"""Urgent data ready (analog of ``EPOLLPRI``)."""
comptime POLLOUT: UInt32 = 0x0004
"""Writable without blocking (analog of ``EPOLLOUT``)."""
comptime POLLERR: UInt32 = 0x0008
"""Error condition (analog of ``EPOLLERR``)."""
comptime POLLHUP: UInt32 = 0x0010
"""Peer hung up (analog of ``EPOLLHUP``)."""
comptime POLLRDHUP: UInt32 = 0x2000
"""Peer closed for writing (analog of ``EPOLLRDHUP``). Linux-specific; not in POSIX."""


# ── CQE flags ────────────────────────────────────────────────────────────────

comptime IORING_CQE_F_BUFFER: UInt32 = 0x01
"""The CQE's ``flags`` high 16 bits encode the buffer-id picked by ``IOSQE_BUFFER_SELECT``."""
comptime IORING_CQE_F_MORE: UInt32 = 0x02
"""More CQEs are coming for this SQE (multishot accept / recv)."""
comptime IORING_CQE_F_SOCK_NONEMPTY: UInt32 = 0x04
"""5.19+."""


# ── enter() flags ────────────────────────────────────────────────────────────

comptime IORING_ENTER_GETEVENTS: UInt32 = 0x01
"""Wait for completions in ``io_uring_enter``."""
comptime IORING_ENTER_SQ_WAKEUP: UInt32 = 0x02
"""Wake the SQ-poll thread (only relevant with ``IORING_SETUP_SQPOLL``)."""
comptime IORING_ENTER_SQ_WAIT: UInt32 = 0x04
"""Wait for the SQ to drain before returning."""
comptime IORING_ENTER_EXT_ARG: UInt32 = 0x08
"""5.11+."""


# ── struct sizes ─────────────────────────────────────────────────────────────

comptime IO_URING_SQE_BYTES: Int = 64
"""Size of the kernel ``struct io_uring_sqe``."""
comptime IO_URING_CQE_BYTES: Int = 16
"""Size of the kernel ``struct io_uring_cqe``."""


# ── SQE field offsets (matches include/uapi/linux/io_uring.h) ───────────────
# These are absolute byte offsets into the 64-byte SQE.

comptime _SQE_OFF_OPCODE: Int = 0  # u8
comptime _SQE_OFF_FLAGS: Int = 1  # u8
comptime _SQE_OFF_IOPRIO: Int = 2  # u16
comptime _SQE_OFF_FD: Int = 4  # i32
comptime _SQE_OFF_OFF_OR_ADDR2: Int = 8  # u64 (overlay)
comptime _SQE_OFF_ADDR: Int = 16  # u64 (overlay with splice_off_in)
comptime _SQE_OFF_LEN: Int = 24  # u32
comptime _SQE_OFF_OP_FLAGS: Int = 28  # u32 (overlay across opcodes)
comptime _SQE_OFF_USER_DATA: Int = 32  # u64
comptime _SQE_OFF_BUF_INDEX: Int = 40  # u16 (overlay with buf_group)
comptime _SQE_OFF_PERSONALITY: Int = 42  # u16
comptime _SQE_OFF_FILE_INDEX: Int = 44  # u32 (overlay with splice_fd_in)
comptime _SQE_OFF_ADDR3: Int = 48  # u64
comptime _SQE_OFF_PAD: Int = 56  # u64

# CQE field offsets:
comptime _CQE_OFF_USER_DATA: Int = 0  # u64
comptime _CQE_OFF_RES: Int = 8  # i32
comptime _CQE_OFF_FLAGS: Int = 12  # u32


# ── helpers ──────────────────────────────────────────────────────────────────


@always_inline
def _check_opcode(op: Int) -> None:
    """Bounds-check an opcode against the documented kernel range."""
    debug_assert[assert_mode="safe"](
        op >= 0 and op <= _IORING_OP_MAX,
        "io_uring opcode out of documented range; got ",
        op,
    )


@always_inline
def _store_u8(
    buf: Pointer[UInt8, MutUntrackedOrigin], offset: Int, value: UInt8
) -> None:
    """Write a u8 into ``buf[offset]`` with bounds + non-NULL guard."""
    debug_assert[assert_mode="safe"](
        Int(buf) != 0, "io_uring SQE/CQE buffer must be non-NULL"
    )
    debug_assert[assert_mode="safe"](
        offset >= 0 and offset + 1 <= IO_URING_SQE_BYTES,
        "_store_u8 offset out of SQE range; got ",
        offset,
    )
    buf.unsafe_offset(offset).unsafe_write(value)


@always_inline
def _store_u16_le(
    buf: Pointer[UInt8, MutUntrackedOrigin], offset: Int, value: UInt16
) -> None:
    """Write a u16 little-endian into ``buf[offset..offset+2]``."""
    debug_assert[assert_mode="safe"](
        Int(buf) != 0, "io_uring SQE/CQE buffer must be non-NULL"
    )
    debug_assert[assert_mode="safe"](
        offset >= 0 and offset + 2 <= IO_URING_SQE_BYTES,
        "_store_u16_le offset out of SQE range; got ",
        offset,
    )
    var v = Int(value)
    buf.unsafe_offset(offset).unsafe_write(UInt8(v & 0xFF))
    buf.unsafe_offset(offset + 1).unsafe_write(UInt8((v >> 8) & 0xFF))


@always_inline
def _store_u32_le(
    buf: Pointer[UInt8, MutUntrackedOrigin], offset: Int, value: UInt32
) -> None:
    """Write a u32 little-endian into ``buf[offset..offset+4]``."""
    debug_assert[assert_mode="safe"](
        Int(buf) != 0, "io_uring SQE/CQE buffer must be non-NULL"
    )
    debug_assert[assert_mode="safe"](
        offset >= 0 and offset + 4 <= IO_URING_SQE_BYTES,
        "_store_u32_le offset out of SQE range; got ",
        offset,
    )
    var v = Int(value)
    buf.unsafe_offset(offset).unsafe_write(UInt8(v & 0xFF))
    buf.unsafe_offset(offset + 1).unsafe_write(UInt8((v >> 8) & 0xFF))
    buf.unsafe_offset(offset + 2).unsafe_write(UInt8((v >> 16) & 0xFF))
    buf.unsafe_offset(offset + 3).unsafe_write(UInt8((v >> 24) & 0xFF))


@always_inline
def _store_u64_le(
    buf: Pointer[UInt8, MutUntrackedOrigin], offset: Int, value: UInt64
) -> None:
    """Write a u64 little-endian into ``buf[offset..offset+8]``."""
    debug_assert[assert_mode="safe"](
        Int(buf) != 0, "io_uring SQE/CQE buffer must be non-NULL"
    )
    debug_assert[assert_mode="safe"](
        offset >= 0 and offset + 8 <= IO_URING_SQE_BYTES,
        "_store_u64_le offset out of SQE range; got ",
        offset,
    )
    var v = Int(value)
    for k in range(8):
        buf.unsafe_offset(offset + k).unsafe_write(UInt8((v >> (k * 8)) & 0xFF))


@always_inline
def _load_u32_le(buf: Pointer[UInt8, _], offset: Int) -> UInt32:
    """Read a u32 little-endian out of ``buf[offset..offset+4]``."""
    debug_assert[assert_mode="safe"](
        Int(buf) != 0, "io_uring CQE buffer must be non-NULL"
    )
    debug_assert[assert_mode="safe"](
        offset >= 0 and offset + 4 <= IO_URING_SQE_BYTES,
        "_load_u32_le offset out of range; got ",
        offset,
    )
    var v: UInt32 = 0
    for k in range(4):
        v = v | (UInt32(Int(buf[unsafe_offset=offset + k])) << UInt32(k * 8))
    return v


@always_inline
def _load_u16_le(buf: Pointer[UInt8, _], offset: Int) -> UInt16:
    """Read a u16 little-endian out of ``buf[offset..offset+2]``."""
    debug_assert[assert_mode="safe"](
        Int(buf) != 0, "io_uring CQE buffer must be non-NULL"
    )
    debug_assert[assert_mode="safe"](
        offset >= 0 and offset + 2 <= IO_URING_SQE_BYTES,
        "_load_u16_le offset out of range; got ",
        offset,
    )
    var lo = UInt16(Int(buf[unsafe_offset=offset]))
    var hi = UInt16(Int(buf[unsafe_offset=offset + 1]))
    return lo | (hi << UInt16(8))


@always_inline
def _load_u64_le(buf: Pointer[UInt8, _], offset: Int) -> UInt64:
    """Read a u64 little-endian out of ``buf[offset..offset+8]``."""
    debug_assert[assert_mode="safe"](
        Int(buf) != 0, "io_uring CQE buffer must be non-NULL"
    )
    debug_assert[assert_mode="safe"](
        offset >= 0 and offset + 8 <= IO_URING_SQE_BYTES,
        "_load_u64_le offset out of range; got ",
        offset,
    )
    var v: UInt64 = 0
    for k in range(8):
        v = v | (UInt64(Int(buf[unsafe_offset=offset + k])) << UInt64(k * 8))
    return v


# ── SQE wrapper ──────────────────────────────────────────────────────────────
