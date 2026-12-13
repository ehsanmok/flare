"""``flare.runtime.io_uring_abi`` -- io_uring ABI constants + byte codec."""

from std.memory import Pointer

# ── opcode constants (subset; full list in linux/io_uring.h) ─────────────────
# Stable since the kernel version listed; the numeric values must
# never change once shipped.

comptime IORING_OP_NOP: Int = 0
comptime IORING_OP_READV: Int = 1
comptime IORING_OP_WRITEV: Int = 2
comptime IORING_OP_FSYNC: Int = 3
comptime IORING_OP_READ_FIXED: Int = 4
comptime IORING_OP_WRITE_FIXED: Int = 5
comptime IORING_OP_POLL_ADD: Int = 6
comptime IORING_OP_POLL_REMOVE: Int = 7
comptime IORING_OP_SENDMSG: Int = 9
comptime IORING_OP_RECVMSG: Int = 10
comptime IORING_OP_TIMEOUT: Int = 11
comptime IORING_OP_TIMEOUT_REMOVE: Int = 12
comptime IORING_OP_ACCEPT: Int = 13
comptime IORING_OP_ASYNC_CANCEL: Int = 14
comptime IORING_OP_LINK_TIMEOUT: Int = 15
comptime IORING_OP_CONNECT: Int = 16
comptime IORING_OP_CLOSE: Int = 19
comptime IORING_OP_PROVIDE_BUFFERS: Int = 31

comptime IORING_REGISTER_BUFFERS: Int = 0
comptime IORING_REGISTER_PBUF_RING: Int = 22
comptime IORING_UNREGISTER_PBUF_RING: Int = 23

# SINGLE_ISSUER, SUBMIT_ALL) to eliminate the ~16 ms / ~60 Hz

comptime IORING_SETUP_IOPOLL: UInt32 = 0x01

comptime IORING_SETUP_SQPOLL: UInt32 = 0x02

comptime IORING_SETUP_SQ_AFF: UInt32 = 0x04

comptime IORING_SETUP_CQSIZE: UInt32 = 0x08

comptime IORING_SETUP_CLAMP: UInt32 = 0x10

comptime IORING_SETUP_ATTACH_WQ: UInt32 = 0x20

comptime IORING_SETUP_R_DISABLED: UInt32 = 0x40

comptime IORING_SETUP_SUBMIT_ALL: UInt32 = 0x80

comptime IORING_SETUP_COOP_TASKRUN: UInt32 = 0x100

comptime IORING_SETUP_TASKRUN_FLAG: UInt32 = 0x200

comptime IORING_SETUP_SQE128: UInt32 = 0x400

comptime IORING_SETUP_CQE32: UInt32 = 0x800

comptime IORING_SETUP_SINGLE_ISSUER: UInt32 = 0x1000

comptime IORING_SETUP_DEFER_TASKRUN: UInt32 = 0x2000

comptime IORING_SETUP_NO_MMAP: UInt32 = 0x4000

comptime IORING_SETUP_REGISTERED_FD_ONLY: UInt32 = 0x8000
comptime IORING_OP_REMOVE_BUFFERS: Int = 32
comptime IORING_OP_SEND: Int = 26
comptime IORING_OP_RECV: Int = 27
comptime IORING_OP_READ: Int = 22
comptime IORING_OP_WRITE: Int = 23
comptime IORING_OP_OPENAT: Int = 18

# every kernel release; flare doesn't actually emit opcodes >
comptime _IORING_OP_MAX: Int = 63


comptime IOSQE_FIXED_FILE: UInt8 = 0x01
comptime IOSQE_IO_DRAIN: UInt8 = 0x02
comptime IOSQE_IO_LINK: UInt8 = 0x04
comptime IOSQE_IO_HARDLINK: UInt8 = 0x08
comptime IOSQE_ASYNC: UInt8 = 0x10
comptime IOSQE_BUFFER_SELECT: UInt8 = 0x20
comptime IOSQE_CQE_SKIP_SUCCESS: UInt8 = 0x40


comptime IORING_RECV_MULTISHOT: UInt32 = 0x02

comptime IORING_RECVSEND_POLL_FIRST: UInt32 = 0x01

comptime IORING_ACCEPT_MULTISHOT: UInt32 = 0x01

comptime IORING_POLL_ADD_MULTI: UInt32 = 0x01

comptime IORING_POLL_UPDATE_EVENTS: UInt32 = 0x02

comptime IORING_POLL_UPDATE_USER_DATA: UInt32 = 0x04


comptime POLLIN: UInt32 = 0x0001
comptime POLLPRI: UInt32 = 0x0002
comptime POLLOUT: UInt32 = 0x0004
comptime POLLERR: UInt32 = 0x0008
comptime POLLHUP: UInt32 = 0x0010
comptime POLLRDHUP: UInt32 = 0x2000


comptime IORING_CQE_F_BUFFER: UInt32 = 0x01
comptime IORING_CQE_F_MORE: UInt32 = 0x02
comptime IORING_CQE_F_SOCK_NONEMPTY: UInt32 = 0x04


comptime IORING_ENTER_GETEVENTS: UInt32 = 0x01
comptime IORING_ENTER_SQ_WAKEUP: UInt32 = 0x02
comptime IORING_ENTER_SQ_WAIT: UInt32 = 0x04
comptime IORING_ENTER_EXT_ARG: UInt32 = 0x08


comptime IO_URING_SQE_BYTES: Int = 64
comptime IO_URING_CQE_BYTES: Int = 16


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


@always_inline
def _check_opcode(op: Int) -> None:
    debug_assert[assert_mode="safe"](
        op >= 0 and op <= _IORING_OP_MAX,
        "io_uring opcode out of documented range; got ",
        op,
    )


@always_inline
def _store_u8(
    buf: Pointer[UInt8, MutUntrackedOrigin], offset: Int, value: UInt8
) -> None:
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
