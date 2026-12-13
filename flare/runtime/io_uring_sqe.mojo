"""``io_uring`` SQE encoder + CQE decoder primitives."""

from std.memory import Layout, Pointer, alloc


from .io_uring_abi import (
    IORING_OP_NOP,
    IORING_OP_READV,
    IORING_OP_WRITEV,
    IORING_OP_FSYNC,
    IORING_OP_READ_FIXED,
    IORING_OP_WRITE_FIXED,
    IORING_OP_POLL_ADD,
    IORING_OP_POLL_REMOVE,
    IORING_OP_SENDMSG,
    IORING_OP_RECVMSG,
    IORING_OP_TIMEOUT,
    IORING_OP_TIMEOUT_REMOVE,
    IORING_OP_ACCEPT,
    IORING_OP_ASYNC_CANCEL,
    IORING_OP_LINK_TIMEOUT,
    IORING_OP_CONNECT,
    IORING_OP_CLOSE,
    IORING_OP_PROVIDE_BUFFERS,
    IORING_REGISTER_BUFFERS,
    IORING_REGISTER_PBUF_RING,
    IORING_UNREGISTER_PBUF_RING,
    IORING_SETUP_IOPOLL,
    IORING_SETUP_SQPOLL,
    IORING_SETUP_SQ_AFF,
    IORING_SETUP_CQSIZE,
    IORING_SETUP_CLAMP,
    IORING_SETUP_ATTACH_WQ,
    IORING_SETUP_R_DISABLED,
    IORING_SETUP_SUBMIT_ALL,
    IORING_SETUP_COOP_TASKRUN,
    IORING_SETUP_TASKRUN_FLAG,
    IORING_SETUP_SQE128,
    IORING_SETUP_CQE32,
    IORING_SETUP_SINGLE_ISSUER,
    IORING_SETUP_DEFER_TASKRUN,
    IORING_SETUP_NO_MMAP,
    IORING_SETUP_REGISTERED_FD_ONLY,
    IORING_OP_REMOVE_BUFFERS,
    IORING_OP_SEND,
    IORING_OP_RECV,
    IORING_OP_READ,
    IORING_OP_WRITE,
    IORING_OP_OPENAT,
    _IORING_OP_MAX,
    IOSQE_FIXED_FILE,
    IOSQE_IO_DRAIN,
    IOSQE_IO_LINK,
    IOSQE_IO_HARDLINK,
    IOSQE_ASYNC,
    IOSQE_BUFFER_SELECT,
    IOSQE_CQE_SKIP_SUCCESS,
    IORING_RECV_MULTISHOT,
    IORING_RECVSEND_POLL_FIRST,
    IORING_ACCEPT_MULTISHOT,
    IORING_POLL_ADD_MULTI,
    IORING_POLL_UPDATE_EVENTS,
    IORING_POLL_UPDATE_USER_DATA,
    POLLIN,
    POLLPRI,
    POLLOUT,
    POLLERR,
    POLLHUP,
    POLLRDHUP,
    IORING_CQE_F_BUFFER,
    IORING_CQE_F_MORE,
    IORING_CQE_F_SOCK_NONEMPTY,
    IORING_ENTER_GETEVENTS,
    IORING_ENTER_SQ_WAKEUP,
    IORING_ENTER_SQ_WAIT,
    IO_URING_SQE_BYTES,
    IO_URING_CQE_BYTES,
    _SQE_OFF_OPCODE,
    _SQE_OFF_FLAGS,
    _SQE_OFF_IOPRIO,
    _SQE_OFF_FD,
    _SQE_OFF_OFF_OR_ADDR2,
    _SQE_OFF_ADDR,
    _SQE_OFF_LEN,
    _SQE_OFF_OP_FLAGS,
    _SQE_OFF_USER_DATA,
    _SQE_OFF_BUF_INDEX,
    _SQE_OFF_PERSONALITY,
    _SQE_OFF_FILE_INDEX,
    _SQE_OFF_ADDR3,
    _SQE_OFF_PAD,
    _CQE_OFF_USER_DATA,
    _CQE_OFF_RES,
    _CQE_OFF_FLAGS,
    _check_opcode,
    _store_u8,
    _store_u16_le,
    _store_u32_le,
    _store_u64_le,
    _load_u32_le,
    _load_u16_le,
    _load_u64_le,
)


struct IoUringSqe(Movable):
    """A 64-byte ``io_uring_sqe`` wrapper."""

    var _buf: Pointer[UInt8, MutUntrackedOrigin]
    """Owning pointer to the 64-byte SQE buffer."""

    def __init__(out self) raises:
        """Allocate a 64-byte SQE buffer, zero-initialised."""
        var raw = alloc(Layout[UInt8](count=IO_URING_SQE_BYTES)).unsafe_leak()
        for i in range(IO_URING_SQE_BYTES):
            raw.unsafe_offset(i).unsafe_write(UInt8(0))
        self._buf = Pointer[UInt8, MutUntrackedOrigin](
            unsafe_from_address=Int(raw)
        )

    def __deinit__(deinit self):
        """Free the 64-byte buffer."""
        if Int(self._buf) != 0:
            self._buf.unsafe_free()

    @always_inline
    def as_bytes(self) -> Pointer[UInt8, MutUntrackedOrigin]:
        """Return the raw 64-byte buffer pointer."""
        return self._buf

    @always_inline
    def opcode(self) -> Int:
        """Read the opcode byte."""
        return Int(self._buf[unsafe_offset=_SQE_OFF_OPCODE])

    @always_inline
    def flags(self) -> Int:
        """Read the SQE-level flags byte."""
        return Int(self._buf[unsafe_offset=_SQE_OFF_FLAGS])

    @always_inline
    def fd(self) -> Int:
        """Read the fd field as a signed 32-bit integer."""
        var v = _load_u32_le(self._buf, _SQE_OFF_FD)
        # Sign-extend from 32 bits.
        if Int(v) >= 0x8000_0000:
            return Int(v) - 0x1_0000_0000
        return Int(v)

    @always_inline
    def addr(self) -> UInt64:
        """Read the addr field (u64)."""
        return _load_u64_le(self._buf, _SQE_OFF_ADDR)

    @always_inline
    def len(self) -> Int:
        """Read the len field (u32)."""
        return Int(_load_u32_le(self._buf, _SQE_OFF_LEN))

    @always_inline
    def user_data(self) -> UInt64:
        """Read the user_data tag (u64)."""
        return _load_u64_le(self._buf, _SQE_OFF_USER_DATA)

    @always_inline
    def op_flags(self) -> UInt32:
        """Read the op-specific flags field (u32, offset 28)."""
        return _load_u32_le(self._buf, _SQE_OFF_OP_FLAGS)

    @always_inline
    def ioprio(self) -> UInt16:
        """Read the ioprio field (u16, offset 2)."""
        return _load_u16_le(self._buf, _SQE_OFF_IOPRIO)

    @always_inline
    def set_flags(mut self, flags: UInt8) -> None:
        """Set the SQE-level flags byte."""
        _store_u8(self._buf, _SQE_OFF_FLAGS, flags)

    @always_inline
    def set_user_data(mut self, tag: UInt64) -> None:
        """Set the user_data tag returned in the matching CQE."""
        _store_u64_le(self._buf, _SQE_OFF_USER_DATA, tag)


# ── prep helpers (in-place encoders) ─────────────────────────────────────────
# Each writes a fully-formed SQE at ``buf`` (a 64-byte byte
# pointer). ``buf`` MUST be zeroed before the first prep call;
# the prep helpers only write the fields they care about.


@always_inline
def encode_sqe_zero(buf: Pointer[UInt8, MutUntrackedOrigin]) -> None:
    """Zero the 64-byte SQE buffer at ``buf`` in preparation for a ``prep_*`` helper.
    """
    debug_assert[assert_mode="safe"](
        Int(buf) != 0, "encode_sqe_zero: buf must be non-NULL"
    )
    for i in range(IO_URING_SQE_BYTES):
        buf.unsafe_offset(i).unsafe_write(UInt8(0))


@always_inline
def prep_nop(
    buf: Pointer[UInt8, MutUntrackedOrigin], user_data: UInt64
) -> None:
    """Write an ``IORING_OP_NOP`` SQE at ``buf``."""
    encode_sqe_zero(buf)
    _store_u8(buf, _SQE_OFF_OPCODE, UInt8(IORING_OP_NOP))
    _store_u64_le(buf, _SQE_OFF_USER_DATA, user_data)


@always_inline
def prep_accept(
    buf: Pointer[UInt8, MutUntrackedOrigin],
    fd: Int,
    addr: UInt64,
    addrlen_ptr: UInt64,
    accept_flags: UInt32,
    user_data: UInt64,
) -> None:
    """Write an oneshot ``IORING_OP_ACCEPT`` SQE at ``buf``."""
    debug_assert[assert_mode="safe"](
        fd >= 0, "prep_accept: fd must be non-negative; got ", fd
    )
    encode_sqe_zero(buf)
    _store_u8(buf, _SQE_OFF_OPCODE, UInt8(IORING_OP_ACCEPT))
    _store_u32_le(buf, _SQE_OFF_FD, UInt32(fd))
    _store_u64_le(buf, _SQE_OFF_ADDR, addr)
    _store_u64_le(buf, _SQE_OFF_OFF_OR_ADDR2, addrlen_ptr)
    _store_u32_le(buf, _SQE_OFF_OP_FLAGS, accept_flags)
    _store_u64_le(buf, _SQE_OFF_USER_DATA, user_data)


@always_inline
def prep_multishot_accept(
    buf: Pointer[UInt8, MutUntrackedOrigin],
    fd: Int,
    addr: UInt64,
    addrlen_ptr: UInt64,
    accept_flags: UInt32,
    user_data: UInt64,
) -> None:
    """Write a multishot ``IORING_OP_ACCEPT`` SQE at ``buf`` (kernels ≥ 5.19).
    """
    prep_accept(buf, fd, addr, addrlen_ptr, accept_flags, user_data)
    # ioprio is a u16 at offset 2 in the SQE. liburing folds the
    # IORING_ACCEPT_MULTISHOT bit in here so the ``accept_flags``
    # union slot stays a clean SOCK_* mask.
    _store_u16_le(buf, _SQE_OFF_IOPRIO, UInt16(Int(IORING_ACCEPT_MULTISHOT)))


@always_inline
def prep_recv(
    buf: Pointer[UInt8, MutUntrackedOrigin],
    fd: Int,
    rx_buf: UInt64,
    rx_len: Int,
    recv_flags: UInt32,
    user_data: UInt64,
) -> None:
    """Write an ``IORING_OP_RECV`` SQE at ``buf``."""
    debug_assert[assert_mode="safe"](
        fd >= 0, "prep_recv: fd must be non-negative; got ", fd
    )
    debug_assert[assert_mode="safe"](
        rx_len >= 0, "prep_recv: rx_len must be non-negative; got ", rx_len
    )
    encode_sqe_zero(buf)
    _store_u8(buf, _SQE_OFF_OPCODE, UInt8(IORING_OP_RECV))
    _store_u32_le(buf, _SQE_OFF_FD, UInt32(fd))
    _store_u64_le(buf, _SQE_OFF_ADDR, rx_buf)
    _store_u32_le(buf, _SQE_OFF_LEN, UInt32(rx_len))
    # Split recv_flags: MULTISHOT + POLL_FIRST go in sqe->ioprio
    # (kernel reads them there); plain MSG_* flags stay in
    # msg_flags. The kernel's io_recv_prep:
    #   sr->flags = READ_ONCE(sqe->ioprio);  // MULTISHOT etc
    #   sr->msg_flags = READ_ONCE(sqe->msg_flags) | MSG_NOSIGNAL;
    var ioprio_bits: UInt16 = UInt16(
        Int(recv_flags & (IORING_RECV_MULTISHOT | IORING_RECVSEND_POLL_FIRST))
    )
    var msg_flags: UInt32 = recv_flags & ~(
        IORING_RECV_MULTISHOT | IORING_RECVSEND_POLL_FIRST
    )
    _store_u16_le(buf, _SQE_OFF_IOPRIO, ioprio_bits)
    _store_u32_le(buf, _SQE_OFF_OP_FLAGS, msg_flags)
    _store_u64_le(buf, _SQE_OFF_USER_DATA, user_data)


@always_inline
def prep_provide_buffers(
    buf: Pointer[UInt8, MutUntrackedOrigin],
    addr: UInt64,
    nbytes_per_buf: Int,
    nbufs: Int,
    bgid: UInt16,
    bid: UInt16,
    user_data: UInt64,
) -> None:
    """Write an ``IORING_OP_PROVIDE_BUFFERS`` SQE at ``buf`` (5.7+)."""
    debug_assert[assert_mode="safe"](
        nbytes_per_buf > 0,
        "prep_provide_buffers: nbytes_per_buf must be > 0; got ",
        nbytes_per_buf,
    )
    debug_assert[assert_mode="safe"](
        nbufs > 0, "prep_provide_buffers: nbufs must be > 0; got ", nbufs
    )
    encode_sqe_zero(buf)
    _store_u8(buf, _SQE_OFF_OPCODE, UInt8(IORING_OP_PROVIDE_BUFFERS))
    # PROVIDE_BUFFERS layout (kernel io_uring/kbuf.c):
    #   sqe->fd       = nbufs
    #   sqe->addr     = first buffer ptr
    #   sqe->len      = bytes per buffer
    #   sqe->off      = starting buffer id
    #   sqe->buf_index = buffer group id
    _store_u32_le(buf, _SQE_OFF_FD, UInt32(nbufs))
    _store_u64_le(buf, _SQE_OFF_ADDR, addr)
    _store_u32_le(buf, _SQE_OFF_LEN, UInt32(nbytes_per_buf))
    _store_u64_le(buf, _SQE_OFF_OFF_OR_ADDR2, UInt64(Int(bid)))
    _store_u16_le(buf, _SQE_OFF_BUF_INDEX, UInt16(Int(bgid)))
    _store_u64_le(buf, _SQE_OFF_USER_DATA, user_data)


@always_inline
def prep_recv_buffer_select(
    buf: Pointer[UInt8, MutUntrackedOrigin],
    fd: Int,
    bgid: UInt16,
    recv_flags: UInt32,
    user_data: UInt64,
) -> None:
    """Write an ``IORING_OP_RECV`` SQE that picks its buffer from a previously-provided buffer pool (``IOSQE_BUFFER_SELECT``).
    """
    debug_assert[assert_mode="safe"](
        fd >= 0,
        "prep_recv_buffer_select: fd must be non-negative; got ",
        fd,
    )
    encode_sqe_zero(buf)
    _store_u8(buf, _SQE_OFF_OPCODE, UInt8(IORING_OP_RECV))
    # IOSQE_BUFFER_SELECT in sqe.flags tells the kernel to pick
    # the buffer at submission time rather than reading
    # sqe.addr / sqe.len. The buffer group id goes in
    # sqe.buf_index (offset 40, u16).
    _store_u8(buf, _SQE_OFF_FLAGS, IOSQE_BUFFER_SELECT)
    _store_u32_le(buf, _SQE_OFF_FD, UInt32(fd))
    # Same MULTISHOT/POLL_FIRST -> ioprio split as prep_recv:
    # the kernel reads MULTISHOT from sqe->ioprio, NOT msg_flags.
    # Putting it in msg_flags silently degrades multishot recv to
    # one-shot, which under high recv-CQE rate causes per-CQE re-
    # arm pressure that destabilises the dispatch.
    var ioprio_bits: UInt16 = UInt16(
        Int(recv_flags & (IORING_RECV_MULTISHOT | IORING_RECVSEND_POLL_FIRST))
    )
    var msg_flags: UInt32 = recv_flags & ~(
        IORING_RECV_MULTISHOT | IORING_RECVSEND_POLL_FIRST
    )
    _store_u16_le(buf, _SQE_OFF_IOPRIO, ioprio_bits)
    _store_u32_le(buf, _SQE_OFF_OP_FLAGS, msg_flags)
    _store_u16_le(buf, _SQE_OFF_BUF_INDEX, UInt16(Int(bgid)))
    _store_u64_le(buf, _SQE_OFF_USER_DATA, user_data)


@always_inline
def prep_read(
    buf: Pointer[UInt8, MutUntrackedOrigin],
    fd: Int,
    rx_buf: UInt64,
    rx_len: Int,
    offset: UInt64,
    user_data: UInt64,
) -> None:
    """Write an ``IORING_OP_READ`` SQE at ``buf``."""
    debug_assert[assert_mode="safe"](
        fd >= 0, "prep_read: fd must be non-negative; got ", fd
    )
    debug_assert[assert_mode="safe"](
        rx_len >= 0, "prep_read: rx_len must be non-negative; got ", rx_len
    )
    encode_sqe_zero(buf)
    _store_u8(buf, _SQE_OFF_OPCODE, UInt8(IORING_OP_READ))
    _store_u32_le(buf, _SQE_OFF_FD, UInt32(fd))
    _store_u64_le(buf, _SQE_OFF_OFF_OR_ADDR2, offset)
    _store_u64_le(buf, _SQE_OFF_ADDR, rx_buf)
    _store_u32_le(buf, _SQE_OFF_LEN, UInt32(rx_len))
    _store_u64_le(buf, _SQE_OFF_USER_DATA, user_data)


@always_inline
def prep_poll_add(
    buf: Pointer[UInt8, MutUntrackedOrigin],
    fd: Int,
    poll_mask: UInt32,
    user_data: UInt64,
    multishot: Bool = True,
) -> None:
    """Write an ``IORING_OP_POLL_ADD`` SQE at ``buf``."""
    debug_assert[assert_mode="safe"](
        fd >= 0, "prep_poll_add: fd must be non-negative; got ", fd
    )
    encode_sqe_zero(buf)
    _store_u8(buf, _SQE_OFF_OPCODE, UInt8(IORING_OP_POLL_ADD))
    _store_u32_le(buf, _SQE_OFF_FD, UInt32(fd))
    # poll32_events overlays op_flags at offset 28; this is where
    # the kernel reads the requested poll bitmask. Matches
    # liburing's ``io_uring_prep_poll_add`` exactly.
    _store_u32_le(buf, _SQE_OFF_OP_FLAGS, poll_mask)
    # IORING_POLL_ADD_MULTI sits in the ``len`` slot for POLL_ADD;
    # liburing folds it in via ``io_uring_prep_poll_multishot``.
    if multishot:
        _store_u32_le(buf, _SQE_OFF_LEN, IORING_POLL_ADD_MULTI)
    _store_u64_le(buf, _SQE_OFF_USER_DATA, user_data)


@always_inline
def prep_poll_remove(
    buf: Pointer[UInt8, MutUntrackedOrigin],
    target_user_data: UInt64,
    user_data: UInt64,
) -> None:
    """Write an ``IORING_OP_POLL_REMOVE`` SQE at ``buf``."""
    encode_sqe_zero(buf)
    _store_u8(buf, _SQE_OFF_OPCODE, UInt8(IORING_OP_POLL_REMOVE))
    # poll_remove identifies the target poll by user_data, written
    # into the ADDR slot. Matches the kernel's ``poll_remove_one``
    # path in fs/io_uring.c.
    _store_u64_le(buf, _SQE_OFF_ADDR, target_user_data)
    _store_u64_le(buf, _SQE_OFF_USER_DATA, user_data)


@always_inline
def prep_send(
    buf: Pointer[UInt8, MutUntrackedOrigin],
    fd: Int,
    tx_buf: UInt64,
    tx_len: Int,
    send_flags: UInt32,
    user_data: UInt64,
) -> None:
    """Write an ``IORING_OP_SEND`` SQE at ``buf``."""
    debug_assert[assert_mode="safe"](
        fd >= 0, "prep_send: fd must be non-negative; got ", fd
    )
    debug_assert[assert_mode="safe"](
        tx_len >= 0, "prep_send: tx_len must be non-negative; got ", tx_len
    )
    encode_sqe_zero(buf)
    _store_u8(buf, _SQE_OFF_OPCODE, UInt8(IORING_OP_SEND))
    _store_u32_le(buf, _SQE_OFF_FD, UInt32(fd))
    _store_u64_le(buf, _SQE_OFF_ADDR, tx_buf)
    _store_u32_le(buf, _SQE_OFF_LEN, UInt32(tx_len))
    _store_u32_le(buf, _SQE_OFF_OP_FLAGS, send_flags)
    _store_u64_le(buf, _SQE_OFF_USER_DATA, user_data)


@always_inline
def prep_writev(
    buf: Pointer[UInt8, MutUntrackedOrigin],
    fd: Int,
    iovec_addr: UInt64,
    iovec_count: Int,
    file_offset: UInt64,
    user_data: UInt64,
) -> None:
    """Write an ``IORING_OP_WRITEV`` SQE at ``buf``."""
    debug_assert[assert_mode="safe"](
        fd >= 0, "prep_writev: fd must be non-negative; got ", fd
    )
    debug_assert[assert_mode="safe"](
        iovec_count >= 0 and iovec_count <= 1024,
        "prep_writev: iovec_count must be in 0..=1024; got ",
        iovec_count,
    )
    encode_sqe_zero(buf)
    _store_u8(buf, _SQE_OFF_OPCODE, UInt8(IORING_OP_WRITEV))
    _store_u32_le(buf, _SQE_OFF_FD, UInt32(fd))
    _store_u64_le(buf, _SQE_OFF_OFF_OR_ADDR2, file_offset)
    _store_u64_le(buf, _SQE_OFF_ADDR, iovec_addr)
    _store_u32_le(buf, _SQE_OFF_LEN, UInt32(iovec_count))
    _store_u64_le(buf, _SQE_OFF_USER_DATA, user_data)


@always_inline
def prep_close(
    buf: Pointer[UInt8, MutUntrackedOrigin], fd: Int, user_data: UInt64
) -> None:
    """Write an ``IORING_OP_CLOSE`` SQE at ``buf``."""
    debug_assert[assert_mode="safe"](
        fd >= 0, "prep_close: fd must be non-negative; got ", fd
    )
    encode_sqe_zero(buf)
    _store_u8(buf, _SQE_OFF_OPCODE, UInt8(IORING_OP_CLOSE))
    _store_u32_le(buf, _SQE_OFF_FD, UInt32(fd))
    _store_u64_le(buf, _SQE_OFF_USER_DATA, user_data)


@always_inline
def prep_async_cancel(
    buf: Pointer[UInt8, MutUntrackedOrigin],
    target_user_data: UInt64,
    user_data: UInt64,
) -> None:
    """Write an ``IORING_OP_ASYNC_CANCEL`` SQE at ``buf``."""
    encode_sqe_zero(buf)
    _store_u8(buf, _SQE_OFF_OPCODE, UInt8(IORING_OP_ASYNC_CANCEL))
    _store_u64_le(buf, _SQE_OFF_ADDR, target_user_data)
    _store_u64_le(buf, _SQE_OFF_USER_DATA, user_data)


# ── CQE wrapper + decoder ────────────────────────────────────────────────────


struct IoUringCqe(Copyable, ImplicitlyCopyable):
    """A 16-byte ``io_uring_cqe`` wrapper."""

    var _user_data: UInt64
    var _res: Int32
    var _flags: UInt32

    def __init__(out self, user_data: UInt64, res: Int32, flags: UInt32):
        """Construct from already-decoded fields."""
        self._user_data = user_data
        self._res = res
        self._flags = flags

    @always_inline
    def user_data(self) -> UInt64:
        """Return the per-SQE tag set on submission."""
        return self._user_data

    @always_inline
    def res(self) -> Int:
        """Return the operation's return code (negative ``-errno`` on failure).
        """
        return Int(self._res)

    @always_inline
    def flags(self) -> UInt32:
        """Return the ``IORING_CQE_F_*`` flag bits."""
        return self._flags

    @always_inline
    def is_error(self) -> Bool:
        """True iff ``res < 0``."""
        return Int(self._res) < 0

    @always_inline
    def errno(self) -> Int:
        """Return ``-res`` when ``res < 0``; 0 otherwise."""
        var r = Int(self._res)
        if r >= 0:
            return 0
        return -r

    @always_inline
    def has_more(self) -> Bool:
        """True iff ``IORING_CQE_F_MORE`` is set (multishot still active)."""
        return (self._flags & IORING_CQE_F_MORE) != 0

    @always_inline
    def buffer_id(self) -> Int:
        """Return the buffer-id the kernel picked from the provided-buffer pool, or ``-1`` if ``IORING_CQE_F_BUFFER``
        """
        if (self._flags & IORING_CQE_F_BUFFER) == 0:
            return -1
        # Buffer id is in the high 16 bits of flags.
        return Int(self._flags >> UInt32(16)) & 0xFFFF


@always_inline
def decode_cqe_at(buf: Pointer[UInt8, _]) -> IoUringCqe:
    """Read a CQE out of the 16-byte slot at ``buf``."""
    debug_assert[assert_mode="safe"](
        Int(buf) != 0, "decode_cqe_at: buf must be non-NULL"
    )
    var ud = _load_u64_le(buf, _CQE_OFF_USER_DATA)
    var raw_res = _load_u32_le(buf, _CQE_OFF_RES)
    # Sign-extend the 32-bit res into Int32.
    var res: Int32
    if Int(raw_res) >= 0x8000_0000:
        res = Int32(Int(raw_res) - 0x1_0000_0000)
    else:
        res = Int32(Int(raw_res))
    var flags = _load_u32_le(buf, _CQE_OFF_FLAGS)
    return IoUringCqe(ud, res, flags)
