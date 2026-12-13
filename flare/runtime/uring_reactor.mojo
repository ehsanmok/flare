"""``UringReactor``: io_uring-native event-loop wrapper."""

from std.atomic import Atomic, Ordering
from std.ffi import c_int, c_uint, c_size_t, external_call, get_errno
from std.memory import Layout, Pointer, alloc, stack_allocation
from std.os import getenv
from std.sys.info import CompilationTarget

from flare.net._libc import (
    INVALID_FD,
    EFD_NONBLOCK,
    EFD_CLOEXEC,
    _close,
    _eventfd,
    FlareRawIO,
)
from flare.net.error import NetworkError
from flare.runtime.io_uring import io_uring_register, is_io_uring_available
from flare.runtime.io_uring_driver import libc_mmap, libc_munmap
from flare.runtime.io_uring_driver import IoUringDriver
from flare.runtime.io_uring_sqe import (
    IORING_ACCEPT_MULTISHOT,
    IORING_RECV_MULTISHOT,
    IORING_CQE_F_MORE,
    IOSQE_CQE_SKIP_SUCCESS,
    POLLERR,
    POLLHUP,
    POLLIN,
    POLLOUT,
    POLLRDHUP,
    IoUringCqe,
    prep_accept,
    prep_async_cancel,
    prep_close,
    prep_multishot_accept,
    prep_poll_add,
    prep_poll_remove,
    prep_provide_buffers,
    prep_read,
    prep_recv,
    prep_recv_buffer_select,
    prep_send,
    IORING_REGISTER_PBUF_RING,
    IORING_UNREGISTER_PBUF_RING,
)


# Provided-buffer-ring memory helpers live in ``_pbuf_ring.mojo`` (split out
# for file size); re-exported here so existing call sites resolve unchanged.
from ._pbuf_ring import (
    _mmap_anon_rw,
    _munmap,
    _pbuf_ring_add,
    _pbuf_ring_get_tail,
    _pbuf_ring_set_tail,
)

# Op-tag encoding + completion record live in ``_uring_optag.mojo`` (split out
# for file size); re-exported here so existing call sites resolve unchanged.
from ._uring_optag import (
    URING_OP_ACCEPT,
    URING_OP_RECV,
    URING_OP_SEND,
    URING_OP_CLOSE,
    URING_OP_CANCEL,
    URING_OP_WAKEUP,
    URING_OP_POLL,
    URING_OP_POLL_REMOVE,
    URING_OP_PROVIDE_BUFFERS,
    pack_user_data,
    unpack_op,
    unpack_conn_id,
    UringCompletion,
    _cqe_to_completion,
)


# ── UringReactor ─────────────────────────────────────────────────────────────


struct UringReactor(Movable):
    """One io_uring ring + a wakeup eventfd, exposed as the submit/reap surface flare's per-worker server reactor uses
    """

    var _driver: IoUringDriver
    var _wake_fd: c_int
    # Owning pointer to the 8-byte eventfd recv buffer; pinned for
    # the reactor's lifetime so the multishot recv arming SQE
    # stays valid. Stored under ``MutUntrackedOrigin`` to match
    # the ``prep_recv`` buf-pointer convention used everywhere
    # in :mod:`flare.runtime.io_uring_sqe`.
    var _wake_buf: Pointer[UInt8, MutUntrackedOrigin]
    var _io: FlareRawIO
    var _wake_armed: Bool
    var _cross_thread_wakeup: Bool
    """If True, ``poll`` lazy-arms the wakeup ``IORING_OP_READ`` SQE and ``wakeup()`` writes the eventfd to nudge the"""

    def __init__(
        out self,
        entries: Int = 256,
        setup_flags: UInt32 = UInt32(0),
        sq_thread_cpu: UInt32 = UInt32(0),
        sq_thread_idle: UInt32 = UInt32(0),
        enable_wakeup: Bool = True,
    ) raises:
        """Set up the ring + (optionally) the wakeup eventfd."""
        comptime if not CompilationTarget.is_linux():
            raise Error(
                "UringReactor is a Linux-only feature; this build is not Linux"
            )
        self._io = FlareRawIO()
        self._driver = IoUringDriver(
            entries,
            setup_flags=setup_flags,
            sq_thread_cpu=sq_thread_cpu,
            sq_thread_idle=sq_thread_idle,
        )
        self._cross_thread_wakeup = enable_wakeup
        if enable_wakeup:
            # NOTE: deliberately *blocking* eventfd (no EFD_NONBLOCK).
            # io_uring's IORING_OP_RECV against a non-blocking eventfd
            # with no pending data immediately posts a -EAGAIN CQE,
            # which spins ``poll(1, ...)`` into a 100 % CPU loop on
            # idle. With the blocking flag clear the kernel actually
            # waits on the eventfd, the CQE only fires when ``wakeup``
            # writes a token, and ``wakeup()`` itself is safe from any
            # thread (the write(2) on the eventfd is atomic + small).
            var efd = _eventfd(c_uint(0), EFD_CLOEXEC)
            if efd < c_int(0):
                raise Error(
                    "UringReactor: eventfd failed: errno="
                    + String(get_errno().value)
                )
            self._wake_fd = efd
            # 8 bytes is the eventfd read width; we keep the buffer
            # pinned for the reactor's lifetime so the multishot recv
            # arming SQE keeps a stable pointer.
            var raw = alloc(Layout[UInt8](count=8)).unsafe_leak()
            for i in range(8):
                raw.unsafe_offset(i).unsafe_write(UInt8(0))
            self._wake_buf = Pointer[UInt8, MutUntrackedOrigin](
                unsafe_from_address=Int(raw)
            )
        else:
            # No-wakeup mode: skip the eventfd + buffer alloc
            # entirely. _wake_fd = INVALID_FD and _wake_buf =
            # NULL match the __deinit__ guards (skip close() /
            # free() when these are sentinel) so the no-wakeup
            # mode is fully no-op on shutdown too.
            self._wake_fd = INVALID_FD
            # Pointer is non-nullable; C NULL from a runtime 0.
            var null_addr = 0
            self._wake_buf = Pointer[UInt8, MutUntrackedOrigin](
                unsafe_from_address=null_addr
            )
        self._wake_armed = False

    def __deinit__(deinit self):
        """Free the wakeup buffer + close the wakeup fd; the ``IoUringDriver`` destructor handles ring teardown.
        """
        if Int(self._wake_buf) != 0:
            self._wake_buf.unsafe_free()
        if self._wake_fd != INVALID_FD:
            _ = _close(self._wake_fd)

    # ── Introspection ────────────────────────────────────────────────────────

    def fd(self) -> Int:
        """Return the underlying io_uring ring fd."""
        return self._driver.fd()

    def sq_entries(self) -> Int:
        """Kernel-allocated SQ size."""
        return self._driver.sq_entries()

    def cq_entries(self) -> Int:
        """Kernel-allocated CQ size."""
        return self._driver.cq_entries()

    # ── Submit API ───────────────────────────────────────────────────────────

    def arm_listener_multishot(
        mut self, listener_fd: Int, conn_id: UInt64 = 0
    ) raises -> None:
        """Submit one multishot accept SQE so the kernel posts a CQE for every accepted connection without re-arming.
        """
        var slot = self._driver.next_sqe()
        if Int(slot) == 0:
            raise Error("UringReactor.arm_listener_multishot: SQ is full")
        var ud = pack_user_data(URING_OP_ACCEPT, conn_id)
        # SOCK_CLOEXEC (0o2000000): accepted fds are close-on-exec, the
        # same as the accept4 path.
        prep_multishot_accept(
            slot, listener_fd, UInt64(0), UInt64(0), UInt32(0o2000000), ud
        )
        self._driver.commit_sqe()

    def arm_recv_multishot(
        mut self,
        fd: Int,
        buf: Pointer[UInt8, MutUntrackedOrigin],
        buf_len: Int,
        conn_id: UInt64,
    ) raises -> None:
        """Submit one recv SQE that re-fires once when data arrives."""
        var slot = self._driver.next_sqe()
        if Int(slot) == 0:
            raise Error("UringReactor.arm_recv_multishot: SQ is full")
        var ud = pack_user_data(URING_OP_RECV, conn_id)
        # No MULTISHOT flag (kernel rejects without
        # IOSQE_BUFFER_SELECT). recv_flags=0 -> plain oneshot.
        prep_recv(
            slot,
            fd,
            UInt64(Int(buf)),
            buf_len,
            UInt32(0),
            ud,
        )
        self._driver.commit_sqe()

    def arm_provide_buffers(
        mut self,
        addr: UInt64,
        nbytes_per_buf: Int,
        nbufs: Int,
        bgid: UInt16,
        bid: UInt16 = UInt16(0),
    ) raises -> None:
        """Submit one ``IORING_OP_PROVIDE_BUFFERS`` SQE that hands the kernel a contiguous run of ``nbufs`` buffers of
        """
        var slot = self._driver.next_sqe()
        if Int(slot) == 0:
            raise Error("UringReactor.arm_provide_buffers: SQ is full")
        var ud = pack_user_data(URING_OP_PROVIDE_BUFFERS, UInt64(Int(bgid)))
        prep_provide_buffers(slot, addr, nbytes_per_buf, nbufs, bgid, bid, ud)
        self._driver.commit_sqe()

    def register_pbuf_ring(
        mut self,
        bgid: UInt16,
        ring_entries: Int,
    ) raises -> Int:
        """Register a kernel-mapped provided-buffer ring of ``ring_entries`` slots in buffer-group ``bgid`` via
        """
        debug_assert[assert_mode="safe"](
            ring_entries > 0 and (ring_entries & (ring_entries - 1)) == 0,
            "register_pbuf_ring: ring_entries must be a power of two; got ",
            ring_entries,
        )
        debug_assert[assert_mode="safe"](
            ring_entries <= (1 << 15),
            "register_pbuf_ring: ring_entries must be <= 2^15; got ",
            ring_entries,
        )
        # Allocate ring memory page-aligned via mmap. Each entry
        # is 16 bytes (struct io_uring_buf {addr, len, bid, resv}).
        var size = ring_entries * 16
        var ring_addr = _mmap_anon_rw(size)
        if ring_addr == 0:
            raise Error("register_pbuf_ring: mmap failed")
        # Build the io_uring_buf_reg struct on the stack:
        # u64 ring_addr; u32 ring_entries; u16 bgid; u16 pad;
        # u64 resv[3];  --> 40 bytes total.
        var reg = stack_allocation[40, UInt8]()
        for i in range(40):
            reg.unsafe_offset(i).unsafe_write(UInt8(0))
        # ring_addr (offset 0, u64 LE)
        var ra = UInt64(ring_addr)
        for i in range(8):
            reg.unsafe_offset(i).unsafe_write(
                UInt8(Int((ra >> UInt64(8 * i)) & 0xFF))
            )
        # ring_entries (offset 8, u32 LE)
        var re = UInt32(ring_entries)
        for i in range(4):
            reg.unsafe_offset(8 + i).unsafe_write(
                UInt8(Int((re >> UInt32(8 * i)) & 0xFF))
            )
        # bgid (offset 12, u16 LE)
        reg.unsafe_offset(12).unsafe_write(UInt8(Int(bgid) & 0xFF))
        reg.unsafe_offset(13).unsafe_write(UInt8((Int(bgid) >> 8) & 0xFF))
        # pad (offset 14-15) and resv[3] (offset 16-39) all zero.
        var rc = io_uring_register(
            Int(self._driver.fd()),
            IORING_REGISTER_PBUF_RING,
            Int(reg),
            1,
        )
        if rc < 0:
            _munmap(ring_addr, size)
            raise Error(
                "register_pbuf_ring: io_uring_register failed; rc=" + String(rc)
            )
        return ring_addr

    def unregister_pbuf_ring(
        mut self,
        bgid: UInt16,
        ring_addr: Int,
        ring_entries: Int,
    ) raises -> None:
        """Drop a ring previously registered via :func:`register_pbuf_ring`. Kernel side cleans up its
        """
        var reg = stack_allocation[40, UInt8]()
        for i in range(40):
            reg.unsafe_offset(i).unsafe_write(UInt8(0))
        # Just bgid is needed for unregister.
        reg.unsafe_offset(12).unsafe_write(UInt8(Int(bgid) & 0xFF))
        reg.unsafe_offset(13).unsafe_write(UInt8((Int(bgid) >> 8) & 0xFF))
        _ = io_uring_register(
            Int(self._driver.fd()),
            IORING_UNREGISTER_PBUF_RING,
            Int(reg),
            1,
        )
        _munmap(ring_addr, ring_entries * 16)

    def arm_recv_buffer_select(
        mut self,
        fd: Int,
        bgid: UInt16,
        conn_id: UInt64,
        multishot: Bool = True,
    ) raises -> None:
        """Submit one ``IORING_OP_RECV`` SQE with ``IOSQE_BUFFER_SELECT`` set; the kernel picks a buffer from
        """
        var slot = self._driver.next_sqe()
        if Int(slot) == 0:
            raise Error("UringReactor.arm_recv_buffer_select: SQ is full")
        var ud = pack_user_data(URING_OP_RECV, conn_id)
        var recv_flags: UInt32 = 0
        if multishot:
            recv_flags |= IORING_RECV_MULTISHOT
        prep_recv_buffer_select(slot, fd, bgid, recv_flags, ud)
        self._driver.commit_sqe()

    def submit_send(
        mut self,
        fd: Int,
        buf: Pointer[UInt8, _],
        buf_len: Int,
        conn_id: UInt64,
    ) raises -> None:
        """Submit one ``IORING_OP_SEND`` SQE."""
        var slot = self._driver.next_sqe()
        if Int(slot) == 0:
            raise Error("UringReactor.submit_send: SQ is full")
        var ud = pack_user_data(URING_OP_SEND, conn_id)
        # MSG_NOSIGNAL = 0x4000 prevents SIGPIPE on closed peers.
        prep_send(slot, fd, UInt64(Int(buf)), buf_len, UInt32(0x4000), ud)
        self._driver.commit_sqe()

    def submit_close(mut self, fd: Int, conn_id: UInt64) raises -> None:
        """Submit one ``IORING_OP_CLOSE`` SQE."""
        var slot = self._driver.next_sqe()
        if Int(slot) == 0:
            raise Error("UringReactor.submit_close: SQ is full")
        var ud = pack_user_data(URING_OP_CLOSE, conn_id)
        prep_close(slot, fd, ud)
        # Set IOSQE_CQE_SKIP_SUCCESS in the flags byte at offset 1.
        # The IoUringSqe wrapper exposes set_flags but we're
        # writing a raw slot here; use the helper directly.
        # Offset 1 is _SQE_OFF_FLAGS; we OR in the skip-success bit.
        var flag_byte = slot.unsafe_offset(1).unsafe_load()
        slot.unsafe_offset(1).unsafe_write(
            flag_byte | UInt8(Int(IOSQE_CQE_SKIP_SUCCESS))
        )
        self._driver.commit_sqe()

    def arm_poll_readable_multishot(
        mut self,
        fd: Int,
        conn_id: UInt64,
        poll_mask: UInt32 = POLLIN | POLLRDHUP,
    ) raises -> None:
        """Submit a multishot ``IORING_OP_POLL_ADD`` against ``fd``."""
        var slot = self._driver.next_sqe()
        if Int(slot) == 0:
            raise Error("UringReactor.arm_poll_readable_multishot: SQ is full")
        var ud = pack_user_data(URING_OP_POLL, conn_id)
        prep_poll_add(slot, fd, poll_mask, ud, True)
        self._driver.commit_sqe()

    def cancel_poll(mut self, conn_id: UInt64) raises -> None:
        """Submit ``IORING_OP_POLL_REMOVE`` cancelling the multishot poll registered for ``conn_id``.
        """
        var slot = self._driver.next_sqe()
        if Int(slot) == 0:
            raise Error("UringReactor.cancel_poll: SQ is full")
        var target = pack_user_data(URING_OP_POLL, conn_id)
        var ud = pack_user_data(URING_OP_POLL_REMOVE, conn_id)
        prep_poll_remove(slot, target, ud)
        self._driver.commit_sqe()

    def cancel_conn(mut self, conn_id: UInt64) raises -> None:
        """Submit an ``IORING_OP_ASYNC_CANCEL`` for any in-flight op tagged with ``conn_id`` (the kernel cancels the
        """
        var slot = self._driver.next_sqe()
        if Int(slot) == 0:
            raise Error("UringReactor.cancel_conn: SQ is full")
        # The cancel SQE itself uses URING_OP_CANCEL as its
        # op_kind. The recv it's targeting is conn_id with
        # URING_OP_RECV — we cancel by matching the recv's
        # full user_data tag.
        var target = pack_user_data(URING_OP_RECV, conn_id)
        var ud = pack_user_data(URING_OP_CANCEL, conn_id)
        prep_async_cancel(slot, target, ud)
        self._driver.commit_sqe()

    # ── Reap API ─────────────────────────────────────────────────────────────

    def poll(
        mut self,
        min_complete: Int,
        mut out: List[UringCompletion],
        max_completions: Int = 64,
        timeout_ms: Int = -1,
    ) raises -> Int:
        """Submit any pending SQEs, drain ready CQEs, then optionally block for more.
        """
        out.clear()
        # Lazy-arm the wakeup read on first poll so the eventfd
        # surfaces wakeups via the same drain loop. Skipped entirely
        # when ``enable_wakeup=False`` was passed at construction
        # (single-issuer bufring rings opt out -- they don't need
        # cross-thread wakeup). If the SQ is full the arm fails; it
        # is retried after phase 1 has flushed the SQ (RT-03).
        self._try_arm_wakeup()

        # Phase 1: non-blocking submit + collect already-ready
        # CQEs. submit_and_wait(0) flushes the SQ tail to the
        # kernel; on COOP_TASKRUN/DEFER_TASKRUN kernels it also
        # runs deferred task work, which often produces the CQEs
        # we drain in phase 2.
        var rc0 = self._driver.submit_and_wait(0)
        if rc0 < 0 and rc0 != -4:  # -EINTR
            raise Error(
                "UringReactor.poll: io_uring_enter(0) failed; rc=" + String(rc0)
            )

        # Phase 1 emptied the SQ: retry a failed arm now so phase 3 never
        # blocks with no read on the eventfd (RT-03).
        self._try_arm_wakeup()

        # Phase 2: drain everything ready into ``out``. No
        # syscall. Tracks both the surfaced count (``n``) and
        # the raw consumed count (``raw``, includes filtered-out
        # wakeup CQEs). The wakeup-absorbed bit informs the
        # block decision below: a wakeup that arrived between
        # phases 1 and 2 means the caller has been signalled to
        # wake up, so phase 3 must skip the block to honour the
        # wakeup contract even though no CQE surfaces.
        var raw_consumed: Int = 0
        var n = self._drain_into_tracking(out, max_completions, raw_consumed)

        # Phase 3: only block if the caller asked for >= 1 CQE
        # AND we haven't satisfied that request yet AND no
        # wakeup-CQE absorbed (a wakeup signals "release any
        # blocked poll" -- honoured here by skipping the block).
        # ``need`` is the residual; submit_and_wait(need) blocks
        # until at least ``need`` more CQEs land.
        var need = min_complete - n
        if need > 0 and n < max_completions and raw_consumed == 0:
            var rc1: Int
            if timeout_ms >= 0:
                rc1 = self._driver.submit_and_wait_timeout(need, timeout_ms)
            else:
                rc1 = self._driver.submit_and_wait(need)
            # -EINTR: signal; -ETIME: the bounded wait ran out.
            if rc1 < 0 and rc1 != -4 and rc1 != -62:
                raise Error(
                    "UringReactor.poll: io_uring_enter("
                    + String(need)
                    + ") failed; rc="
                    + String(rc1)
                )
            n += self._drain_into(out, max_completions - n)

        return n

    def _drain_into(
        mut self,
        mut out: List[UringCompletion],
        max_completions: Int,
    ) raises -> Int:
        """Drain every available CQE into ``out``, up to ``max_completions``."""
        var raw: Int = 0
        return self._drain_into_tracking(out, max_completions, raw)

    def _drain_into_tracking(
        mut self,
        mut out: List[UringCompletion],
        max_completions: Int,
        mut raw_consumed: Int,
    ) raises -> Int:
        """Like :func:`_drain_into` but also writes the raw consumed count into ``raw_consumed`` (which includes
        """
        var n = 0
        raw_consumed = 0
        while raw_consumed < max_completions:
            var maybe = self._driver.reap_cqe()
            if not Bool(maybe):
                break
            var cqe = maybe.value()
            var comp = _cqe_to_completion(cqe)
            raw_consumed += 1
            # Wakeup CQEs get re-armed lazily and not surfaced.
            if comp.op == URING_OP_WAKEUP:
                self._wake_armed = False
                continue
            out.append(comp)
            n += 1
        return n

    def wakeup(self) raises -> None:
        """Cross-thread wakeup: write 1 to the eventfd. Safe from any thread."""
        if not self._cross_thread_wakeup:
            return
        var one = stack_allocation[8, UInt8]()
        one.unsafe_offset(0).unsafe_write(UInt8(1))
        for k in range(1, 8):
            one.unsafe_offset(k).unsafe_write(UInt8(0))
        _ = self._io.write(self._wake_fd, one, c_size_t(8))

    # ── Private helpers ──────────────────────────────────────────────────────

    def _try_arm_wakeup(mut self):
        """Arm the wakeup read when cross-thread wakeup is enabled and no read is in flight.
        """
        if self._cross_thread_wakeup and (not self._wake_armed):
            try:
                self._arm_wakeup_recv()
                self._wake_armed = True
            except _e:
                pass

    def _arm_wakeup_recv(mut self) raises -> None:
        """Submit a read SQE on the wakeup eventfd so the next ``wakeup`` write posts a CQE.
        """
        var slot = self._driver.next_sqe()
        if Int(slot) == 0:
            raise Error("UringReactor._arm_wakeup_recv: SQ is full")
        var ud = pack_user_data(URING_OP_WAKEUP, UInt64(0))
        prep_read(
            slot,
            Int(self._wake_fd),
            UInt64(Int(self._wake_buf)),
            8,
            UInt64(0),
            ud,
        )
        self._driver.commit_sqe()


# ── Comptime backend selector ────────────────────────────────────────────────


@always_inline
def use_uring_backend() -> Bool:
    """Comptime+runtime predicate: True iff the host kernel exposes io_uring **and** the build target is Linux.
    """
    comptime if not CompilationTarget.is_linux():
        return False
    # Respect the documented A/B-bench escape hatch. We treat any
    # non-empty value other than "0" / "false" / "no" as "disable"
    # so contributors can ``FLARE_DISABLE_IO_URING=1`` (the
    # documented form) without having to remember the exact spelling.
    var disabled = getenv("FLARE_DISABLE_IO_URING")
    if disabled.byte_length() > 0:
        var d = disabled
        if not (d == "0" or d == "false" or d == "FALSE" or d == "no"):
            return False
    return is_io_uring_available()
