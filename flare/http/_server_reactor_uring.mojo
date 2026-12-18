"""io_uring server reactor loops (static-response + buffer-ring handler)."""

from std.collections import Dict
from std.ffi import c_int
from std.os import getenv
from std.memory import (
    Layout,
    Pointer,
    alloc,
    stack_allocation,
    unsafe_memset_zero,
)
from std.sys.info import CompilationTarget

from flare.http.handler import Handler
from flare.http.server import ServerConfig
from flare.http.static_response import StaticResponse
from flare.net import SocketAddr
from flare.net._libc import SHUT_RDWR, _close, _shutdown
from flare.tcp import TcpStream, TcpListener
from flare.runtime import Pool
from flare.runtime.scheduler import (
    load_stop_flag,
    store_worker_stat,
    WORKER_STAT_INFLIGHT,
    WORKER_STAT_STATUS,
    WORKER_STATUS_CLEAN,
    WORKER_STATUS_CRASHED,
)
from flare.runtime.uring_reactor import (
    UringReactor,
    _pbuf_ring_add,
    _pbuf_ring_get_tail,
    _pbuf_ring_set_tail,
)
from ._bufring_ledger import RECV_CLOSE, RECV_STAGE, classify_recv
from ._reactor import ConnHandle, StepResult, STATE_READING, STATE_WRITING
from ._reactor.fd_map import FdMap
from ._server_uring_setup import _probe_bufring_setup_flags

from ._server_reactor_epoll import _conn_free_addr, _conn_ptr_from_int

comptime URING_STOP_POLL_MS: Int = 100


def _alloc_conn_from_accepted_fd(fd: Int) raises -> Int:
    """Wrap an already-accepted client fd in a ConnHandle and return its address.
    """
    from std.ffi import c_int
    from flare.net.socket import RawSocket
    from flare.net._libc import AF_INET, SOCK_STREAM

    var raw = RawSocket(c_int(fd), AF_INET, SOCK_STREAM, True)
    raw.set_tcp_nodelay(True)
    var stream = TcpStream(raw^, SocketAddr.localhost(0))
    return Pool[ConnHandle].alloc_move(ConnHandle(stream^))


def _cleanup_conn_uring(
    fd: Int,
    mut conns: Dict[Int, Int],
):
    if fd in conns:
        try:
            var addr = conns.pop(fd)
            _conn_free_addr(addr)
        except:
            pass


def run_uring_reactor_loop_static(
    mut listener: TcpListener,
    config: ServerConfig,
    resp: StaticResponse,
    ref stopping: Bool,
) raises:
    """``io_uring``-backed reactor loop for the static-response path."""
    comptime if not CompilationTarget.is_linux():
        raise Error(
            "run_uring_reactor_loop_static: io_uring path is Linux-only"
        )
    from flare.runtime.uring_reactor import (
        URING_OP_ACCEPT,
        URING_OP_POLL,
        UringCompletion,
        UringReactor,
    )
    from flare.runtime.io_uring_sqe import POLLIN, POLLOUT, POLLRDHUP

    listener._socket.set_nonblocking(True)
    var listener_fd = Int(listener._socket.fd)

    var ureactor = UringReactor(256)
    var conns = Dict[Int, Int]()

    ureactor.arm_listener_multishot(listener_fd, UInt64(0))

    var completions = List[UringCompletion]()
    var stopping_addr = Int(Pointer[Bool, _](to=stopping))
    while not load_stop_flag(stopping_addr):
        completions.clear()
        try:
            _ = ureactor.poll(1, completions, 64, URING_STOP_POLL_MS)
        except:
            break

        for i in range(len(completions)):
            var comp = completions[i]
            if comp.op == URING_OP_ACCEPT:
                if comp.is_error():
                    continue
                var client_fd = Int(comp.res)
                var addr: Int
                try:
                    addr = _alloc_conn_from_accepted_fd(client_fd)
                except:
                    var c = c_int(client_fd)
                    _ = _close(c)
                    continue
                conns[client_fd] = addr
                var ch_ptr = _conn_ptr_from_int(addr)
                ch_ptr[].last_interest = Int(POLLIN | POLLRDHUP)
                try:
                    ureactor.arm_poll_readable_multishot(
                        client_fd, UInt64(client_fd), POLLIN | POLLRDHUP
                    )
                except:
                    _cleanup_conn_uring(client_fd, conns)
                continue

            if comp.op != URING_OP_POLL:
                continue

            var fd = Int(comp.conn_id)
            if fd not in conns:
                # Stale CQE from a connection that was just cleaned up.
                continue

            var ch_ptr = _conn_ptr_from_int(conns[fd])
            var step_done = False
            try:
                var poll_bits = UInt32(comp.res)
                var last_step = StepResult()
                var did_anything = False

                if (poll_bits & POLLIN) != 0:
                    last_step = ch_ptr[].on_readable_static(resp, config)
                    step_done = last_step.done
                    did_anything = True
                    var cycles = 0
                    while (not step_done) and cycles < 3:
                        cycles += 1
                        if (
                            last_step.want_write
                            and len(ch_ptr[].write_buf) > ch_ptr[].write_pos
                        ):
                            last_step = ch_ptr[].on_writable(config)
                            step_done = last_step.done
                        elif (
                            last_step.want_read
                            and len(ch_ptr[].read_buf) > 0
                            and ch_ptr[].state == STATE_READING
                        ):
                            last_step = ch_ptr[].on_readable_static(
                                resp, config
                            )
                            step_done = last_step.done
                        else:
                            break

                if (not did_anything) and (poll_bits & POLLOUT) != 0:
                    last_step = ch_ptr[].on_writable(config)
                    step_done = last_step.done

                if not step_done:
                    var new_mask: UInt32 = 0
                    if last_step.want_read:
                        new_mask |= POLLIN | POLLRDHUP
                    if last_step.want_write:
                        new_mask |= POLLOUT
                    if new_mask != 0:
                        var key = Int(new_mask)
                        if key != ch_ptr[].last_interest:
                            if ch_ptr[].last_interest != 0:
                                try:
                                    ureactor.cancel_poll(UInt64(fd))
                                except:
                                    pass
                            try:
                                ureactor.arm_poll_readable_multishot(
                                    fd, UInt64(fd), new_mask
                                )
                                ch_ptr[].last_interest = key
                            except:
                                step_done = True
            except:
                step_done = True
            if step_done:
                _cleanup_conn_uring(fd, conns)

    var leftover = List[Int]()
    for kv in conns.items():
        leftover.append(kv.key)
    for i in range(len(leftover)):
        _cleanup_conn_uring(leftover[i], conns)


# ``_send``. ``UringReactor.submit_send`` is exposed as substrate


comptime _URING_BR_BUF_SIZE: Int = 4096
comptime _URING_BR_NBUFS: Int = 4096
comptime _URING_BR_BGID: UInt16 = 1

# at the kernel's per-process limit (typically 2^20 on a
# default ulimit); 32-bit generation gives 4 billion connections

comptime _URING_BR_FD_BITS: Int = 24
comptime _URING_BR_FD_MASK: UInt64 = (
    UInt64(1) << UInt64(_URING_BR_FD_BITS)
) - UInt64(1)


@always_inline
def _br_pack_conn_id(fd: Int, gen: UInt64) -> UInt64:
    """Pack ``(gen, fd)`` into the 56-bit conn_id slot used by the buffer-ring dispatch.
    """
    return (gen << UInt64(_URING_BR_FD_BITS)) | (UInt64(fd) & _URING_BR_FD_MASK)


@always_inline
def _br_unpack_fd(conn_id: UInt64) -> Int:
    return Int(conn_id & _URING_BR_FD_MASK)


def _alloc_recv_buffer_pool() raises -> Int:
    """Allocate the worker-local recv buffer pool: ``_URING_BR_NBUFS`` contiguous buffers of ``_URING_BR_BUF_SIZE`` bytes.
    """
    var size = _URING_BR_NBUFS * _URING_BR_BUF_SIZE
    var raw = alloc(Layout[UInt8](length=size)).unsafe_leak()
    unsafe_memset_zero(raw, size)
    return Int(raw)


def _free_recv_buffer_pool(addr: Int):
    if addr == 0:
        return
    var p = Pointer[UInt8, MutUntrackedOrigin](unsafe_from_address=addr)
    p.unsafe_free()


def _br_return_buf(ring_addr: Int, pool_addr: Int, bid: Int):
    """Give provided buffer ``bid`` back to the ring (shared-memory tail bump, PBUF_RING).
    """
    var cur_tail = _pbuf_ring_get_tail(ring_addr)
    _pbuf_ring_add(
        ring_addr,
        _URING_BR_NBUFS,
        UInt64(pool_addr + bid * _URING_BR_BUF_SIZE),
        UInt32(_URING_BR_BUF_SIZE),
        UInt16(bid),
        0,
        cur_tail,
    )
    _pbuf_ring_set_tail(ring_addr, cur_tail + UInt16(1))


def _cleanup_conn_uring_br(
    conn_id: UInt64,
    mut conns: FdMap[Int],
    mut conn_ids: FdMap[UInt64],
    mut ureactor: UringReactor,
    mut retiring_sends: Dict[UInt64, Int],
):
    var fd = _br_unpack_fd(conn_id)
    if conn_ids.get_or_zero(fd) == conn_id:
        try:
            ureactor.cancel_conn(conn_id)
        except:
            pass
        _ = conn_ids.pop(fd)
        var addr = conns.pop(fd)
        if addr != 0:
            if _conn_ptr_from_int(addr)[].send_in_flight:
                try:
                    ureactor.cancel_send(conn_id)
                except:
                    pass
                _ = _shutdown(c_int(fd), SHUT_RDWR)
                retiring_sends[conn_id] = addr
                return
            _conn_free_addr(addr)


def _drive_handler_with_submit_send[
    H: Handler,
](
    fd: Int,
    conn_id: UInt64,
    bytes: Span[UInt8, _],
    config: ServerConfig,
    ref handler: H,
    ch_ptr: Pointer[ConnHandle, MutUntrackedOrigin],
    mut ureactor: UringReactor,
) raises -> Bool:
    var step_done: Bool
    try:
        var last_step = ch_ptr[].on_readable_from_buf(bytes, handler, config)
        step_done = last_step.done
        # read_buf BEFORE submitting the send (so we batch
        # are what we submit_send.
        while not step_done:
            if last_step.want_read and ch_ptr[].has_buffered_request():
                # write_buf accumulate, then submit_send the
                var empty_buf = stack_allocation[1, UInt8]()
                last_step = ch_ptr[].on_readable_from_buf(
                    Span[UInt8, _](unsafe_ptr=empty_buf, length=0),
                    handler,
                    config,
                )
                step_done = last_step.done
            else:
                break
        # off the submit_send + mark in-flight. The send CQE will
        if (
            (not step_done)
            and ch_ptr[].state == STATE_WRITING
            and len(ch_ptr[].write_buf) > ch_ptr[].write_pos
        ):
            var write_ptr = (
                ch_ptr[]
                .write_buf.unsafe_ptr()
                .unsafe_offset(ch_ptr[].write_pos)
            )
            var write_len = len(ch_ptr[].write_buf) - ch_ptr[].write_pos
            try:
                ureactor.submit_send(fd, write_ptr, write_len, conn_id)
                ch_ptr[].send_in_flight = True
            except:
                step_done = True
    except:
        step_done = True
    return step_done


def _on_send_cqe_complete[
    H: Handler,
](
    fd: Int,
    conn_id: UInt64,
    res: Int,
    config: ServerConfig,
    ref handler: H,
    ch_ptr: Pointer[ConnHandle, MutUntrackedOrigin],
    mut ureactor: UringReactor,
) raises -> Bool:
    """Handle a ``URING_OP_SEND`` CQE that sent ``res`` bytes (or failed with ``-errno``): send the rest of the response if the kernel took
    """
    ch_ptr[].send_in_flight = False
    if res <= 0:
        return True
    ch_ptr[].write_pos += res
    var rest = len(ch_ptr[].write_buf) - ch_ptr[].write_pos
    if rest > 0:
        try:
            ureactor.submit_send(
                fd,
                ch_ptr[]
                .write_buf.unsafe_ptr()
                .unsafe_offset(ch_ptr[].write_pos),
                rest,
                conn_id,
            )
            ch_ptr[].send_in_flight = True
        except:
            return True
        return False
    ch_ptr[].write_buf.clear()
    ch_ptr[].write_pos = 0
    if ch_ptr[].should_close:
        return True
    ch_ptr[].state = STATE_READING
    if len(ch_ptr[].read_buf) > 0:
        var empty_buf = stack_allocation[1, UInt8]()
        return _drive_handler_with_submit_send[H](
            fd,
            conn_id,
            Span[UInt8, _](unsafe_ptr=empty_buf, length=0),
            config,
            handler,
            ch_ptr,
            ureactor,
        )
    return False


def _drive_handler_after_buf_recv[
    H: Handler,
](
    fd: Int,
    conn_id: UInt64,
    bytes: Span[UInt8, _],
    config: ServerConfig,
    ref handler: H,
    ch_ptr: Pointer[ConnHandle, MutUntrackedOrigin],
    mut ureactor: UringReactor,
) raises -> Bool:
    """Sync-send variant of ``_drive_handler_with_submit_send``: the response is written with ``send(2)`` straight away, and whatever the
    """
    var step_done: Bool
    try:
        var last_step = ch_ptr[].on_readable_from_buf(bytes, handler, config)
        step_done = last_step.done
        while not step_done:
            if (
                last_step.want_write
                and len(ch_ptr[].write_buf) > ch_ptr[].write_pos
            ):
                last_step = ch_ptr[].on_writable(config)
                step_done = last_step.done
                if (not step_done) and last_step.want_write:
                    if ch_ptr[].body_src:
                        # A streamed body needs the reactor loop.
                        step_done = True
                        break
                    ureactor.submit_send(
                        fd,
                        ch_ptr[]
                        .write_buf.unsafe_ptr()
                        .unsafe_offset(ch_ptr[].write_pos),
                        len(ch_ptr[].write_buf) - ch_ptr[].write_pos,
                        conn_id,
                    )
                    ch_ptr[].send_in_flight = True
                    break
            elif last_step.want_read and ch_ptr[].has_buffered_request():
                var empty_buf = stack_allocation[1, UInt8]()
                last_step = ch_ptr[].on_readable_from_buf(
                    Span[UInt8, _](unsafe_ptr=empty_buf, length=0),
                    handler,
                    config,
                )
                step_done = last_step.done
            else:
                break
    except:
        step_done = True
    return step_done


def run_uring_bufring_reactor_loop[
    H: Handler,
](
    mut listener: TcpListener,
    config: ServerConfig,
    ref handler: H,
    ref stopping: Bool,
) raises:
    """Single-worker io_uring buffer-ring reactor loop."""
    listener._socket.set_nonblocking(True)
    run_uring_bufring_reactor_loop_shared[H](
        Int(listener._socket.fd), config, handler, stopping
    )


def run_uring_bufring_reactor_loop_shared[
    H: Handler,
](
    listener_fd: Int,
    config: ServerConfig,
    ref handler: H,
    ref stopping: Bool,
    stats_addr: Int = 0,
) raises:
    """Multi-worker io_uring buffer-ring reactor loop."""
    comptime if not CompilationTarget.is_linux():
        raise Error(
            "run_uring_bufring_reactor_loop_shared: io_uring path is Linux-only"
        )
    from flare.runtime.uring_reactor import (
        URING_OP_ACCEPT,
        URING_OP_PROVIDE_BUFFERS,
        URING_OP_RECV,
        URING_OP_SEND,
        UringCompletion,
        UringReactor,
    )
    from flare.runtime.io_uring_sqe import IORING_CQE_F_BUFFER

    var ureactor = UringReactor(
        4096,
        setup_flags=_probe_bufring_setup_flags(),
        enable_wakeup=False,
    )
    var conns = FdMap[Int]()
    var conn_ids = FdMap[UInt64]()
    var next_gen: UInt64 = 1
    var submit_send = getenv("FLARE_SUBMIT_SEND") == "1"

    var pool_addr = _alloc_recv_buffer_pool()
    var ring_addr = ureactor.register_pbuf_ring(_URING_BR_BGID, _URING_BR_NBUFS)
    for i in range(_URING_BR_NBUFS):
        _pbuf_ring_add(
            ring_addr,
            _URING_BR_NBUFS,
            UInt64(pool_addr + i * _URING_BR_BUF_SIZE),
            UInt32(_URING_BR_BUF_SIZE),
            UInt16(i),
            i,
            UInt16(0),
        )
    _pbuf_ring_set_tail(ring_addr, UInt16(_URING_BR_NBUFS))

    ureactor.arm_listener_multishot(listener_fd, UInt64(0))

    var completions = List[UringCompletion](capacity=512)
    var retiring_sends = Dict[UInt64, Int]()
    var exit_status = WORKER_STATUS_CLEAN
    var stopping_addr = Int(Pointer[Bool, _](to=stopping))
    while not load_stop_flag(stopping_addr):
        store_worker_stat(stats_addr, WORKER_STAT_INFLIGHT, len(conns))
        completions.clear()
        try:
            _ = ureactor.poll(1, completions, 512, URING_STOP_POLL_MS)
        except:
            exit_status = WORKER_STATUS_CRASHED
            break

        for i in range(len(completions)):
            var comp = completions[i]
            if comp.op == URING_OP_ACCEPT:
                if comp.is_error():
                    continue
                var client_fd = Int(comp.res)
                var conn_addr: Int
                try:
                    conn_addr = _alloc_conn_from_accepted_fd(client_fd)
                except:
                    var c = c_int(client_fd)
                    _ = _close(c)
                    continue
                var conn_id = _br_pack_conn_id(client_fd, next_gen)
                next_gen += 1
                conns[client_fd] = conn_addr
                conn_ids[client_fd] = conn_id
                try:
                    ureactor.arm_recv_buffer_select(
                        client_fd,
                        _URING_BR_BGID,
                        conn_id,
                        True,
                    )
                except:
                    _cleanup_conn_uring_br(
                        conn_id, conns, conn_ids, ureactor, retiring_sends
                    )
                continue

            if comp.op == URING_OP_PROVIDE_BUFFERS:
                continue

            if comp.op == URING_OP_SEND:
                var send_conn_id = comp.conn_id
                var send_fd = _br_unpack_fd(send_conn_id)
                if conn_ids.get_or_zero(send_fd) != send_conn_id:
                    if len(retiring_sends) > 0:
                        var raddr = retiring_sends.pop(send_conn_id, 0)
                        if raddr != 0:
                            _conn_free_addr(raddr)
                    continue
                var send_ch_ptr = _conn_ptr_from_int(conns[send_fd])
                var send_done = _on_send_cqe_complete[H](
                    send_fd,
                    send_conn_id,
                    Int(comp.res),
                    config,
                    handler,
                    send_ch_ptr,
                    ureactor,
                )
                if send_done:
                    _cleanup_conn_uring_br(
                        send_conn_id, conns, conn_ids, ureactor, retiring_sends
                    )
                continue

            if comp.op != URING_OP_RECV:
                continue

            var conn_id = comp.conn_id
            var fd = _br_unpack_fd(conn_id)
            var is_live = conn_ids.get_or_zero(fd) == conn_id
            var has_buf = (comp.flags & IORING_CQE_F_BUFFER) != UInt32(0)
            var bid = Int(comp.flags >> UInt32(16))
            if is_live and comp.res == -105 and not has_buf:
                try:
                    ureactor.arm_recv_buffer_select(
                        fd, _URING_BR_BGID, conn_id, True
                    )
                except:
                    _cleanup_conn_uring_br(
                        conn_id, conns, conn_ids, ureactor, retiring_sends
                    )
                continue
            var decision = classify_recv(is_live, comp.res, has_buf)
            if decision.action != RECV_STAGE:
                if decision.return_buf:
                    _br_return_buf(ring_addr, pool_addr, bid)
                if decision.action == RECV_CLOSE:
                    _cleanup_conn_uring_br(
                        conn_id, conns, conn_ids, ureactor, retiring_sends
                    )
                continue

            var n = Int(comp.res)
            var pool_ptr = Pointer[UInt8, MutUntrackedOrigin](
                unsafe_from_address=pool_addr
            )
            var buf = pool_ptr.unsafe_offset((bid * _URING_BR_BUF_SIZE))
            var ch_ptr = _conn_ptr_from_int(conns[fd])

            var step_done = False
            if len(ch_ptr[].read_buf) == 0 and not ch_ptr[].send_in_flight:
                var view = Span[UInt8, _](unsafe_ptr=buf, length=n)
                if submit_send:
                    step_done = _drive_handler_with_submit_send[H](
                        fd,
                        conn_id,
                        view,
                        config,
                        handler,
                        ch_ptr,
                        ureactor,
                    )
                else:
                    step_done = _drive_handler_after_buf_recv[H](
                        fd,
                        conn_id,
                        view,
                        config,
                        handler,
                        ch_ptr,
                        ureactor,
                    )
                if decision.return_buf:
                    _br_return_buf(ring_addr, pool_addr, bid)
            else:
                ch_ptr[].read_buf.extend(
                    Span[UInt8, _](unsafe_ptr=buf, length=n)
                )
                if decision.return_buf:
                    _br_return_buf(ring_addr, pool_addr, bid)
                var empty_buf = stack_allocation[1, UInt8]()
                var empty_span = Span[UInt8, _](unsafe_ptr=empty_buf, length=0)
                if submit_send:
                    if not ch_ptr[].send_in_flight:
                        step_done = _drive_handler_with_submit_send[H](
                            fd,
                            conn_id,
                            empty_span,
                            config,
                            handler,
                            ch_ptr,
                            ureactor,
                        )
                elif not ch_ptr[].send_in_flight:
                    step_done = _drive_handler_after_buf_recv[H](
                        fd,
                        conn_id,
                        empty_span,
                        config,
                        handler,
                        ch_ptr,
                        ureactor,
                    )

            if (not step_done) and (not comp.has_more):
                try:
                    ureactor.arm_recv_buffer_select(
                        fd,
                        _URING_BR_BGID,
                        conn_id,
                        True,
                    )
                except:
                    step_done = True

            if step_done:
                _cleanup_conn_uring_br(
                    conn_id, conns, conn_ids, ureactor, retiring_sends
                )

    store_worker_stat(stats_addr, WORKER_STAT_STATUS, exit_status)

    var leftover = List[Int]()
    conns.keys_into(leftover)
    for i in range(len(leftover)):
        var lfd = leftover[i]
        _cleanup_conn_uring_br(
            conn_ids[lfd], conns, conn_ids, ureactor, retiring_sends
        )
    if len(retiring_sends) > 0:
        for _ in range(8):
            if len(retiring_sends) == 0:
                break
            completions.clear()
            var nr: Int
            try:
                nr = ureactor.poll(0, completions, 512, 5)
            except:
                break
            for ri in range(nr):
                var rc = completions[ri]
                if rc.op == URING_OP_SEND:
                    var raddr = retiring_sends.pop(rc.conn_id, 0)
                    if raddr != 0:
                        _conn_free_addr(raddr)
    try:
        ureactor.unregister_pbuf_ring(
            _URING_BR_BGID, ring_addr, _URING_BR_NBUFS
        )
    except:
        pass
    _ = ureactor^
    if len(retiring_sends) > 0:
        var rem_keys = List[UInt64]()
        for rk in retiring_sends.keys():
            rem_keys.append(rk)
        for ri in range(len(rem_keys)):
            var raddr = retiring_sends.pop(rem_keys[ri], 0)
            if raddr != 0:
                _conn_free_addr(raddr)
    _free_recv_buffer_pool(pool_addr)
