"""Unified plaintext io_uring buffer-ring reactor loop (HTTP/1.1 + HTTP/2 + WebSocket)."""

from std.collections import Optional
from std.ffi import c_int
from std.memory import Layout, Pointer, alloc, stack_allocation
from std.os import getenv
from std.sys.info import CompilationTarget

from flare.http.handler import Handler
from flare.http.server import ServerConfig
from flare.http.proto.h2_config import Http2Config
from flare.net import RawSocket, SocketAddr
from flare.net._libc import AF_INET, SOCK_STREAM, _close
from flare.runtime import Event, Pool, Reactor
from flare.runtime.io_uring_sqe import IORING_CQE_F_BUFFER, POLLIN
from flare.runtime.scheduler import (
    WORKER_STAT_INFLIGHT,
    WORKER_STAT_STATUS,
    WORKER_STATUS_CLEAN,
    WORKER_STATUS_CRASHED,
    load_stop_flag,
    store_worker_stat,
)
from flare.runtime.uring_reactor import (
    URING_OP_ACCEPT,
    URING_OP_POLL,
    URING_OP_PROVIDE_BUFFERS,
    URING_OP_RECV,
    URING_OP_SEND,
    UringCompletion,
    UringReactor,
    _pbuf_ring_add,
    _pbuf_ring_get_tail,
    _pbuf_ring_set_tail,
)
from flare.tcp import TcpListener, TcpStream
from flare.ws.server_h2 import WsH2Hooks

from ._bufring_ledger import RECV_CLOSE, RECV_STAGE, classify_recv
from ._h2_conn_handle import (
    PROTO_HTTP1,
    PROTO_HTTP2,
    PROTO_NEED_MORE,
    _h2_conn_alloc_addr,
    _h2_conn_alloc_addr_from_h2c_upgrade,
    _h2_conn_free_addr,
    _h2_conn_ptr_from_int,
    _pending_conn_alloc_addr,
    _pending_conn_free_addr,
    _pending_conn_ptr_from_int,
)
from ._park import (
    PARK_TOKEN,
    ParkDone,
    park_table,
    park_table_free,
    park_table_new,
    park_take_ready,
)
from ._reactor import ConnHandle, STATE_READING, STATE_WRITING, StepResult
from ._reactor.buf_pool import (
    buf_pool_acquire,
    buf_pool_free,
    buf_pool_new,
    buf_pool_release,
)
from ._reactor.fd_map import FdMap
from ._reactor.lifecycle import (
    _conn_alloc_addr,
    _conn_free_addr,
    _conn_ptr_from_int,
)
from ._reactor.tagged_dispatch import (
    KIND_H1,
    KIND_H2,
    KIND_PENDING,
    KIND_WS,
    _addr,
    _kind,
    _pack,
)
from ._server_reactor_uring import (
    URING_STOP_POLL_MS,
    _URING_BR_BGID,
    _URING_BR_BUF_SIZE,
    _URING_BR_NBUFS,
    _alloc_recv_buffer_pool,
    _br_pack_conn_id,
    _br_unpack_fd,
    _free_recv_buffer_pool,
)
from ._server_uring_setup import _probe_bufring_setup_flags
from ._ws_conn_handle import (
    WsConnHandle,
    _ws_conn_alloc_addr,
    _ws_conn_free_addr,
    _ws_conn_ptr_from_int,
)
from ._uring_unified_helpers import (
    _alloc_pending_from_fd,
    _parse_cqe_batch_cap,
    _stage_pbuf_return,
    _uring_cleanup_unified,
    _uring_flush_h2,
    _uring_migrate_h1_to_h2,
    _uring_migrate_h1_to_ws,
    _uring_submit_h1_write,
)
from .fs import _fs_drain_inotify, _fs_inotify_fd, _fs_set_reactor_managed

comptime _URING_INOTIFY_CONN_ID: UInt64 = 0x00FF_FFFF_FFFF_FFFF
comptime _URING_PARK_EPOLL_CONN_ID: UInt64 = 0x00FF_FFFF_FFFF_FFFE


def _uring_drive_h1[
    H: Handler
](
    fd: Int,
    conn_id: UInt64,
    bytes: Span[UInt8, _],
    config: ServerConfig,
    h2_config: Http2Config,
    ref handler: H,
    mut conns: FdMap[Int],
    mut ureactor: UringReactor,
    ws_hooks: Optional[WsH2Hooks],
    submit_send: Bool,
    buf_pool: Int = 0,
) raises -> Bool:
    var h1_addr = _addr(conns[fd])
    var ch_ptr = _conn_ptr_from_int(h1_addr)
    var step_done: Bool
    try:
        buf_pool_acquire(buf_pool, ch_ptr[].write_buf)
        var last_step = ch_ptr[].on_readable_from_buf(bytes, handler, config)
        step_done = last_step.done
        while not step_done:
            if ch_ptr[]._ws_upgrade_pending:
                if (
                    last_step.want_write
                    and len(ch_ptr[].write_buf) > ch_ptr[].write_pos
                ):
                    last_step = ch_ptr[].on_writable(config)
                    step_done = last_step.done
                    if step_done or last_step.want_write:
                        break
                if ch_ptr[]._ws_upgrade_pending:
                    return _uring_migrate_h1_to_ws(
                        fd, conn_id, config, conns, ureactor
                    )
                break
            if ch_ptr[]._h2c_upgrade_pending:
                if (
                    last_step.want_write
                    and len(ch_ptr[].write_buf) > ch_ptr[].write_pos
                ):
                    last_step = ch_ptr[].on_writable(config)
                    step_done = last_step.done
                    if step_done or last_step.want_write:
                        break
                if ch_ptr[]._h2c_upgrade_pending:
                    if not _uring_migrate_h1_to_h2(
                        fd, h2_config, conns, ws_hooks
                    ):
                        return True
                    var h2_addr = _addr(conns[fd])
                    var h2_ptr = _h2_conn_ptr_from_int(h2_addr)
                    _ = h2_ptr[].dispatch_fed(handler, config)
                    return _uring_flush_h2(
                        fd, conn_id, config, h2_addr, submit_send, ureactor
                    )
                break
            if submit_send and not ch_ptr[].body_src:
                if last_step.want_read and ch_ptr[].has_buffered_request():
                    var empty_buf = stack_allocation[1, UInt8]()
                    last_step = ch_ptr[].on_readable_from_buf(
                        Span[UInt8, _](unsafe_ptr=empty_buf, length=0),
                        handler,
                        config,
                    )
                    step_done = last_step.done
                else:
                    break
            else:
                if (
                    last_step.want_write
                    and len(ch_ptr[].write_buf) > ch_ptr[].write_pos
                ):
                    last_step = ch_ptr[].on_writable(config)
                    step_done = last_step.done
                    if (not step_done) and last_step.want_write:
                        if ch_ptr[].body_src:
                            step_done = True
                            break
                        _uring_submit_h1_write(fd, conn_id, ch_ptr, ureactor)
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
        if (
            submit_send
            and (not ch_ptr[].body_src)
            and (not step_done)
            and ch_ptr[].state == STATE_WRITING
            and len(ch_ptr[].write_buf) > ch_ptr[].write_pos
        ):
            _uring_submit_h1_write(fd, conn_id, ch_ptr, ureactor)
        if not step_done and not ch_ptr[].send_in_flight:
            if len(ch_ptr[].write_buf) == 0:
                buf_pool_release(buf_pool, ch_ptr[].write_buf)
            if len(ch_ptr[].read_buf) == 0:
                buf_pool_release(buf_pool, ch_ptr[].read_buf)
    except:
        step_done = True
    return step_done


def _uring_on_send_complete[
    H: Handler
](
    fd: Int,
    conn_id: UInt64,
    res: Int,
    config: ServerConfig,
    h2_config: Http2Config,
    ref handler: H,
    mut conns: FdMap[Int],
    mut ureactor: UringReactor,
    ws_hooks: Optional[WsH2Hooks],
    submit_send: Bool,
    buf_pool: Int = 0,
) raises -> Bool:
    if res <= 0:
        return True
    var packed = conns.get_or_zero(fd)
    if packed == 0:
        return False
    var k = _kind(packed)
    var a = _addr(packed)
    if k == KIND_H1:
        var ch_ptr = _conn_ptr_from_int(a)
        ch_ptr[].write_pos += res
        var rest = len(ch_ptr[].write_buf) - ch_ptr[].write_pos
        if rest > 0:
            ureactor.submit_send(
                fd,
                ch_ptr[]
                .write_buf.unsafe_ptr()
                .unsafe_offset(ch_ptr[].write_pos),
                rest,
                conn_id,
            )
            return False
        ch_ptr[].send_in_flight = False
        buf_pool_release(buf_pool, ch_ptr[].write_buf)
        ch_ptr[].write_pos = 0
        if ch_ptr[]._ws_upgrade_pending:
            return _uring_migrate_h1_to_ws(fd, conn_id, config, conns, ureactor)
        if ch_ptr[]._h2c_upgrade_pending:
            if not _uring_migrate_h1_to_h2(fd, h2_config, conns, ws_hooks):
                return True
            var h2_addr = _addr(conns[fd])
            _ = _h2_conn_ptr_from_int(h2_addr)[].dispatch_fed(handler, config)
            return _uring_flush_h2(
                fd, conn_id, config, h2_addr, submit_send, ureactor
            )
        if ch_ptr[].should_close:
            return True
        ch_ptr[].state = STATE_READING
        if len(ch_ptr[].read_buf) > 0:
            var empty_buf = stack_allocation[1, UInt8]()
            return _uring_drive_h1[H](
                fd,
                conn_id,
                Span[UInt8, _](unsafe_ptr=empty_buf, length=0),
                config,
                h2_config,
                handler,
                conns,
                ureactor,
                ws_hooks,
                submit_send,
                buf_pool,
            )
        buf_pool_release(buf_pool, ch_ptr[].read_buf)
        return False
    if k == KIND_H2:
        var h2_ptr = _h2_conn_ptr_from_int(a)
        h2_ptr[].write_pos += res
        var rest = len(h2_ptr[].write_buf) - h2_ptr[].write_pos
        if rest > 0:
            ureactor.submit_send(
                fd,
                h2_ptr[]
                .write_buf.unsafe_ptr()
                .unsafe_offset(h2_ptr[].write_pos),
                rest,
                conn_id,
            )
            return False
        h2_ptr[].send_in_flight = False
        h2_ptr[].write_buf.clear()
        h2_ptr[].write_pos = 0
        if h2_ptr[].should_close:
            return True
        h2_ptr[].state = STATE_READING
        var st = h2_ptr[].dispatch_fed(handler, config)
        if st.done:
            return True
        if len(h2_ptr[].write_buf) > h2_ptr[].write_pos:
            return _uring_flush_h2(
                fd, conn_id, config, a, submit_send, ureactor
            )
        return False
    if k == KIND_WS:
        var ws_ptr = _ws_conn_ptr_from_int(a)
        ws_ptr[].session.proto.consumed(res)
        ref out = ws_ptr[].session.proto.outbox
        if len(out) > 0:
            ureactor.submit_send(fd, out.unsafe_ptr(), len(out), conn_id)
            return False
        ws_ptr[].send_in_flight = False
        if ws_ptr[].close_code != 0 or ws_ptr[].peer_gone:
            return True
        if len(ws_ptr[].session.proto.inbox) > ws_ptr[].session.proto._in_pos:
            var empty_buf = stack_allocation[1, UInt8]()
            var ws_step = ws_ptr[].on_readable_from_buf(
                Span[UInt8, _](unsafe_ptr=empty_buf, length=0)
            )
            if ws_step.done:
                return True
            if ws_step.want_write and len(ws_ptr[].session.proto.outbox) > 0:
                ref out2 = ws_ptr[].session.proto.outbox
                ureactor.submit_send(fd, out2.unsafe_ptr(), len(out2), conn_id)
                ws_ptr[].send_in_flight = True
        return False
    return False


def run_uring_unified_reactor_loop[
    H: Handler
](
    mut listener: TcpListener,
    config: ServerConfig,
    h2_config: Http2Config,
    ref handler: H,
    ref stopping: Bool,
    ws_hooks: Optional[WsH2Hooks] = None,
) raises:
    """Single-worker unified plaintext io_uring buffer-ring reactor loop."""
    listener._socket.set_nonblocking(True)
    run_uring_unified_reactor_loop_shared[H](
        Int(listener._socket.fd),
        config,
        h2_config,
        handler,
        stopping,
        ws_hooks=ws_hooks,
    )


def run_uring_unified_reactor_loop_shared[
    H: Handler
](
    listener_fd: Int,
    config: ServerConfig,
    h2_config: Http2Config,
    ref handler: H,
    ref stopping: Bool,
    stats_addr: Int = 0,
    ws_hooks: Optional[WsH2Hooks] = None,
) raises:
    """Multi-worker unified plaintext io_uring buffer-ring reactor loop (H1 + H2C + WS).
    """
    comptime if not CompilationTarget.is_linux():
        raise Error(
            "run_uring_unified_reactor_loop_shared: io_uring path is Linux-only"
        )

    var ureactor = UringReactor(
        4096,
        setup_flags=_probe_bufring_setup_flags(),
        enable_wakeup=False,
    )
    var park_reactor = Reactor()
    var parks = park_table_new(
        config.max_parked_per_worker,
        config.max_parked_per_conn,
        config.handler_timeout_ms,
        0,
    )
    var p_slots = List[Int](capacity=64)
    var p_gens = List[Int](capacity=64)
    var park_events = List[Event](capacity=256)
    var park_poll_armed = False
    var park_fd_ready = False
    var conns = FdMap[Int]()
    var conn_ids = FdMap[UInt64]()
    var next_gen: UInt64 = 1
    var submit_send = getenv("FLARE_SUBMIT_SEND") != "0"
    var cqe_batch = _parse_cqe_batch_cap()
    var buf_pool = buf_pool_new()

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
    var pbuf_tail = UInt16(_URING_BR_NBUFS)
    _pbuf_ring_set_tail(ring_addr, pbuf_tail)

    ureactor.arm_listener_multishot(listener_fd, UInt64(0))

    var inotify_fd = _fs_inotify_fd()
    if inotify_fd >= 0:
        try:
            ureactor.arm_poll_readable_multishot(
                inotify_fd, _URING_INOTIFY_CONN_ID, POLLIN
            )
            _fs_set_reactor_managed(True)
        except:
            inotify_fd = -1

    var completions = List[UringCompletion](capacity=cqe_batch)
    var enobufs_rearm = List[UInt64](capacity=64)
    var exit_status = WORKER_STATUS_CLEAN
    var stopping_addr = Int(Pointer[Bool, _](to=stopping))
    while not load_stop_flag(stopping_addr):
        store_worker_stat(stats_addr, WORKER_STAT_INFLIGHT, len(conns))
        completions.clear()
        var wait_ms = URING_STOP_POLL_MS
        if park_table(parks)[].active():
            wait_ms = park_table(parks)[].poll_timeout(URING_STOP_POLL_MS)
            if not park_poll_armed and park_table(parks)[].has_fd_waiters():
                try:
                    ureactor.arm_poll_readable_multishot(
                        Int(park_reactor._fd),
                        _URING_PARK_EPOLL_CONN_ID,
                        POLLIN,
                    )
                    park_poll_armed = True
                except:
                    pass
        var min_c = 0 if wait_ms == 0 else 1
        try:
            _ = ureactor.poll(min_c, completions, cqe_batch, wait_ms)
        except:
            exit_status = WORKER_STATUS_CRASHED
            break

        var pbuf_returned = 0
        for i in range(len(completions)):
            var comp = completions[i]
            if comp.op == URING_OP_ACCEPT:
                if not comp.has_more:
                    try:
                        ureactor.arm_listener_multishot(listener_fd, UInt64(0))
                    except:
                        pass
                if comp.is_error():
                    continue
                var client_fd = Int(comp.res)
                var pending_addr: Int
                try:
                    pending_addr = _alloc_pending_from_fd(client_fd)
                except:
                    var c = c_int(client_fd)
                    _ = _close(c)
                    continue
                var conn_id = _br_pack_conn_id(client_fd, next_gen)
                next_gen += 1
                conns[client_fd] = _pack(KIND_PENDING, pending_addr)
                conn_ids[client_fd] = conn_id
                try:
                    ureactor.arm_recv_buffer_select(
                        client_fd,
                        _URING_BR_BGID,
                        conn_id,
                        True,
                    )
                except:
                    _uring_cleanup_unified(
                        conn_id,
                        conns,
                        conn_ids,
                        ureactor,
                        park_reactor,
                        buf_pool,
                    )
                continue

            if comp.op == URING_OP_POLL:
                if comp.conn_id == _URING_INOTIFY_CONN_ID:
                    _fs_drain_inotify()
                elif comp.conn_id == _URING_PARK_EPOLL_CONN_ID:
                    if not comp.has_more:
                        park_poll_armed = False
                    park_fd_ready = True
                continue

            if comp.op == URING_OP_PROVIDE_BUFFERS:
                continue

            if comp.op == URING_OP_SEND:
                var send_conn_id = comp.conn_id
                var send_fd = _br_unpack_fd(send_conn_id)
                if conn_ids.get_or_zero(send_fd) != send_conn_id:
                    continue
                var send_done: Bool
                try:
                    send_done = _uring_on_send_complete[H](
                        send_fd,
                        send_conn_id,
                        Int(comp.res),
                        config,
                        h2_config,
                        handler,
                        conns,
                        ureactor,
                        ws_hooks,
                        submit_send,
                        buf_pool,
                    )
                except:
                    send_done = True
                if send_done:
                    _uring_cleanup_unified(
                        send_conn_id,
                        conns,
                        conn_ids,
                        ureactor,
                        park_reactor,
                        buf_pool,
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
                enobufs_rearm.append(conn_id)
                continue
            var decision = classify_recv(is_live, comp.res, has_buf)
            if decision.action != RECV_STAGE:
                if decision.return_buf:
                    _stage_pbuf_return(
                        ring_addr, pool_addr, bid, pbuf_tail, pbuf_returned
                    )
                if decision.action == RECV_CLOSE:
                    _uring_cleanup_unified(
                        conn_id,
                        conns,
                        conn_ids,
                        ureactor,
                        park_reactor,
                        buf_pool,
                    )
                continue

            var n = Int(comp.res)
            var pool_ptr = Pointer[UInt8, MutUntrackedOrigin](
                unsafe_from_address=pool_addr
            )
            var buf = pool_ptr.unsafe_offset((bid * _URING_BR_BUF_SIZE))
            var view = Span[UInt8, _](unsafe_ptr=buf, length=n)
            var packed = conns[fd]
            var k = _kind(packed)
            var a = _addr(packed)
            var step_done = False

            if k == KIND_H1:
                var ch_ptr = _conn_ptr_from_int(a)
                if len(ch_ptr[].read_buf) == 0 and not ch_ptr[].send_in_flight:
                    step_done = _uring_drive_h1[H](
                        fd,
                        conn_id,
                        view,
                        config,
                        h2_config,
                        handler,
                        conns,
                        ureactor,
                        ws_hooks,
                        submit_send,
                        buf_pool,
                    )
                    if decision.return_buf:
                        _stage_pbuf_return(
                            ring_addr, pool_addr, bid, pbuf_tail, pbuf_returned
                        )
                else:
                    ch_ptr[].read_buf.extend(view)
                    if decision.return_buf:
                        _stage_pbuf_return(
                            ring_addr, pool_addr, bid, pbuf_tail, pbuf_returned
                        )
                    if not ch_ptr[].send_in_flight:
                        var empty_buf = stack_allocation[1, UInt8]()
                        step_done = _uring_drive_h1[H](
                            fd,
                            conn_id,
                            Span[UInt8, _](unsafe_ptr=empty_buf, length=0),
                            config,
                            h2_config,
                            handler,
                            conns,
                            ureactor,
                            ws_hooks,
                            submit_send,
                            buf_pool,
                        )
            elif k == KIND_H2:
                var h2_ptr = _h2_conn_ptr_from_int(a)
                try:
                    h2_ptr[].h2.feed(view)
                except:
                    step_done = True
                if decision.return_buf:
                    _stage_pbuf_return(
                        ring_addr, pool_addr, bid, pbuf_tail, pbuf_returned
                    )
                if not step_done and not h2_ptr[].send_in_flight:
                    try:
                        var st = h2_ptr[].dispatch_fed(handler, config)
                        if st.done:
                            step_done = True
                        else:
                            step_done = _uring_flush_h2(
                                fd,
                                conn_id,
                                config,
                                a,
                                submit_send,
                                ureactor,
                            )
                    except:
                        step_done = True
            elif k == KIND_WS:
                var ws_ptr = _ws_conn_ptr_from_int(a)
                if ws_ptr[].send_in_flight:
                    # Outbox pointer is owned by in-flight OP_SEND; stage raw
                    # bytes into inbox and dispatch when send completes.
                    ws_ptr[].session.proto.inbox.extend(view)
                    if decision.return_buf:
                        _stage_pbuf_return(
                            ring_addr, pool_addr, bid, pbuf_tail, pbuf_returned
                        )
                else:
                    var ws_step = ws_ptr[].on_readable_from_buf(view)
                    if decision.return_buf:
                        _stage_pbuf_return(
                            ring_addr, pool_addr, bid, pbuf_tail, pbuf_returned
                        )
                    step_done = ws_step.done
                    if not step_done and ws_step.want_write:
                        if not submit_send:
                            var wr = ws_ptr[].on_writable()
                            step_done = wr.done
                            if not step_done and wr.want_write:
                                ref out = ws_ptr[].session.proto.outbox
                                if len(out) > 0:
                                    try:
                                        ureactor.submit_send(
                                            fd,
                                            out.unsafe_ptr(),
                                            len(out),
                                            conn_id,
                                        )
                                        ws_ptr[].send_in_flight = True
                                    except:
                                        step_done = True
                        else:
                            ref out = ws_ptr[].session.proto.outbox
                            if len(out) > 0:
                                try:
                                    ureactor.submit_send(
                                        fd, out.unsafe_ptr(), len(out), conn_id
                                    )
                                    ws_ptr[].send_in_flight = True
                                except:
                                    step_done = True
            else:
                # KIND_PENDING: sniff HTTP/2 preface vs HTTP/1.1.
                var pending_ptr = _pending_conn_ptr_from_int(a)
                var proto = pending_ptr[].feed_bytes(view)
                if decision.return_buf:
                    _stage_pbuf_return(
                        ring_addr, pool_addr, bid, pbuf_tail, pbuf_returned
                    )
                if proto != PROTO_NEED_MORE:
                    var prefaced = pending_ptr[].take_stream_and_buf()
                    var inherited_fd = pending_ptr[]._stream._socket.fd
                    var inherited_peer = pending_ptr[].peer
                    pending_ptr[]._stream._socket.fd = c_int(-1)
                    _pending_conn_free_addr(a)
                    var raw = RawSocket(
                        inherited_fd, AF_INET, SOCK_STREAM, _wrap=True
                    )
                    var stream = TcpStream(raw^, inherited_peer)
                    if proto == PROTO_HTTP2:
                        try:
                            var h2_addr = _h2_conn_alloc_addr(
                                stream^, h2_config.copy(), ws_hooks.copy()
                            )
                            conns[fd] = _pack(KIND_H2, h2_addr)
                            var h2_ptr = _h2_conn_ptr_from_int(h2_addr)
                            h2_ptr[].parks = parks
                            if len(prefaced) > 0:
                                h2_ptr[].push_initial_bytes(
                                    Span[UInt8, _](prefaced)
                                )
                            var st = h2_ptr[].dispatch_fed(handler, config)
                            if st.done:
                                step_done = True
                            else:
                                step_done = _uring_flush_h2(
                                    fd,
                                    conn_id,
                                    config,
                                    h2_addr,
                                    submit_send,
                                    ureactor,
                                )
                        except:
                            _ = conns.pop(fd)
                            step_done = True
                    else:
                        try:
                            var h1_addr = _conn_alloc_addr(stream^)
                            conns[fd] = _pack(KIND_H1, h1_addr)
                            var ch_ptr = _conn_ptr_from_int(h1_addr)
                            ch_ptr[].h2c_upgrade_allowed = True
                            ch_ptr[].parks = parks
                            step_done = _uring_drive_h1[H](
                                fd,
                                conn_id,
                                Span[UInt8, _](prefaced),
                                config,
                                h2_config,
                                handler,
                                conns,
                                ureactor,
                                ws_hooks,
                                submit_send,
                                buf_pool,
                            )
                        except:
                            _ = conns.pop(fd)
                            step_done = True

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
                _uring_cleanup_unified(
                    conn_id, conns, conn_ids, ureactor, park_reactor, buf_pool
                )

            if pbuf_returned >= 64:
                pbuf_tail = pbuf_tail + UInt16(pbuf_returned)
                _pbuf_ring_set_tail(ring_addr, pbuf_tail)
                pbuf_returned = 0

        if pbuf_returned > 0:
            pbuf_tail = pbuf_tail + UInt16(pbuf_returned)
            _pbuf_ring_set_tail(ring_addr, pbuf_tail)

        if len(enobufs_rearm) > 0:
            for ei in range(len(enobufs_rearm)):
                var ecid = enobufs_rearm[ei]
                var efd = _br_unpack_fd(ecid)
                if conn_ids.get_or_zero(efd) == ecid:
                    try:
                        ureactor.arm_recv_buffer_select(
                            efd, _URING_BR_BGID, ecid, True
                        )
                    except:
                        _uring_cleanup_unified(
                            ecid,
                            conns,
                            conn_ids,
                            ureactor,
                            park_reactor,
                            buf_pool,
                        )
            enobufs_rearm.clear()

        if park_table(parks)[].active():
            var park_iters = 0
            while park_table(parks)[].active() and park_iters < 64:
                park_iters += 1
                if (park_fd_ready or park_iters == 1) and park_table(
                    parks
                )[].has_fd_waiters():
                    park_fd_ready = False
                    park_events.clear()
                    var n_pe: Int
                    try:
                        n_pe = park_reactor.poll(0, park_events)
                    except:
                        n_pe = 0
                    for pei in range(n_pe):
                        var pevt = park_events[pei]
                        if (pevt.token & PARK_TOKEN) != 0:
                            var pany = pevt.is_error() or pevt.is_hup()
                            park_table(parks)[].on_fd_event(
                                Int(pevt.token ^ PARK_TOKEN),
                                pevt.is_readable() or pany,
                                pevt.is_writable() or pany,
                            )
                p_slots.clear()
                p_gens.clear()
                park_take_ready(parks, p_slots, p_gens)
                if len(p_slots) == 0:
                    break
                var park_sends = 0
                for pi in range(len(p_slots)):
                    var done = park_table(parks)[].step(
                        p_slots[pi],
                        p_gens[pi],
                        park_reactor,
                        True,
                    )
                    if not done:
                        continue
                    var d = done.take()
                    var pfd = d.conn
                    var ppacked = conns.get_or_zero(pfd)
                    if ppacked == 0 or not d.resp:
                        continue
                    var pk = _kind(ppacked)
                    var pa = _addr(ppacked)
                    var pcid = conn_ids.get_or_zero(pfd)
                    var pdone = False
                    if pk == KIND_H1:
                        var pch = _conn_ptr_from_int(pa)
                        buf_pool_acquire(buf_pool, pch[].write_buf)
                        _ = pch[].finish_parked(d.resp.take(), d.close)
                        try:
                            if (
                                submit_send
                                and not pch[].body_src
                                and len(pch[].write_buf) > pch[].write_pos
                            ):
                                _uring_submit_h1_write(pfd, pcid, pch, ureactor)
                                park_sends += 1
                                if park_sends >= 256:
                                    _ = ureactor.flush_sq()
                                    park_sends = 0
                            elif len(pch[].write_buf) > pch[].write_pos:
                                var wr = pch[].on_writable(config)
                                pdone = wr.done
                                if (not pdone) and wr.want_write:
                                    if pch[].body_src:
                                        pdone = True
                                    else:
                                        _uring_submit_h1_write(
                                            pfd, pcid, pch, ureactor
                                        )
                            if (
                                not pdone
                                and not pch[].send_in_flight
                                and len(pch[].write_buf) == 0
                            ):
                                buf_pool_release(buf_pool, pch[].write_buf)
                            if (
                                not pdone
                                and not pch[].send_in_flight
                                and pch[].state == STATE_READING
                                and len(pch[].read_buf) > 0
                            ):
                                var empty_buf = stack_allocation[1, UInt8]()
                                pdone = _uring_drive_h1[H](
                                    pfd,
                                    pcid,
                                    Span[UInt8, _](
                                        unsafe_ptr=empty_buf, length=0
                                    ),
                                    config,
                                    h2_config,
                                    handler,
                                    conns,
                                    ureactor,
                                    ws_hooks,
                                    submit_send,
                                    buf_pool,
                                )
                        except:
                            pdone = True
                    elif pk == KIND_H2:
                        var ph2 = _h2_conn_ptr_from_int(pa)
                        ph2[].finish_parked(d.sid, d.resp.take())
                        try:
                            if not ph2[].send_in_flight:
                                pdone = _uring_flush_h2(
                                    pfd, pcid, config, pa, submit_send, ureactor
                                )
                        except:
                            pdone = True
                    if pdone:
                        _uring_cleanup_unified(
                            pcid,
                            conns,
                            conn_ids,
                            ureactor,
                            park_reactor,
                            buf_pool,
                        )
                park_table(parks)[].flush_batch()
            park_table(parks)[].flush_detached(park_reactor)

    store_worker_stat(stats_addr, WORKER_STAT_STATUS, exit_status)
    if inotify_fd >= 0:
        _fs_set_reactor_managed(False)

    if park_table(parks)[].active():
        var left = park_table(parks)[].drain_deadline(park_reactor)
        for li in range(len(left)):
            var lfd = left[li].conn
            var lpacked = conns.get_or_zero(lfd)
            if not left[li].resp or lpacked == 0:
                continue
            try:
                if _kind(lpacked) == KIND_H1:
                    var lch = _conn_ptr_from_int(_addr(lpacked))
                    _ = lch[].finish_parked(left[li].resp.take(), True)
                    _ = lch[].on_writable(config)
                elif _kind(lpacked) == KIND_H2:
                    var lh2 = _h2_conn_ptr_from_int(_addr(lpacked))
                    lh2[].finish_parked(left[li].sid, left[li].resp.take())
                    _ = lh2[].on_writable(config)
            except:
                pass

    var leftover = List[Int]()
    conns.keys_into(leftover)
    for i in range(len(leftover)):
        var lfd = leftover[i]
        _uring_cleanup_unified(
            conn_ids[lfd], conns, conn_ids, ureactor, park_reactor, buf_pool
        )
    buf_pool_free(buf_pool)
    park_table_free(parks, park_reactor)
    try:
        ureactor.unregister_pbuf_ring(
            _URING_BR_BGID, ring_addr, _URING_BR_NBUFS
        )
    except:
        pass
    _free_recv_buffer_pool(pool_addr)
