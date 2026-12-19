"""Connection lifecycle and migration helpers for the unified io_uring reactor."""

from std.collections import Dict, Optional
from std.ffi import ErrNo, c_int, c_size_t, get_errno
from std.memory import Pointer, stack_allocation
from std.os import getenv

from flare.http.handler import Handler
from flare.http.proto.h2_config import Http2Config
from flare.http.server import ServerConfig
from flare.net import RawSocket, SocketAddr
from flare.net._libc import (
    AF_INET,
    MSG_DONTWAIT,
    MSG_NOSIGNAL,
    SHUT_RDWR,
    SOCK_STREAM,
    _close,
    _send,
    _shutdown,
)
from flare.runtime import Reactor
from flare.runtime.uring_reactor import (
    URING_OP_SEND,
    UringCompletion,
    UringReactor,
    _pbuf_ring_add,
)
from flare.tcp import TcpStream
from flare.ws.server_h2 import WsH2Hooks

from ._h2_conn_handle import (
    PROTO_HTTP1,
    PROTO_HTTP2,
    PROTO_NEED_MORE,
    _H2_PREFACE_BYTES_LEN,
    _h2_conn_alloc_addr,
    _h2_conn_alloc_addr_from_h2c_upgrade,
    _h2_conn_free_addr,
    _h2_conn_ptr_from_int,
    _h2_preface_byte,
    _pending_conn_alloc_addr,
    _pending_conn_free_addr,
    _pending_conn_ptr_from_int,
)
from ._park import park_table
from ._reactor import ConnHandle, STATE_READING, STATE_WRITING
from ._reactor.keepalive_scan import STATE_PARKED
from ._reactor.buf_pool import buf_pool_acquire, buf_pool_release
from ._reactor.fd_map import FdMap
from ._reactor.lifecycle import (
    _conn_alloc_addr,
    _conn_free_addr,
    _conn_ptr_from_int,
)
from ._reactor.tagged_dispatch import (
    KIND_FRESH,
    KIND_H1,
    KIND_H2,
    KIND_PENDING,
    KIND_TLS,
    KIND_WS,
    _addr,
    _kind,
    _pack,
)
from ._reactor.tls_conn_handle import (
    _tls_conn_free_addr,
    _tls_conn_ptr_from_int,
)
from ._server_reactor_uring import (
    _URING_BR_BGID,
    _URING_BR_BUF_SIZE,
    _URING_BR_NBUFS,
    _br_pack_conn_id,
    _br_unpack_fd,
)
from ._uring_tls_helpers import _alloc_tls_mem_from_fd
from ._ws_conn_handle import (
    WsConnHandle,
    _ws_conn_alloc_addr,
    _ws_conn_free_addr,
    _ws_conn_ptr_from_int,
)


@always_inline
def _stage_pbuf_return(
    ring_addr: Int,
    pool_addr: Int,
    bid: Int,
    pbuf_tail: UInt16,
    mut pbuf_returned: Int,
):
    _pbuf_ring_add(
        ring_addr,
        _URING_BR_NBUFS,
        UInt64(pool_addr + bid * _URING_BR_BUF_SIZE),
        UInt32(_URING_BR_BUF_SIZE),
        UInt16(bid),
        pbuf_returned,
        pbuf_tail,
    )
    pbuf_returned += 1


def _alloc_pending_from_fd(fd: Int) raises -> Int:
    var raw = RawSocket(c_int(fd), AF_INET, SOCK_STREAM, True)
    raw.set_tcp_nodelay(True)
    var stream = TcpStream(raw^, SocketAddr.localhost(0))
    return _pending_conn_alloc_addr(stream^)


@always_inline
def _set_tcp_nodelay_fd(fd: Int) raises:
    """Enable ``TCP_NODELAY`` on ``fd`` without taking ownership of ``fd``."""
    var raw = RawSocket(c_int(fd), AF_INET, SOCK_STREAM, _wrap=True)
    try:
        raw.set_tcp_nodelay(True)
    except e:
        raw.fd = c_int(-1)
        raise e^
    raw.fd = c_int(-1)


@always_inline
def _sniff_h2_preface(data: Span[UInt8, _]) -> Int:
    """Classify the first received bytes as HTTP/1.1, HTTP/2, or partial preface.
    """
    var n = len(data)
    var check_end = n if n < _H2_PREFACE_BYTES_LEN else _H2_PREFACE_BYTES_LEN
    var ptr = data.unsafe_ptr()
    for pos in range(check_end):
        if ptr[unsafe_offset=pos] != _h2_preface_byte(pos):
            return PROTO_HTTP1
    if n >= _H2_PREFACE_BYTES_LEN:
        return PROTO_HTTP2
    return PROTO_NEED_MORE


@always_inline
def _uring_submit_h1_write(
    fd: Int,
    conn_id: UInt64,
    ch_ptr: Pointer[ConnHandle, MutUntrackedOrigin],
    mut ureactor: UringReactor,
) raises:
    ureactor.submit_send(
        fd,
        ch_ptr[].write_buf.unsafe_ptr().unsafe_offset(ch_ptr[].write_pos),
        len(ch_ptr[].write_buf) - ch_ptr[].write_pos,
        conn_id,
    )
    ch_ptr[].send_in_flight = True


@always_inline
def _uring_try_inline_h1_send(
    fd: Int,
    conn_id: UInt64,
    ch_ptr: Pointer[ConnHandle, MutUntrackedOrigin],
    mut ureactor: UringReactor,
) raises -> Bool:
    """Attempt a non-blocking ``send(2)`` inline before falling back to ``IORING_OP_SEND``.

    Returns ``True`` iff the connection should be closed (``should_close``
    after complete drain or fatal peer error).
    """
    var total = len(ch_ptr[].write_buf)
    var pos = ch_ptr[].write_pos
    var rem = total - pos
    if rem <= 0:
        return ch_ptr[].should_close
    var base = ch_ptr[].write_buf.unsafe_ptr()
    while rem > 0:
        var sent = Int(
            _send(
                c_int(fd),
                base.unsafe_offset(pos),
                c_size_t(rem),
                MSG_NOSIGNAL | MSG_DONTWAIT,
            )
        )
        if sent > 0:
            pos += sent
            rem -= sent
            continue
        if sent == 0:
            return True
        var e = get_errno()
        if e == ErrNo.EINTR:
            continue
        if e == ErrNo.EAGAIN or e == ErrNo.EWOULDBLOCK:
            ch_ptr[].write_pos = pos
            _uring_submit_h1_write(fd, conn_id, ch_ptr, ureactor)
            return False
        return True
    ch_ptr[].write_buf.clear()
    ch_ptr[].write_pos = 0
    if ch_ptr[].should_close:
        return True
    ch_ptr[].state = STATE_READING
    return False


def _uring_adopt_fd(
    client_fd: Int,
    tls_ctx_addr: Int,
    mut next_gen: UInt64,
    mut conns: FdMap[Int],
    mut conn_ids: FdMap[UInt64],
    mut ureactor: UringReactor,
    mut park_reactor: Reactor,
    mut retiring_sends: Dict[UInt64, Int],
    buf_pool: Int,
):
    """Register an accepted or handed-off ``client_fd`` on this worker's ring.
    """
    var packed_conn: Int
    try:
        if tls_ctx_addr != 0:
            packed_conn = _pack(
                KIND_TLS,
                _alloc_tls_mem_from_fd(client_fd, tls_ctx_addr),
            )
        else:
            _set_tcp_nodelay_fd(client_fd)
            packed_conn = _pack(KIND_FRESH, 0)
    except:
        var c = c_int(client_fd)
        _ = _close(c)
        return
    var conn_id = _br_pack_conn_id(client_fd, next_gen)
    next_gen += 1
    conns[client_fd] = packed_conn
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
            retiring_sends,
            buf_pool,
        )


def _parse_cqe_batch_cap() -> Int:
    """Return the per-poll CQE drain cap (``FLARE_URING_CQE_BATCH``, default 64).
    """
    var raw = getenv("FLARE_URING_CQE_BATCH", "")
    if raw.byte_length() == 0:
        return 64
    var val = 0
    var p = raw.unsafe_ptr()
    for i in range(raw.byte_length()):
        var c = p[unsafe_offset=i]
        if c < 48 or c > 57:
            return 64
        val = val * 10 + Int(c - 48)
    if val < 16:
        return 16
    if val > 512:
        return 512
    return val


def _parse_inline_send_cap() -> Int:
    """Max CQE batch size for inline non-blocking H1 ``send(2)`` (``FLARE_URING_INLINE_SEND_BATCH``, default 8).
    """
    var raw = getenv("FLARE_URING_INLINE_SEND_BATCH", "")
    if raw.byte_length() == 0:
        return 8
    var val = 0
    var p = raw.unsafe_ptr()
    for i in range(raw.byte_length()):
        var c = p[unsafe_offset=i]
        if c < 48 or c > 57:
            return 8
        val = val * 10 + Int(c - 48)
    if val > 512:
        return 512
    return val


@always_inline
def _uring_has_send_in_flight(packed: Int) -> Bool:
    """Return True iff the handle has an uncompleted ``IORING_OP_SEND``."""
    var k = _kind(packed)
    var a = _addr(packed)
    if k == KIND_H1:
        return _conn_ptr_from_int(a)[].send_in_flight
    if k == KIND_H2:
        return _h2_conn_ptr_from_int(a)[].send_in_flight
    if k == KIND_WS:
        return _ws_conn_ptr_from_int(a)[].send_in_flight
    if k == KIND_TLS:
        return _tls_conn_ptr_from_int(a)[].send_in_flight
    return False


def _uring_free_packed(packed: Int, fd: Int, buf_pool: Int = 0):
    """Release pooled buffers and destroy the connection handle (closing ``fd``).

    Must ONLY be called once no ``IORING_OP_SEND`` SQE still references this
    handle's buffers or ``fd``.
    """
    var k = _kind(packed)
    var a = _addr(packed)
    if k == KIND_FRESH:
        var c = c_int(fd)
        _ = _close(c)
    elif k == KIND_PENDING:
        _pending_conn_free_addr(a)
    elif k == KIND_H1:
        var ch = _conn_ptr_from_int(a)
        if buf_pool != 0:
            buf_pool_release(buf_pool, ch[].write_buf)
            buf_pool_release(buf_pool, ch[].read_buf)
        _conn_free_addr(a)
    elif k == KIND_H2:
        _h2_conn_free_addr(a)
    elif k == KIND_WS:
        if buf_pool != 0:
            var ws_p = _ws_conn_ptr_from_int(a)
            buf_pool_release(buf_pool, ws_p[].session.proto.outbox)
            buf_pool_release(buf_pool, ws_p[].session.proto.inbox)
        _ws_conn_free_addr(a)
    elif k == KIND_TLS:
        _tls_conn_free_addr(a)


def _uring_cleanup_unified(
    conn_id: UInt64,
    mut conns: FdMap[Int],
    mut conn_ids: FdMap[UInt64],
    mut ureactor: UringReactor,
    mut park_reactor: Reactor,
    mut retiring_sends: Dict[UInt64, Int],
    buf_pool: Int = 0,
):
    var fd = _br_unpack_fd(conn_id)
    if conn_ids.get_or_zero(fd) != conn_id:
        return
    try:
        ureactor.cancel_conn(conn_id)
    except:
        pass
    _ = conn_ids.pop(fd)
    var packed = conns.pop(fd)
    if packed == 0:
        return
    var k = _kind(packed)
    var a = _addr(packed)
    if k == KIND_H1:
        var parks = _conn_ptr_from_int(a)[].parks
        if parks != 0 and park_table(parks)[].active():
            park_table(parks)[].close_conn(fd, park_reactor)
    elif k == KIND_H2:
        var parks2 = _h2_conn_ptr_from_int(a)[].parks
        if parks2 != 0 and park_table(parks2)[].active():
            park_table(parks2)[].close_conn(fd, park_reactor)
    if _uring_has_send_in_flight(packed):
        # An IORING_OP_SEND SQE is still queued or executing in the kernel
        # referencing this handle's buffer and fd. Keep both the buffer and
        # fd alive until its URING_OP_SEND CQE arrives so accept() cannot
        # reuse fd under an unsubmitted SQE and buf_pool cannot hand the
        # buffer to another connection mid-send.
        try:
            ureactor.cancel_send(conn_id)
        except:
            pass
        _ = _shutdown(c_int(fd), SHUT_RDWR)
        retiring_sends[conn_id] = packed
        return
    _uring_free_packed(packed, fd, buf_pool)


def _uring_flush_h2(
    fd: Int,
    conn_id: UInt64,
    config: ServerConfig,
    h2_addr: Int,
    submit_send: Bool,
    mut ureactor: UringReactor,
) raises -> Bool:
    var h2_ptr = _h2_conn_ptr_from_int(h2_addr)
    if len(h2_ptr[].write_buf) <= h2_ptr[].write_pos:
        return h2_ptr[].should_close
    if submit_send:
        var ptr = (
            h2_ptr[].write_buf.unsafe_ptr().unsafe_offset(h2_ptr[].write_pos)
        )
        var rem = len(h2_ptr[].write_buf) - h2_ptr[].write_pos
        ureactor.submit_send(fd, ptr, rem, conn_id)
        h2_ptr[].send_in_flight = True
        return False
    var step = h2_ptr[].on_writable(config)
    if step.done:
        return True
    if step.want_write and len(h2_ptr[].write_buf) > h2_ptr[].write_pos:
        var ptr = (
            h2_ptr[].write_buf.unsafe_ptr().unsafe_offset(h2_ptr[].write_pos)
        )
        var rem = len(h2_ptr[].write_buf) - h2_ptr[].write_pos
        ureactor.submit_send(fd, ptr, rem, conn_id)
        h2_ptr[].send_in_flight = True
    return False


def _uring_migrate_h1_to_h2(
    fd: Int,
    h2_config: Http2Config,
    mut conns: FdMap[Int],
    ws_hooks: Optional[WsH2Hooks],
) raises -> Bool:
    var packed = conns.get_or_zero(fd)
    if packed == 0 or _kind(packed) != KIND_H1:
        return False
    var h1_addr = _addr(packed)
    var h1 = _conn_ptr_from_int(h1_addr)
    var req = h1[].take_h2c_upgrade_request()
    var settings_payload = h1[].take_h2c_upgrade_settings()
    var leftover = List[UInt8]()
    swap(leftover, h1[].read_buf)
    var peer = h1[].peer
    var parks = h1[].parks
    var inherited = h1[]._stream._socket.fd
    h1[]._stream._socket.fd = c_int(-1)
    _conn_free_addr(h1_addr)
    var raw = RawSocket(inherited, AF_INET, SOCK_STREAM, _wrap=True)
    var stream = TcpStream(raw^, peer)
    try:
        var addr = _h2_conn_alloc_addr_from_h2c_upgrade(
            stream^, h2_config.copy(), req, settings_payload^, ws_hooks.copy()
        )
        conns[fd] = _pack(KIND_H2, addr)
        _h2_conn_ptr_from_int(addr)[].parks = parks
        if len(leftover) > 0:
            _h2_conn_ptr_from_int(addr)[].push_initial_bytes(
                Span[UInt8, _](leftover)
            )
        return True
    except:
        _ = conns.pop(fd)
        return False


def _uring_migrate_h1_to_ws(
    fd: Int,
    conn_id: UInt64,
    config: ServerConfig,
    mut conns: FdMap[Int],
    mut ureactor: UringReactor,
    buf_pool: Int = 0,
) raises -> Bool:
    var packed = conns.get_or_zero(fd)
    if packed == 0 or _kind(packed) != KIND_H1:
        return True
    var h1_addr = _addr(packed)
    var h1 = _conn_ptr_from_int(h1_addr)
    var hooks = config.ws.reactor.value().copy()
    var prebuf = List[UInt8]()
    var origin = String("")
    h1[].take_ws_upgrade(prebuf, origin)
    var peer = h1[].peer
    var inherited = h1[]._stream._socket.fd
    h1[]._stream._socket.fd = c_int(-1)
    if buf_pool != 0:
        buf_pool_release(buf_pool, h1[].write_buf)
        buf_pool_release(buf_pool, h1[].read_buf)
    _conn_free_addr(h1_addr)
    _ = conns.pop(fd)
    var raw = RawSocket(inherited, AF_INET, SOCK_STREAM, _wrap=True)
    var ws = WsConnHandle(TcpStream(raw^, peer), peer, prebuf^, origin^, hooks)
    var addr = _ws_conn_alloc_addr(ws^)
    conns[fd] = _pack(KIND_WS, addr)
    var h = _ws_conn_ptr_from_int(addr)
    buf_pool_acquire(buf_pool, h[].session.proto.outbox)
    var step = h[].start()
    if step.done:
        return True
    ref out = h[].session.proto.outbox
    if len(out) > 0 and not h[].send_in_flight:
        ureactor.submit_send(fd, out.unsafe_ptr(), len(out), conn_id)
        h[].send_in_flight = True
    elif not h[].send_in_flight and len(out) == 0:
        buf_pool_release(buf_pool, h[].session.proto.outbox)
        if len(h[].session.proto.inbox) == 0:
            buf_pool_release(buf_pool, h[].session.proto.inbox)
    return False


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
    inline_send: Bool = False,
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
                        fd, conn_id, config, conns, ureactor, buf_pool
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
                elif (
                    inline_send
                    and not ch_ptr[].park_resume
                    and ch_ptr[].state == STATE_WRITING
                    and len(ch_ptr[].write_buf) > ch_ptr[].write_pos
                ):
                    step_done = _uring_try_inline_h1_send(
                        fd, conn_id, ch_ptr, ureactor
                    )
                    if (
                        (not step_done)
                        and (not ch_ptr[].send_in_flight)
                        and ch_ptr[].has_buffered_request()
                    ):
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
            and (not ch_ptr[].send_in_flight)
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


def _uring_drive_fresh[
    H: Handler
](
    fd: Int,
    conn_id: UInt64,
    view: Span[UInt8, _],
    config: ServerConfig,
    h2_config: Http2Config,
    ref handler: H,
    mut conns: FdMap[Int],
    mut ureactor: UringReactor,
    ws_hooks: Optional[WsH2Hooks],
    parks: Int,
    submit_send: Bool,
    buf_pool: Int,
    inline_send: Bool = False,
) -> Bool:
    """First-recv protocol sniff for freshly accepted cleartext sockets.

    Skips ``PendingConnHandle`` allocation on 99.99% of connections by
    sniffing the HTTP/2 preface directly in the first provided recv buffer and
    constructing ``ConnHandle`` or ``Http2ConnHandle`` immediately.
    """
    var proto = PROTO_HTTP2 if config.h2c_only else _sniff_h2_preface(view)
    if proto == PROTO_HTTP1:
        try:
            var raw = RawSocket(c_int(fd), AF_INET, SOCK_STREAM, _wrap=True)
            var h1_addr = _conn_alloc_addr(
                TcpStream(raw^, SocketAddr.localhost(0))
            )
            conns[fd] = _pack(KIND_H1, h1_addr)
            var ch_ptr = _conn_ptr_from_int(h1_addr)
            ch_ptr[].h2c_upgrade_allowed = True
            ch_ptr[].parks = parks
            return _uring_drive_h1[H](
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
                inline_send,
            )
        except:
            return True
    if proto == PROTO_HTTP2:
        try:
            var raw = RawSocket(c_int(fd), AF_INET, SOCK_STREAM, _wrap=True)
            var h2_addr = _h2_conn_alloc_addr(
                TcpStream(raw^, SocketAddr.localhost(0)),
                h2_config.copy(),
                ws_hooks.copy(),
            )
            conns[fd] = _pack(KIND_H2, h2_addr)
            var h2_ptr = _h2_conn_ptr_from_int(h2_addr)
            h2_ptr[].parks = parks
            h2_ptr[].push_initial_bytes(view)
            var st = h2_ptr[].dispatch_fed(handler, config)
            if st.done:
                return True
            return _uring_flush_h2(
                fd, conn_id, config, h2_addr, submit_send, ureactor
            )
        except:
            return True
    try:
        var raw = RawSocket(c_int(fd), AF_INET, SOCK_STREAM, _wrap=True)
        var p_addr = _pending_conn_alloc_addr(
            TcpStream(raw^, SocketAddr.localhost(0))
        )
        conns[fd] = _pack(KIND_PENDING, p_addr)
        _ = _pending_conn_ptr_from_int(p_addr)[].feed_bytes(view)
        return False
    except:
        return True


def _uring_drive_ws_recv(
    fd: Int,
    conn_id: UInt64,
    ws_addr: Int,
    buf: Pointer[UInt8, MutAnyOrigin],
    n: Int,
    submit_send: Bool,
    mut ureactor: UringReactor,
    buf_pool: Int,
) -> Bool:
    """Zero-copy WebSocket recv on an ``io_uring`` provided buffer + ``BufferPool``.
    """
    var ws_ptr = _ws_conn_ptr_from_int(ws_addr)
    if ws_ptr[].send_in_flight:
        # Outbox pointer is owned by in-flight OP_SEND; stage raw bytes into
        # inbox and dispatch when the send CQE completes.
        ws_ptr[].session.proto.inbox.extend(
            Span[UInt8, _](unsafe_ptr=buf, length=n)
        )
        return False
    buf_pool_acquire(buf_pool, ws_ptr[].session.proto.outbox)
    var ws_step = ws_ptr[].on_readable_from_mut_buf(
        buf, n, flush_now=not submit_send
    )
    var step_done = ws_step.done
    if not step_done and ws_step.want_write:
        ref out = ws_ptr[].session.proto.outbox
        if len(out) > 0:
            try:
                ureactor.submit_send(fd, out.unsafe_ptr(), len(out), conn_id)
                ws_ptr[].send_in_flight = True
            except:
                step_done = True
    if not step_done and not ws_ptr[].send_in_flight:
        if len(ws_ptr[].session.proto.outbox) == 0:
            buf_pool_release(buf_pool, ws_ptr[].session.proto.outbox)
        if len(ws_ptr[].session.proto.inbox) == 0:
            buf_pool_release(buf_pool, ws_ptr[].session.proto.inbox)
    return step_done


def _uring_drive_pending[
    H: Handler
](
    fd: Int,
    conn_id: UInt64,
    pending_addr: Int,
    view: Span[UInt8, _],
    config: ServerConfig,
    h2_config: Http2Config,
    ref handler: H,
    mut conns: FdMap[Int],
    mut ureactor: UringReactor,
    ws_hooks: Optional[WsH2Hooks],
    parks: Int,
    submit_send: Bool,
    buf_pool: Int,
    inline_send: Bool = False,
) -> Bool:
    """Continue sniffing a split HTTP/2 preface on a ``KIND_PENDING`` socket."""
    var pending_ptr = _pending_conn_ptr_from_int(pending_addr)
    var proto = pending_ptr[].feed_bytes(view)
    if proto == PROTO_NEED_MORE:
        return False
    var prefaced = pending_ptr[].take_stream_and_buf()
    var inherited_fd = pending_ptr[]._stream._socket.fd
    var inherited_peer = pending_ptr[].peer
    pending_ptr[]._stream._socket.fd = c_int(-1)
    _pending_conn_free_addr(pending_addr)
    var raw = RawSocket(inherited_fd, AF_INET, SOCK_STREAM, _wrap=True)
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
                h2_ptr[].push_initial_bytes(Span[UInt8, _](prefaced))
            var st = h2_ptr[].dispatch_fed(handler, config)
            if st.done:
                return True
            return _uring_flush_h2(
                fd, conn_id, config, h2_addr, submit_send, ureactor
            )
        except:
            _ = conns.pop(fd)
            return True
    try:
        var h1_addr = _conn_alloc_addr(stream^)
        conns[fd] = _pack(KIND_H1, h1_addr)
        var ch_ptr = _conn_ptr_from_int(h1_addr)
        ch_ptr[].h2c_upgrade_allowed = True
        ch_ptr[].parks = parks
        return _uring_drive_h1[H](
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
            inline_send,
        )
    except:
        _ = conns.pop(fd)
        return True


def _uring_h1_finish_park_resume(
    fd: Int,
    conn_id: UInt64,
    ch_ptr: Pointer[ConnHandle, MutUntrackedOrigin],
    config: ServerConfig,
    mut ureactor: UringReactor,
    submit_send: Bool,
    buf_pool: Int,
) raises -> Int:
    """Complete a deferred-response handoff after a pipelined H1 send finishes.

    Returns ``0`` to return ``False`` (parked or new send submitted), ``1`` to
    close the connection, or ``-1`` to fall through to normal post-send checks.
    """
    ch_ptr[].park_resume = False
    if not ch_ptr[].park_done:
        ch_ptr[].state = STATE_PARKED
        return 0
    buf_pool_acquire(buf_pool, ch_ptr[].write_buf)
    _ = ch_ptr[]._finalise_response(
        ch_ptr[].park_done.take(), ch_ptr[].should_close
    )
    if (
        submit_send
        and not ch_ptr[].body_src
        and len(ch_ptr[].write_buf) > ch_ptr[].write_pos
    ):
        _uring_submit_h1_write(fd, conn_id, ch_ptr, ureactor)
        return 0
    if len(ch_ptr[].write_buf) > ch_ptr[].write_pos:
        var wr = ch_ptr[].on_writable(config)
        if wr.done:
            return 1
        if wr.want_write:
            if ch_ptr[].body_src:
                return 1
            _uring_submit_h1_write(fd, conn_id, ch_ptr, ureactor)
            return 0
    if len(ch_ptr[].write_buf) == 0:
        buf_pool_release(buf_pool, ch_ptr[].write_buf)
    return -1


def _uring_drain_retiring_sends(
    mut retiring_sends: Dict[UInt64, Int],
    mut ureactor: UringReactor,
    mut completions: List[UringCompletion],
    cqe_batch: Int,
    buf_pool: Int,
):
    """Best-effort short drain for cancelled ``IORING_OP_SEND`` CQEs on exit."""
    for _ in range(8):
        if len(retiring_sends) == 0:
            break
        completions.clear()
        var nr: Int
        try:
            nr = ureactor.poll(0, completions, cqe_batch, 5)
        except:
            break
        for ri in range(nr):
            var rc = completions[ri]
            if rc.op == URING_OP_SEND:
                var rpacked = retiring_sends.pop(rc.conn_id, 0)
                if rpacked != 0:
                    _uring_free_packed(
                        rpacked, _br_unpack_fd(rc.conn_id), buf_pool
                    )


def _uring_free_remaining_retiring(
    mut retiring_sends: Dict[UInt64, Int], buf_pool: Int
):
    """Free any remaining retiring handles AFTER ``ureactor`` is destroyed."""
    if len(retiring_sends) == 0:
        return
    var rem_keys = List[UInt64]()
    for rk in retiring_sends.keys():
        rem_keys.append(rk)
    for ri in range(len(rem_keys)):
        var rcid = rem_keys[ri]
        var rpacked = retiring_sends.pop(rcid, 0)
        if rpacked != 0:
            _uring_free_packed(rpacked, _br_unpack_fd(rcid), buf_pool)
