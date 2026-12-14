"""Connection lifecycle and migration helpers for the unified io_uring reactor."""

from std.collections import Optional
from std.ffi import c_int
from std.memory import Pointer, stack_allocation
from std.os import getenv

from flare.http.handler import Handler
from flare.http.proto.h2_config import Http2Config
from flare.http.server import ServerConfig
from flare.net import RawSocket, SocketAddr
from flare.net._libc import AF_INET, SOCK_STREAM
from flare.runtime import Reactor
from flare.runtime.uring_reactor import UringReactor, _pbuf_ring_add
from flare.tcp import TcpStream
from flare.ws.server_h2 import WsH2Hooks

from ._h2_conn_handle import (
    _h2_conn_alloc_addr_from_h2c_upgrade,
    _h2_conn_free_addr,
    _h2_conn_ptr_from_int,
    _pending_conn_alloc_addr,
    _pending_conn_free_addr,
)
from ._park import park_table
from ._reactor import ConnHandle, STATE_WRITING
from ._reactor.buf_pool import buf_pool_acquire, buf_pool_release
from ._reactor.fd_map import FdMap
from ._reactor.lifecycle import _conn_free_addr, _conn_ptr_from_int
from ._reactor.tagged_dispatch import (
    KIND_H1,
    KIND_H2,
    KIND_PENDING,
    KIND_TLS,
    KIND_WS,
    _addr,
    _kind,
    _pack,
)
from ._reactor.tls_conn_handle import _tls_conn_free_addr
from ._server_reactor_uring import (
    _URING_BR_BUF_SIZE,
    _URING_BR_NBUFS,
    _br_unpack_fd,
)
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


def _parse_cqe_batch_cap() -> Int:
    """Return the per-poll CQE drain cap (``FLARE_URING_CQE_BATCH``, default 128).
    """
    var raw = getenv("FLARE_URING_CQE_BATCH", "")
    if raw.byte_length() == 0:
        return 128
    var val = 0
    var p = raw.unsafe_ptr()
    for i in range(raw.byte_length()):
        var c = p[unsafe_offset=i]
        if c < 48 or c > 57:
            return 128
        val = val * 10 + Int(c - 48)
    if val < 16:
        return 16
    if val > 512:
        return 512
    return val


def _uring_cleanup_unified(
    conn_id: UInt64,
    mut conns: FdMap[Int],
    mut conn_ids: FdMap[UInt64],
    mut ureactor: UringReactor,
    mut park_reactor: Reactor,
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
    if k == KIND_PENDING:
        _pending_conn_free_addr(a)
    elif k == KIND_H1:
        var ch = _conn_ptr_from_int(a)
        var parks = ch[].parks
        if parks != 0 and park_table(parks)[].active():
            park_table(parks)[].close_conn(fd, park_reactor)
        if buf_pool != 0:
            buf_pool_release(buf_pool, ch[].write_buf)
            buf_pool_release(buf_pool, ch[].read_buf)
        _conn_free_addr(a)
    elif k == KIND_H2:
        var parks2 = _h2_conn_ptr_from_int(a)[].parks
        if parks2 != 0 and park_table(parks2)[].active():
            park_table(parks2)[].close_conn(fd, park_reactor)
        _h2_conn_free_addr(a)
    elif k == KIND_WS:
        _ws_conn_free_addr(a)
    elif k == KIND_TLS:
        _tls_conn_free_addr(a)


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
    _conn_free_addr(h1_addr)
    _ = conns.pop(fd)
    var raw = RawSocket(inherited, AF_INET, SOCK_STREAM, _wrap=True)
    var ws = WsConnHandle(TcpStream(raw^, peer), peer, prebuf^, origin^, hooks)
    var addr = _ws_conn_alloc_addr(ws^)
    conns[fd] = _pack(KIND_WS, addr)
    var h = _ws_conn_ptr_from_int(addr)
    var step = h[].start()
    if step.done:
        return True
    ref out = h[].session.proto.outbox
    if len(out) > 0 and not h[].send_in_flight:
        ureactor.submit_send(fd, out.unsafe_ptr(), len(out), conn_id)
        h[].send_in_flight = True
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
