"""OpenSSL memory-BIO TLS drivers for the unified ``io_uring`` reactor loop."""

from std.collections import Optional
from std.ffi import c_int
from std.memory import Pointer, stack_allocation

from flare.http.handler import Handler
from flare.http.proto.h2_config import Http2Config
from flare.http.server import ServerConfig
from flare.net import RawSocket, SocketAddr
from flare.net._libc import AF_INET, SOCK_STREAM
from flare.runtime.uring_reactor import UringReactor
from flare.tcp import TcpStream
from flare.tls._server_ffi import (
    SSL_IO_CLOSED,
    SSL_IO_EMPTY,
    SSL_IO_FATAL,
    SSL_IO_WANT_READ,
    SSL_IO_WANT_WRITE,
    ServerCtx,
)
from flare.ws.server_h2 import WsH2Hooks

from ._h2_conn_handle import (
    Http2ConnHandle,
    _h2_conn_alloc_addr,
    _h2_conn_ptr_from_int,
)
from ._reactor.conn_handle import ConnHandle
from ._reactor.keepalive_scan import STATE_PARKED, STATE_READING, STATE_WRITING
from ._reactor.buf_pool import buf_pool_acquire, buf_pool_release
from ._reactor.fd_map import FdMap
from ._reactor.lifecycle import _conn_alloc_addr, _conn_ptr_from_int
from ._reactor.tagged_dispatch import KIND_H1, KIND_H2, KIND_TLS, _pack
from ._reactor.tls_conn_handle import (
    _tls_conn_alloc_addr_mem,
    _tls_conn_free_addr,
    _tls_conn_ptr_from_int,
)
from ._reactor.tls_transport import HS_DONE, TLS_ESTABLISHED, TlsTransport

comptime _TLS_PT_CHUNK: Int = 32 * 1024
comptime _TLS_STREAM_CHUNK_CAP: Int = 256 * 1024


def _alloc_tls_mem_from_fd(fd: Int, tls_ctx_addr: Int) raises -> Int:
    """Wrap an accepted fd in a memory-BIO ``TlsConnHandle``."""
    var raw = RawSocket(c_int(fd), AF_INET, SOCK_STREAM, True)
    raw.set_tcp_nodelay(True)
    var stream = TcpStream(raw^, SocketAddr.localhost(0))
    ref ctx = Pointer[ServerCtx, ImmAnyOrigin](
        unsafe_from_address=tls_ctx_addr
    )[]
    return _tls_conn_alloc_addr_mem(stream^, ctx)


@always_inline
def _uring_tls_flush_wbio(
    fd: Int,
    conn_id: UInt64,
    mut tls: TlsTransport,
    mut wire_buf: List[UInt8],
    mut wire_pos: Int,
    mut send_in_flight: Bool,
    mut ureactor: UringReactor,
) raises -> Bool:
    """Flush OpenSSL ``wbio`` ciphertext inline via zero-copy ``send``, falling
    back to ``IORING_OP_SEND`` only on ``EAGAIN``.

    Never mutates ``wire_buf`` while an ``IORING_OP_SEND`` holds its pointer;
    newly encrypted ciphertext stays safely inside OpenSSL's memory BIO until
    the in-flight send completes.
    """
    if send_in_flight:
        return True
    var rem = tls.wbio_flush_fd(fd)
    if rem == 0:
        return True
    if rem < 0:
        return False
    wire_buf.clear()
    wire_pos = 0
    var got = tls.drain_wbio_into(wire_buf)
    if got > 0:
        ureactor.submit_send(fd, wire_buf.unsafe_ptr(), got, conn_id)
        send_in_flight = True
    return True


@always_inline
def _uring_tls_encrypt_h1_pending(
    fd: Int,
    ch_ptr: Pointer[ConnHandle, MutUntrackedOrigin],
) raises -> Int:
    """Encrypt ``ch_ptr[].write_buf`` (+ optional zero-copy shared body) and pump
    streaming ``body_src`` up to cap.

    Returns ``0`` if all ciphertext was flushed inline, ``> 0`` if ciphertext
    remains in ``wbio``, or ``< 0`` on fatal SSL/socket error.
    """
    var rem = 0
    var allow_inline = not ch_ptr[].send_in_flight
    if ch_ptr[].tls_shared_body.length > 0:
        var hdr_len = len(ch_ptr[].write_buf) - ch_ptr[].write_pos
        var hdr_ptr = (
            Int(ch_ptr[].write_buf.unsafe_ptr()) + ch_ptr[].write_pos if hdr_len
            > 0 else 0
        )
        rem = (
            ch_ptr[]
            .tls.value()
            .write2_flush(
                fd,
                hdr_ptr,
                hdr_len,
                ch_ptr[].tls_shared_body.ptr,
                ch_ptr[].tls_shared_body.length,
                allow_inline,
            )
        )
        ch_ptr[].tls_shared_body.clear()
        ch_ptr[].write_buf.clear()
        ch_ptr[].write_pos = 0
        if rem < 0:
            ch_ptr[].should_close = True
            return -1
        if rem > 0:
            allow_inline = False
    elif len(ch_ptr[].write_buf) > ch_ptr[].write_pos:
        rem = (
            ch_ptr[]
            .tls.value()
            .write_flush(
                fd,
                Span[UInt8, _](ch_ptr[].write_buf),
                ch_ptr[].write_pos,
                allow_inline,
            )
        )
        if rem < 0:
            ch_ptr[].should_close = True
            return -1
        if rem > 0:
            allow_inline = False
        ch_ptr[].write_buf.clear()
        ch_ptr[].write_pos = 0

    while ch_ptr[].body_src and rem < _TLS_STREAM_CHUNK_CAP:
        var queued = ch_ptr[]._stream_refill()
        if len(ch_ptr[].write_buf) > ch_ptr[].write_pos:
            rem = (
                ch_ptr[]
                .tls.value()
                .write_flush(
                    fd,
                    Span[UInt8, _](ch_ptr[].write_buf),
                    ch_ptr[].write_pos,
                    allow_inline,
                )
            )
            if rem < 0:
                ch_ptr[].should_close = True
                return -1
            if rem > 0:
                allow_inline = False
            ch_ptr[].write_buf.clear()
            ch_ptr[].write_pos = 0
        if not queued:
            break
    return rem


@always_inline
def _uring_tls_encrypt_h2_pending(
    fd: Int,
    h2_ptr: Pointer[Http2ConnHandle, MutUntrackedOrigin],
) raises -> Int:
    """Encrypt ``h2_ptr[].write_buf`` and pump streaming ``_stream_out`` up to cap.

    Returns ``0`` if all ciphertext was flushed inline, ``> 0`` if ciphertext
    remains in ``wbio``, or ``< 0`` on fatal SSL/socket error.
    """
    var rem = 0
    var allow_inline = not h2_ptr[].send_in_flight
    if len(h2_ptr[].write_buf) > h2_ptr[].write_pos:
        rem = (
            h2_ptr[]
            .tls.value()
            .write_flush(
                fd,
                Span[UInt8, _](h2_ptr[].write_buf),
                h2_ptr[].write_pos,
                allow_inline,
            )
        )
        if rem < 0:
            h2_ptr[].should_close = True
            return -1
        if rem > 0:
            allow_inline = False
        h2_ptr[].write_buf.clear()
        h2_ptr[].write_pos = 0

    while len(h2_ptr[]._stream_out) > 0 and rem < _TLS_STREAM_CHUNK_CAP:
        h2_ptr[]._stream_pump()
        h2_ptr[]._take_outbox()
        if len(h2_ptr[].write_buf) <= h2_ptr[].write_pos:
            break
        rem = (
            h2_ptr[]
            .tls.value()
            .write_flush(
                fd,
                Span[UInt8, _](h2_ptr[].write_buf),
                h2_ptr[].write_pos,
                allow_inline,
            )
        )
        if rem < 0:
            h2_ptr[].should_close = True
            return -1
        if rem > 0:
            allow_inline = False
        h2_ptr[].write_buf.clear()
        h2_ptr[].write_pos = 0
    return rem


@always_inline
def _uring_tls_h1_drain_and_encrypt[
    H: Handler
](
    fd: Int,
    ch_ptr: Pointer[ConnHandle, MutUntrackedOrigin],
    ref handler: H,
    config: ServerConfig,
    empty_span: Span[UInt8, _],
    mut step_done: Bool,
    mut need_flush: Bool,
) raises:
    """Encrypt pending H1 output and drain any remaining buffered requests."""
    while not step_done:
        var had_out = (
            ch_ptr[].tls_shared_body.length > 0
            or len(ch_ptr[].write_buf) > ch_ptr[].write_pos
            or Bool(ch_ptr[].body_src)
        )
        var rem = _uring_tls_encrypt_h1_pending(fd, ch_ptr)
        if rem < 0:
            step_done = True
            break
        if had_out:
            need_flush = rem > 0
        if (
            ch_ptr[].state == STATE_WRITING
            and not ch_ptr[].body_src
            and not ch_ptr[].park_resume
            and not ch_ptr[].should_close
        ):
            ch_ptr[].state = STATE_READING
        if ch_ptr[].has_buffered_request():
            var step = ch_ptr[].on_readable_from_buf(
                empty_span, handler, config
            )
            step_done = step.done
        else:
            break


def _uring_tls_drive_h1_post_rbio[
    H: Handler
](
    fd: Int,
    conn_id: UInt64,
    ch_ptr: Pointer[ConnHandle, MutUntrackedOrigin],
    config: ServerConfig,
    ref handler: H,
    mut ureactor: UringReactor,
    mut tls_pt_buf: List[UInt8],
    buf_pool: Int = 0,
) raises -> Bool:
    """Decrypt all records currently buffered in ``rbio``, drive H1, and flush ``wbio``.
    """
    var closed_by_tls = False
    var step_done = False
    var pt_addr = Int(tls_pt_buf.unsafe_ptr())
    var pt_ptr = (
        tls_pt_buf.unsafe_ptr()
        .unsafe_mut_cast[False]()
        .unsafe_origin_cast[ImmAnyOrigin]()
    )
    try:
        buf_pool_acquire(buf_pool, ch_ptr[].write_buf)
        var empty_span = Span[UInt8, ImmAnyOrigin](unsafe_ptr=pt_ptr, length=0)
        var need_flush = True
        while (
            not step_done
            and not ch_ptr[].should_close
            and not ch_ptr[].body_src
            and not ch_ptr[].park_resume
            and ch_ptr[].has_buffered_request()
        ):
            var buffered_step = ch_ptr[].on_readable_from_buf(
                empty_span, handler, config
            )
            step_done = buffered_step.done
            _uring_tls_h1_drain_and_encrypt[H](
                fd, ch_ptr, handler, config, empty_span, step_done, need_flush
            )

        while (
            not step_done
            and not ch_ptr[].should_close
            and not ch_ptr[].body_src
            and not ch_ptr[].park_resume
            and ch_ptr[].state == STATE_READING
        ):
            var n = ch_ptr[].tls.value().read_raw_mem(pt_addr, _TLS_PT_CHUNK)
            if n > 0:
                need_flush = True
                var pt_span = Span[UInt8, ImmAnyOrigin](
                    unsafe_ptr=pt_ptr, length=n
                )
                var last_step = ch_ptr[].on_readable_from_buf(
                    pt_span, handler, config
                )
                step_done = last_step.done
                _uring_tls_h1_drain_and_encrypt[H](
                    fd,
                    ch_ptr,
                    handler,
                    config,
                    empty_span,
                    step_done,
                    need_flush,
                )
            elif n == SSL_IO_EMPTY:
                break
            elif n == SSL_IO_WANT_READ or n == SSL_IO_WANT_WRITE:
                need_flush = True
                break
            else:
                need_flush = True
                closed_by_tls = True
                break

        if (
            ch_ptr[].tls_shared_body.length > 0
            or len(ch_ptr[].write_buf) > ch_ptr[].write_pos
            or ch_ptr[].body_src
        ):
            var rem = _uring_tls_encrypt_h1_pending(fd, ch_ptr)
            if rem < 0:
                step_done = True
            else:
                need_flush = rem > 0
        if (
            ch_ptr[].state == STATE_WRITING
            and not ch_ptr[].body_src
            and not ch_ptr[].park_resume
            and not ch_ptr[].should_close
        ):
            ch_ptr[].state = STATE_READING
        if need_flush:
            if not _uring_tls_flush_wbio(
                fd,
                conn_id,
                ch_ptr[].tls.value(),
                ch_ptr[].tls_wire_buf,
                ch_ptr[].tls_wire_pos,
                ch_ptr[].send_in_flight,
                ureactor,
            ):
                step_done = True
        if len(ch_ptr[].write_buf) == 0:
            buf_pool_release(buf_pool, ch_ptr[].write_buf)
        if ch_ptr[].read_buf.capacity() > 0 and len(ch_ptr[].read_buf) == 0:
            buf_pool_release(buf_pool, ch_ptr[].read_buf)
    except:
        return True

    if closed_by_tls or step_done:
        ch_ptr[].should_close = True
    if ch_ptr[].should_close:
        return (
            not ch_ptr[].send_in_flight
            and ch_ptr[].tls.value().wbio_pending() == 0
        )
    return False


def _uring_tls_drive_h1[
    H: Handler
](
    fd: Int,
    conn_id: UInt64,
    bytes: Span[UInt8, _],
    ch_ptr: Pointer[ConnHandle, MutUntrackedOrigin],
    config: ServerConfig,
    ref handler: H,
    mut ureactor: UringReactor,
    mut tls_pt_buf: List[UInt8],
    buf_pool: Int = 0,
) raises -> Bool:
    """Attach ``bytes`` zero-copy to ``rbio`` and drive TLS H1."""
    if (
        len(bytes) > 0
        and ch_ptr[].state == STATE_READING
        and not ch_ptr[].has_buffered_request()
        and not ch_ptr[].should_close
        and not ch_ptr[].body_src
        and not ch_ptr[].park_resume
    ):
        var pt_addr = Int(tls_pt_buf.unsafe_ptr())
        var pt_ptr = (
            tls_pt_buf.unsafe_ptr()
            .unsafe_mut_cast[False]()
            .unsafe_origin_cast[ImmAnyOrigin]()
        )
        var more = c_int(0)
        var n = (
            ch_ptr[]
            .tls.value()
            .rbio_read_ext(bytes, pt_addr, _TLS_PT_CHUNK, more)
        )
        if n > 0:
            var step_done = False
            var need_flush = True
            var empty_span = Span[UInt8, ImmAnyOrigin](
                unsafe_ptr=pt_ptr, length=0
            )
            var ext_attached = Int(more) != 0
            try:
                buf_pool_acquire(buf_pool, ch_ptr[].write_buf)
                var pt_span = Span[UInt8, ImmAnyOrigin](
                    unsafe_ptr=pt_ptr, length=n
                )
                var last_step = ch_ptr[].on_readable_from_buf(
                    pt_span, handler, config
                )
                step_done = last_step.done
                _uring_tls_h1_drain_and_encrypt[H](
                    fd,
                    ch_ptr,
                    handler,
                    config,
                    empty_span,
                    step_done,
                    need_flush,
                )
                if ext_attached and not step_done:
                    var close_more = _uring_tls_drive_h1_post_rbio[H](
                        fd,
                        conn_id,
                        ch_ptr,
                        config,
                        handler,
                        ureactor,
                        tls_pt_buf,
                        buf_pool,
                    )
                    if ch_ptr[].tls.value().rbio_finish_ext() < 0:
                        return True
                    return close_more
                if need_flush:
                    if not _uring_tls_flush_wbio(
                        fd,
                        conn_id,
                        ch_ptr[].tls.value(),
                        ch_ptr[].tls_wire_buf,
                        ch_ptr[].tls_wire_pos,
                        ch_ptr[].send_in_flight,
                        ureactor,
                    ):
                        step_done = True
                if len(ch_ptr[].write_buf) == 0:
                    buf_pool_release(buf_pool, ch_ptr[].write_buf)
                if (
                    ch_ptr[].read_buf.capacity() > 0
                    and len(ch_ptr[].read_buf) == 0
                ):
                    buf_pool_release(buf_pool, ch_ptr[].read_buf)
            except:
                if ext_attached:
                    _ = ch_ptr[].tls.value().rbio_finish_ext()
                return True
            if ext_attached:
                if ch_ptr[].tls.value().rbio_finish_ext() < 0:
                    return True
            if step_done:
                ch_ptr[].should_close = True
            if ch_ptr[].should_close:
                return (
                    not ch_ptr[].send_in_flight
                    and ch_ptr[].tls.value().wbio_pending() == 0
                )
            return False
        if n == SSL_IO_EMPTY:
            return False
        if n != SSL_IO_WANT_READ and n != SSL_IO_WANT_WRITE:
            ch_ptr[].should_close = True
        if not _uring_tls_flush_wbio(
            fd,
            conn_id,
            ch_ptr[].tls.value(),
            ch_ptr[].tls_wire_buf,
            ch_ptr[].tls_wire_pos,
            ch_ptr[].send_in_flight,
            ureactor,
        ):
            ch_ptr[].should_close = True
        return (
            ch_ptr[].should_close
            and not ch_ptr[].send_in_flight
            and ch_ptr[].tls.value().wbio_pending() == 0
        )

    var has_ext = len(bytes) > 0
    if has_ext:
        ch_ptr[].tls.value().rbio_set_ext(bytes)
    var close_now: Bool
    try:
        close_now = _uring_tls_drive_h1_post_rbio[H](
            fd, conn_id, ch_ptr, config, handler, ureactor, tls_pt_buf, buf_pool
        )
    except:
        if has_ext:
            _ = ch_ptr[].tls.value().rbio_finish_ext()
        return True
    if has_ext:
        if ch_ptr[].tls.value().rbio_finish_ext() < 0:
            return True
    return close_now


def _uring_tls_drive_h2[
    H: Handler
](
    fd: Int,
    conn_id: UInt64,
    bytes: Span[UInt8, _],
    h2_ptr: Pointer[Http2ConnHandle, MutUntrackedOrigin],
    config: ServerConfig,
    ref handler: H,
    mut ureactor: UringReactor,
    mut tls_pt_buf: List[UInt8],
) raises -> Bool:
    """Attach ``bytes`` zero-copy to ``rbio`` (if non-empty) and drive TLS H2.
    """
    var pt_addr = Int(tls_pt_buf.unsafe_ptr())
    var pt_ptr = (
        tls_pt_buf.unsafe_ptr()
        .unsafe_mut_cast[False]()
        .unsafe_origin_cast[ImmAnyOrigin]()
    )
    var closed_by_tls = False
    var saw_tls_ctrl = False
    var ext_attached = False
    var loop_more = True
    try:
        if len(bytes) > 0:
            var more = c_int(0)
            var n = (
                h2_ptr[]
                .tls.value()
                .rbio_read_ext(bytes, pt_addr, _TLS_PT_CHUNK, more)
            )
            if n > 0:
                var pt_span = Span[UInt8, ImmAnyOrigin](
                    unsafe_ptr=pt_ptr, length=n
                )
                h2_ptr[].h2.feed(pt_span)
                ext_attached = Int(more) != 0
                loop_more = ext_attached and not h2_ptr[].h2.conn.goaway_sent
            elif n == SSL_IO_EMPTY:
                loop_more = False
            elif n == SSL_IO_WANT_READ or n == SSL_IO_WANT_WRITE:
                saw_tls_ctrl = True
                loop_more = False
            else:
                saw_tls_ctrl = True
                closed_by_tls = True
                loop_more = False

        if loop_more:
            while True:
                var m = (
                    h2_ptr[].tls.value().read_raw_mem(pt_addr, _TLS_PT_CHUNK)
                )
                if m > 0:
                    var s2 = Span[UInt8, ImmAnyOrigin](
                        unsafe_ptr=pt_ptr, length=m
                    )
                    h2_ptr[].h2.feed(s2)
                    if h2_ptr[].h2.conn.goaway_sent:
                        break
                elif m == SSL_IO_EMPTY:
                    break
                elif m == SSL_IO_WANT_READ or m == SSL_IO_WANT_WRITE:
                    saw_tls_ctrl = True
                    break
                else:
                    saw_tls_ctrl = True
                    closed_by_tls = True
                    break

        var step = h2_ptr[].dispatch_fed(handler, config)
        if step.done:
            h2_ptr[].should_close = True
        var had_pending = (
            len(h2_ptr[].write_buf) > h2_ptr[].write_pos
            or len(h2_ptr[]._stream_out) > 0
        )
        var rem = _uring_tls_encrypt_h2_pending(fd, h2_ptr)
        if rem < 0:
            h2_ptr[].should_close = True
        if not h2_ptr[].should_close and len(h2_ptr[]._stream_out) == 0:
            h2_ptr[].state = STATE_READING
        if rem > 0 or saw_tls_ctrl or not had_pending:
            if not _uring_tls_flush_wbio(
                fd,
                conn_id,
                h2_ptr[].tls.value(),
                h2_ptr[].tls_wire_buf,
                h2_ptr[].tls_wire_pos,
                h2_ptr[].send_in_flight,
                ureactor,
            ):
                h2_ptr[].should_close = True
    except:
        if ext_attached:
            _ = h2_ptr[].tls.value().rbio_finish_ext()
        return True
    if ext_attached:
        if h2_ptr[].tls.value().rbio_finish_ext() < 0:
            return True

    if closed_by_tls:
        h2_ptr[].should_close = True
    if h2_ptr[].should_close:
        return (
            not h2_ptr[].send_in_flight
            and h2_ptr[].tls.value().wbio_pending() == 0
        )
    return False


def _uring_tls_drive_handshake[
    H: Handler
](
    fd: Int,
    conn_id: UInt64,
    tls_addr: Int,
    bytes: Span[UInt8, _],
    config: ServerConfig,
    h2_config: Http2Config,
    ref handler: H,
    mut conns: FdMap[Int],
    mut ureactor: UringReactor,
    ws_hooks: Optional[WsH2Hooks],
    parks: Int,
    mut tls_pt_buf: List[UInt8],
    buf_pool: Int = 0,
) raises -> Bool:
    """Advance OpenSSL memory-BIO handshake and promote to H1 or H2 on completion.
    """
    var tls_ptr = _tls_conn_ptr_from_int(tls_addr)
    if len(bytes) > 0:
        if tls_ptr[].transport.rbio_write(bytes) < 0:
            return True

    var rc: Int
    try:
        rc = tls_ptr[].transport.do_handshake()
    except:
        return True

    if rc < 0:
        return True

    if rc != HS_DONE:
        try:
            if not _uring_tls_flush_wbio(
                fd,
                conn_id,
                tls_ptr[].transport,
                tls_ptr[].wire_buf,
                tls_ptr[].wire_pos,
                tls_ptr[].send_in_flight,
                ureactor,
            ):
                return True
        except:
            return True
        return False

    var alpn = tls_ptr[].transport.read_alpn()
    var inherited_fd = tls_ptr[]._stream._socket.fd
    var inherited_peer = tls_ptr[].peer
    var ssl_addr = tls_ptr[].transport.release()
    var wire_buf = List[UInt8]()
    swap(wire_buf, tls_ptr[].wire_buf)
    var wire_pos = tls_ptr[].wire_pos
    var send_in_flight = tls_ptr[].send_in_flight
    tls_ptr[]._stream._socket.fd = c_int(-1)
    _tls_conn_free_addr(tls_addr)

    var raw = RawSocket(inherited_fd, AF_INET, SOCK_STREAM, _wrap=True)
    var stream = TcpStream(raw^, inherited_peer)

    if alpn == "h2":
        var h2_addr: Int
        try:
            h2_addr = _h2_conn_alloc_addr(
                stream^, h2_config.copy(), ws_hooks.copy()
            )
        except:
            _ = conns.pop(fd)
            return True
        conns[fd] = _pack(KIND_H2, h2_addr)
        var h2_ptr = _h2_conn_ptr_from_int(h2_addr)
        h2_ptr[].parks = parks
        h2_ptr[].attach_tls(
            TlsTransport.adopt(ssl_addr, TLS_ESTABLISHED, is_mem_bio=True)
        )
        h2_ptr[].tls_wire_buf = wire_buf^
        h2_ptr[].tls_wire_pos = wire_pos
        h2_ptr[].send_in_flight = send_in_flight
        var empty_h2 = Span[UInt8, ImmAnyOrigin](
            unsafe_ptr=tls_pt_buf.unsafe_ptr()
            .unsafe_mut_cast[False]()
            .unsafe_origin_cast[ImmAnyOrigin](),
            length=0,
        )
        return _uring_tls_drive_h2[H](
            fd, conn_id, empty_h2, h2_ptr, config, handler, ureactor, tls_pt_buf
        )

    var h1_addr: Int
    try:
        h1_addr = _conn_alloc_addr(stream^)
    except:
        _ = conns.pop(fd)
        return True
    conns[fd] = _pack(KIND_H1, h1_addr)
    var ch_ptr = _conn_ptr_from_int(h1_addr)
    ch_ptr[].parks = parks
    ch_ptr[].attach_tls(
        TlsTransport.adopt(ssl_addr, TLS_ESTABLISHED, is_mem_bio=True)
    )
    ch_ptr[].tls_wire_buf = wire_buf^
    ch_ptr[].tls_wire_pos = wire_pos
    ch_ptr[].send_in_flight = send_in_flight
    return _uring_tls_drive_h1_post_rbio[H](
        fd, conn_id, ch_ptr, config, handler, ureactor, tls_pt_buf, buf_pool
    )


def _uring_tls_on_send_complete[
    H: Handler
](
    fd: Int,
    conn_id: UInt64,
    res: Int,
    k: Int,
    a: Int,
    config: ServerConfig,
    ref handler: H,
    mut ureactor: UringReactor,
    mut tls_pt_buf: List[UInt8],
    buf_pool: Int = 0,
) raises -> Bool:
    """Handle ``IORING_OP_SEND`` completion for memory-BIO TLS handles."""
    if k == KIND_TLS:
        var tls_ptr = _tls_conn_ptr_from_int(a)
        tls_ptr[].send_in_flight = False
        if res <= 0:
            return True
        tls_ptr[].wire_pos += res
        var rest = len(tls_ptr[].wire_buf) - tls_ptr[].wire_pos
        if rest > 0:
            ureactor.submit_send(
                fd,
                tls_ptr[]
                .wire_buf.unsafe_ptr()
                .unsafe_offset(tls_ptr[].wire_pos),
                rest,
                conn_id,
            )
            tls_ptr[].send_in_flight = True
            return False
        tls_ptr[].wire_buf.clear()
        tls_ptr[].wire_pos = 0
        if not _uring_tls_flush_wbio(
            fd,
            conn_id,
            tls_ptr[].transport,
            tls_ptr[].wire_buf,
            tls_ptr[].wire_pos,
            tls_ptr[].send_in_flight,
            ureactor,
        ):
            return True
        return False

    if k == KIND_H1:
        var ch_ptr = _conn_ptr_from_int(a)
        ch_ptr[].send_in_flight = False
        if res <= 0:
            return True
        ch_ptr[].tls_wire_pos += res
        var rest = len(ch_ptr[].tls_wire_buf) - ch_ptr[].tls_wire_pos
        if rest > 0:
            ureactor.submit_send(
                fd,
                ch_ptr[]
                .tls_wire_buf.unsafe_ptr()
                .unsafe_offset(ch_ptr[].tls_wire_pos),
                rest,
                conn_id,
            )
            ch_ptr[].send_in_flight = True
            return False
        ch_ptr[].tls_wire_buf.clear()
        ch_ptr[].tls_wire_pos = 0
        if (
            ch_ptr[].body_src
            or ch_ptr[].tls_shared_body.length > 0
            or len(ch_ptr[].write_buf) > ch_ptr[].write_pos
        ):
            if _uring_tls_encrypt_h1_pending(fd, ch_ptr) < 0:
                return True
        if ch_ptr[].park_resume and not ch_ptr[].body_src:
            ch_ptr[].park_resume = False
            if ch_ptr[].park_done:
                _ = ch_ptr[]._finalise_response(
                    ch_ptr[].park_done.take(), ch_ptr[].should_close
                )
                if _uring_tls_encrypt_h1_pending(fd, ch_ptr) < 0:
                    return True
            else:
                ch_ptr[].state = STATE_PARKED
        if not _uring_tls_flush_wbio(
            fd,
            conn_id,
            ch_ptr[].tls.value(),
            ch_ptr[].tls_wire_buf,
            ch_ptr[].tls_wire_pos,
            ch_ptr[].send_in_flight,
            ureactor,
        ):
            return True
        if ch_ptr[].send_in_flight:
            return False
        if ch_ptr[].should_close:
            return True
        if ch_ptr[].state != STATE_PARKED:
            ch_ptr[].state = STATE_READING
        if len(ch_ptr[].read_buf) > 0:
            return _uring_tls_drive_h1_post_rbio[H](
                fd,
                conn_id,
                ch_ptr,
                config,
                handler,
                ureactor,
                tls_pt_buf,
                buf_pool,
            )
        return False

    if k == KIND_H2:
        var h2_ptr = _h2_conn_ptr_from_int(a)
        h2_ptr[].send_in_flight = False
        if res <= 0:
            return True
        h2_ptr[].tls_wire_pos += res
        var rest = len(h2_ptr[].tls_wire_buf) - h2_ptr[].tls_wire_pos
        if rest > 0:
            ureactor.submit_send(
                fd,
                h2_ptr[]
                .tls_wire_buf.unsafe_ptr()
                .unsafe_offset(h2_ptr[].tls_wire_pos),
                rest,
                conn_id,
            )
            h2_ptr[].send_in_flight = True
            return False
        h2_ptr[].tls_wire_buf.clear()
        h2_ptr[].tls_wire_pos = 0
        if (
            len(h2_ptr[]._stream_out) > 0
            or len(h2_ptr[].write_buf) > h2_ptr[].write_pos
        ):
            if _uring_tls_encrypt_h2_pending(fd, h2_ptr) < 0:
                return True
        if not _uring_tls_flush_wbio(
            fd,
            conn_id,
            h2_ptr[].tls.value(),
            h2_ptr[].tls_wire_buf,
            h2_ptr[].tls_wire_pos,
            h2_ptr[].send_in_flight,
            ureactor,
        ):
            return True
        if h2_ptr[].send_in_flight:
            return False
        if h2_ptr[].should_close:
            return True
        h2_ptr[].state = STATE_READING
        return False

    return False


def _uring_tls_flush_parked_h1(
    fd: Int,
    conn_id: UInt64,
    ch_ptr: Pointer[ConnHandle, MutUntrackedOrigin],
    mut ureactor: UringReactor,
) raises -> Bool:
    """Encrypt and flush a parked H1 response over memory-BIO TLS."""
    if _uring_tls_encrypt_h1_pending(fd, ch_ptr) < 0:
        return True
    if (
        ch_ptr[].state == STATE_WRITING
        and not ch_ptr[].body_src
        and not ch_ptr[].should_close
    ):
        ch_ptr[].state = STATE_READING
    if not _uring_tls_flush_wbio(
        fd,
        conn_id,
        ch_ptr[].tls.value(),
        ch_ptr[].tls_wire_buf,
        ch_ptr[].tls_wire_pos,
        ch_ptr[].send_in_flight,
        ureactor,
    ):
        return True
    return (
        ch_ptr[].should_close
        and not ch_ptr[].send_in_flight
        and ch_ptr[].tls.value().wbio_pending() == 0
    )


def _uring_tls_flush_parked_h2(
    fd: Int,
    conn_id: UInt64,
    h2_ptr: Pointer[Http2ConnHandle, MutUntrackedOrigin],
    mut ureactor: UringReactor,
) raises -> Bool:
    """Encrypt and flush a parked H2 response over memory-BIO TLS."""
    if _uring_tls_encrypt_h2_pending(fd, h2_ptr) < 0:
        return True
    if not h2_ptr[].should_close and len(h2_ptr[]._stream_out) == 0:
        h2_ptr[].state = STATE_READING
    if not _uring_tls_flush_wbio(
        fd,
        conn_id,
        h2_ptr[].tls.value(),
        h2_ptr[].tls_wire_buf,
        h2_ptr[].tls_wire_pos,
        h2_ptr[].send_in_flight,
        ureactor,
    ):
        return True
    return (
        h2_ptr[].should_close
        and not h2_ptr[].send_in_flight
        and h2_ptr[].tls.value().wbio_pending() == 0
    )
