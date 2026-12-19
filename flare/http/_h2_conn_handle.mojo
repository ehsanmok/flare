"""Per-connection state machine for HTTP/2 inside the reactor."""

from std.builtin.debug_assert import debug_assert
from std.collections import Dict, Optional
from std.ffi import c_int, c_size_t, ErrNo, get_errno
from std.memory import Pointer, stack_allocation
from std.memory.alloc import unsafe_alloc

from flare.errors import map_handler_error, log_handler_error
from flare.http.cancel import Cancel, CancelCell, CancelReason
from flare.http.handler import CancelHandler, Handler
from flare.http.headers import HeaderMap
from flare.http.request import Request
from flare.http.response import Response
from flare.http.response_stream import (
    ChunkSourceBox,
    STREAM_BATCH_BYTES,
    STREAM_BATCH_CHUNKS,
)
from flare.http.server import ServerConfig
from flare.http2.server import Http2Connection, Http2Config
from flare.net import IpAddr, SocketAddr
from flare.net._libc import _recv, _send, MSG_NOSIGNAL
from flare.runtime import Pool
from flare.tcp import TcpStream
from flare.tls._server_ffi import SSL_IO_WANT_READ, SSL_IO_WANT_WRITE
from flare.ws.server_h2 import WsH2Hooks, WsOverH2ServerStream
from flare.ws.frame import WsFrame

from ._park import park_admit, park_refusal, park_table
from ._reactor.idle_deadline import IdleDeadline
from ._reactor.tls_transport import TlsTransport

from ._server_reactor_impl import (
    StepResult,
    STATE_READING,
    STATE_WRITING,
    STATE_CLOSING,
)


struct H2StreamOut(Deinitable, Movable):
    """Per-stream outbound state for one in-flight streaming response."""

    var src: ChunkSourceBox

    var pending: List[UInt8]

    var ppos: Int

    var tk: List[String]

    var tv: List[String]

    def __init__(
        out self,
        var src: ChunkSourceBox,
        var tk: List[String],
        var tv: List[String],
    ):
        self.src = src^
        self.pending = List[UInt8]()
        self.ppos = 0
        self.tk = tk^
        self.tv = tv^


# TODO(2026-07-15 split): the K1 streaming state machine pushed this
def _apply_h2_head(mut resp: Response) raises:
    """RFC 9110 §9.3.2: suppress HTTP/2 response body on HEAD while keeping Content-Length.
    """
    var blen = resp._body_len()
    if blen > 0 and not resp.headers.contains("content-length"):
        resp.headers.set("content-length", String(blen))
    resp.body.clear()
    resp._inline_len = 0
    resp.body_stream = None


struct Http2ConnHandle(Movable):
    """State + buffers for a single reactor-managed HTTP/2 connection."""

    var _stream: TcpStream

    var peer: SocketAddr

    var cancel_cell: CancelCell

    var stream_cells: Dict[Int, Int]

    var state: Int

    var h2: Http2Connection

    var write_buf: List[UInt8]

    var write_pos: Int

    var should_close: Bool

    var idle_timer_id: UInt64

    var last_interest: Int

    var _stream_out: Dict[Int, Int]

    var _ws_hooks: Optional[WsH2Hooks]

    var _ws_tunnels: Dict[Int, WsOverH2ServerStream]

    var tls: Optional[TlsTransport]

    var tls_wire_buf: List[UInt8]

    var tls_wire_pos: Int

    var tls_cross_interest: Bool

    var parks: Int

    var parked: Dict[Int, Int]

    var _recv_buf: List[UInt8]

    var _completed_ids: List[Int]

    var _req: Request

    var short_read_ok: Bool

    var send_in_flight: Bool

    var idle: IdleDeadline

    def __init__(
        out self,
        var stream: TcpStream,
        var config: Http2Config,
        var ws_hooks: Optional[WsH2Hooks] = None,
    ) raises:
        """Construct an Http2ConnHandle that owns ``stream``."""
        self.peer = stream.peer_addr()
        self._stream = stream^
        self.cancel_cell = CancelCell()
        self.stream_cells = Dict[Int, Int]()
        self.state = STATE_READING
        self.h2 = Http2Connection.with_config(config^)
        self.write_buf = List[UInt8]()
        self.write_pos = 0
        self.should_close = False
        self.idle_timer_id = UInt64(0)
        self.last_interest = 1
        self._stream_out = Dict[Int, Int]()
        self._ws_hooks = ws_hooks^
        self._ws_tunnels = Dict[Int, WsOverH2ServerStream]()
        self.tls = Optional[TlsTransport]()
        self.tls_wire_buf = List[UInt8]()
        self.tls_wire_pos = 0
        self.tls_cross_interest = False
        self.parks = 0
        self.parked = Dict[Int, Int]()
        self._recv_buf = List[UInt8]()
        self._completed_ids = List[Int]()
        self._req = Request(method="GET", url="/", version="HTTP/2")
        self._req.peer = self.peer
        self.short_read_ok = False
        self.send_in_flight = False
        self.idle = IdleDeadline()

    def __init__(
        out self,
        var stream: TcpStream,
        var config: Http2Config,
        req: Request,
        var settings_payload: List[UInt8],
        var ws_hooks: Optional[WsH2Hooks] = None,
    ) raises:
        """Construct an Http2ConnHandle from a successful h2c-via-Upgrade switch (RFC 7540 §3.2).
        """
        self = Http2ConnHandle(stream^, config.copy(), ws_hooks^)
        self.state = STATE_WRITING
        self.h2 = Http2Connection.from_h2c_upgrade(
            config^, req, settings_payload
        )
        self.write_buf = self.h2.drain()
        self.last_interest = 2

    def attach_tls(mut self, var transport: TlsTransport):
        """Adopt the ``SSL*`` of a connection whose ALPN selected ``h2``."""
        self.tls = Optional[TlsTransport](transport^)

    @always_inline
    def is_tls(self) -> Bool:
        """True when this connection is TLS-terminated."""
        return Bool(self.tls)

    @always_inline
    def fd(self) -> c_int:
        """Return the underlying fd (fast accessor)."""
        return self._stream._socket.fd

    def _tls_fill_inbound(mut self, mut dst: List[UInt8]) raises -> Int:
        while True:
            var got = self.tls.value().recv(dst, 16384)
            if got > 0:
                if (
                    got < 16384 or len(dst) >= _INBOUND_BOUND
                ) and not self.tls.value().has_pending():
                    return TLS_FILL_DRAINED
                continue
            if got == SSL_IO_WANT_READ:
                return TLS_FILL_DRAINED
            if got == SSL_IO_WANT_WRITE:
                self.tls_cross_interest = True
                return TLS_FILL_CROSS
            return TLS_FILL_CLOSED

    def _tls_fill_inbound(mut self) raises -> Int:
        while True:
            var got = self.tls.value().recv(self._recv_buf, 16384)
            if got > 0:
                if (
                    got < 16384 or len(self._recv_buf) >= _INBOUND_BOUND
                ) and not self.tls.value().has_pending():
                    return TLS_FILL_DRAINED
                continue
            if got == SSL_IO_WANT_READ:
                return TLS_FILL_DRAINED
            if got == SSL_IO_WANT_WRITE:
                self.tls_cross_interest = True
                return TLS_FILL_CROSS
            return TLS_FILL_CLOSED

    def _try_flush_outbox_inline(mut self):
        """Flush ``self.h2.outbox`` directly while L2-hot once it hits 128 KiB
        so multiplexed static bursts never blow past ``_RETAINED_BYTES``."""
        if (
            self.should_close
            or self.write_pos < len(self.write_buf)
            or len(self.h2.outbox) < 128 * 1024
        ):
            return
        var total = len(self.h2.outbox)
        if self.tls:
            if self.tls.value().is_mem_bio:
                if self.send_in_flight:
                    return
                var rem = self.tls.value().write_flush(
                    Int(self.fd()),
                    Span[UInt8, _](self.h2.outbox),
                    0,
                    True,
                )
                if rem < 0:
                    self.should_close = True
                self.h2.outbox.clear()
                return
            var sent = 0
            while sent < total:
                var n: Int
                try:
                    n = self.tls.value().send(
                        Span[UInt8, _](self.h2.outbox), sent
                    )
                except:
                    self.should_close = True
                    return
                if n > 0:
                    sent += n
                    continue
                if n == SSL_IO_WANT_WRITE:
                    break
                if n == SSL_IO_WANT_READ:
                    self.tls_cross_interest = True
                    break
                self.should_close = True
                return
            if sent >= total:
                self.h2.outbox.clear()
            else:
                self.write_buf.clear()
                swap(self.write_buf, self.h2.outbox)
                self.write_pos = sent
            return
        var sent = 0
        while sent < total:
            var n = _send(
                self.fd(),
                self.h2.outbox.unsafe_ptr().unsafe_offset(sent),
                c_size_t(total - sent),
                c_int(MSG_NOSIGNAL),
            )
            if n > 0:
                sent += Int(n)
                continue
            var e = get_errno()
            if e == ErrNo.EINTR:
                continue
            if e == ErrNo.EAGAIN or e == ErrNo.EWOULDBLOCK:
                break
            self.should_close = True
            return
        if sent >= total:
            self.h2.outbox.clear()
        else:
            self.write_buf.clear()
            swap(self.write_buf, self.h2.outbox)
            self.write_pos = sent

    def _take_outbox(mut self):
        if self.write_pos >= len(self.write_buf):
            self.write_buf.clear()
            self.write_pos = 0
            swap(self.write_buf, self.h2.outbox)
        else:
            self.write_buf.extend(Span(self.h2.outbox))
            self.h2.outbox.clear()
        _reset_retained(self.h2.outbox)

    def _flush_write_buf_tls(mut self) raises -> Optional[StepResult]:
        """TLS twin of the ``on_writable`` send loop; see the h1 ``ConnHandle._flush_write_buf_tls`` for the contract.
        """
        while self.write_pos < len(self.write_buf):
            var n = self.tls.value().send(
                Span[UInt8, _](self.write_buf), self.write_pos
            )
            if n > 0:
                self.write_pos += n
                continue
            if n == SSL_IO_WANT_WRITE:
                break
            if n == SSL_IO_WANT_READ:
                self.tls_cross_interest = True
                return Optional[StepResult](
                    StepResult(want_read=True, want_write=True)
                )
            self.should_close = True
            return Optional[StepResult](
                StepResult(want_read=False, want_write=False, done=True)
            )
        return Optional[StepResult]()

    # ── Pre-buffered preface bytes (for the unified server's peek path)

    def push_initial_bytes(mut self, bytes: Span[UInt8, _]) raises:
        """Replay bytes already read from the socket into the H2 driver."""
        self.h2.feed(bytes)
        self._take_outbox()

    def _drain_inbound(
        mut self, cancel_on_close: Bool
    ) raises -> Optional[StepResult]:
        """Read available bytes into ``self._recv_buf`` (zero per-call alloc).
        """
        self._recv_buf.clear()
        if self.tls:
            var fill = self._tls_fill_inbound()
            if fill == TLS_FILL_CROSS:
                return Optional[StepResult](
                    StepResult(want_read=True, want_write=True)
                )
            if fill == TLS_FILL_CLOSED:
                if cancel_on_close:
                    self._flip_all_stream_cells(CancelReason.PEER_CLOSED)
                self.should_close = True
                return Optional[StepResult](
                    StepResult(
                        want_read=False,
                        want_write=len(self.write_buf) > self.write_pos,
                        done=len(self.write_buf) == self.write_pos,
                    )
                )
        else:
            while True:
                var old_len = len(self._recv_buf)
                var avail = _INBOUND_BOUND - old_len
                if avail <= 0:
                    break
                var req_n = 16384 if avail >= 16384 else avail
                self._recv_buf.resize(unsafe_uninit_length=old_len + req_n)
                var got = _recv(
                    self.fd(),
                    self._recv_buf.unsafe_ptr().unsafe_offset(old_len),
                    c_size_t(req_n),
                    c_int(0),
                )
                if got > 0:
                    var got_int = Int(got)
                    debug_assert[assert_mode="safe"](
                        got_int <= req_n,
                        "Http2ConnHandle._recv: returned > buf size; got ",
                        got_int,
                    )
                    self._recv_buf.shrink(old_len + got_int)
                    if (self.short_read_ok and got_int < req_n) or len(
                        self._recv_buf
                    ) >= _INBOUND_BOUND:
                        break
                elif got == 0:
                    self._recv_buf.shrink(old_len)
                    if cancel_on_close:
                        self._flip_all_stream_cells(CancelReason.PEER_CLOSED)
                    self.should_close = True
                    return Optional[StepResult](
                        StepResult(
                            want_read=False,
                            want_write=len(self.write_buf) > self.write_pos,
                            done=len(self.write_buf) == self.write_pos,
                        )
                    )
                else:
                    self._recv_buf.shrink(old_len)
                    var e = get_errno()
                    if e == ErrNo.EINTR:
                        continue
                    if e == ErrNo.EAGAIN or e == ErrNo.EWOULDBLOCK:
                        break
                    if cancel_on_close:
                        self._flip_all_stream_cells(CancelReason.PEER_CLOSED)
                    self.should_close = True
                    return Optional[StepResult](
                        StepResult(want_read=False, want_write=False, done=True)
                    )
        if len(self._recv_buf) > 0:
            self.h2.feed(Span[UInt8, _](self._recv_buf))
            _reset_retained(self._recv_buf)
        return Optional[StepResult]()

    def _finish_readable(mut self, config: ServerConfig) raises -> StepResult:
        if len(self._stream_out) > 0:
            try:
                self._stream_pump()
            except:
                self.should_close = True
        self._take_outbox()
        if self.h2.conn.goaway_received or self.h2.conn.goaway_sent:
            self.should_close = True
        if len(self.write_buf) > self.write_pos:
            self.state = STATE_WRITING
            return StepResult(
                want_read=False,
                want_write=True,
                idle_timeout_ms=config.write_timeout_ms,
            )
        return StepResult(
            want_read=True,
            want_write=False,
            idle_timeout_ms=config.idle_timeout_ms,
        )

    def _drain_reset_streams(mut self) raises:
        """Drain client- and server-initiated stream resets so parked handlers
        and streaming responses cancel immediately (CVE-2025-8671 MadeYouReset)
        and ``reset_streams`` stays bounded even without parked work."""
        if len(self.h2.conn.reset_streams) == 0:
            return
        var resets = self.h2.take_reset_streams()
        var has_parked = len(self.parked) > 0
        var has_stream_out = len(self._stream_out) > 0
        for i in range(len(resets)):
            var rsid = resets[i]
            if has_parked and rsid in self.parked:
                park_table(self.parks)[].cancel(
                    self.parked.pop(rsid),
                    Int(self.fd()),
                    rsid,
                    CancelReason.PEER_CLOSED,
                )
            if has_stream_out and rsid in self._stream_out:
                self._clear_stream(rsid)

    def dispatch_fed[
        H: Handler
    ](mut self, ref handler: H, config: ServerConfig) raises -> StepResult:
        """Dispatch completed streams after bytes have already been fed into ``self.h2`` (io_uring buffer-ring path).
        """
        if self._ws_hooks:
            self._ws_dispatch()
        self._drain_reset_streams()
        self.h2.take_completed_streams_into(self._completed_ids)
        var has_stream_out = len(self._stream_out) > 0
        var has_parked = len(self.parked) > 0
        var has_ws_tunnels = len(self._ws_tunnels) > 0
        for i in range(len(self._completed_ids)):
            var sid = self._completed_ids[i]
            if (has_stream_out and sid in self._stream_out) or (
                has_parked and sid in self.parked
            ):
                continue
            if has_ws_tunnels and sid in self._ws_tunnels:
                continue
            self._req._reset_keepalive_fast(False)
            self.h2.take_request_into(sid, self._req)
            var expose_errors = self._req.expose_errors
            var resp: Response
            try:
                resp = handler.serve(self._req).lower()
            except e:
                var request_id = self._req.headers.get("x-request-id")
                log_handler_error(request_id, String(e))
                var mapped = map_handler_error(String(e), expose_errors)
                resp = Response(status=mapped.status, reason=mapped.reason)
            if resp.is_deferred():
                if self.parks != 0:
                    var request_id = self._req.headers.get("x-request-id")
                    var slot = park_admit(
                        self.parks,
                        Int(self.fd()),
                        sid,
                        UInt64(0),
                        resp,
                        expose_errors,
                        request_id,
                    )
                    if slot >= 0:
                        self.parked[sid] = slot
                        has_parked = True
                        continue
                    resp = park_refusal(-slot)
                else:
                    resp = park_refusal(500)
            try:
                if self._req.method == "HEAD":
                    _apply_h2_head(resp)
                if resp.body_stream:
                    self._begin_stream(sid, resp^)
                    has_stream_out = True
                else:
                    self._emit_buffered(sid, resp^)
                    if len(self.h2.outbox) >= 128 * 1024:
                        self._try_flush_outbox_inline()
            except:
                self.should_close = True
        return self._finish_readable(config)

    def on_readable[
        H: Handler
    ](mut self, ref handler: H, config: ServerConfig) raises -> StepResult:
        """Drive the state machine on a readable event."""
        if self.state != STATE_READING:
            return StepResult(
                want_read=False, want_write=self.state == STATE_WRITING
            )
        debug_assert[assert_mode="safe"](
            Int(self.fd()) >= 0,
            "Http2ConnHandle.on_readable: fd must be non-negative; got ",
            Int(self.fd()),
        )
        var early = self._drain_inbound(False)
        if early:
            return early.value()
        if self._ws_hooks:
            self._ws_dispatch()
        self._drain_reset_streams()
        self.h2.take_completed_streams_into(self._completed_ids)
        var has_stream_out = len(self._stream_out) > 0
        var has_parked = len(self.parked) > 0
        var has_ws_tunnels = len(self._ws_tunnels) > 0
        for i in range(len(self._completed_ids)):
            var sid = self._completed_ids[i]
            if (has_stream_out and sid in self._stream_out) or (
                has_parked and sid in self.parked
            ):
                continue
            if has_ws_tunnels and sid in self._ws_tunnels:
                continue
            self._req._reset_keepalive_fast(False)
            self.h2.take_request_into(sid, self._req)
            var expose_errors = self._req.expose_errors
            var resp: Response
            try:
                resp = handler.serve(self._req).lower()
            except e:
                var request_id = self._req.headers.get("x-request-id")
                log_handler_error(request_id, String(e))
                var mapped = map_handler_error(String(e), expose_errors)
                resp = Response(status=mapped.status, reason=mapped.reason)
            if resp.is_deferred():
                var request_id = self._req.headers.get("x-request-id")
                var slot = park_admit(
                    self.parks,
                    Int(self.fd()),
                    sid,
                    UInt64(0),
                    resp,
                    expose_errors,
                    request_id,
                )
                if slot >= 0:
                    self.parked[sid] = slot
                    has_parked = True
                    continue
                resp = park_refusal(-slot)
            try:
                if self._req.method == "HEAD":
                    _apply_h2_head(resp)
                if resp.body_stream:
                    self._begin_stream(sid, resp^)
                    has_stream_out = True
                else:
                    self._emit_buffered(sid, resp^)
                    if len(self.h2.outbox) >= 128 * 1024:
                        self._try_flush_outbox_inline()
            except:
                self.should_close = True
        return self._finish_readable(config)

    def _ws_dispatch(mut self) raises:
        var hooks = self._ws_hooks.value().copy()
        var newly = self.h2.take_extended_connect_streams()
        for i in range(len(newly)):
            var sid = newly[i]
            self.h2.accept_ws_over_h2(sid)
            var carrier = WsOverH2ServerStream(sid)
            hooks.open_thunk(hooks.addr, carrier, self.h2)
            self._ws_tunnels[sid] = carrier^
        var sids = List[Int]()
        for kv in self._ws_tunnels.items():
            sids.append(kv.key)
        for i in range(len(sids)):
            var sid = sids[i]
            var carrier = self._ws_tunnels[sid].copy()
            while True:
                var f: Optional[WsFrame]
                try:
                    f = carrier.try_pull_frame(self.h2)
                except:
                    carrier.closed = True
                    break
                if not f:
                    break
                hooks.msg_thunk(hooks.addr, carrier, self.h2, f.take())
                if carrier.is_closed():
                    break
            if carrier.is_closed() or not self.h2.stream_is_open(sid):
                hooks.close_thunk(hooks.addr, carrier, self.h2)
                _ = self._ws_tunnels.pop(sid)
            else:
                self._ws_tunnels[sid] = carrier^

    def _begin_stream(mut self, sid: Int, var resp: Response) raises:
        var src = resp.body_stream.take()
        # end_stream_response lowercases the field names at emit time.
        var tk = List[String]()
        var tv = List[String]()
        for i in range(resp.trailers.len()):
            tk.append(resp.trailers._key_ref(i).copy())
            tv.append(resp.trailers._val_ref(i).copy())
        self.h2.begin_stream_response(sid, resp^)
        var addr = Pool[H2StreamOut].alloc_move(H2StreamOut(src^, tk^, tv^))
        self._stream_out[sid] = addr

    def finish_parked(mut self, sid: Int, var resp: Response):
        """The deferred response of ``sid`` is ready: queue it like a handler's.
        """
        if sid not in self.parked:
            return
        try:
            _ = self.parked.pop(sid)
        except:
            pass
        try:
            if resp.is_deferred():
                resp = park_refusal(500)
            if self.h2._stream_still_sendable(sid):
                if resp.body_stream:
                    self._begin_stream(sid, resp^)
                    self._stream_pump()
                else:
                    self._emit_buffered(sid, resp^)
        except:
            self.should_close = True
        self._take_outbox()
        if len(self.write_buf) > self.write_pos:
            self.state = STATE_WRITING

    def _emit_buffered(mut self, sid: Int, var resp: Response) raises:
        self.h2.emit_response_fast(sid, resp^)

    def _stream_pump(mut self) raises:
        if len(self._stream_out) == 0:
            return
        var sids = List[Int]()
        for entry in self._stream_out.items():
            sids.append(entry.key)
        var cancel = self.cancel_cell.handle()
        for i in range(len(sids)):
            self._pump_one(sids[i], cancel)

    def _pump_one(mut self, sid: Int, cancel: Cancel) raises:
        if sid not in self._stream_out:
            return
        if not self.h2._stream_still_sendable(sid):
            self._clear_stream(sid)
            return
        var addr = self._stream_out[sid]
        var st = Pool[H2StreamOut].get_ptr(addr)
        if st[].ppos < len(st[].pending):
            var n = self.h2.queue_parked_body(
                sid, Span(st[].pending), st[].ppos
            )
            st[].ppos += n
            if st[].ppos < len(st[].pending):
                return  # window exhausted; wait for WINDOW_UPDATE
            st[].pending = List[UInt8]()
            st[].ppos = 0
        var framed = 0
        var queued = 0
        while framed < STREAM_BATCH_CHUNKS and queued < STREAM_BATCH_BYTES:
            var nxt = st[].src.next(cancel)
            if not nxt:
                self.h2.end_stream_response(sid, st[].tk, st[].tv)
                self._clear_stream(sid)
                return
            var clen = len(nxt.value())
            if clen == 0:
                return  # source idle; retry on the next pump
            var n = self.h2.queue_stream_data(sid, Span[UInt8, _](nxt.value()))
            framed += 1
            queued += n
            if n < clen:
                var tail = List[UInt8]()
                tail.extend(Span(nxt.value())[n:clen])
                st[].pending = tail^
                st[].ppos = 0
                return

    def _clear_stream(mut self, sid: Int) raises:
        """Free + remove the boxed streaming state for ``sid`` once its response has fully drained.
        """
        if sid not in self._stream_out:
            return
        var addr = self._stream_out.pop(sid)
        if addr != 0:
            Pool[H2StreamOut].free(addr)

    def __deinit__(deinit self):
        """Free any per-stream cell heap addresses that outlived their dispatch (e.g.
        """
        for entry in self.stream_cells.items():
            var addr = entry.value
            if addr != 0:
                var p = Pointer[Int, MutUntrackedOrigin](
                    unsafe_from_address=addr
                )
                p.unsafe_deinit_pointee()
                p.unsafe_free()
        for entry in self._stream_out.items():
            var addr = entry.value
            if addr != 0:
                Pool[H2StreamOut].free(addr)

    def _alloc_stream_cell(mut self, sid: Int) raises -> Int:
        """Allocate a fresh cancel cell for ``sid`` (initialised to :data:`CancelReason.NONE`) and return its heap address.
        """
        if sid in self.stream_cells:
            return self.stream_cells[sid]
        var p = unsafe_alloc[Int](1)
        p.unsafe_write(CancelReason.NONE)
        var addr = Int(p)
        self.stream_cells[sid] = addr
        return addr

    def _free_stream_cell(mut self, sid: Int) raises -> None:
        """Destroy + free the cell bound to ``sid``, removing it from the dict.
        """
        if sid not in self.stream_cells:
            return
        var addr = self.stream_cells.pop(sid)
        if addr != 0:
            var p = Pointer[Int, MutUntrackedOrigin](unsafe_from_address=addr)
            p.unsafe_deinit_pointee()
            p.unsafe_free()

    def _flip_all_stream_cells(mut self, reason: Int) raises -> None:
        self.cancel_cell.flip(reason)
        for entry in self.stream_cells.items():
            var addr = entry.value
            if addr != 0:
                var p = Pointer[Int, MutUntrackedOrigin](
                    unsafe_from_address=addr
                )
                p[] = reason

    def _flip_stream_cell(mut self, sid: Int, reason: Int) raises -> None:
        if sid not in self.stream_cells:
            _ = self._alloc_stream_cell(sid)
        var addr = self.stream_cells[sid]
        if addr != 0:
            var p = Pointer[Int, MutUntrackedOrigin](unsafe_from_address=addr)
            p[] = reason

    def _stream_cell_cancelled(imm self, sid: Int) raises -> Bool:
        """Return ``True`` if the cell bound to ``sid`` has been flipped to a non-zero reason.
        """
        if sid not in self.stream_cells:
            return False
        var addr = self.stream_cells[sid]
        if addr == 0:
            return False
        var p = Pointer[Int, MutUntrackedOrigin](unsafe_from_address=addr)
        return p[] != CancelReason.NONE

    def on_readable_cancel[
        H: CancelHandler
    ](mut self, ref handler: H, config: ServerConfig) raises -> StepResult:
        """Cancel-aware mirror of :meth:`on_readable`."""
        if self.state != STATE_READING:
            return StepResult(
                want_read=False, want_write=self.state == STATE_WRITING
            )
        debug_assert[assert_mode="safe"](
            Int(self.fd()) >= 0,
            "Http2ConnHandle.on_readable_cancel: fd must be non-negative; got ",
            Int(self.fd()),
        )
        var early = self._drain_inbound(True)
        if early:
            return early.value()
        var resets = self.h2.take_reset_streams()
        for i in range(len(resets)):
            self._flip_stream_cell(resets[i], CancelReason.PEER_CLOSED)
            if resets[i] in self._stream_out:
                self._clear_stream(resets[i])
        if self.h2.goaway_received_flag():
            self._flip_all_stream_cells(CancelReason.PEER_CLOSED)
            self.should_close = True
        self.h2.take_completed_streams_into(self._completed_ids)
        var has_stream_out = len(self._stream_out) > 0
        for i in range(len(self._completed_ids)):
            var sid = self._completed_ids[i]
            if has_stream_out and sid in self._stream_out:
                continue
            var addr = self._alloc_stream_cell(sid)
            if self._stream_cell_cancelled(sid):
                self._free_stream_cell(sid)
                continue
            self._req._reset_keepalive_fast(False)
            self.h2.take_request_into(sid, self._req)
            var cancel = Cancel(addr)
            var expose_errors = self._req.expose_errors
            var resp: Response
            try:
                resp = handler.serve(self._req, cancel)
            except e:
                var request_id = self._req.headers.get("x-request-id")
                log_handler_error(request_id, String(e))
                var mapped = map_handler_error(String(e), expose_errors)
                resp = Response(status=mapped.status, reason=mapped.reason)
            if resp.is_deferred():
                resp = park_refusal(500)
            try:
                if self._req.method == "HEAD":
                    _apply_h2_head(resp)
                if resp.body_stream:
                    self._begin_stream(sid, resp^)
                    has_stream_out = True
                else:
                    self._emit_buffered(sid, resp^)
            except:
                self.should_close = True
            self._free_stream_cell(sid)
        return self._finish_readable(config)

    def signal_drain(mut self) raises -> None:
        """Flip every live cell with :data:`CancelReason.SHUTDOWN`."""
        self._flip_all_stream_cells(CancelReason.SHUTDOWN)
        self.should_close = True

    def on_writable(mut self, config: ServerConfig) raises -> StepResult:
        """Drive the state machine on a writable event."""
        if self.state != STATE_WRITING:
            return StepResult(
                want_read=self.state == STATE_READING, want_write=False
            )
        debug_assert[assert_mode="safe"](
            Int(self.fd()) >= 0,
            "Http2ConnHandle.on_writable: fd must be non-negative; got ",
            Int(self.fd()),
        )
        debug_assert[assert_mode="safe"](
            self.write_pos >= 0 and self.write_pos <= len(self.write_buf),
            "Http2ConnHandle.on_writable: write_pos out of range; got ",
            self.write_pos,
        )
        if self.tls:
            var tls_step = self._flush_write_buf_tls()
            if tls_step:
                return tls_step.value()
        else:
            while self.write_pos < len(self.write_buf):
                var remaining = len(self.write_buf) - self.write_pos
                var ptr = self.write_buf.unsafe_ptr().unsafe_offset(
                    self.write_pos
                )
                debug_assert[assert_mode="safe"](
                    remaining > 0 and Int(ptr) != 0,
                    (
                        "Http2ConnHandle._send: buf must be non-NULL when"
                        " remaining > 0"
                    ),
                )
                var n = _send(
                    self.fd(), ptr, c_size_t(remaining), c_int(MSG_NOSIGNAL)
                )
                if n > 0:
                    self.write_pos += Int(n)
                else:
                    var e = get_errno()
                    if e == ErrNo.EINTR:
                        continue
                    if e == ErrNo.EAGAIN or e == ErrNo.EWOULDBLOCK:
                        break
                    self.should_close = True
                    return StepResult(
                        want_read=False, want_write=False, done=True
                    )
        if self.write_pos < len(self.write_buf):
            return StepResult(
                want_read=False,
                want_write=True,
                idle_timeout_ms=config.write_timeout_ms,
            )
        # write_buf fully drained; reset for the next response.
        _reset_retained(self.write_buf)
        self.write_pos = 0
        # source, window permitting, and stay in STATE_WRITING to flush.
        if len(self._stream_out) > 0:
            try:
                self._stream_pump()
            except:
                self.should_close = True
                return StepResult(want_read=False, want_write=False, done=True)
            self._take_outbox()
            if len(self.write_buf) > self.write_pos:
                self.state = STATE_WRITING
                return StepResult(
                    want_read=False,
                    want_write=True,
                    idle_timeout_ms=config.write_timeout_ms,
                )
        if self.should_close:
            return StepResult(want_read=False, want_write=False, done=True)
        # h2 stays open across many requests; back to reading.
        self.state = STATE_READING
        return StepResult(
            want_read=True,
            want_write=False,
            idle_timeout_ms=config.idle_timeout_ms,
        )


def _h2_conn_alloc_addr(
    var stream: TcpStream,
    var config: Http2Config,
    var ws_hooks: Optional[WsH2Hooks] = None,
) raises -> Int:
    var addr = Pool[Http2ConnHandle].alloc_move(
        Http2ConnHandle(stream^, config^, ws_hooks^)
    )
    debug_assert[assert_mode="safe"](
        addr != 0,
        "_h2_conn_alloc_addr: Pool returned 0",
    )
    return addr


def _h2_conn_alloc_addr_from_h2c_upgrade(
    var stream: TcpStream,
    var config: Http2Config,
    req: Request,
    var settings_payload: List[UInt8],
    var ws_hooks: Optional[WsH2Hooks] = None,
) raises -> Int:
    """Heap-allocate an :class:`Http2ConnHandle` pre-seeded for an h2c-via-Upgrade
    """
    var addr = Pool[Http2ConnHandle].alloc_move(
        Http2ConnHandle(stream^, config^, req, settings_payload^, ws_hooks^)
    )
    debug_assert[assert_mode="safe"](
        addr != 0,
        "_h2_conn_alloc_addr_from_h2c_upgrade: Pool returned 0",
    )
    return addr


def _h2_conn_free_addr(addr: Int):
    """Destroy + free an :class:`Http2ConnHandle` previously allocated via :func:`_h2_conn_alloc_addr`.
    """
    debug_assert[assert_mode="safe"](
        addr != 0,
        "_h2_conn_free_addr: addr must be non-zero (double-free?)",
    )
    Pool[Http2ConnHandle].free(addr)


def _h2_conn_ptr_from_int(
    addr: Int,
) -> Pointer[Http2ConnHandle, MutUntrackedOrigin]:
    debug_assert[assert_mode="safe"](
        addr != 0,
        "_h2_conn_ptr_from_int: cannot reconstruct from null addr",
    )
    return Pointer[UInt8, MutUntrackedOrigin](
        unsafe_from_address=addr
    ).unsafe_bitcast[Http2ConnHandle]()


comptime _RETAINED_BYTES: Int = 256 * 1024


def _reset_retained(mut buf: List[UInt8]):
    if buf.capacity() > _RETAINED_BYTES:
        buf = List[UInt8]()
    else:
        buf.clear()


comptime _H2_PREFACE_BYTES_LEN: Int = 24
comptime _H2_PREFACE_STATIC: StaticString = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"


comptime _INBOUND_BOUND: Int = 1024 * 1024

comptime TLS_FILL_DRAINED: Int = 0
comptime TLS_FILL_CROSS: Int = 1
comptime TLS_FILL_CLOSED: Int = 2


comptime PROTO_NEED_MORE: Int = 0

comptime PROTO_HTTP1: Int = 1

comptime PROTO_HTTP2: Int = 2


@always_inline
def _h2_preface_byte(i: Int) -> UInt8:
    """Return the i-th byte of the H2 client connection preface (``"PRI * HTTP/2.0\\r\\n\\r\\nSM\\r\\n\\r\\n"``).
    """
    return _H2_PREFACE_STATIC.unsafe_ptr()[unsafe_offset=i]


struct PendingConnHandle(Movable):
    """Per-connection state for an accepted socket whose protocol has not yet been determined.
    """

    var _stream: TcpStream

    var peer: SocketAddr

    var preface_buf: List[UInt8]

    var idle_timer_id: UInt64

    var last_interest: Int

    def __init__(out self, var stream: TcpStream) raises:
        self.peer = stream.peer_addr()
        self._stream = stream^
        self.preface_buf = List[UInt8](capacity=_H2_PREFACE_BYTES_LEN)
        self.idle_timer_id = UInt64(0)
        self.last_interest = 1  # INTEREST_READ

    @always_inline
    def fd(self) -> c_int:
        """Return the underlying fd (fast accessor)."""
        return self._stream._socket.fd

    def on_readable(mut self) raises -> Int:
        """Pull more bytes off the socket and return one of :data:`PROTO_NEED_MORE` / :data:`PROTO_HTTP1` / :data:`PROTO_HTTP2`.
        """
        # FFI precondition: the preface peek requires a real fd.
        debug_assert[assert_mode="safe"](
            Int(self.fd()) >= 0,
            "PendingConnHandle.on_readable: fd must be non-negative; got ",
            Int(self.fd()),
        )
        debug_assert[assert_mode="safe"](
            len(self.preface_buf) <= _H2_PREFACE_BYTES_LEN,
            "PendingConnHandle: preface_buf overflow; got ",
            len(self.preface_buf),
        )
        var chunk = stack_allocation[_H2_PREFACE_BYTES_LEN, UInt8]()
        var decision_known: Bool = False
        var decision: Int = PROTO_HTTP1
        while len(self.preface_buf) < _H2_PREFACE_BYTES_LEN:
            var want = _H2_PREFACE_BYTES_LEN - len(self.preface_buf)
            debug_assert[assert_mode="safe"](
                want > 0 and want <= _H2_PREFACE_BYTES_LEN,
                "PendingConnHandle: want out of range; got ",
                want,
            )
            var got = _recv(self.fd(), chunk, c_size_t(want), c_int(0))
            if got > 0:
                var got_int = Int(got)
                debug_assert[assert_mode="safe"](
                    got_int <= want,
                    "PendingConnHandle._recv: returned > want; got ",
                    got_int,
                )
                for i in range(got_int):
                    var b = chunk[unsafe_offset=i]
                    var pos = len(self.preface_buf)
                    debug_assert[assert_mode="safe"](
                        pos >= 0 and pos < _H2_PREFACE_BYTES_LEN,
                        "PendingConnHandle: preface_byte index OOR; got ",
                        pos,
                    )
                    self.preface_buf.append(b)
                    if (not decision_known) and b != _h2_preface_byte(pos):
                        decision_known = True
                        decision = PROTO_HTTP1
                if decision_known:
                    return decision
            elif got == 0:
                return PROTO_HTTP1
            else:
                var e = get_errno()
                if e == ErrNo.EINTR:
                    continue
                if e == ErrNo.EAGAIN or e == ErrNo.EWOULDBLOCK:
                    if decision_known:
                        return decision
                    return PROTO_NEED_MORE
                # Hard error -> treat as h1 so cleanup runs.
                return PROTO_HTTP1
        return PROTO_HTTP2

    def feed_bytes(mut self, data: Span[UInt8, _]) -> Int:
        """Classify protocol from pre-received ``data`` bytes (io_uring path).
        """
        var prior = len(self.preface_buf)
        self.preface_buf.extend(data)
        var total = len(self.preface_buf)
        var check_end = (
            total if total < _H2_PREFACE_BYTES_LEN else _H2_PREFACE_BYTES_LEN
        )
        var ptr = self.preface_buf.unsafe_ptr()
        for pos in range(prior, check_end):
            if ptr[unsafe_offset=pos] != _h2_preface_byte(pos):
                return PROTO_HTTP1
        if total >= _H2_PREFACE_BYTES_LEN:
            return PROTO_HTTP2
        return PROTO_NEED_MORE

    def take_stream_and_buf(
        mut self,
    ) -> List[UInt8]:
        """Move the buffered preface bytes out of the handle."""
        var out = self.preface_buf^
        self.preface_buf = List[UInt8]()
        return out^


def _pending_conn_alloc_addr(var stream: TcpStream) raises -> Int:
    var addr = Pool[PendingConnHandle].alloc_move(PendingConnHandle(stream^))
    debug_assert[assert_mode="safe"](
        addr != 0,
        "_pending_conn_alloc_addr: Pool returned 0",
    )
    return addr


def _pending_conn_free_addr(addr: Int):
    debug_assert[assert_mode="safe"](
        addr != 0,
        "_pending_conn_free_addr: addr must be non-zero (double-free?)",
    )
    Pool[PendingConnHandle].free(addr)


def _pending_conn_ptr_from_int(
    addr: Int,
) -> Pointer[PendingConnHandle, MutUntrackedOrigin]:
    debug_assert[assert_mode="safe"](
        addr != 0,
        "_pending_conn_ptr_from_int: cannot reconstruct from null addr",
    )
    return Pointer[UInt8, MutUntrackedOrigin](
        unsafe_from_address=addr
    ).unsafe_bitcast[PendingConnHandle]()
