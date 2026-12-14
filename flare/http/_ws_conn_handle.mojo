"""Reactor handle for an HTTP/1.1 connection upgraded to WebSocket."""

from std.collections import Dict
from std.ffi import ErrNo, c_int, c_size_t, get_errno
from std.memory import Pointer, unsafe_memcpy

from flare.net import RawSocket, SocketAddr
from flare.net._libc import AF_INET, MSG_NOSIGNAL, SOCK_STREAM, _recv, _send
from flare.runtime import INTEREST_READ, INTEREST_WRITE, Reactor, TimerWheel
from flare.runtime.pool import Pool
from flare.tcp import TcpStream
from flare.ws.client import WsMessage, _WS_MSG_INLINE_CAP
from flare.ws.frame import WsCloseCode
from flare.ws.protocol import WS_EVENT_MESSAGE
from flare.ws.server_reactor import WsReactorHooks, WsSession

from ._reactor.fd_map import FdMap
from ._reactor.idle_deadline import IdleDeadline
from ._reactor.keepalive_scan import StepResult
from ._reactor.lifecycle import _conn_free_addr, _conn_ptr_from_int
from ._reactor.tagged_dispatch import KIND_WS, _addr, _pack

comptime _READ_CHUNK: Int = 16 * 1024
comptime _READ_PER_EDGE: Int = 256 * 1024


struct WsConnHandle(Movable):
    var _stream: TcpStream
    var session: WsSession
    var hooks: WsReactorHooks
    var handler_addr: Int
    var close_code: Int
    var notified: Bool
    var peer_gone: Bool
    var last_interest: Int
    var send_in_flight: Bool
    var idle: IdleDeadline

    def __init__(
        out self,
        var stream: TcpStream,
        peer: SocketAddr,
        var prebuf: List[UInt8],
        var origin: String,
        hooks: WsReactorHooks,
    ) raises:
        self._stream = stream^
        self.session = WsSession(
            peer, origin^, hooks.max_message, hooks.max_outbox
        )
        self.session.proto.inbox = prebuf^
        self.hooks = hooks.copy()
        self.handler_addr = hooks.clone_handler()
        self.close_code = Int(WsCloseCode.ABNORMAL)
        self.notified = False
        self.peer_gone = False
        self.last_interest = INTEREST_READ
        self.send_in_flight = False
        self.idle = IdleDeadline()

    def fd(self) -> c_int:
        return self._stream._socket.fd

    def start(mut self) -> StepResult:
        """Run ``on_open``, then whatever frames came with the handshake."""
        try:
            self.hooks.open_thunk(self.handler_addr, self.session)
        except:
            self._fail_handler()
        return self._pump()

    def _fail_handler(mut self):
        self.session.proto.close(WsCloseCode.INTERNAL_ERROR)
        self.close_code = Int(WsCloseCode.INTERNAL_ERROR)

    def on_readable_from_buf(
        mut self, data: Span[UInt8, _], flush_now: Bool = True
    ) -> StepResult:
        """Process pre-received WebSocket bytes (io_uring path)."""
        if len(data) > 0:
            self.session.proto.inbox.extend(data)
        self._pump_inner()
        if flush_now:
            return self._step()
        return self._step_no_flush()

    def on_readable_from_mut_buf(
        mut self,
        buf: Pointer[UInt8, MutAnyOrigin],
        buf_len: Int,
        flush_now: Bool = True,
    ) -> StepResult:
        """Zero-copy fast path for mutable ``io_uring`` provided recv buffers.

        When ``inbox`` is empty, unmasks and dispatches complete unfragmented
        TEXT/BINARY frames directly out of ``buf`` without copying into
        ``inbox``. Any trailing partial or control frame spills into ``inbox``
        and falls through to :meth:`_pump_inner`.
        """
        if (
            len(self.session.proto.inbox) == 0
            and self.session.proto._in_pos == 0
            and buf_len > 0
        ):
            var pos = 0
            var is_text = False
            var off = 0
            var plen = 0
            var need_pump = False
            while pos < buf_len:
                var st = self.session.proto.try_next_unfrag_in_buf(
                    buf, buf_len, pos, is_text, off, plen
                )
                if st == 1:
                    var msg: WsMessage
                    if plen <= _WS_MSG_INLINE_CAP:
                        msg = WsMessage._from_inline(
                            is_text,
                            buf.unsafe_offset(off),
                            plen,
                        )
                    else:
                        var payload = List[UInt8](capacity=plen)
                        payload.resize(unsafe_uninit_length=plen)
                        unsafe_memcpy(
                            dest=payload.unsafe_ptr(),
                            src=buf.unsafe_offset(off),
                            count=plen,
                        )
                        msg = WsMessage._take_payload(is_text, payload^)
                    try:
                        self.hooks.msg_thunk(
                            self.handler_addr, self.session, msg^
                        )
                    except:
                        self._fail_handler()
                        break
                    continue
                if st == 3:
                    self.close_code = Int(WsCloseCode.INVALID_PAYLOAD)
                    break
                if st == 2:
                    need_pump = True
                break
            if pos < buf_len and not self.session.proto.finished():
                self.session.proto.inbox.extend(
                    Span[UInt8, _](
                        unsafe_ptr=buf.unsafe_offset(pos),
                        length=buf_len - pos,
                    )
                )
                if need_pump:
                    self._pump_inner()
            if flush_now:
                return self._step()
            return self._step_no_flush()
        if buf_len > 0:
            self.session.proto.inbox.extend(
                Span[UInt8, _](unsafe_ptr=buf, length=buf_len)
            )
        self._pump_inner()
        if flush_now:
            return self._step()
        return self._step_no_flush()

    def on_readable(mut self) -> StepResult:
        var taken = 0
        var fd = self.fd()
        while taken < _READ_PER_EDGE and self.session.proto.wants_input():
            ref inbox = self.session.proto.inbox
            var have = len(inbox)
            inbox.resize(unsafe_uninit_length=have + _READ_CHUNK)
            var got = _recv(
                fd,
                inbox.unsafe_ptr().unsafe_offset(have),
                c_size_t(_READ_CHUNK),
                c_int(0),
            )
            # Only what recv wrote stays in the buffer.
            inbox.resize(unsafe_uninit_length=have + max(Int(got), 0))
            if got > 0:
                taken += Int(got)
                if Int(got) < _READ_CHUNK:
                    break
                continue
            if got == 0:
                self.peer_gone = True
                break
            var e = get_errno()
            if e == ErrNo.EINTR:
                continue
            if e != ErrNo.EAGAIN and e != ErrNo.EWOULDBLOCK:
                self.peer_gone = True
            break
        return self._pump()

    def on_writable(mut self) -> StepResult:
        return self._step()

    def _pump(mut self) -> StepResult:
        self._pump_inner()
        return self._step()

    def _pump_inner(mut self):
        var is_text = False
        var off = 0
        var plen = 0
        while True:
            var st = self.session.proto.try_next_unfrag_message(
                is_text, off, plen
            )
            if st == 1:
                var msg: WsMessage
                if plen <= _WS_MSG_INLINE_CAP:
                    msg = WsMessage._from_inline(
                        is_text,
                        self.session.proto.inbox.unsafe_ptr().unsafe_offset(
                            off
                        ),
                        plen,
                    )
                else:
                    var payload = List[UInt8](capacity=plen)
                    payload.resize(unsafe_uninit_length=plen)
                    unsafe_memcpy(
                        dest=payload.unsafe_ptr(),
                        src=self.session.proto.inbox.unsafe_ptr().unsafe_offset(
                            off
                        ),
                        count=plen,
                    )
                    msg = WsMessage._take_payload(is_text, payload^)
                try:
                    self.hooks.msg_thunk(self.handler_addr, self.session, msg^)
                except:
                    self._fail_handler()
                    break
                continue
            if st == 0:
                break
            if st == 3:
                self.close_code = Int(WsCloseCode.INVALID_PAYLOAD)
                break
            var next = self.session.proto.next_event()
            if not next:
                break
            var ev = next.take()
            if ev.kind != WS_EVENT_MESSAGE:
                self.close_code = ev.code
                break
            var payload = List[UInt8]()
            swap(payload, ev.payload)
            var msg = WsMessage._take_payload(ev.is_text, payload^)
            try:
                self.hooks.msg_thunk(self.handler_addr, self.session, msg^)
            except:
                self._fail_handler()
                break
        self.session.proto.compact_inbox()

    def _flush(mut self) -> Bool:
        ref out = self.session.proto.outbox
        var fd = self.fd()
        var sent = 0
        while sent < len(out):
            var n = _send(
                fd,
                out.unsafe_ptr().unsafe_offset(sent),
                c_size_t(len(out) - sent),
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
            self.session.proto.consumed(sent)
            return False
        self.session.proto.consumed(sent)
        return True

    def _step(mut self) -> StepResult:
        if not self._flush():
            return StepResult(done=True)
        return self._step_no_flush()

    def _step_no_flush(mut self) -> StepResult:
        ref proto = self.session.proto
        var pending = len(proto.outbox) > 0
        var over = proto.close_sent or proto.finished()
        if self.peer_gone or (over and not pending):
            return StepResult(done=True)
        return StepResult(
            want_read=proto.wants_input() and not over,
            want_write=pending,
            idle_timeout_ms=self.hooks.idle_timeout_ms,
        )

    def teardown(mut self):
        """Tell the handler the connection ended and drop its copy."""
        if self.notified:
            return
        self.notified = True
        self.hooks.close_thunk(self.handler_addr, self.session, self.close_code)
        self.hooks.destroy_thunk(self.handler_addr)


def _ws_conn_alloc_addr(var h: WsConnHandle) raises -> Int:
    return Pool[WsConnHandle].alloc_move(h^)


def _ws_conn_ptr_from_int(
    addr: Int,
) -> Pointer[WsConnHandle, MutUntrackedOrigin]:
    return Pool[WsConnHandle].get_ptr(addr)


def _ws_conn_free_addr(addr: Int):
    if addr == 0:
        return
    _ws_conn_ptr_from_int(addr)[].teardown()
    Pool[WsConnHandle].free(addr)


def _apply_step_ws(
    fd: Int,
    step: StepResult,
    mut reactor: Reactor,
    mut wheel: TimerWheel,
    mut timers: FdMap[UInt64],
    h: Pointer[WsConnHandle, MutUntrackedOrigin],
) raises:
    var interest: Int = 0
    if step.want_read:
        interest |= INTEREST_READ
    if step.want_write:
        interest |= INTEREST_WRITE
    if interest != 0 and interest != h[].last_interest:
        try:
            reactor.modify(c_int(fd), interest)
            h[].last_interest = interest
        except:
            pass
    if step.idle_timeout_ms > 0:
        if h[].idle.extend(wheel.now_ms(), step.idle_timeout_ms):
            if fd in timers:
                _ = wheel.cancel(timers[fd])
            timers[fd] = wheel.schedule(step.idle_timeout_ms, UInt64(fd))


def _drive_ws(
    fd: Int,
    addr: Int,
    is_readable: Bool,
    mut reactor: Reactor,
    mut wheel: TimerWheel,
    mut timers: FdMap[UInt64],
) -> Bool:
    var h = _ws_conn_ptr_from_int(addr)
    var step: StepResult
    if is_readable:
        step = h[].on_readable()
    else:
        step = h[].on_writable()
    if not step.done:
        try:
            _apply_step_ws(fd, step, reactor, wheel, timers, h)
        except:
            return True
    return step.done


def _migrate_h1_to_ws(
    fd: Int,
    hooks: WsReactorHooks,
    mut conns: FdMap[Int],
    mut reactor: Reactor,
    mut wheel: TimerWheel,
    mut timers: FdMap[UInt64],
) raises -> Bool:
    """Swap ``conns[fd]`` from the h1 handle that sent the 101 to a ``WsConnHandle`` and run its first step.
    """
    if fd not in conns:
        return True
    var h1_addr = _addr(conns[fd])
    var h1 = _conn_ptr_from_int(h1_addr)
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
    _apply_step_ws(fd, step, reactor, wheel, timers, h)
    return False
