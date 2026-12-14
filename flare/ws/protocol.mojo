"""Sans-I/O WebSocket server protocol core (RFC 6455)."""

from std.memory import unsafe_memcpy, unsafe_memmove

from .frame import (
    DEFAULT_MAX_FRAME_BYTES,
    WS_TOO_BIG_MARKER,
    WsCloseCode,
    WsFrame,
    WsOpcode,
    _append_frame_header,
    _is_valid_utf8,
    _unmask_and_check_utf8_in_place,
    _unmask_in_place,
    ws_frame_length,
)

comptime WS_EVENT_MESSAGE: Int = 1
comptime WS_EVENT_CLOSED: Int = 2

comptime DEFAULT_MAX_OUTBOX_BYTES: Int = 4 * 1024 * 1024


def _valid_close_code(code: Int) -> Bool:
    return (
        (code >= 1000 and code <= 1003)
        or (code >= 1007 and code <= 1014)
        or (code >= 3000 and code <= 4999)
    )


def _close_reply_payload(body: List[UInt8]) -> List[UInt8]:
    var out = List[UInt8]()
    if len(body) == 0:
        return out^
    var valid = len(body) >= 2
    if valid:
        valid = _valid_close_code(Int(body[0]) * 256 + Int(body[1]))
    if valid:
        var reason = List[UInt8]()
        for i in range(2, len(body)):
            reason.append(body[i])
        valid = _is_valid_utf8(reason)
    if valid:
        out.append(body[0])
        out.append(body[1])
    else:
        var code = Int(WsCloseCode.PROTOCOL_ERROR)
        out.append(UInt8(code >> 8))
        out.append(UInt8(code & 0xFF))
    return out^


struct WsEvent(Copyable, Movable):
    """A complete message, or the end of the session."""

    var kind: Int
    var is_text: Bool
    var payload: List[UInt8]
    var code: Int

    def __init__(
        out self, kind: Int, is_text: Bool, var payload: List[UInt8], code: Int
    ):
        self.kind = kind
        self.is_text = is_text
        self.payload = payload^
        self.code = code


struct WsProtocol(Copyable, Movable):
    """One server-side WebSocket session, without I/O."""

    var inbox: List[UInt8]
    var _in_pos: Int
    var outbox: List[UInt8]
    var max_message: Int
    var max_outbox: Int
    var close_sent: Bool
    var close_received: Bool
    var failed: Bool
    var _frag_opcode: UInt8
    var _frag: List[UInt8]

    def __init__(
        out self,
        max_message: Int = DEFAULT_MAX_FRAME_BYTES,
        max_outbox: Int = DEFAULT_MAX_OUTBOX_BYTES,
    ):
        self.inbox = List[UInt8]()
        self._in_pos = 0
        self.outbox = List[UInt8]()
        self.max_message = max_message
        self.max_outbox = max_outbox
        self.close_sent = False
        self.close_received = False
        self.failed = False
        self._frag_opcode = 0
        self._frag = List[UInt8]()

    def finished(self) -> Bool:
        """No further event will come: closed by either side or failed."""
        return self.failed or self.close_received

    def wants_input(self) -> Bool:
        """Whether reading more is useful: the session is live and the peer is draining what it was sent.
        """
        return not self.finished() and len(self.outbox) <= self.max_outbox // 2

    def consumed(mut self, n: Int):
        """Drop the first ``n`` bytes of ``outbox`` once they are sent."""
        if n <= 0:
            return
        var total = len(self.outbox)
        if n >= total:
            if self.outbox.capacity() > 65536:
                self.outbox = List[UInt8]()
            else:
                self.outbox.clear()
            return
        var keep = total - n
        var p = self.outbox.unsafe_ptr()
        unsafe_memmove(
            dest=p,
            src=p.unsafe_offset(n).unsafe_origin_cast[MutAnyOrigin](),
            count=keep,
        )
        self.outbox.shrink(keep)

    def compact_inbox(mut self):
        """Reclaim consumed prefix of ``inbox`` once after a batch of frames."""
        if self._in_pos <= 0:
            return
        var total = len(self.inbox)
        if self._in_pos >= total:
            if self.inbox.capacity() > 65536:
                self.inbox = List[UInt8]()
            else:
                self.inbox.clear()
            self._in_pos = 0
            return
        var keep = total - self._in_pos
        var p = self.inbox.unsafe_ptr()
        unsafe_memmove(
            dest=p,
            src=p.unsafe_offset(self._in_pos).unsafe_origin_cast[
                MutAnyOrigin
            ](),
            count=keep,
        )
        self.inbox.shrink(keep)
        self._in_pos = 0

    def send_text(mut self, msg: String) raises:
        self._send_payload(WsOpcode.TEXT, msg.as_bytes())

    def send_text_bytes(mut self, data: Span[UInt8, _]) raises:
        self._send_payload(WsOpcode.TEXT, data)

    def send_binary(mut self, data: List[UInt8]) raises:
        self._send_payload(WsOpcode.BINARY, Span[UInt8, _](data))

    def send_binary_bytes(mut self, data: Span[UInt8, _]) raises:
        self._send_payload(WsOpcode.BINARY, data)

    def send_frame(mut self, frame: WsFrame) raises:
        """Queue any server frame; a CLOSE goes through :meth:`close` so at most one is ever sent.
        """
        if frame.opcode == WsOpcode.CLOSE:
            var code = WsCloseCode.NORMAL
            if len(frame.payload) >= 2:
                code = UInt16(
                    Int(frame.payload[0]) * 256 + Int(frame.payload[1])
                )
            self.close(code)
            return
        self._send(frame)

    def event_frame(self, ev: WsEvent) -> WsFrame:
        """``ev`` as the frame a frame-level handler expects: a whole TEXT or BINARY message, or a CLOSE carrying the code the session ended
        """
        if ev.kind == WS_EVENT_MESSAGE:
            return WsFrame(
                opcode=WsOpcode.TEXT if ev.is_text else WsOpcode.BINARY,
                payload=ev.payload.copy(),
            )
        var body = List[UInt8]()
        body.append(UInt8(ev.code >> 8))
        body.append(UInt8(ev.code & 0xFF))
        return WsFrame(opcode=WsOpcode.CLOSE, payload=body)

    def close(mut self, code: UInt16 = WsCloseCode.NORMAL):
        """Start the closing handshake; a no-op once a CLOSE was sent."""
        if self.close_sent:
            return
        self.close_sent = True
        try:
            self.outbox.extend(
                Span[UInt8, _](WsFrame.close(code).encode(mask=False))
            )
        except:
            pass

    def _send(mut self, frame: WsFrame) raises:
        if self.close_sent:
            raise Error(
                "WebSocket: CLOSE already sent; no more frames may be sent"
                " (RFC 6455 sec 5.5.1)"
            )
        self.outbox.extend(Span[UInt8, _](frame.encode(mask=False)))
        if len(self.outbox) > self.max_outbox:
            self._fail(Int(WsCloseCode.POLICY_VIOLATION))
            raise Error("WebSocket: peer is not reading; closed with 1008")

    @always_inline
    def _send_payload(mut self, opcode: UInt8, payload: Span[UInt8, _]) raises:
        if self.close_sent:
            raise Error(
                "WebSocket: CLOSE already sent; no more frames may be sent"
                " (RFC 6455 sec 5.5.1)"
            )
        var plen = len(payload)
        var hdr_len = 2 if plen < 126 else (4 if plen < 65536 else 10)
        var old = len(self.outbox)
        self.outbox.resize(unsafe_uninit_length=old + hdr_len + plen)
        var dst = self.outbox.unsafe_ptr().unsafe_offset(old)
        dst[unsafe_offset=0] = UInt8(0x80) | opcode
        if plen < 126:
            dst[unsafe_offset=1] = UInt8(plen)
        elif plen < 65536:
            dst[unsafe_offset=1] = UInt8(126)
            dst[unsafe_offset=2] = UInt8((plen >> 8) & 0xFF)
            dst[unsafe_offset=3] = UInt8(plen & 0xFF)
        else:
            dst[unsafe_offset=1] = UInt8(127)
            var n = UInt64(plen)
            dst[unsafe_offset=2] = UInt8((n >> 56) & 0xFF)
            dst[unsafe_offset=3] = UInt8((n >> 48) & 0xFF)
            dst[unsafe_offset=4] = UInt8((n >> 40) & 0xFF)
            dst[unsafe_offset=5] = UInt8((n >> 32) & 0xFF)
            dst[unsafe_offset=6] = UInt8((n >> 24) & 0xFF)
            dst[unsafe_offset=7] = UInt8((n >> 16) & 0xFF)
            dst[unsafe_offset=8] = UInt8((n >> 8) & 0xFF)
            dst[unsafe_offset=9] = UInt8(n & 0xFF)
        if plen > 0:
            unsafe_memcpy(
                dest=dst.unsafe_offset(hdr_len),
                src=payload.unsafe_ptr(),
                count=plen,
            )
        if len(self.outbox) > self.max_outbox:
            self._fail(Int(WsCloseCode.POLICY_VIOLATION))
            raise Error("WebSocket: peer is not reading; closed with 1008")

    @always_inline
    def try_next_unfrag_message(
        mut self,
        mut out_is_text: Bool,
        mut out_ptr_off: Int,
        mut out_len: Int,
    ) -> Int:
        """Fast-path in-place decode for unfragmented masked TEXT/BINARY frames.

        Returns:
            0: incomplete frame (need more bytes)
            1: message ready at ``self.inbox[out_ptr_off : out_ptr_off + out_len]``
            2: non-fast frame (delegate to ``next_event()``)
            3: invalid UTF-8 (session already failed with 1007)
        """
        if self.finished():
            return 0
        var avail = len(self.inbox) - self._in_pos
        if avail < 2:
            return 0
        if self._frag_opcode != 0:
            return 2
        var base = self.inbox.unsafe_ptr().unsafe_offset(self._in_pos)
        var b0 = base[unsafe_offset=0]
        var b1 = base[unsafe_offset=1]
        # Fast path: FIN=1, RSV1-3=0, opcode TEXT(1) or BINARY(2), MASK=1.
        if (b0 != UInt8(0x81) and b0 != UInt8(0x82)) or (b1 & UInt8(0x80)) == 0:
            return 2
        var plen7 = Int(b1 & UInt8(0x7F))
        var pos = 2
        var plen: Int
        if plen7 < 126:
            plen = plen7
        elif plen7 == 126:
            if avail < 4:
                return 0
            plen = (Int(base[unsafe_offset=2]) << 8) | Int(
                base[unsafe_offset=3]
            )
            pos = 4
        else:
            if avail < 10:
                return 0
            if (base[unsafe_offset=2] & UInt8(0x80)) != 0:
                return 2
            if (
                Int(base[unsafe_offset=2])
                | Int(base[unsafe_offset=3])
                | Int(base[unsafe_offset=4])
                | Int(base[unsafe_offset=5])
            ) != 0:
                return 2
            plen = (
                (Int(base[unsafe_offset=6]) << 24)
                | (Int(base[unsafe_offset=7]) << 16)
                | (Int(base[unsafe_offset=8]) << 8)
                | Int(base[unsafe_offset=9])
            )
            pos = 10
        if plen > self.max_message:
            return 2
        var total = pos + 4 + plen
        if avail < total:
            return 0
        var key = SIMD[DType.uint8, 4](
            base[unsafe_offset=pos],
            base[unsafe_offset=pos + 1],
            base[unsafe_offset=pos + 2],
            base[unsafe_offset=pos + 3],
        )
        var payload_ptr = base.unsafe_offset(pos + 4).unsafe_origin_cast[
            MutAnyOrigin
        ]()
        var is_text = b0 == UInt8(0x81)
        self._in_pos += total
        if is_text:
            if not _unmask_and_check_utf8_in_place(payload_ptr, plen, key):
                self._fail(Int(WsCloseCode.INVALID_PAYLOAD))
                return 3
        else:
            _unmask_in_place(payload_ptr, plen, key)
        out_is_text = is_text
        out_ptr_off = self._in_pos - plen
        out_len = plen
        return 1

    @always_inline
    def try_next_unfrag_in_buf(
        mut self,
        base_ptr: Pointer[UInt8, MutAnyOrigin],
        buf_len: Int,
        mut in_pos: Int,
        mut out_is_text: Bool,
        mut out_ptr_off: Int,
        mut out_len: Int,
    ) -> Int:
        """Zero-copy in-place fast decode directly from a mutable external buffer
        (e.g. an ``io_uring`` provided recv buffer) when ``self.inbox`` is empty.

        Returns:
            0: incomplete frame (spill ``base_ptr[in_pos:buf_len]`` to ``inbox``)
            1: message ready at ``base_ptr[out_ptr_off : out_ptr_off + out_len]``
            2: non-fast frame (spill remainder to ``inbox`` and run ``next_event``)
            3: invalid UTF-8 (session already failed with 1007)
        """
        if self.finished():
            return 0
        var avail = buf_len - in_pos
        if avail < 2:
            return 0
        if self._frag_opcode != 0:
            return 2
        var base = base_ptr.unsafe_offset(in_pos)
        var b0 = base[unsafe_offset=0]
        var b1 = base[unsafe_offset=1]
        if (b0 != UInt8(0x81) and b0 != UInt8(0x82)) or (b1 & UInt8(0x80)) == 0:
            return 2
        var plen7 = Int(b1 & UInt8(0x7F))
        var pos = 2
        var plen: Int
        if plen7 < 126:
            plen = plen7
        elif plen7 == 126:
            if avail < 4:
                return 0
            plen = (Int(base[unsafe_offset=2]) << 8) | Int(
                base[unsafe_offset=3]
            )
            pos = 4
        else:
            if avail < 10:
                return 0
            if (base[unsafe_offset=2] & UInt8(0x80)) != 0:
                return 2
            if (
                Int(base[unsafe_offset=2])
                | Int(base[unsafe_offset=3])
                | Int(base[unsafe_offset=4])
                | Int(base[unsafe_offset=5])
            ) != 0:
                return 2
            plen = (
                (Int(base[unsafe_offset=6]) << 24)
                | (Int(base[unsafe_offset=7]) << 16)
                | (Int(base[unsafe_offset=8]) << 8)
                | Int(base[unsafe_offset=9])
            )
            pos = 10
        if plen > self.max_message:
            return 2
        var total = pos + 4 + plen
        if avail < total:
            return 0
        var key = SIMD[DType.uint8, 4](
            base[unsafe_offset=pos],
            base[unsafe_offset=pos + 1],
            base[unsafe_offset=pos + 2],
            base[unsafe_offset=pos + 3],
        )
        var payload_ptr = base.unsafe_offset(pos + 4)
        var is_text = b0 == UInt8(0x81)
        in_pos += total
        if is_text:
            if not _unmask_and_check_utf8_in_place(payload_ptr, plen, key):
                self._fail(Int(WsCloseCode.INVALID_PAYLOAD))
                return 3
        else:
            _unmask_in_place(payload_ptr, plen, key)
        out_is_text = is_text
        out_ptr_off = in_pos - plen
        out_len = plen
        return 1

    def _fail(mut self, code: Int):
        self.failed = True
        self.close(UInt16(code))

    def _closed_event(self, code: Int) -> WsEvent:
        return WsEvent(WS_EVENT_CLOSED, False, List[UInt8](), code)

    def next_event(mut self) -> Optional[WsEvent]:
        """Decode buffered frames until a message completes, the session ends, or more bytes are needed (``None``).
        """
        while not self.finished():
            var pending = Span[UInt8, _](self.inbox)[self._in_pos :]
            var need = ws_frame_length(pending)
            if need < 0:
                return None
            if need > len(pending) and need <= self.max_message + 14:
                return None
            var frame: WsFrame
            try:
                var r = WsFrame.decode_one(
                    pending, max_payload=self.max_message
                )
                self._drop_inbox(r.consumed)
                frame = r^.take_frame()
            except e:
                var code = Int(WsCloseCode.PROTOCOL_ERROR)
                if WS_TOO_BIG_MARKER in String(e):
                    code = Int(WsCloseCode.MESSAGE_TOO_BIG)
                self._fail(code)
                return self._closed_event(code)
            if not frame.masked:
                self._fail(Int(WsCloseCode.PROTOCOL_ERROR))
                return self._closed_event(Int(WsCloseCode.PROTOCOL_ERROR))
            var event = self._on_frame(frame^)
            if event:
                return event^
        return None

    def _on_frame(mut self, var frame: WsFrame) -> Optional[WsEvent]:
        var op = frame.opcode
        if op == WsOpcode.PING:
            if not self.close_sent:
                try:
                    self._send(WsFrame.pong(frame.payload))
                except:
                    return self._closed_event(Int(WsCloseCode.POLICY_VIOLATION))
            return None
        if op == WsOpcode.PONG:
            return None
        if op == WsOpcode.CLOSE:
            self.close_received = True
            var code = Int(WsCloseCode.NO_STATUS)
            if len(frame.payload) >= 2:
                code = Int(frame.payload[0]) * 256 + Int(frame.payload[1])
            if not self.close_sent:
                self.close_sent = True
                try:
                    var reply = WsFrame(
                        opcode=WsOpcode.CLOSE,
                        payload=_close_reply_payload(frame.payload),
                    )
                    self.outbox.extend(Span[UInt8, _](reply.encode(mask=False)))
                except:
                    pass
            return self._closed_event(code)
        if op == WsOpcode.CONTINUATION:
            if self._frag_opcode == 0:
                self._fail(Int(WsCloseCode.PROTOCOL_ERROR))
                return self._closed_event(Int(WsCloseCode.PROTOCOL_ERROR))
            if len(self._frag) + len(frame.payload) > self.max_message:
                self._fail(Int(WsCloseCode.MESSAGE_TOO_BIG))
                return self._closed_event(Int(WsCloseCode.MESSAGE_TOO_BIG))
            self._frag.extend(Span[UInt8, _](frame.payload))
            if not frame.fin:
                return None
            var payload = List[UInt8]()
            swap(payload, self._frag)
            var is_text = self._frag_opcode == WsOpcode.TEXT
            self._frag_opcode = 0
            return self._message(is_text, payload^)
        # TEXT or BINARY
        if self._frag_opcode != 0:
            self._fail(Int(WsCloseCode.PROTOCOL_ERROR))
            return self._closed_event(Int(WsCloseCode.PROTOCOL_ERROR))
        if not frame.fin:
            self._frag_opcode = op
            swap(self._frag, frame.payload)
            return None
        var payload = List[UInt8]()
        swap(payload, frame.payload)
        return self._message(op == WsOpcode.TEXT, payload^)

    def _message(
        mut self, is_text: Bool, var payload: List[UInt8]
    ) -> Optional[WsEvent]:
        if is_text and not _is_valid_utf8(payload):
            self._fail(Int(WsCloseCode.INVALID_PAYLOAD))
            return self._closed_event(Int(WsCloseCode.INVALID_PAYLOAD))
        return WsEvent(WS_EVENT_MESSAGE, is_text, payload^, 0)

    def _drop_inbox(mut self, n: Int):
        self._in_pos += n
        if self._in_pos >= len(self.inbox):
            self.inbox.clear()
            self._in_pos = 0
        elif self._in_pos * 2 >= len(self.inbox):
            var rest = List[UInt8](capacity=len(self.inbox) - self._in_pos)
            rest.extend(Span[UInt8, _](self.inbox)[self._in_pos :])
            self.inbox = rest^
            self._in_pos = 0
