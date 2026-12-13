"""WebSocket-over-HTTP/2 stream <-> frame adapter (RFC 8441)."""

from std.testing import assert_true

from .frame import (
    DEFAULT_MAX_FRAME_BYTES,
    WS_TOO_BIG_MARKER,
    WsFrame,
    WsOpcode,
    WsCloseCode,
    WsProtocolError,
    _DecodeResult,
)
from ..http2.client import Http2ClientConnection
from ..http2.hpack import HpackHeader


def bootstrap_ws_over_h2(
    mut conn: Http2ClientConnection,
    sid: Int,
    authority: String,
    path: String,
    sec_ws_key_b64: String,
    sec_ws_protocol: String = "",
    sec_ws_extensions: String = "",
    scheme: String = "https",
) raises -> None:
    """Open an Extended CONNECT stream for a WebSocket tunnel."""
    if not conn.peer_supports_extended_connect():
        raise Error(
            "WS-over-h2: peer did not advertise"
            " SETTINGS_ENABLE_CONNECT_PROTOCOL=1 (RFC 8441 §3)"
        )
    var extra = List[HpackHeader]()
    extra.append(HpackHeader("sec-websocket-version", "13"))
    extra.append(HpackHeader("sec-websocket-key", sec_ws_key_b64))
    if sec_ws_protocol.byte_length() > 0:
        extra.append(HpackHeader("sec-websocket-protocol", sec_ws_protocol))
    if sec_ws_extensions.byte_length() > 0:
        extra.append(HpackHeader("sec-websocket-extensions", sec_ws_extensions))
    conn.send_extended_connect(sid, scheme, authority, path, "websocket", extra)


struct WsOverH2Stream(Movable):
    """Stream-keyed adapter that turns an h2 stream into a WS tunnel."""

    var stream_id: Int
    """The h2 stream id (must match the id used in :func:`bootstrap_ws_over_h2`)."""
    var read_buffer: List[UInt8]
    """Accumulated, undecoded receive bytes from :attr:`Stream.data`."""
    var closed: Bool
    """Set to ``True`` after a CLOSE frame is sent or received. Subsequent send/recv attempts raise."""
    var max_frame_size: Int
    """Largest frame payload :meth:`try_pull_frame` accepts."""

    def __init__(out self, stream_id: Int):
        """Create an adapter bound to ``stream_id``."""
        self.stream_id = stream_id
        self.read_buffer = List[UInt8]()
        self.closed = False
        self.max_frame_size = DEFAULT_MAX_FRAME_BYTES

    # ── Send path ────────────────────────────────────────────────

    def send_frame(
        mut self, mut conn: Http2ClientConnection, frame: WsFrame
    ) raises -> None:
        """Encode ``frame`` and queue it as a DATA frame on this stream."""
        if self.closed:
            raise Error("WsOverH2Stream: send on closed stream")
        from flare.crypto.random import random_bytes

        var r = random_bytes(4)
        var key = SIMD[DType.uint8, 4](r[0], r[1], r[2], r[3])
        var wire = frame.encode_with_key(True, key)
        var end = frame.opcode == WsOpcode.CLOSE
        conn.send_data(self.stream_id, Span[UInt8, _](wire), end)
        if end:
            self.closed = True

    # ── Receive path ─────────────────────────────────────────────

    def _drain_stream_data(
        mut self, mut conn: Http2ClientConnection
    ) raises -> None:
        """Move any bytes accumulated in ``Stream.data`` for our stream into :attr:`read_buffer` and clear the source.
        """
        if self.stream_id not in conn.conn.streams:
            return
        var s = conn.conn.streams[self.stream_id].copy()
        var n = len(s.data)
        if n == 0:
            return
        for i in range(n):
            self.read_buffer.append(s.data[i])
        s.data = List[UInt8]()
        conn.conn.streams[self.stream_id] = s^

    def try_pull_frame(
        mut self, mut conn: Http2ClientConnection
    ) raises -> Optional[WsFrame]:
        """Drain the stream's DATA buffer and decode at most one complete WS frame.
        """
        self._drain_stream_data(conn)
        if len(self.read_buffer) == 0:
            return None
        var slice = Span[UInt8, _](self.read_buffer)
        var dr: _DecodeResult
        try:
            dr = WsFrame.decode_one(slice, max_payload=self.max_frame_size)
        except e:
            # Distinguish "short read" (need more bytes -- bail and
            # wait) from "protocol violation" (re-raise).
            var msg = String(e)
            if msg.find("decode_one: need") >= 0 or msg.find("truncated") >= 0:
                return None
            if WS_TOO_BIG_MARKER in msg:
                try:
                    self.close(conn, WsCloseCode.MESSAGE_TOO_BIG)
                except:
                    self.closed = True
            raise e^
        var consumed = dr.consumed
        var got = dr^.take_frame()
        if got.opcode == WsOpcode.CLOSE:
            self.closed = True
        # Compact: drop the consumed prefix.
        var rest = List[UInt8]()
        for i in range(consumed, len(self.read_buffer)):
            rest.append(self.read_buffer[i])
        self.read_buffer = rest^
        return got^

    def is_closed(imm self) -> Bool:
        """Return ``True`` once a CLOSE frame has been sent or received on this stream.
        """
        return self.closed

    def close(
        mut self,
        mut conn: Http2ClientConnection,
        code: UInt16 = WsCloseCode.NORMAL,
        reason: String = "",
    ) raises -> None:
        """Send a WS CLOSE frame and END_STREAM the h2 stream atomically."""
        if self.closed:
            return
        var f = WsFrame.close(code, reason)
        self.send_frame(conn, f)
