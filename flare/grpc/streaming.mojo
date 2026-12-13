"""gRPC streaming calls over a long-lived HTTP/2 stream."""

from std.collections import List, Optional
from std.collections.span import Span

from ..http2.client import Http2ClientConnection
from ..http2.hpack import HpackHeader
from ..http.url import Url
from ..net import NetworkError
from ..http._client.h2_transport import _H2Transport
from .framing import decode_grpc_message, encode_grpc_message
from .metadata import GrpcMetadata
from .status import (
    GRPC_STATUS_OK,
    GRPC_STATUS_UNKNOWN,
    GrpcStatus,
    grpc_message_decode,
)

comptime _READ_BUF_SIZE: Int = 16384


def _hdr_value(hdrs: List[HpackHeader], name: String) -> String:
    for i in range(len(hdrs)):
        if hdrs[i].name == name:
            return hdrs[i].value
    return String("")


def _status_from_headers(hdrs: List[HpackHeader]) -> GrpcStatus:
    var code_str = _hdr_value(hdrs, "grpc-status")
    var msg = grpc_message_decode(_hdr_value(hdrs, "grpc-message"))
    var code = GRPC_STATUS_UNKNOWN
    if code_str.byte_length() > 0:
        try:
            code = Int(code_str)
        except:
            code = GRPC_STATUS_UNKNOWN
    if code == GRPC_STATUS_OK:
        return GrpcStatus.ok()
    return GrpcStatus.err(code, msg)


struct _GrpcStreamCore(Movable):
    """Shared H2 read-pump + incremental LPM decoder for server & bidi streams.
    """

    var t: _H2Transport
    var conn: Http2ClientConnection
    var sid: Int
    var lpm: List[UInt8]
    var rbuf: List[UInt8]

    def __init__(
        out self, var t: _H2Transport, var conn: Http2ClientConnection, sid: Int
    ):
        self.t = t^
        self.conn = conn^
        self.sid = sid
        self.lpm = List[UInt8]()
        self.rbuf = List[UInt8](capacity=_READ_BUF_SIZE)

    def _try_decode(mut self) raises -> Optional[List[UInt8]]:
        if len(self.lpm) < 5:
            return None
        var dec = decode_grpc_message(Span[UInt8, _](self.lpm))
        if dec.needs_more:
            return None
        var payload = dec.message.payload.copy()
        var rem = len(self.lpm) - dec.consumed
        if rem == 0:
            self.lpm.clear()
        else:
            var ptr = self.lpm.unsafe_ptr()
            for i in range(rem):
                ptr[unsafe_offset=i] = ptr[unsafe_offset=dec.consumed + i]
            self.lpm.resize(unsafe_uninit_length=rem)
        return Optional[List[UInt8]](payload^)

    def _pump(mut self) raises -> Bool:
        var out = self.conn.drain()
        if len(out) > 0:
            self.t.write_all(Span[UInt8, _](out))
        self.rbuf.resize(unsafe_uninit_length=_READ_BUF_SIZE)
        var n = self.t.read(self.rbuf.unsafe_ptr(), _READ_BUF_SIZE)
        if n == 0:
            return False
        self.conn.receive(
            Span[UInt8, _](unsafe_ptr=self.rbuf.unsafe_ptr(), length=n)
        )
        var ack = self.conn.drain()
        if len(ack) > 0:
            self.t.write_all(Span[UInt8, _](ack))
        return True

    def recv(mut self, tag: String) raises -> Optional[List[UInt8]]:
        while True:
            var msg = self._try_decode()
            if msg:
                return msg^
            var chunk = self.conn.drain_body(self.sid)
            if len(chunk) > 0:
                self.lpm.extend(Span[UInt8, _](chunk))
                continue
            var err = self.conn.stream_error(self.sid)
            if err:
                raise NetworkError(
                    "grpc("
                    + tag
                    + "): peer sent RST_STREAM (error code "
                    + String(err.value())
                    + ")"
                )
            if self.conn.stream_ended(self.sid):
                return None
            if not self._pump():
                var tail = self.conn.drain_body(self.sid)
                if len(tail) > 0:
                    self.lpm.extend(Span[UInt8, _](tail))
                    continue
                if self.conn.stream_ended(self.sid):
                    return None
                raise NetworkError(
                    "grpc(" + tag + "): connection closed mid-stream"
                )

    def status(mut self) raises -> GrpcStatus:
        var hdrs = self.conn.response_headers(self.sid)
        var st = _status_from_headers(hdrs)
        self.conn.discard_stream(self.sid)
        return st^

    def close(mut self):
        self.t.close()


struct GrpcServerStream(Movable):
    """A live server-streaming RPC: pull reply messages one at a time."""

    var _core: _GrpcStreamCore
    var _ended: Bool

    def __init__(
        out self, var t: _H2Transport, var conn: Http2ClientConnection, sid: Int
    ):
        self._core = _GrpcStreamCore(t^, conn^, sid)
        self._ended = False

    def recv(mut self) raises -> Optional[List[UInt8]]:
        var res = self._core.recv("server-stream")
        if not res:
            self._ended = True
        return res^

    def status(mut self) raises -> GrpcStatus:
        return self._core.status()

    def close(mut self):
        self._core.close()


struct GrpcBidiStream(Movable):
    """A live client-streaming or bidirectional RPC."""

    var _core: _GrpcStreamCore
    var _send_closed: Bool

    def __init__(
        out self, var t: _H2Transport, var conn: Http2ClientConnection, sid: Int
    ):
        self._core = _GrpcStreamCore(t^, conn^, sid)
        self._send_closed = False

    def send(mut self, message: Span[UInt8, _]) raises:
        if self._send_closed:
            raise NetworkError("grpc(client-stream): send after close_send()")
        var frame = List[UInt8]()
        encode_grpc_message(message, frame)
        self._core.conn.send_data(self._core.sid, Span[UInt8, _](frame), False)
        var out = self._core.conn.drain()
        if len(out) > 0:
            self._core.t.write_all(Span[UInt8, _](out))

    def close_send(mut self) raises:
        if self._send_closed:
            return
        var empty = List[UInt8]()
        self._core.conn.send_data(self._core.sid, Span[UInt8, _](empty), True)
        var out = self._core.conn.drain()
        if len(out) > 0:
            self._core.t.write_all(Span[UInt8, _](out))
        self._send_closed = True

    def recv(mut self) raises -> Optional[List[UInt8]]:
        return self._core.recv("bidi")

    def status(mut self) raises -> GrpcStatus:
        return self._core.status()

    def close(mut self):
        self._core.close()


def _grpc_request_headers(
    metadata: GrpcMetadata,
) raises -> List[HpackHeader]:
    var hh = List[HpackHeader]()
    hh.append(HpackHeader("content-type", "application/grpc+proto"))
    hh.append(HpackHeader("te", "trailers"))
    hh.append(HpackHeader("grpc-encoding", "identity"))
    hh.append(HpackHeader("grpc-accept-encoding", "identity"))
    var entries = metadata.entries()
    for i in range(len(entries)):
        if entries[i].is_binary:
            continue
        var key = entries[i].key
        var val = String(unsafe_from_utf8=Span[UInt8, _](entries[i].value))
        hh.append(HpackHeader(key.lower(), val^))
    return hh^


def _authority(u: Url) -> String:
    var a = u.host
    if (u.scheme == "http" and u.port != 80) or (
        u.scheme == "https" and u.port != 443
    ):
        a = a + ":" + String(Int(u.port))
    return a^
