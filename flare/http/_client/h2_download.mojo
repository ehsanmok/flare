"""Incremental body reader over one HTTP/2 stream."""

from std.collections import Optional

from ...net import NetworkError
from ...http2.client import Http2ClientConnection
from ..headers import HeaderMap
from .h2_transport import _H2Transport


comptime _H2_READ_BUF: Int = 16384
"""Bytes pulled from the socket per refill."""


struct Http2Download(Movable):
    """Reads one HTTP/2 response body incrementally."""

    var _t: _H2Transport
    """The TCP or TLS transport underneath."""

    var _conn: Http2ClientConnection
    """The HTTP/2 connection driver."""

    var _sid: Int
    """Stream id of the request being read."""

    var trailers: HeaderMap
    """Trailing headers, populated at end of stream."""

    var _eos: Bool
    """Set once the stream has ended."""

    var _pending: List[UInt8]
    """Bytes read past a caller's ``max_bytes``, handed back first on the next pull."""

    def __init__(
        out self,
        var transport: _H2Transport,
        var conn: Http2ClientConnection,
        sid: Int,
    ):
        """Take ownership of a connection whose response head has landed."""
        self._t = transport^
        self._conn = conn^
        self._sid = sid
        self.trailers = HeaderMap()
        self._eos = False
        self._pending = List[UInt8]()

    def _flush(mut self) raises:
        """Write whatever the connection has queued."""
        var out = self._conn.drain()
        if len(out) > 0:
            self._t.write_all(Span[UInt8, _](out))

    def read_chunk(mut self, max_bytes: Int = 65536) raises -> List[UInt8]:
        """Pull up to ``max_bytes`` of body."""
        if len(self._pending) > 0:
            return self._take_pending(max_bytes)
        if self._eos:
            return List[UInt8]()
        while True:
            var got = self._conn.drain_body(self._sid)
            # Always flush: drain_body queued the credit return.
            self._flush()
            if len(got) > 0:
                if len(got) > max_bytes:
                    # Hand back the ceiling and keep the rest buffered in
                    # the connection by pushing it back is not possible,
                    # so slice and stash locally instead.
                    var head = List[UInt8](capacity=max_bytes)
                    for i in range(max_bytes):
                        head.append(got[i])
                    var tail = List[UInt8](capacity=len(got) - max_bytes)
                    for i in range(max_bytes, len(got)):
                        tail.append(got[i])
                    self._pushback(tail^)
                    return head^
                return got^
            var err = self._conn.stream_error(self._sid)
            if err:
                raise NetworkError(
                    "h2 streaming download: stream "
                    + String(self._sid)
                    + " reset with code "
                    + String(err.value())
                )
            if self._conn.stream_ended(self._sid):
                self._finish()
                return List[UInt8]()
            if not self._refill():
                self._finish()
                return List[UInt8]()

    def _take_pending(mut self, max_bytes: Int) -> List[UInt8]:
        """Hand back up to ``max_bytes`` of previously over-read body."""
        if len(self._pending) <= max_bytes:
            var all = self._pending^
            self._pending = List[UInt8]()
            return all^
        var head = List[UInt8](capacity=max_bytes)
        for i in range(max_bytes):
            head.append(self._pending[i])
        var rest = List[UInt8](capacity=len(self._pending) - max_bytes)
        for i in range(max_bytes, len(self._pending)):
            rest.append(self._pending[i])
        self._pending = rest^
        return head^

    def _pushback(mut self, var tail: List[UInt8]):
        """Stash bytes the caller's ceiling did not have room for."""
        self._pending = tail^

    def _finish(mut self) raises:
        """Record end of stream and capture trailers."""
        self._eos = True
        var tr = self._conn.response_trailers(self._sid)
        for i in range(len(tr)):
            self.trailers.append(tr[i].name, tr[i].value)

    def _refill(mut self) raises -> Bool:
        """Read one buffer from the socket into the connection."""
        var buf = List[UInt8](capacity=_H2_READ_BUF)
        buf.resize(_H2_READ_BUF, 0)
        var n = self._t.read(Pointer(to=buf[0]), _H2_READ_BUF)
        if n <= 0:
            return False
        self._conn.receive(Span[UInt8, _](buf)[0:n])
        self._flush()
        return True

    def cancel(mut self) raises:
        """Reset the stream so the peer stops sending."""
        if self._eos:
            return
        self._conn.cancel_stream(self._sid)
        try:
            self._flush()
        except:
            pass
        self._eos = True
