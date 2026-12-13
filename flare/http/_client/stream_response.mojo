"""One streaming response type over HTTP/1.1, HTTP/2 and HTTP/3."""

from std.collections import Optional

from ...runtime.pool import Pool
from ..error import HttpError
from ..headers import HeaderMap
from .download import HttpDownload
from .h2_download import Http2Download
from .h2_transport import _H2Transport
from .h3_download import Http3Download


comptime _DEFAULT_READ_ALL_LIMIT: Int = 16 * 1024 * 1024
"""Default ceiling for :meth:`HttpStreamResponse.read_all`."""


struct HttpStreamResponse(Movable):
    """A response whose body is pulled incrementally, on any wire."""

    var status: Int
    """HTTP status code from the response head."""

    var reason: String
    """Reason phrase. Empty on HTTP/2 and HTTP/3, which do not send one."""

    var headers: HeaderMap
    """Response headers, lowercased."""

    var trailers: HeaderMap
    """Trailing headers."""

    var _wire: String
    """``"http/1.1"``, ``"h2"`` or ``"h3"`` -- the wire this was served on, after negotiation."""

    var _h1_addr: Int
    """Pool cell holding the HTTP/1.1 reader, or 0."""

    var _h2_addr: Int
    """Pool cell holding the HTTP/2 reader, or 0."""

    var _h3_addr: Int
    """Pool cell holding the HTTP/3 reader, or 0."""

    var _done: Bool
    """Set once a read has reported end of stream."""

    def __init__(
        out self,
        status: Int,
        var reason: String,
        var headers: HeaderMap,
        var wire: String,
        h1_addr: Int = 0,
        h2_addr: Int = 0,
        h3_addr: Int = 0,
    ):
        """Wrap a head and exactly one backend cell."""
        self.status = status
        self.reason = reason^
        self.headers = headers^
        self.trailers = HeaderMap()
        self._wire = wire^
        self._h1_addr = h1_addr
        self._h2_addr = h2_addr
        self._h3_addr = h3_addr
        self._done = False

    def __deinit__(deinit self):
        Pool[HttpDownload[_H2Transport]].free(self._h1_addr)
        Pool[Http2Download].free(self._h2_addr)
        Pool[Http3Download].free(self._h3_addr)

    def protocol(self) -> String:
        """The wire this response was served on."""
        return self._wire

    def header(self, name: String) -> String:
        """Look up one response header, case-insensitively."""
        return self.headers.get(name)

    def ok(self) -> Bool:
        """Whether the status is 2xx."""
        return self.status >= 200 and self.status < 300

    def raise_for_status(self) raises:
        """Raise unless the status is 2xx."""
        if not self.ok():
            raise HttpError(self.status, self.reason)

    def done(self) -> Bool:
        """Whether the body has reached end of stream."""
        return self._done

    def read_chunk(mut self, max_bytes: Int = 65536) raises -> List[UInt8]:
        """Pull up to ``max_bytes`` more bytes of the body."""
        if max_bytes <= 0:
            raise Error("HttpStreamResponse.read_chunk: max_bytes must be > 0")
        if self._done:
            return List[UInt8]()
        var out: List[UInt8]
        if self._h1_addr != 0:
            out = (
                Pool[HttpDownload[_H2Transport]]
                .get_ptr(self._h1_addr)[]
                .read_chunk(max_bytes)
            )
            if len(out) == 0:
                self.trailers = (
                    Pool[HttpDownload[_H2Transport]]
                    .get_ptr(self._h1_addr)[]
                    .trailers.copy()
                )
        elif self._h2_addr != 0:
            ref d2 = Pool[Http2Download].get_ptr(self._h2_addr)[]
            out = d2.read_chunk(max_bytes)
            if len(out) == 0:
                self.trailers = d2.trailers.copy()
        elif self._h3_addr != 0:
            ref d3 = Pool[Http3Download].get_ptr(self._h3_addr)[]
            out = d3.read_chunk(max_bytes)
            if len(out) == 0:
                self.trailers = d3.trailers.copy()
        else:
            return List[UInt8]()
        if len(out) == 0:
            self._done = True
        return out^

    def read_all(
        mut self, limit: Int = _DEFAULT_READ_ALL_LIMIT
    ) raises -> List[UInt8]:
        """Read the whole remaining body into memory."""
        var acc = List[UInt8]()
        while True:
            var chunk = self.read_chunk(65536)
            if len(chunk) == 0:
                break
            if len(acc) + len(chunk) > limit:
                raise Error(
                    "HttpStreamResponse.read_all: body exceeds "
                    + String(limit)
                    + " bytes; use read_chunk for a body this size"
                )
            acc.extend(chunk^)
        return acc^

    def close(mut self):
        """Release the connection and cancel the stream if incomplete."""
        if self._h2_addr != 0:
            try:
                Pool[Http2Download].get_ptr(self._h2_addr)[].cancel()
            except:
                pass
        if self._h3_addr != 0:
            try:
                Pool[Http3Download].get_ptr(self._h3_addr)[].cancel()
            except:
                pass
        Pool[HttpDownload[_H2Transport]].free(self._h1_addr)
        Pool[Http2Download].free(self._h2_addr)
        Pool[Http3Download].free(self._h3_addr)
        self._h1_addr = 0
        self._h2_addr = 0
        self._h3_addr = 0
        self._done = True
