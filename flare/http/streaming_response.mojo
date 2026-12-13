"""Streaming response with a parametric body type."""

from .body import Body
from .headers import HeaderMap


struct StreamingResponse[B: Body](Movable):
    """An HTTP/1.1 response whose body is produced incrementally."""

    var status: Int
    var reason: String
    var headers: HeaderMap
    var version: String
    var body: Self.B
    var trailers: HeaderMap
    """Trailer fields emitted after the chunked body (RFC 7230 §4.1.2)."""

    def __init__(
        out self,
        status: Int,
        var body: Self.B,
        reason: String = "",
        version: String = "HTTP/1.1",
    ):
        """Construct a streaming response."""
        self.status = status
        self.reason = reason
        self.headers = HeaderMap()
        self.version = version
        self.body = body^
        self.trailers = HeaderMap()

    def ok(self) -> Bool:
        """Return True if the status code is 2xx."""
        return self.status >= 200 and self.status < 300

    def is_redirect(self) -> Bool:
        """Return True if the status code is a redirect (3xx)."""
        return self.status >= 300 and self.status < 400

    def is_client_error(self) -> Bool:
        """Return True if the status code is a client error (4xx)."""
        return self.status >= 400 and self.status < 500

    def is_server_error(self) -> Bool:
        """Return True if the status code is a server error (5xx)."""
        return self.status >= 500 and self.status < 600
