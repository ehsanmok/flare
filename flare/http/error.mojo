"""HTTP-level error types."""

from std.format import Writable, Writer


struct HttpError(Copyable, Writable):
    """Raised by ``Response.raise_for_status()`` on non-2xx responses."""

    var status: Int
    var reason: String
    var url: String

    def __init__(out self, status: Int, reason: String = "", url: String = ""):
        """Initialise an ``HttpError``."""
        self.status = status
        self.reason = reason
        self.url = url

    def write_to[W: Writer, //](self, mut writer: W):
        """Write the error description to ``writer``."""
        writer.write("HttpError: ", self.status)
        if self.reason.byte_length() > 0:
            writer.write(" ", self.reason)
        if self.url.byte_length() > 0:
            writer.write(" (", self.url, ")")


struct TooManyRedirects(Copyable, Writable):
    """Raised when a redirect chain exceeds the configured maximum."""

    var url: String
    var count: Int

    def __init__(out self, url: String, count: Int):
        """Initialise a ``TooManyRedirects`` error."""
        self.url = url
        self.count = count

    def write_to[W: Writer, //](self, mut writer: W):
        """Write the error description to ``writer``."""
        writer.write(
            "TooManyRedirects: ",
            self.count,
            " redirects at ",
            self.url,
        )
