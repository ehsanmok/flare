"""Typed network errors for flare."""

from std.format import Writable, Writer


struct NetworkError(Copyable, Writable):
    """Generic network error — a catch-all for OS errors without a more specific typed variant.
    """

    var message: String
    var code: Int

    def __init__(out self, message: String, code: Int = 0):
        """Initialise a NetworkError."""
        self.message = message
        self.code = code

    def write_to[W: Writer](self, mut writer: W):
        """Write a one-line description to ``writer``."""
        writer.write("NetworkError")
        if self.code != 0:
            writer.write("(errno ", self.code, ")")
        writer.write(": ", self.message)


struct ConnectionRefused(Copyable, Writable):
    """Raised when a TCP ``connect()`` fails with ``ECONNREFUSED``."""

    var addr: String
    var code: Int

    def __init__(out self, addr: String, code: Int = 0):
        self.addr = addr
        self.code = code

    def write_to[W: Writer](self, mut writer: W):
        """Write ``"ConnectionRefused: addr"`` to ``writer``."""
        writer.write("ConnectionRefused: ", self.addr)


struct ConnectionTimeout(Copyable, Writable):
    """Raised when a TCP ``connect()`` times out (``ETIMEDOUT``)."""

    var addr: String
    var code: Int

    def __init__(out self, addr: String, code: Int = 0):
        self.addr = addr
        self.code = code

    def write_to[W: Writer](self, mut writer: W):
        """Write ``"ConnectionTimeout: addr"`` to ``writer``."""
        writer.write("ConnectionTimeout: ", self.addr)


struct ConnectionReset(Copyable, Writable):
    """Raised when the peer forcibly closes a connection (``ECONNRESET``)."""

    var addr: String
    var code: Int

    def __init__(out self, addr: String, code: Int = 0):
        self.addr = addr
        self.code = code

    def write_to[W: Writer](self, mut writer: W):
        """Write a description to ``writer``."""
        writer.write("ConnectionReset: ", self.addr)


struct AddressInUse(Copyable, Writable):
    """Raised when ``bind()`` fails because the port is in use (``EADDRINUSE``).
    """

    var addr: String
    var code: Int

    def __init__(out self, addr: String, code: Int = 0):
        self.addr = addr
        self.code = code

    def write_to[W: Writer](self, mut writer: W):
        """Write a description to ``writer``."""
        writer.write("AddressInUse: ", self.addr)


struct AddressParseError(Copyable, Writable):
    """Raised when an address string cannot be parsed."""

    var input: String

    def __init__(out self, input: String):
        self.input = input

    def write_to[W: Writer](self, mut writer: W):
        """Write a description to ``writer``."""
        writer.write("AddressParseError: invalid address '", self.input, "'")


struct BrokenPipe(Copyable, Writable):
    """Raised on write to a connection whose read end is closed (``EPIPE``)."""

    var addr: String
    var code: Int

    def __init__(out self, addr: String = "", code: Int = 0):
        self.addr = addr
        self.code = code

    def write_to[W: Writer](self, mut writer: W):
        """Write a description to ``writer``."""
        writer.write("BrokenPipe")
        if self.addr != "":
            writer.write(": ", self.addr)


struct Timeout(Copyable, Writable):
    """Raised when a blocking I/O operation exceeds its timeout."""

    var op: String
    var ms: Int

    def __init__(out self, op: String, ms: Int = 0):
        """Initialise a Timeout error."""
        self.op = op
        self.ms = ms

    def write_to[W: Writer](self, mut writer: W):
        """Write ``"Timeout: op"`` to ``writer``."""
        writer.write("Timeout: ", self.op)
        if self.ms > 0:
            writer.write(" (", self.ms, " ms)")


struct DnsError(Copyable, Writable):
    """Raised when DNS resolution fails."""

    var host: String
    var code: Int
    var reason: String

    def __init__(out self, host: String, code: Int = 0, reason: String = ""):
        self.host = host
        self.code = code
        self.reason = reason

    def write_to[W: Writer](self, mut writer: W):
        """Write ``"DnsError(host): reason"`` to ``writer``."""
        writer.write("DnsError(", self.host, "): ", self.reason)
