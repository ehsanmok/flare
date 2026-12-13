"""IP address and socket address types."""

from std.format import Writable, Writer
from std.memory import Pointer, stack_allocation
from std.ffi import external_call, c_int, c_uint, c_char, CStringSpan

from ._libc import AF_INET, AF_INET6, _inet_pton


struct IpAddr(Copyable, Equatable, ImplicitlyCopyable, Writable):
    """An IP address: either IPv4 or IPv6."""

    var _addr: String
    var _is_v6: Bool

    def __init__(out self, addr: String, is_v6: Bool):
        """Construct an ``IpAddr`` directly from a pre-validated string."""
        self._addr = addr
        self._is_v6 = is_v6

    # ── Factories ─────────────────────────────────────────────────────────────

    @staticmethod
    def parse(s: String) raises -> IpAddr:
        """Parse and validate an IP address string."""
        from .error import AddressParseError

        if s == "":
            raise AddressParseError(s)

        # Security: reject any string containing bytes that are invalid in a
        # hostname — null bytes, CR, LF, or '@'. Without this check a caller
        # could pass "127.0.0.1\x00evil" and inet_pton would silently parse only
        # the part before the null, resolving a different address than requested.
        var s_bytes = s.as_bytes()
        for b in s_bytes:
            if (
                b == 0
                or b == UInt8(0x0A)
                or b == UInt8(0x0D)
                or b == UInt8(ord("@"))
            ):
                raise AddressParseError(s)

        # Try IPv4 first
        var ip4 = stack_allocation[4, UInt8]()
        for i in range(4):
            ip4.unsafe_offset(i).unsafe_write(0)
        if _inet_pton(AF_INET, s, ip4) == 1:
            var ntop = stack_allocation[64, UInt8]()
            for i in range(64):
                ntop.unsafe_offset(i).unsafe_write(0)
            _ = external_call["inet_ntop", Pointer[UInt8, MutUntrackedOrigin]](
                AF_INET,
                ip4.unsafe_bitcast[NoneType](),
                ntop.unsafe_bitcast[c_char](),
                c_uint(64),
            )
            if ntop[unsafe_offset=0] == 0:
                raise AddressParseError(s)
            return IpAddr(
                String(
                    StringSlice(
                        unsafe_from_utf8=CStringSpan(
                            unsafe_from_ptr=ntop.unsafe_bitcast[c_char]()
                        )
                    )
                ),
                False,
            )

        # Try IPv6
        var ip6 = stack_allocation[16, UInt8]()
        for i in range(16):
            ip6.unsafe_offset(i).unsafe_write(0)
        if _inet_pton(AF_INET6, s, ip6) == 1:
            var ntop = stack_allocation[64, UInt8]()
            for i in range(64):
                ntop.unsafe_offset(i).unsafe_write(0)
            _ = external_call["inet_ntop", Pointer[UInt8, MutUntrackedOrigin]](
                AF_INET6,
                ip6.unsafe_bitcast[NoneType](),
                ntop.unsafe_bitcast[c_char](),
                c_uint(64),
            )
            if ntop[unsafe_offset=0] == 0:
                raise AddressParseError(s)
            return IpAddr(
                String(
                    StringSlice(
                        unsafe_from_utf8=CStringSpan(
                            unsafe_from_ptr=ntop.unsafe_bitcast[c_char]()
                        )
                    )
                ),
                True,
            )

        raise AddressParseError(s)

    @staticmethod
    def localhost() -> IpAddr:
        """Return the IPv4 loopback address ``127.0.0.1``."""
        return IpAddr("127.0.0.1", False)

    @staticmethod
    def localhost_v6() -> IpAddr:
        """Return the IPv6 loopback address ``::1``."""
        return IpAddr("::1", True)

    @staticmethod
    def unspecified() -> IpAddr:
        """Return the IPv4 wildcard address ``0.0.0.0`` (all interfaces)."""
        return IpAddr("0.0.0.0", False)

    @staticmethod
    def unspecified_v6() -> IpAddr:
        """Return the IPv6 wildcard address ``::`` (all interfaces)."""
        return IpAddr("::", True)

    # ── Predicates ───────────────────────────────────────────────────────────

    def is_v4(self) -> Bool:
        """Return ``True`` if this is an IPv4 address."""
        return not self._is_v6

    def is_v6(self) -> Bool:
        """Return ``True`` if this is an IPv6 address."""
        return self._is_v6

    def is_loopback(self) -> Bool:
        """Return ``True`` if this is a loopback address."""
        if self._is_v6:
            return self._addr == "::1"
        return self._addr.startswith("127.")

    def is_unspecified(self) -> Bool:
        """Return ``True`` if this is the wildcard/unspecified address."""
        if self._is_v6:
            return self._addr == "::"
        return self._addr == "0.0.0.0"

    def is_private(self) -> Bool:
        """Return ``True`` if this is an RFC 1918 private address."""
        if self._is_v6:
            return False
        if self._addr.startswith("10.") or self._addr.startswith("192.168."):
            return True
        if self._addr.startswith("172."):
            return _is_172_private(self._addr)
        return False

    def is_multicast(self) -> Bool:
        """Return ``True`` if this is a multicast address."""
        if self._is_v6:
            return (
                self._addr.startswith("ff")
                and _find_char(self._addr, UInt8(ord(":"))) == 4
            )
        var dot = _find_char(self._addr, UInt8(ord(".")))
        if dot < 0:
            return False
        var bytes = self._addr.as_bytes()
        # Parse first octet manually to avoid raises from atol
        var octet: Int = 0
        for i in range(dot):
            octet = octet * 10 + Int(bytes[i]) - Int(UInt8(ord("0")))
        return octet >= 224 and octet <= 239

    # ── Equality ──────────────────────────────────────────────────────────────

    def __eq__(self, other: IpAddr) -> Bool:
        """Return ``True`` if both addresses have the same family and string."""
        return self._is_v6 == other._is_v6 and self._addr == other._addr

    def __ne__(self, other: IpAddr) -> Bool:
        """Return ``True`` if the addresses differ."""
        return not self.__eq__(other)

    # ── Display ───────────────────────────────────────────────────────────────

    def write_to[W: Writer](self, mut writer: W):
        """Write the canonical address string to ``writer``."""
        writer.write(self._addr)


# ── Module-private helpers ────────────────────────────────────────────────────


def _is_172_private(addr: String) -> Bool:
    """Return ``True`` for ``172.16`` – ``172.31``."""
    var start = 4  # skip "172."
    var dot = _find_char_from(addr, UInt8(ord(".")), start)
    if dot < 0:
        return False
    # Parse second octet manually (avoids raises from atol)
    var bytes = addr.as_bytes()
    var octet: Int = 0
    for i in range(start, dot):
        octet = octet * 10 + Int(bytes[i]) - Int(UInt8(ord("0")))
    return octet >= 16 and octet <= 31


def _find_char(s: String, ch: UInt8) -> Int:
    """Return the index of the first occurrence of byte ``ch`` in ``s``, or -1.
    """
    var bytes = s.as_bytes()
    for i in range(len(bytes)):
        if bytes[i] == ch:
            return i
    return -1


def _find_char_from(s: String, ch: UInt8, start: Int) -> Int:
    """Return the index of the first ``ch`` byte at or after ``start``, or -1.
    """
    var bytes = s.as_bytes()
    for i in range(start, len(bytes)):
        if bytes[i] == ch:
            return i
    return -1


struct SocketAddr(Copyable, Equatable, ImplicitlyCopyable, Writable):
    """A socket address: an IP address combined with a port number."""

    var ip: IpAddr
    var port: UInt16

    def __init__(out self, ip: IpAddr, port: UInt16):
        """Initialise a ``SocketAddr``."""
        self.ip = ip.copy()
        self.port = port

    @staticmethod
    def localhost(port: UInt16) -> SocketAddr:
        """Return ``SocketAddr("127.0.0.1", port)``."""
        return SocketAddr(IpAddr.localhost(), port)

    @staticmethod
    def unspecified(port: UInt16) -> SocketAddr:
        """Return ``SocketAddr("0.0.0.0", port)`` — bind on all interfaces."""
        return SocketAddr(IpAddr.unspecified(), port)

    @staticmethod
    def parse(s: String) raises -> SocketAddr:
        """Parse a ``"host:port"`` or ``"[ipv6]:port"`` string."""
        from .error import AddressParseError

        if s == "":
            raise AddressParseError(s)

        # Security: reject injection characters before any parsing.
        # CRLF in a socket address string can corrupt log output or HTTP headers
        # that embed the address (e.g. "Location: http://HOST/").
        var s_bytes = s.as_bytes()
        for b in s_bytes:
            if b == 0 or b == 0x0A or b == 0x0D:
                raise AddressParseError(s)

        if s.startswith("["):
            var close = _find_char(s, UInt8(ord("]")))
            var sbytes = s.as_bytes()
            if (
                close < 0
                or close + 1 >= len(sbytes)
                or sbytes[close + 1] != UInt8(ord(":"))
            ):
                raise AddressParseError(s)
            var ip = IpAddr.parse(String(unsafe_from_utf8=sbytes[1:close]))
            return SocketAddr(ip, _parse_port_strict(s, sbytes[close + 2 :]))
        else:
            var colon = _find_char(s, UInt8(ord(":")))
            if colon < 0:
                raise AddressParseError(s)
            var sbytes = s.as_bytes()
            var ip = IpAddr.parse(String(unsafe_from_utf8=sbytes[:colon]))
            return SocketAddr(ip, _parse_port_strict(s, sbytes[colon + 1 :]))

    # ── Equality ──────────────────────────────────────────────────────────────

    def __eq__(self, other: SocketAddr) -> Bool:
        """Return ``True`` if IP and port both match."""
        return self.ip == other.ip and self.port == other.port

    def __ne__(self, other: SocketAddr) -> Bool:
        """Return ``True`` if IP or port differ."""
        return not self.__eq__(other)

    # ── Display ───────────────────────────────────────────────────────────────

    def write_to[W: Writer](self, mut writer: W):
        """Write ``"ip:port"`` or ``"[ip]:port"`` to ``writer``."""
        if self.ip.is_v6():
            writer.write("[", self.ip, "]:", self.port)
        else:
            writer.write(self.ip, ":", self.port)


def _parse_port_strict(whole: String, digits: Span[UInt8, _]) raises -> UInt16:
    """Parse a port: one to five ASCII digits, at most 65535."""
    from .error import AddressParseError

    if len(digits) == 0 or len(digits) > 5:
        raise AddressParseError(whole)
    var v = 0
    for b in digits:
        if b < UInt8(ord("0")) or b > UInt8(ord("9")):
            raise AddressParseError(whole)
        v = v * 10 + Int(b - UInt8(ord("0")))
    if v > 65535:
        raise AddressParseError(whole)
    return UInt16(v)
