"""UDP socket: connectionless datagrams."""

from std.ffi import c_int, c_uint, c_size_t, c_ssize_t, get_errno, ErrNo
from std.memory import stack_allocation
from std.sys.info import CompilationTarget

from std.format import Writable, Writer
from ..net import (
    SocketAddr,
    NetworkError,
    AddressInUse,
    Timeout,
)
from ..net.socket import (
    RawSocket,
    AF_INET,
    AF_INET6,
    SOCK_DGRAM,
    _build_sockaddr_in,
    _sockaddr_to_socket_addr,
)
from ..net._libc import (
    _bind,
    _sendto,
    _recvfrom,
    _setsockopt,
    _strerror,
    SOL_SOCKET,
    SO_BROADCAST,
    SOCKADDR_IN6_SIZE,
    MSG_DONTWAIT,
    IPPROTO_IP,
    IP_MTU_DISCOVER,
    IP_PMTUDISC_PROBE,
    IP_DONTFRAG,
)


# Maximum safe UDP payload — any datagram larger than this must be rejected
# before calling sendto() to avoid a silent truncation.
comptime UDP_MAX_PAYLOAD: Int = 65507

# IPv6 DF (Linux): ``IPV6_PMTUDISC_PROBE`` ignores the kernel PMTU cache.
comptime _IPPROTO_IPV6: c_int = 41
comptime _IPV6_MTU_DISCOVER: c_int = 23
comptime _IPV6_PMTUDISC_PROBE: c_int = 3


struct DatagramTooLarge(Copyable, Writable):
    """Raised when a UDP datagram exceeds the maximum allowed payload size."""

    var size: Int
    var max_size: Int

    def __init__(out self, size: Int, max_size: Int = UDP_MAX_PAYLOAD):
        """Initialise a DatagramTooLarge error."""
        self.size = size
        self.max_size = max_size

    def write_to[W: Writer](self, mut writer: W):
        """Write the error description to ``writer``."""
        writer.write(
            "DatagramTooLarge: ",
            self.size,
            " bytes (max ",
            self.max_size,
            ")",
        )


struct UdpSocket(Movable):
    """A UDP socket for sending and receiving datagrams."""

    var _socket: RawSocket
    var _local: SocketAddr

    def __init__(out self, var socket: RawSocket, local: SocketAddr):
        """Wrap an existing ``RawSocket`` (internal use only)."""
        self._socket = socket^
        self._local = local

    def __deinit__(deinit self):
        self._socket.close()

    # ── Factory ───────────────────────────────────────────────────────────────

    @staticmethod
    def bind(addr: SocketAddr, reuse_port: Bool = False) raises -> UdpSocket:
        """Create a UDP socket bound to ``addr``."""
        # The family follows the address: it was always AF_INET, so
        # binding an IPv6 address failed. And no SO_REUSEADDR: for UDP it
        # lets a second socket bind the same port and take a share of
        # its datagrams (all of them, for unicast, on some kernels).
        var family = AF_INET6 if addr.ip.is_v6() else AF_INET
        var sock = RawSocket(family, SOCK_DGRAM)
        if reuse_port:
            sock.set_reuse_port(True)

        var sa = _build_sockaddr_in(addr)
        var rc = _bind(sock.fd, sa[0], sa[1])
        sa[0].unsafe_free()

        if rc < 0:
            var e = get_errno()
            if e == ErrNo.EADDRINUSE:
                raise AddressInUse(String(addr), Int(e.value))
            raise NetworkError(
                _strerror(e.value) + " (bind " + String(addr) + ")",
                Int(e.value),
            )

        var local = sock.local_addr()
        return UdpSocket(sock^, local)

    @staticmethod
    def unbound(ipv6: Bool = False) raises -> UdpSocket:
        """Create a send-only UDP socket without binding to a specific port."""
        from ..net.address import IpAddr, SocketAddr as SA

        var sock = RawSocket(AF_INET6 if ipv6 else AF_INET, SOCK_DGRAM)
        var unspec = SA(IpAddr.unspecified(), 0)
        return UdpSocket(sock^, unspec)

    # ── Context manager ───────────────────────────────────────────────────────

    def __enter__(var self) -> UdpSocket:
        """Transfer ownership of ``self`` into the ``with`` block."""
        return self^

    # ── I/O ───────────────────────────────────────────────────────────────────

    def send_to(self, data: Span[UInt8, _], addr: SocketAddr) raises -> Int:
        """Send a datagram to ``addr``."""
        var n = len(data)
        if n > UDP_MAX_PAYLOAD:
            raise DatagramTooLarge(n)

        var sa = _build_sockaddr_in(addr)
        var sent = _sendto(
            self._socket.fd,
            data.unsafe_ptr(),
            c_size_t(n),
            c_int(0),
            sa[0],
            sa[1],
        )
        sa[0].unsafe_free()

        if sent < 0:
            var e = get_errno()
            if e == ErrNo.EAGAIN or e == ErrNo.EWOULDBLOCK:
                raise Timeout("sendto")
            raise NetworkError(_strerror(e.value) + " (sendto)", Int(e.value))
        return Int(sent)

    def try_recv_from(
        mut self, buf: Span[UInt8, _]
    ) raises -> Tuple[Int, SocketAddr]:
        """Non-blocking ``recv_from`` via ``MSG_DONTWAIT``."""
        # Sized for sockaddr_in6: a 16-byte buffer truncates an IPv6
        # sender and the decoder then reads sin6_addr past its end.
        var peer_buf = stack_allocation[Int(SOCKADDR_IN6_SIZE), UInt8]()
        for i in range(Int(SOCKADDR_IN6_SIZE)):
            peer_buf.unsafe_offset(i).unsafe_write(0)
        var peer_len = stack_allocation[1, c_uint]()
        peer_len.unsafe_write(SOCKADDR_IN6_SIZE)

        var got = _recvfrom(
            self._socket.fd,
            buf.unsafe_ptr(),
            c_size_t(len(buf)),
            MSG_DONTWAIT,
            peer_buf,
            peer_len,
        )

        if got < 0:
            var e = get_errno()
            if e == ErrNo.EAGAIN or e == ErrNo.EWOULDBLOCK:
                raise Timeout("recvfrom")
            raise NetworkError(_strerror(e.value) + " (recvfrom)", Int(e.value))

        var sender = _sockaddr_to_socket_addr(peer_buf)
        return Tuple(Int(got), sender)

    def recv_from(
        mut self, buf: Span[UInt8, _]
    ) raises -> Tuple[Int, SocketAddr]:
        """Receive a datagram, returning the byte count and sender address."""
        # Sized for sockaddr_in6: a 16-byte buffer truncates an IPv6
        # sender and the decoder then reads sin6_addr past its end.
        var peer_buf = stack_allocation[Int(SOCKADDR_IN6_SIZE), UInt8]()
        for i in range(Int(SOCKADDR_IN6_SIZE)):
            peer_buf.unsafe_offset(i).unsafe_write(0)
        var peer_len = stack_allocation[1, c_uint]()
        peer_len.unsafe_write(SOCKADDR_IN6_SIZE)

        var got = _recvfrom(
            self._socket.fd,
            buf.unsafe_ptr(),
            c_size_t(len(buf)),
            c_int(0),
            peer_buf,
            peer_len,
        )

        if got < 0:
            var e = get_errno()
            if e == ErrNo.EAGAIN or e == ErrNo.EWOULDBLOCK:
                raise Timeout("recvfrom")
            raise NetworkError(_strerror(e.value) + " (recvfrom)", Int(e.value))

        var sender = _sockaddr_to_socket_addr(peer_buf)
        return Tuple(Int(got), sender)

    # ── Options ───────────────────────────────────────────────────────────────

    def set_recv_timeout(self, ms: Int) raises:
        """Set a receive timeout via ``SO_RCVTIMEO``."""
        self._socket.set_recv_timeout(ms)

    def set_recv_buffer(self, bytes: Int) raises:
        """Request a kernel receive-buffer size via ``SO_RCVBUF``."""
        self._socket.set_recv_buffer(bytes)

    def set_send_buffer(self, bytes: Int) raises:
        """Request a kernel send-buffer size via ``SO_SNDBUF``."""
        self._socket.set_send_buffer(bytes)

    def set_ecn(self, codepoint: Int) raises:
        """Mark outgoing datagrams with the ECN ``codepoint`` (0 none, 2 ECT(0), 1 ECT(1), 3 CE; RFC 3168) and deliver received
        """
        if not CompilationTarget.is_linux():
            return
        if self._local.ip.is_v6():
            self._socket._set_int_opt(41, 66, 1)  # IPV6_RECVTCLASS
            self._socket._set_int_opt(41, 67, codepoint)  # IPV6_TCLASS
        else:
            self._socket._set_int_opt(0, 13, 1)  # IP_RECVTOS
            self._socket._set_int_opt(0, 1, codepoint)  # IP_TOS

    def set_broadcast(self, enabled: Bool) raises:
        """Enable or disable sending to broadcast addresses."""
        self._socket._set_bool_opt(SOL_SOCKET, SO_BROADCAST, enabled)

    def try_set_dont_fragment(mut self) -> Bool:
        """Put the don't-fragment bit on every datagram this socket sends, when the platform provides a control for it.
        """
        if self._socket.family == AF_INET:
            return self._try_set_ipv4_dont_fragment()
        if self._socket.family != AF_INET6:
            return True
        var ipv4 = self._try_set_ipv4_dont_fragment()
        comptime if CompilationTarget.is_linux():
            try:
                self._socket._set_int_opt(
                    _IPPROTO_IPV6,
                    _IPV6_MTU_DISCOVER,
                    Int(_IPV6_PMTUDISC_PROBE),
                )
                return ipv4
            except:
                pass
        return False

    def _try_set_ipv4_dont_fragment(mut self) -> Bool:
        """Apply the IPv4 don't-fragment control, if the platform has one."""
        comptime if CompilationTarget.is_linux():
            try:
                self._socket._set_int_opt(
                    IPPROTO_IP, IP_MTU_DISCOVER, Int(IP_PMTUDISC_PROBE)
                )
                return True
            except:
                pass
        try:
            self._socket._set_int_opt(IPPROTO_IP, IP_DONTFRAG, 1)
            return True
        except:
            return False

    def local_addr(self) -> SocketAddr:
        """Return the local address the socket is bound to."""
        return self._local

    def fd(self) -> Int:
        """Return the underlying socket file descriptor."""
        return Int(self._socket.fd)

    def close(mut self):
        """Close the socket. Idempotent."""
        self._socket.close()
