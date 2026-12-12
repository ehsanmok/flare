"""UDP socket: connectionless datagrams.

``UdpSocket`` wraps a ``RawSocket`` in ``SOCK_DGRAM`` mode and exposes
``send_to`` / ``recv_from`` operations. Use ``bind()`` for a receiving
socket and ``unbound()`` for a send-only socket.

Platform notes:
- Maximum UDP payload: 65507 bytes (65535 − 8-byte UDP header − 20-byte
  IP header). Larger datagrams must be rejected by the caller.
- ``SO_BROADCAST`` must be explicitly enabled to send to broadcast
  addresses (e.g. ``255.255.255.255``).
"""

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
    """Raised when a UDP datagram exceeds the maximum allowed payload size.

    Fields:
        size: The datagram size in bytes that was rejected.
        max_size: The platform maximum (``65507`` bytes).

    Example:
        ```mojo
        raise DatagramTooLarge(70000)
        ```
    """

    var size: Int
    var max_size: Int

    def __init__(out self, size: Int, max_size: Int = UDP_MAX_PAYLOAD):
        """Initialise a DatagramTooLarge error.

        Args:
            size: The requested datagram size.
            max_size: The allowed maximum. Defaults to ``65507``.
        """
        self.size = size
        self.max_size = max_size

    def write_to[W: Writer](self, mut writer: W):
        """Write the error description to ``writer``.

        Args:
            writer: Destination writer.
        """
        writer.write(
            "DatagramTooLarge: ",
            self.size,
            " bytes (max ",
            self.max_size,
            ")",
        )


struct UdpSocket(Movable):
    """A UDP socket for sending and receiving datagrams.

    ``UdpSocket`` is ``Movable`` but not ``Copyable`` — a socket file
    descriptor cannot be shared without tracking both copies.

    Use ``bind()`` to receive datagrams from any sender, or ``unbound()``
    to create a send-only socket that the OS assigns a source port to.

    Thread safety:
        Not thread-safe .

    Example:
        ```mojo
        from flare.udp import UdpSocket
        from flare.net import SocketAddr

        # Receiver
        var recv = UdpSocket.bind(SocketAddr.localhost(5000))
        var buf = List[UInt8]()
        buf.resize(1024, 0)
        var (n, from_addr) = recv.recv_from(Span[UInt8, _](buf))
        print("received", n, "bytes from", String(from_addr))

        # Sender
        var sender = UdpSocket.unbound()
        sender.send_to("hello".as_bytes(), SocketAddr.localhost(5000))
        ```
    """

    var _socket: RawSocket
    var _local: SocketAddr

    def __init__(out self, var socket: RawSocket, local: SocketAddr):
        """Wrap an existing ``RawSocket`` (internal use only).

        Args:
            socket: An open UDP socket (ownership transferred).
            local: The bound address; use ``SocketAddr(IpAddr.unspecified(), 0)``
                    for an unbound socket.

        Safety:
            The caller must not use ``socket`` after this constructor.
        """
        self._socket = socket^
        self._local = local

    def __deinit__(deinit self):
        self._socket.close()

    # ── Factory ───────────────────────────────────────────────────────────────

    @staticmethod
    def bind(addr: SocketAddr, reuse_port: Bool = False) raises -> UdpSocket:
        """Create a UDP socket bound to ``addr``.

        After this call, ``recv_from()`` will receive datagrams sent to
        the bound address.

        Args:
            addr: The local address to bind. Use port ``0`` for an
                  OS-assigned ephemeral port.
            reuse_port: Set ``SO_REUSEPORT`` first, so several sockets
                  of this user can bind the port and the kernel spreads
                  flows across them by 4-tuple (a multi-worker server).

        Returns:
            A bound ``UdpSocket``.

        Raises:
            AddressInUse: If the port is already in use.
            NetworkError: For any other OS bind error.

        Example:
            ```mojo
            var s = UdpSocket.bind(SocketAddr.localhost(5000))
            ```
        """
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
        """Create a send-only UDP socket without binding to a specific port.

        The OS assigns an ephemeral source port on the first ``send_to()``.
        ``ipv6`` picks an AF_INET6 socket, needed to send to IPv6
        destinations.

        Returns:
            An unbound ``UdpSocket``.

        Raises:
            NetworkError: If ``socket(2)`` fails.

        Example:
            ```mojo
            var s = UdpSocket.unbound()
            var n = s.send_to("hello".as_bytes(), SocketAddr.localhost(5000))
            ```
        """
        from ..net.address import IpAddr, SocketAddr as SA

        var sock = RawSocket(AF_INET6 if ipv6 else AF_INET, SOCK_DGRAM)
        var unspec = SA(IpAddr.unspecified(), 0)
        return UdpSocket(sock^, unspec)

    # ── Context manager ───────────────────────────────────────────────────────

    def __enter__(var self) -> UdpSocket:
        """Transfer ownership of ``self`` into the ``with`` block.

        Returns:
            This ``UdpSocket`` (moved).
        """
        return self^

    # ── I/O ───────────────────────────────────────────────────────────────────

    def send_to(self, data: Span[UInt8, _], addr: SocketAddr) raises -> Int:
        """Send a datagram to ``addr``.

        Args:
            data: The payload bytes to send.
            addr: The destination socket address.

        Returns:
            Number of bytes sent (equals ``len(data)`` for UDP or raises).

        Raises:
            DatagramTooLarge: If ``len(data) > 65507``.
            NetworkError: For any OS send error.

        Example:
            ```mojo
            var n = s.send_to("hello".as_bytes(), SocketAddr.localhost(9000))
            ```
        """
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
        """Non-blocking ``recv_from`` via ``MSG_DONTWAIT``.

        Identical to :meth:`recv_from` but never blocks: raises
        :class:`Timeout` immediately when the socket queue is empty
        (``EAGAIN`` / ``EWOULDBLOCK``). Used to drain a burst of
        queued datagrams in one reactor tick without touching
        ``SO_RCVTIMEO`` per call.
        """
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
        """Receive a datagram, returning the byte count and sender address.

        Blocks until a datagram arrives or a timeout expires.

        Args:
            buf: Destination span; at most ``len(buf)`` bytes are written.
                 For UDP, this should be large enough for the expected
                 datagram (up to 65507 bytes).

        Returns:
            ``(n, sender_addr)`` where ``n`` is the number of bytes received.

        Raises:
            Timeout: If a recv timeout was set and expired.
            NetworkError: For any other OS error.

        Example:
            ```mojo
            var buf = List[UInt8]()
            buf.resize(1024, 0)
            var (n, sender) = s.recv_from(Span[UInt8, _](buf))
            print("got", n, "bytes from", String(sender))
            ```
        """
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
        """Set a receive timeout via ``SO_RCVTIMEO``.

        After the timeout expires, ``recv_from()`` raises ``Timeout``.

        Args:
            ms: Timeout in milliseconds. 0 disables the timeout.

        Raises:
            NetworkError: If ``setsockopt(2)`` fails.
        """
        self._socket.set_recv_timeout(ms)

    def set_recv_buffer(self, bytes: Int) raises:
        """Request a kernel receive-buffer size via ``SO_RCVBUF``.

        The kernel doubles the request and clamps it to
        ``net.core.rmem_max``; the effective size may be smaller. A
        multi-MB buffer absorbs datagram bursts so the kernel does not
        drop packets between reactor ticks under load.

        Args:
            bytes: Requested receive-buffer size in bytes.

        Raises:
            NetworkError: If ``setsockopt(2)`` fails.
        """
        self._socket.set_recv_buffer(bytes)

    def set_send_buffer(self, bytes: Int) raises:
        """Request a kernel send-buffer size via ``SO_SNDBUF``.

        Args:
            bytes: Requested send-buffer size in bytes.

        Raises:
            NetworkError: If ``setsockopt(2)`` fails.
        """
        self._socket.set_send_buffer(bytes)

    def set_ecn(self, codepoint: Int) raises:
        """Mark outgoing datagrams with the ECN ``codepoint`` (0 none,
        2 ECT(0), 1 ECT(1), 3 CE; RFC 3168) and deliver received
        datagrams' codepoints to :meth:`flare.udp.BatchReceiver.ecn`.
        Linux only; a no-op elsewhere.

        Raises:
            NetworkError: If ``setsockopt(2)`` fails.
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
        """Enable or disable sending to broadcast addresses.

        Must be enabled before ``send_to()`` can send to ``255.255.255.255``
        or a subnet broadcast (e.g. ``192.168.1.255``).

        Args:
            enabled: ``True`` to allow broadcast sends.

        Raises:
            NetworkError: If ``setsockopt(2)`` fails.
        """
        self._socket._set_bool_opt(SOL_SOCKET, SO_BROADCAST, enabled)

    def try_set_dont_fragment(mut self) -> Bool:
        """Put the don't-fragment bit on every datagram this socket sends,
        when the platform provides a control for it.

        A QUIC path-MTU probe must reach the path as one datagram: one
        the kernel fragments is delivered and acknowledged, so the search
        validates a size the path cannot carry. The IPv4 control is
        ``IP_MTU_DISCOVER = IP_PMTUDISC_PROBE`` on Linux (which also
        ignores the kernel PMTU cache) and ``IP_DONTFRAG`` elsewhere.
        Linux IPv6 uses ``IPV6_MTU_DISCOVER = IPV6_PMTUDISC_PROBE``. An
        ``AF_INET6`` socket serves both families: IPv4 peers are reached
        through v4-mapped addresses, whose egress takes the IPv4 send
        path and reads ``IP_MTU_DISCOVER``, so that socket needs both
        controls.

        Returns:
            ``True`` when a don't-fragment control is in effect for every
            family the socket can send to, ``False`` when the platform
            refuses one. With ``False`` the caller must not probe above
            the base datagram size.

        Example:
            ```mojo
            var s = UdpSocket.bind(SocketAddr.parse("[::]:0"))
            if s.try_set_dont_fragment():
                pass  # IPv4 and IPv6 egress both send unfragmented
            ```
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
        """Return the local address the socket is bound to.

        Returns:
            The bound ``SocketAddr``. Port is 0 for unbound sockets.
        """
        return self._local

    def fd(self) -> Int:
        """Return the underlying socket file descriptor.

        Exposed for the batched-I/O helpers in ``flare.udp.batch``
        (``recvmmsg`` / ``sendmmsg`` / GSO) which operate on the raw
        fd. Do not close it directly -- ``UdpSocket`` owns its
        lifetime.
        """
        return Int(self._socket.fd)

    def close(mut self):
        """Close the socket. Idempotent."""
        self._socket.close()
