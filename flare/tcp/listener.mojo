"""TCP listener: a socket bound and listening for incoming connections."""

from std.ffi import c_int, c_uint, get_errno, ErrNo
from std.memory import stack_allocation

from ..net import (
    SocketAddr,
    NetworkError,
    AddressInUse,
)
from ..net.socket import (
    RawSocket,
    AF_INET,
    AF_INET6,
    SOCK_STREAM,
    _build_sockaddr_in,
    _sockaddr_to_socket_addr,
)
from ..net._libc import (
    _bind,
    _listen,
    _accept,
    _strerror,
    SOCKADDR_IN_SIZE,
    SOCKADDR_IN6_SIZE,
)
from .stream import TcpStream


trait _PeerDecoder:
    """Decodes the peer address ``accept(2)`` wrote into its sockaddr buffer."""

    def decode(self, buf: Pointer[UInt8, _]) raises -> SocketAddr:
        ...


struct _SockaddrDecoder(_PeerDecoder):
    """The real decoder: ``_sockaddr_to_socket_addr``."""

    def __init__(out self):
        pass

    def decode(self, buf: Pointer[UInt8, _]) raises -> SocketAddr:
        return _sockaddr_to_socket_addr(buf)


def _adopt_accepted[
    D: _PeerDecoder
](
    client_fd: c_int, peer_buf: Pointer[UInt8, _], decoder: D
) raises -> TcpStream:
    """Turn the fd ``accept(2)`` returned into a ``TcpStream``."""
    # AF_INET is a placeholder until the peer address says otherwise.
    var client_sock = RawSocket(client_fd, AF_INET, SOCK_STREAM, True)
    var peer = decoder.decode(peer_buf)
    client_sock.family = AF_INET6 if peer.ip.is_v6() else AF_INET
    client_sock.set_tcp_nodelay(True)

    return TcpStream(client_sock^, peer)


struct TcpListener(Movable):
    """A TCP socket in the listening state."""

    var _socket: RawSocket
    var _local: SocketAddr

    def __init__(out self, var socket: RawSocket, local: SocketAddr):
        """Wrap an already-bound, listening ``RawSocket``."""
        self._socket = socket^
        self._local = local

    def __deinit__(deinit self):
        self._socket.close()

    # ── Factory ───────────────────────────────────────────────────────────────

    @staticmethod
    def bind(addr: SocketAddr) raises -> TcpListener:
        """Bind a TCP listener to ``addr`` with default options."""
        return TcpListener.bind_with_options(addr)

    @staticmethod
    def bind_with_options(
        addr: SocketAddr,
        backlog: Int = 128,
        reuse_port: Bool = False,
    ) raises -> TcpListener:
        """Bind with explicit backlog and ``SO_REUSEPORT`` control."""
        var family = AF_INET6 if addr.ip.is_v6() else AF_INET
        var sock = RawSocket(family, SOCK_STREAM)

        sock.set_reuse_addr(True)
        if reuse_port:
            sock.set_reuse_port(True)

        var sa = _build_sockaddr_in(addr)
        var rc = _bind(sock.fd, sa[0], sa[1])
        sa[0].unsafe_free()

        if rc < 0:
            var e = get_errno()
            var s = String(addr)
            if e == ErrNo.EADDRINUSE:
                raise AddressInUse(s, Int(e.value))
            raise NetworkError(
                _strerror(e.value) + " (bind " + s + ")", Int(e.value)
            )

        var lr = _listen(sock.fd, c_int(backlog))
        if lr < 0:
            var e = get_errno()
            raise NetworkError(_strerror(e.value) + " (listen)", Int(e.value))

        # Query the actual local address (handles port 0 → OS-assigned port)
        var local = sock.local_addr()
        return TcpListener(sock^, local)

    # ── Accept ────────────────────────────────────────────────────────────────

    def accept(self) raises -> TcpStream:
        """Block until an incoming connection arrives and return it."""
        var peer_buf = stack_allocation[Int(SOCKADDR_IN6_SIZE), UInt8]()
        for i in range(Int(SOCKADDR_IN6_SIZE)):
            peer_buf.unsafe_offset(i).unsafe_write(0)
        var peer_len = stack_allocation[1, c_uint]()
        peer_len.unsafe_write(SOCKADDR_IN6_SIZE)

        var client_fd = _accept(self._socket.fd, peer_buf, peer_len)
        if client_fd < 0:
            var e = get_errno()
            raise NetworkError(_strerror(e.value) + " (accept)", Int(e.value))

        return _adopt_accepted(client_fd, peer_buf, _SockaddrDecoder())

    # ── Introspection ─────────────────────────────────────────────────────────

    def local_addr(self) -> SocketAddr:
        """Return the local address the listener is bound to."""
        return self._local

    def as_raw_fd(self) -> c_int:
        """Return the underlying file descriptor."""
        return self._socket.fd

    def close(mut self):
        """Close the listening socket. Idempotent."""
        self._socket.close()


def accept_fd(listener_fd: c_int) raises -> TcpStream:
    """Accept one connection on a borrowed listener fd."""
    var peer_buf = stack_allocation[Int(SOCKADDR_IN6_SIZE), UInt8]()
    for i in range(Int(SOCKADDR_IN6_SIZE)):
        peer_buf.unsafe_offset(i).unsafe_write(0)
    var peer_len = stack_allocation[1, c_uint]()
    peer_len.unsafe_write(SOCKADDR_IN6_SIZE)

    var client_fd = _accept(listener_fd, peer_buf, peer_len)
    if client_fd < 0:
        var e = get_errno()
        raise NetworkError(_strerror(e.value) + " (accept)", Int(e.value))

    return _adopt_accepted(client_fd, peer_buf, _SockaddrDecoder())
