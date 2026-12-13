"""Raw POSIX socket wrapper — the single point where flare touches the OS."""

from std.ffi import (
    external_call,
    OwnedDLHandle,
    c_int,
    c_uint,
    get_errno,
    ErrNo,
)
from std.memory import Layout, Pointer, stack_allocation, alloc
from std.os import getenv
from std.sys.info import CompilationTarget

from .address import SocketAddr, IpAddr
from .error import (
    NetworkError,
    ConnectionRefused,
    ConnectionTimeout,
    ConnectionReset,
    AddressInUse,
    BrokenPipe,
    AddressParseError,
)
from ..utils.dylib import find_flare_lib, dl_sym
from ._libc import (
    AF_INET,
    AF_INET6,
    SOCK_STREAM,
    SOCK_DGRAM,
    SOL_SOCKET,
    SO_REUSEADDR,
    SO_REUSEPORT,
    SO_KEEPALIVE,
    SO_RCVTIMEO,
    SO_SNDTIMEO,
    SO_RCVBUF,
    SO_SNDBUF,
    SO_NOSIGPIPE,
    TCP_NODELAY,
    IPPROTO_TCP,
    F_GETFL,
    F_SETFL,
    O_NONBLOCK,
    INVALID_FD,
    SOCKADDR_IN_SIZE,
    SOCKADDR_IN6_SIZE,
    TIMEVAL_SIZE,
    _fill_sockaddr_in,
    _fill_sockaddr_in6,
    _read_port_from_sockaddr,
    _read_ip_from_sockaddr,
    _read_ipv6_from_sockaddr,
    _get_family_from_sockaddr,
    _os_error,
    _strerror,
    _socket,
    _close,
    _bind,
    _listen,
    _accept,
    _connect,
    _getsockname,
    _getpeername,
    _setsockopt,
    _fcntl2,
    _inet_pton,
    _htons,
    _ntohs,
)


def _find_flare_lib() -> String:
    """Return the path to ``libflare_tls.so``."""
    return find_flare_lib("tls")


def _do_flare_set_nonblocking(
    imm lib: OwnedDLHandle, fd: c_int, enable: c_int
) raises -> c_int:
    """Invoke ``flare_set_nonblocking`` with ``lib`` borrowed across both the symbol lookup and the call (macOS path only).
    """
    var fn_nb = dl_sym[def(c_int, c_int) thin abi("C") -> c_int](
        lib, "flare_set_nonblocking"
    )
    return fn_nb(fd, enable)


struct RawSocket(Movable):
    """A thin, owning wrapper around a POSIX socket file descriptor."""

    var fd: c_int
    var family: c_int
    var kind: c_int

    def __init__(out self, family: c_int, kind: c_int) raises:
        """Create a new socket via ``socket(2)``."""
        var fd = _socket(family, kind, c_int(0))
        if fd < 0:
            var e = get_errno()
            raise NetworkError(_strerror(e.value) + " (socket)", Int(e.value))
        self.fd = fd
        self.family = family
        self.kind = kind
        # On macOS, suppress SIGPIPE delivery when writing to a broken
        # connection. Linux uses MSG_NOSIGNAL on send(); macOS requires
        # SO_NOSIGPIPE at the socket level (MSG_NOSIGNAL = 0 there).
        comptime if CompilationTarget.is_macos():
            var one = stack_allocation[1, c_int]()
            one.unsafe_write(c_int(1))
            _ = _setsockopt(
                self.fd,
                SOL_SOCKET,
                SO_NOSIGPIPE,
                one.unsafe_bitcast[UInt8](),
                c_uint(4),
            )

    def __init__(out self, fd: c_int, family: c_int, kind: c_int, _wrap: Bool):
        """Wrap an existing file descriptor without calling ``socket(2)``."""
        self.fd = fd
        self.family = family
        self.kind = kind

    def __deinit__(deinit self):
        """Close the file descriptor if it is open."""
        if self.fd >= 0:
            _ = _close(self.fd)

    # ── Lifecycle ─────────────────────────────────────────────────────────────

    def close(mut self):
        """Close the socket explicitly. Idempotent."""
        if self.fd >= 0:
            _ = _close(self.fd)
            self.fd = INVALID_FD

    # ── Socket options ────────────────────────────────────────────────────────

    def set_reuse_addr(self, enabled: Bool) raises:
        """Set ``SO_REUSEADDR`` so the port can be reused immediately after the socket is closed.
        """
        self._set_bool_opt(SOL_SOCKET, SO_REUSEADDR, enabled)

    def set_reuse_port(self, enabled: Bool) raises:
        """Set ``SO_REUSEPORT`` for multi-process listener load balancing."""
        self._set_bool_opt(SOL_SOCKET, SO_REUSEPORT, enabled)

    def set_keepalive(self, enabled: Bool) raises:
        """Enable or disable ``SO_KEEPALIVE``."""
        self._set_bool_opt(SOL_SOCKET, SO_KEEPALIVE, enabled)

    def set_tcp_nodelay(self, enabled: Bool) raises:
        """Disable Nagle's algorithm via ``TCP_NODELAY``."""
        self._set_bool_opt(IPPROTO_TCP, TCP_NODELAY, enabled)

    def set_recv_timeout(self, ms: Int) raises:
        """Set a receive timeout via ``SO_RCVTIMEO``."""
        self._set_timeval_opt(SO_RCVTIMEO, ms)

    def set_send_timeout(self, ms: Int) raises:
        """Set a send timeout via ``SO_SNDTIMEO``."""
        self._set_timeval_opt(SO_SNDTIMEO, ms)

    def set_recv_buffer(self, bytes: Int) raises:
        """Request a kernel receive-buffer size via ``SO_RCVBUF``."""
        self._set_int_opt(SOL_SOCKET, SO_RCVBUF, bytes)

    def set_send_buffer(self, bytes: Int) raises:
        """Request a kernel send-buffer size via ``SO_SNDBUF``."""
        self._set_int_opt(SOL_SOCKET, SO_SNDBUF, bytes)

    def set_nonblocking(self, enabled: Bool) raises:
        """Toggle non-blocking mode on the socket."""

        comptime if CompilationTarget.is_macos():
            var lib = OwnedDLHandle(_find_flare_lib())
            var rc = _do_flare_set_nonblocking(
                lib, self.fd, c_int(1) if enabled else c_int(0)
            )
            if rc < c_int(0):
                var e = get_errno()
                raise NetworkError(_os_error("fcntl F_SETFL"), Int(e.value))
        else:
            var flags = _fcntl2(self.fd, F_GETFL, c_int(0))
            if flags < c_int(0):
                var e = get_errno()
                raise NetworkError(_os_error("fcntl F_GETFL"), Int(e.value))
            var new_flags = (
                flags | O_NONBLOCK if enabled else flags & ~O_NONBLOCK
            )
            var rc = _fcntl2(self.fd, F_SETFL, new_flags)
            if rc < c_int(0):
                var e = get_errno()
                raise NetworkError(_os_error("fcntl F_SETFL"), Int(e.value))

    # ── Local / peer address ──────────────────────────────────────────────────

    def local_addr(self) raises -> SocketAddr:
        """Return the local address assigned by the OS."""
        var buf = stack_allocation[28, UInt8]()
        for i in range(28):
            buf.unsafe_offset(i).unsafe_write(0)
        var len_ptr = stack_allocation[1, c_uint]()
        len_ptr.unsafe_write(c_uint(28))
        var rc = _getsockname(self.fd, buf, len_ptr)
        if rc < 0:
            var e = get_errno()
            raise NetworkError(_os_error("getsockname"), Int(e.value))
        return _sockaddr_to_socket_addr(buf)

    def peer_addr(self) raises -> SocketAddr:
        """Return the remote address of the connected peer."""
        var buf = stack_allocation[28, UInt8]()
        for i in range(28):
            buf.unsafe_offset(i).unsafe_write(0)
        var len_ptr = stack_allocation[1, c_uint]()
        len_ptr.unsafe_write(c_uint(28))
        var rc = _getpeername(self.fd, buf, len_ptr)
        if rc < 0:
            var e = get_errno()
            raise NetworkError(_os_error("getpeername"), Int(e.value))
        return _sockaddr_to_socket_addr(buf)

    # ── Private helpers ───────────────────────────────────────────────────────

    def _set_bool_opt(self, level: c_int, opt: c_int, value: Bool) raises:
        """Helper: call ``setsockopt`` with an ``Int32`` boolean value."""
        var v = stack_allocation[1, c_int]()
        v.unsafe_write(c_int(1) if value else c_int(0))
        var rc = _setsockopt(
            self.fd, level, opt, v.unsafe_bitcast[UInt8](), c_uint(4)
        )
        if rc < 0:
            var e = get_errno()
            raise NetworkError(_os_error("setsockopt"), Int(e.value))

    def _set_int_opt(self, level: c_int, opt: c_int, value: Int) raises:
        """Helper: call ``setsockopt`` with an ``Int32`` value."""
        var v = stack_allocation[1, c_int]()
        v.unsafe_write(c_int(value))
        var rc = _setsockopt(
            self.fd, level, opt, v.unsafe_bitcast[UInt8](), c_uint(4)
        )
        if rc < 0:
            var e = get_errno()
            raise NetworkError(_os_error("setsockopt"), Int(e.value))

    def _set_timeval_opt(self, opt: c_int, ms: Int) raises:
        """Helper: call ``setsockopt`` with a ``timeval`` for timeout options.
        """
        # timeval: Int64 tv_sec, Int64 tv_usec (16 bytes on 64-bit)
        var tv = stack_allocation[16, UInt8]()
        for i in range(16):
            tv.unsafe_offset(i).unsafe_write(0)
        var sec = ms // 1000
        var usec = (ms % 1000) * 1000
        # Write tv_sec as Int64 little-endian at offset 0
        var sec_ptr = tv.unsafe_bitcast[Int64]()
        sec_ptr.unsafe_write(Int64(sec))
        # Write tv_usec as Int64 little-endian at offset 8
        var usec_ptr = tv.unsafe_offset(8).unsafe_bitcast[Int64]()
        usec_ptr.unsafe_write(Int64(usec))
        var rc = _setsockopt(self.fd, SOL_SOCKET, opt, tv, c_uint(16))
        if rc < 0:
            var e = get_errno()
            raise NetworkError(_os_error("setsockopt timeval"), Int(e.value))


# ── Module-level helpers ──────────────────────────────────────────────────────


def _build_sockaddr_in(
    addr: SocketAddr,
) raises -> Tuple[type_of(alloc(Layout[UInt8](count=0)).unsafe_leak()), c_uint]:
    """Allocate and populate a heap ``sockaddr_in`` or ``sockaddr_in6`` buffer.
    """
    if addr.ip.is_v6():
        var ip_buf = alloc(Layout[UInt8](count=16)).unsafe_leak()
        for i in range(16):
            ip_buf.unsafe_offset(i).unsafe_write(0)
        var rc = _inet_pton(AF_INET6, String(addr.ip), ip_buf)
        if rc != 1:
            ip_buf.unsafe_free()
            raise AddressParseError(String(addr.ip))
        var sa = alloc(Layout[UInt8](count=28)).unsafe_leak()
        for i in range(28):
            sa.unsafe_offset(i).unsafe_write(0)
        _fill_sockaddr_in6(sa, addr.port, ip_buf)
        ip_buf.unsafe_free()
        return Tuple(sa, SOCKADDR_IN6_SIZE)
    else:
        var ip_buf = alloc(Layout[UInt8](count=4)).unsafe_leak()
        for i in range(4):
            ip_buf.unsafe_offset(i).unsafe_write(0)
        var rc = _inet_pton(AF_INET, String(addr.ip), ip_buf)
        if rc != 1:
            ip_buf.unsafe_free()
            raise AddressParseError(String(addr.ip))
        var sa = alloc(Layout[UInt8](count=16)).unsafe_leak()
        for i in range(16):
            sa.unsafe_offset(i).unsafe_write(0)
        _fill_sockaddr_in(sa, addr.port, ip_buf)
        ip_buf.unsafe_free()
        return Tuple(sa, SOCKADDR_IN_SIZE)


def _sockaddr_to_socket_addr(buf: Pointer[UInt8, _]) raises -> SocketAddr:
    """Extract a ``SocketAddr`` from a ``sockaddr_in`` or ``sockaddr_in6`` buffer.
    """
    debug_assert[assert_mode="safe"](
        Int(buf) != 0, "_sockaddr_to_socket_addr: null sockaddr buffer"
    )
    var family = _get_family_from_sockaddr(buf)
    var port = _read_port_from_sockaddr(buf)
    if family == AF_INET6:
        var ip_str = _read_ipv6_from_sockaddr(buf)
        return SocketAddr(IpAddr(ip_str, is_v6=True), port)
    else:
        var ip_str = _read_ip_from_sockaddr(buf)
        return SocketAddr(IpAddr(ip_str, is_v6=False), port)


def _raise_net_error(op: String) raises:
    """Read ``errno`` and raise an appropriate typed error."""
    var e = get_errno()
    var msg = _strerror(e.value) + " (" + op + ")"
    if e == ErrNo.ECONNREFUSED:
        raise ConnectionRefused(msg, Int(e.value))
    if e == ErrNo.ETIMEDOUT:
        raise ConnectionTimeout(msg, Int(e.value))
    if e == ErrNo.ECONNRESET:
        raise ConnectionReset(msg, Int(e.value))
    if e == ErrNo.EADDRINUSE:
        raise AddressInUse(msg, Int(e.value))
    if e == ErrNo.EPIPE:
        raise BrokenPipe(msg, Int(e.value))
    raise NetworkError(msg, Int(e.value))
