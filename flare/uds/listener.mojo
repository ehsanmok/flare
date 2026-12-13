"""AF_UNIX listener — bound + listening Unix domain socket."""

from std.ffi import c_int, c_uint, get_errno, ErrNo
from std.memory import stack_allocation

from ..net import (
    AddressInUse,
    NetworkError,
)
from ..net.socket import RawSocket, SOCK_STREAM
from ..net._libc import (
    _accept,
    _bind,
    _connect,
    _getsockname,
    _listen,
    _strerror,
)

from ._libc import (
    PATH_OTHER,
    PATH_SOCKET,
    lstat_kind,
    AF_UNIX,
    SOCKADDR_UN_SIZE,
    fill_sockaddr_un,
    read_path_from_sockaddr_un,
    unlink_path,
)
from .stream import UnixStream


def _socket_path_is_stale(path: String) raises -> Bool:
    """Probe the socket file at ``path`` with a throwaway ``connect(2)``."""
    var sock = RawSocket(AF_UNIX, SOCK_STREAM)
    var sa = stack_allocation[Int(SOCKADDR_UN_SIZE), UInt8]()
    for i in range(Int(SOCKADDR_UN_SIZE)):
        (sa.unsafe_offset(i)).unsafe_write(0)
    var used = fill_sockaddr_un(sa, path)
    var rc = _connect(sock.fd, sa, used)
    var e = get_errno()
    # Close explicitly: without a later use Mojo may destroy ``sock`` before
    # the connect runs, and the probe would see EBADF.
    sock.close()
    if rc >= 0:
        return False  # connected: a live server
    return e == ErrNo.ECONNREFUSED or e == ErrNo.ENOENT


struct UnixListener(Movable):
    """A bound + listening AF_UNIX socket."""

    var _socket: RawSocket
    var _path: String
    var _cleanup_path: Bool
    var _dev: UInt64
    var _ino: UInt64
    """Device and inode of the socket file this listener created, so the destructor removes that file and not one that replaced it."""

    def __init__(
        out self,
        var socket: RawSocket,
        path: String,
        cleanup_path: Bool,
    ):
        """Wrap an already-bound, listening ``RawSocket``."""
        self._socket = socket^
        self._path = path
        self._cleanup_path = cleanup_path
        self._dev = 0
        self._ino = 0
        try:
            var k = lstat_kind(path)
            if k[0] == PATH_SOCKET:
                self._dev = k[1]
                self._ino = k[2]
        except:
            pass

    def __deinit__(deinit self):
        """Close the socket."""
        self._socket.close()
        if self._cleanup_path and self._path.byte_length() > 0:
            # Only the file this listener made. It was unlinked by
            # path, so a server that had since taken the path over lost
            # its socket file when an old listener went away.
            try:
                var k = lstat_kind(self._path)
                if (
                    k[0] == PATH_SOCKET
                    and k[1] == self._dev
                    and k[2] == self._ino
                    and self._ino != 0
                ):
                    _ = unlink_path(self._path)
            except:
                pass

    # ── Factory ───────────────────────────────────────────────────────────

    @staticmethod
    def bind(path: String) raises -> UnixListener:
        """Bind a UDS listener at ``path`` with default options."""
        return UnixListener.bind_with_options(path)

    @staticmethod
    def bind_with_options(
        path: String,
        backlog: Int = 128,
        unlink_existing: Bool = True,
        cleanup_path: Bool = True,
    ) raises -> UnixListener:
        """Bind with explicit backlog + path-cleanup control."""
        var sock = RawSocket(AF_UNIX, SOCK_STREAM)
        if unlink_existing:
            # Remove only a stale socket. The path used to be unlinked
            # whatever it was: a regular file was deleted, and a live
            # server's socket vanished from under it, so the new bind
            # "succeeded" and the old server stopped getting clients.
            var k = lstat_kind(path)
            if k[0] == PATH_OTHER:
                raise NetworkError(
                    "bind " + path + ": path exists and is not a socket"
                )
            if k[0] == PATH_SOCKET:
                # Only a refused probe proves the socket stale: any other
                # failure (EACCES, ...) says nothing about liveness and
                # used to be swallowed, unlinking a live server's socket.
                if not _socket_path_is_stale(path):
                    raise AddressInUse(path, Int(ErrNo.EADDRINUSE.value))
                _ = unlink_path(path)

        var sa = stack_allocation[Int(SOCKADDR_UN_SIZE), UInt8]()
        for i in range(Int(SOCKADDR_UN_SIZE)):
            (sa.unsafe_offset(i)).unsafe_write(0)
        var used = fill_sockaddr_un(sa, path)

        var rc = _bind(sock.fd, sa, used)
        if rc < 0:
            var e = get_errno()
            if e == ErrNo.EADDRINUSE:
                raise AddressInUse(path, Int(e.value))
            raise NetworkError(
                _strerror(e.value) + " (bind " + path + ")",
                Int(e.value),
            )

        var lr = _listen(sock.fd, c_int(backlog))
        if lr < 0:
            var e = get_errno()
            raise NetworkError(_strerror(e.value) + " (listen)", Int(e.value))

        return UnixListener(sock^, path, cleanup_path)

    # ── Accept ────────────────────────────────────────────────────────────

    def accept(self) raises -> UnixStream:
        """Block until an incoming connection arrives and return it."""
        var peer_buf = stack_allocation[Int(SOCKADDR_UN_SIZE), UInt8]()
        for i in range(Int(SOCKADDR_UN_SIZE)):
            (peer_buf.unsafe_offset(i)).unsafe_write(0)
        var peer_len = stack_allocation[1, c_uint]()
        peer_len.unsafe_write(SOCKADDR_UN_SIZE)

        var client_fd = _accept(self._socket.fd, peer_buf, peer_len)
        if client_fd < 0:
            var e = get_errno()
            raise NetworkError(_strerror(e.value) + " (accept)", Int(e.value))

        var client_sock = RawSocket(client_fd, AF_UNIX, SOCK_STREAM, True)
        # Anonymous client (typical) — empty path.
        return UnixStream(client_sock^, String(""))

    # ── Introspection ────────────────────────────────────────────────────

    def local_path(self) -> String:
        """Return the path the listener was bound to."""
        return self._path

    def queried_local_path(self) raises -> String:
        """Round-trip the path through ``getsockname(2)`` — primarily for the test suite (proves we built a
        """
        var sa = stack_allocation[Int(SOCKADDR_UN_SIZE), UInt8]()
        for i in range(Int(SOCKADDR_UN_SIZE)):
            (sa.unsafe_offset(i)).unsafe_write(0)
        var len_buf = stack_allocation[1, c_uint]()
        len_buf.unsafe_write(SOCKADDR_UN_SIZE)
        var rc = _getsockname(self._socket.fd, sa, len_buf)
        if rc < 0:
            var e = get_errno()
            raise NetworkError(
                _strerror(e.value) + " (getsockname)", Int(e.value)
            )
        return read_path_from_sockaddr_un(sa, len_buf[])

    def as_raw_fd(self) -> c_int:
        """Return the underlying file descriptor."""
        return self._socket.fd

    def close(mut self):
        """Close the listening socket. Idempotent."""
        self._socket.close()


def accept_uds_fd(listener_fd: c_int) raises -> UnixStream:
    """Accept one connection on a borrowed listener fd."""
    var peer_buf = stack_allocation[Int(SOCKADDR_UN_SIZE), UInt8]()
    for i in range(Int(SOCKADDR_UN_SIZE)):
        (peer_buf.unsafe_offset(i)).unsafe_write(0)
    var peer_len = stack_allocation[1, c_uint]()
    peer_len.unsafe_write(SOCKADDR_UN_SIZE)

    var client_fd = _accept(listener_fd, peer_buf, peer_len)
    if client_fd < 0:
        var e = get_errno()
        raise NetworkError(_strerror(e.value) + " (accept)", Int(e.value))

    var client_sock = RawSocket(client_fd, AF_UNIX, SOCK_STREAM, True)
    return UnixStream(client_sock^, String(""))
