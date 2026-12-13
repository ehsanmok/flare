"""Connected AF_UNIX byte stream."""

from std.ffi import (
    c_int,
    c_size_t,
    c_ssize_t,
    get_errno,
    ErrNo,
)
from std.memory import stack_allocation

from ..net import (
    BrokenPipe,
    ConnectionRefused,
    ConnectionReset,
    NetworkError,
)
from ..net.socket import RawSocket, SOCK_STREAM
from ..net._write_loop import _ChunkWriter, write_all_chunks
from ..net._libc import (
    _close,
    _connect,
    _recv,
    _send,
    _shutdown,
    _strerror,
    MSG_NOSIGNAL,
    SHUT_RD,
    SHUT_RDWR,
    SHUT_WR,
)

from ._libc import AF_UNIX, SOCKADDR_UN_SIZE, fill_sockaddr_un


struct UnixStream(Movable, _ChunkWriter):
    """A connected AF_UNIX byte stream."""

    var _socket: RawSocket
    var _peer_path: String
    """Filesystem path of the peer side of the connection."""

    def __init__(out self, var socket: RawSocket, peer_path: String):
        """Wrap an already-connected ``RawSocket``."""
        self._socket = socket^
        self._peer_path = peer_path

    def __deinit__(deinit self):
        self._socket.close()

    # ── Factory ───────────────────────────────────────────────────────────

    @staticmethod
    def connect(path: String) raises -> UnixStream:
        """Connect to an AF_UNIX listener bound at ``path``."""
        var sock = RawSocket(AF_UNIX, SOCK_STREAM)
        var sa = stack_allocation[Int(SOCKADDR_UN_SIZE), UInt8]()
        for i in range(Int(SOCKADDR_UN_SIZE)):
            (sa.unsafe_offset(i)).unsafe_write(0)
        var used = fill_sockaddr_un(sa, path)
        var rc = _connect(sock.fd, sa, used)
        if rc < 0:
            var e = get_errno()
            var msg = _strerror(e.value) + " (connect " + path + ")"
            if e == ErrNo.ECONNREFUSED or e == ErrNo.ENOENT:
                raise ConnectionRefused(path, Int(e.value))
            raise NetworkError(msg, Int(e.value))
        return UnixStream(sock^, path)

    # ── I/O ──────────────────────────────────────────────────────────────

    def read(self, buf: Pointer[UInt8, _], n: Int) raises -> Int:
        """Read up to ``n`` bytes into ``buf``. Returns 0 on EOF."""
        while True:
            var got = _recv(self._socket.fd, buf, c_size_t(n), c_int(0))
            if got >= 0:
                return Int(got)
            var e = get_errno()
            if e == ErrNo.EINTR:
                continue
            if e == ErrNo.ECONNRESET:
                raise ConnectionReset(self._peer_path, Int(e.value))
            raise NetworkError(_strerror(e.value) + " (recv)", Int(e.value))

    def write(self, buf: Pointer[UInt8, _], n: Int) raises -> Int:
        """Write at most ``n`` bytes from ``buf``."""
        while True:
            var sent = _send(self._socket.fd, buf, c_size_t(n), MSG_NOSIGNAL)
            if sent >= 0:
                return Int(sent)
            var e = get_errno()
            if e == ErrNo.EINTR:
                continue
            if e == ErrNo.EPIPE:
                raise BrokenPipe(self._peer_path, Int(e.value))
            raise NetworkError(_strerror(e.value) + " (send)", Int(e.value))

    def write_all(self, data: Span[UInt8, _]) raises:
        """Write every byte of ``data``, looping until done."""
        write_all_chunks(self, data)

    def _write_chunk(self, data: Span[UInt8, _]) raises -> Int:
        """One ``write`` call; the ``_ChunkWriter`` hook for ``write_all``."""
        return self.write(data.unsafe_ptr(), len(data))

    def shutdown_read(self) raises:
        """Half-close the read side (``SHUT_RD``)."""
        var rc = _shutdown(self._socket.fd, SHUT_RD)
        if rc < 0:
            var e = get_errno()
            raise NetworkError(
                _strerror(e.value) + " (shutdown rd)", Int(e.value)
            )

    def shutdown_write(self) raises:
        """Half-close the write side (``SHUT_WR``)."""
        var rc = _shutdown(self._socket.fd, SHUT_WR)
        if rc < 0:
            var e = get_errno()
            raise NetworkError(
                _strerror(e.value) + " (shutdown wr)", Int(e.value)
            )

    def shutdown(self) raises:
        """Half-close both directions (``SHUT_RDWR``)."""
        var rc = _shutdown(self._socket.fd, SHUT_RDWR)
        if rc < 0:
            var e = get_errno()
            raise NetworkError(
                _strerror(e.value) + " (shutdown rdwr)", Int(e.value)
            )

    def close(mut self):
        """Close the connection. Idempotent."""
        self._socket.close()

    # ── Introspection ────────────────────────────────────────────────────

    def peer_path(self) -> String:
        """Return the filesystem path of the peer side, or ``""`` when the peer didn't bind a path.
        """
        return self._peer_path

    def as_raw_fd(self) -> c_int:
        """Return the underlying file descriptor."""
        return self._socket.fd
