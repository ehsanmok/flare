"""Owned TCP/TLS transport shared by the HTTP and gRPC stream readers."""

from ...io.buf_reader import Readable
from ...runtime.pool import Pool
from ...tcp import TcpStream
from ...net import NetworkError
from ...tls import TlsStream


struct _H2Transport(Movable, Readable):
    """A live transport: either a cleartext ``TcpStream`` or a TLS ``TlsStream``, stored in a heap cell (:class:`Pool`) so the move-only
    """

    var _tcp_addr: Int
    """Heap cell holding the ``TcpStream``, or 0 when this is a TLS transport."""

    var _tls_addr: Int
    """Heap cell holding the ``TlsStream``, or 0 when this is a cleartext transport."""

    def __init__(out self, tcp_addr: Int, tls_addr: Int):
        """Take ownership of whichever cell address is non-zero."""
        self._tcp_addr = tcp_addr
        self._tls_addr = tls_addr

    def __deinit__(deinit self):
        Pool[TcpStream].free(self._tcp_addr)
        Pool[TlsStream].free(self._tls_addr)

    @staticmethod
    def from_tcp(var s: TcpStream) raises -> _H2Transport:
        """Wrap a cleartext stream."""
        return _H2Transport(Pool[TcpStream].alloc_move(s^), 0)

    @staticmethod
    def from_tls(var s: TlsStream) raises -> _H2Transport:
        """Wrap a TLS stream."""
        return _H2Transport(0, Pool[TlsStream].alloc_move(s^))

    def read(mut self, buf: Pointer[UInt8, _], size: Int) raises -> Int:
        """Read up to ``size`` bytes from whichever wire is live."""
        if self._tcp_addr != 0:
            return Pool[TcpStream].get_ptr(self._tcp_addr)[].read(buf, size)
        var tls = Pool[TlsStream].get_ptr(self._tls_addr)
        var n = tls[].read(buf, size)
        if n == 0 and tls[].eof_was_unclean():
            raise NetworkError(
                "TLS connection closed without close_notify; the response"
                " body may be truncated"
            )
        return n

    def write_all(self, data: Span[UInt8, _]) raises:
        """Write every byte of ``data``, retrying short writes."""
        if self._tcp_addr != 0:
            Pool[TcpStream].get_ptr(self._tcp_addr)[].write_all(data)
        else:
            Pool[TlsStream].get_ptr(self._tls_addr)[].write_all(data)

    def close(mut self):
        """Close the underlying socket and release the heap cell."""
        Pool[TcpStream].free(self._tcp_addr)
        Pool[TlsStream].free(self._tls_addr)
        self._tcp_addr = 0
        self._tls_addr = 0
