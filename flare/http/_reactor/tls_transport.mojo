"""Stream-agnostic OpenSSL I/O for a reactor-managed TLS connection.

``TlsTransport`` owns the ``SSL*``, pinned ``libflare_tls.so`` handle,
and cached hot-path FFI pointers (``_TlsHotFns``) for one connection.
Does not own the fd so handshake handles can hand off cleanly to H1/H2.
"""

from std.ffi import OwnedDLHandle, c_int
from std.collections import List

from flare.net import _find_flare_lib
from flare.tls._server_ffi import (
    ServerCtx,
    server_ssl_new_accept,
    SSL_IO_CLOSED,
    SSL_IO_FATAL,
    _TlsHotFns,
    _do_ssl_get_alpn_selected,
    _do_ssl_get_sni_host,
)

comptime TLS_HANDSHAKE: Int = 0
comptime TLS_ESTABLISHED: Int = 1
comptime TLS_CLOSED: Int = 2

comptime HS_DONE: Int = 0
comptime HS_WANT_READ: Int = 1
comptime HS_WANT_WRITE: Int = 2


struct TlsTransport(Movable):
    """The ``SSL*`` half of a TLS connection, with cached hot-path FFI."""

    var _lib: OwnedDLHandle
    var _fns: _TlsHotFns
    var ssl_addr: Int
    var phase: Int

    def __init__(out self, ctx: ServerCtx, fd: Int) raises:
        self.ssl_addr = server_ssl_new_accept(ctx, fd)
        if self.ssl_addr == 0:
            raise Error("TlsTransport: server_ssl_new_accept returned null")
        var lib = OwnedDLHandle(_find_flare_lib())
        self._fns = _TlsHotFns(lib)
        self._lib = lib^
        self.phase = TLS_HANDSHAKE

    @staticmethod
    def adopt(ssl_addr: Int, phase: Int = TLS_ESTABLISHED) raises -> Self:
        var lib = OwnedDLHandle(_find_flare_lib())
        var fns = _TlsHotFns(lib)
        return Self(ssl_addr, phase, lib^, fns^)

    def __init__(
        out self,
        ssl_addr: Int,
        phase: Int,
        var lib: OwnedDLHandle,
        var fns: _TlsHotFns,
    ):
        self.ssl_addr = ssl_addr
        self.phase = phase
        self._lib = lib^
        self._fns = fns^

    def release(mut self) -> Int:
        var out = self.ssl_addr
        self.ssl_addr = 0
        return out

    def __deinit__(deinit self):
        if self.ssl_addr != 0:
            self._fns.free(self.ssl_addr)
            _ = self._lib

    @always_inline
    def established(self) -> Bool:
        return self.phase == TLS_ESTABLISHED

    @always_inline
    def closed(self) -> Bool:
        return self.phase == TLS_CLOSED

    def do_handshake(mut self) raises -> Int:
        var rc = Int(self._fns.do_handshake(self.ssl_addr))
        if rc == HS_DONE:
            self.phase = TLS_ESTABLISHED
        elif rc != HS_WANT_READ and rc != HS_WANT_WRITE:
            self.phase = TLS_CLOSED
            return -1
        return rc

    def read_alpn(self) raises -> String:
        return _do_ssl_get_alpn_selected(self._lib, self.ssl_addr)

    def read_sni(self) raises -> String:
        return _do_ssl_get_sni_host(self._lib, self.ssl_addr)

    def recv(mut self, mut buf: List[UInt8], max_bytes: Int) raises -> Int:
        """Non-blocking ``SSL_read`` appended directly into ``buf`` without zero-fill.
        """
        if max_bytes <= 0:
            return 0
        var old_len = len(buf)
        buf.resize(unsafe_uninit_length=old_len + max_bytes)
        var dst = Int(buf.unsafe_ptr()) + old_len
        var n = Int(self._fns.read_ex(self.ssl_addr, dst, c_int(max_bytes)))
        if n > 0:
            buf.resize(unsafe_uninit_length=old_len + n)
            return n
        buf.resize(unsafe_uninit_length=old_len)
        if n == SSL_IO_CLOSED or n == SSL_IO_FATAL:
            self.phase = TLS_CLOSED
        return n

    @always_inline
    def pending(imm self) raises -> Int:
        return Int(self._fns.pending(self.ssl_addr))

    @always_inline
    def has_pending(imm self) raises -> Bool:
        return Int(self._fns.has_pending(self.ssl_addr)) != 0

    def send(mut self, bytes: Span[UInt8, _], off: Int = 0) raises -> Int:
        var n = len(bytes) - off
        if n <= 0:
            return 0
        var ptr = Int(bytes.unsafe_ptr()) + off
        var rc = Int(self._fns.write_ex(self.ssl_addr, ptr, c_int(n)))
        if rc <= 0 and (rc == SSL_IO_CLOSED or rc == SSL_IO_FATAL):
            self.phase = TLS_CLOSED
        return rc
