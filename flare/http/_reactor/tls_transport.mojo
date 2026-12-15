"""Stream-agnostic OpenSSL I/O for a reactor-managed TLS connection."""

from std.ffi import c_int
from std.collections import List
from std.memory import Pointer

from flare.tls._server_ffi import (
    ServerCtx,
    SSL_IO_CLOSED,
    SSL_IO_FATAL,
    _TlsHotFns,
    _tls_hot_fns,
)

comptime TLS_HANDSHAKE: Int = 0
comptime TLS_ESTABLISHED: Int = 1
comptime TLS_CLOSED: Int = 2

comptime HS_DONE: Int = 0
comptime HS_WANT_READ: Int = 1
comptime HS_WANT_WRITE: Int = 2


struct TlsTransport(Movable):
    """The ``SSL*`` half of a TLS connection, backed by process-cached FFI."""

    var _fns: _TlsHotFns
    var ssl_addr: Int
    var phase: Int
    var is_mem_bio: Bool

    def __init__(out self, ctx: ServerCtx, fd: Int) raises:
        var fns = _tls_hot_fns()[]
        var addr = fns.new_accept(ctx.addr(), c_int(fd))
        if addr == 0:
            raise Error("TlsTransport: flare_ssl_new_accept returned null")
        self._fns = fns
        self.ssl_addr = addr
        self.phase = TLS_HANDSHAKE
        self.is_mem_bio = False

    @staticmethod
    def new_mem(ctx: ServerCtx) raises -> Self:
        """Create a memory-BIO ``SSL*`` for the unified ``io_uring`` loop."""
        var fns = _tls_hot_fns()[]
        var addr = fns.new_accept_mem(ctx.addr())
        if addr == 0:
            raise Error("TlsTransport: flare_ssl_new_accept_mem returned null")
        return Self(addr, TLS_HANDSHAKE, fns, True)

    @staticmethod
    def adopt(
        ssl_addr: Int,
        phase: Int = TLS_ESTABLISHED,
        is_mem_bio: Bool = False,
    ) raises -> Self:
        var fns = _tls_hot_fns()[]
        return Self(ssl_addr, phase, fns, is_mem_bio)

    def __init__(
        out self,
        ssl_addr: Int,
        phase: Int,
        fns: _TlsHotFns,
        is_mem_bio: Bool = False,
    ):
        self._fns = fns
        self.ssl_addr = ssl_addr
        self.phase = phase
        self.is_mem_bio = is_mem_bio

    def release(mut self) -> Int:
        var out = self.ssl_addr
        self.ssl_addr = 0
        return out

    def __deinit__(deinit self):
        if self.ssl_addr != 0:
            self._fns.free(self.ssl_addr)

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
        var buf = List[UInt8](capacity=64)
        buf.resize(64, UInt8(0))
        var n = Int(
            self._fns.get_alpn(self.ssl_addr, Int(buf.unsafe_ptr()), c_int(64))
        )
        if n <= 0:
            return ""
        return String(unsafe_from_utf8=Span[UInt8, _](buf[:n]))

    def read_sni(self) raises -> String:
        var buf = List[UInt8](capacity=256)
        buf.resize(256, UInt8(0))
        var n = Int(
            self._fns.get_sni(self.ssl_addr, Int(buf.unsafe_ptr()), c_int(256))
        )
        if n <= 0:
            return ""
        return String(unsafe_from_utf8=Span[UInt8, _](buf[:n]))

    @always_inline
    def rbio_write(mut self, bytes: Span[UInt8, _]) -> Int:
        """Feed received ciphertext into the memory-BIO read side."""
        var n = len(bytes)
        if n <= 0:
            return 0
        return Int(
            self._fns.rbio_write(
                self.ssl_addr, Int(bytes.unsafe_ptr()), c_int(n)
            )
        )

    @always_inline
    def rbio_set_ext(mut self, bytes: Span[UInt8, _]):
        """Attach borrowed ciphertext slice for zero-copy ``SSL_read``."""
        self._fns.rbio_set_ext(
            self.ssl_addr, Int(bytes.unsafe_ptr()), c_int(len(bytes))
        )

    @always_inline
    def rbio_finish_ext(mut self) -> Int:
        """Detach borrowed slice, spilling any partial-record tail."""
        return Int(self._fns.rbio_finish_ext(self.ssl_addr))

    @always_inline
    def rbio_read_ext(
        mut self,
        bytes: Span[UInt8, _],
        dst_addr: Int,
        max_bytes: Int,
        mut has_more: c_int,
    ) -> Int:
        """Fused ``rbio_set_ext`` + ``SSL_read`` + conditional finish."""
        if max_bytes <= 0:
            has_more = c_int(0)
            return 0
        var n = Int(
            self._fns.rbio_read_ext(
                self.ssl_addr,
                Int(bytes.unsafe_ptr()),
                c_int(len(bytes)),
                dst_addr,
                c_int(max_bytes),
                Int(Pointer(to=has_more)),
            )
        )
        if n == SSL_IO_CLOSED or n == SSL_IO_FATAL:
            self.phase = TLS_CLOSED
        return n

    @always_inline
    def wbio_pending(imm self) -> Int:
        """Return ciphertext bytes waiting in the memory-BIO write side."""
        return Int(self._fns.wbio_pending(self.ssl_addr))

    @always_inline
    def wbio_flush_fd(mut self, fd: Int) -> Int:
        """Zero-copy non-blocking flush of ``wbio`` directly to ``fd``."""
        var rc = Int(self._fns.wbio_flush_fd(self.ssl_addr, c_int(fd)))
        if rc < 0:
            self.phase = TLS_CLOSED
        return rc

    @always_inline
    def write_flush(
        mut self,
        fd: Int,
        bytes: Span[UInt8, _],
        off: Int,
        allow_inline: Bool,
    ) -> Int:
        """Encrypt ``bytes[off:]`` and optionally flush ``wbio`` inline to ``fd``.
        """
        var n = len(bytes) - off
        var ptr = Int(bytes.unsafe_ptr()) + off if n > 0 else 0
        if n < 0:
            n = 0
        var rc = Int(
            self._fns.write_flush(
                self.ssl_addr,
                c_int(fd),
                ptr,
                c_int(n),
                c_int(1 if allow_inline else 0),
            )
        )
        if rc < 0:
            self.phase = TLS_CLOSED
        return rc

    @always_inline
    def write2_flush(
        mut self,
        fd: Int,
        hdr_ptr: Int,
        hdr_len: Int,
        body_ptr: Int,
        body_len: Int,
        allow_inline: Bool,
    ) -> Int:
        """Encrypt ``hdr`` + ``body`` coalescing the first TLS record, then flush.
        """
        var rc = Int(
            self._fns.write2_flush(
                self.ssl_addr,
                c_int(fd),
                hdr_ptr,
                c_int(hdr_len),
                body_ptr,
                c_int(body_len),
                c_int(1 if allow_inline else 0),
            )
        )
        if rc < 0:
            self.phase = TLS_CLOSED
        return rc

    @always_inline
    def drain_wbio_into(mut self, mut dst: List[UInt8]) -> Int:
        """Drain all pending ciphertext from ``wbio`` directly into ``dst``."""
        var pend = Int(self._fns.wbio_pending(self.ssl_addr))
        if pend <= 0:
            return 0
        var old_len = len(dst)
        dst.resize(unsafe_uninit_length=old_len + pend)
        var got = Int(
            self._fns.wbio_read(
                self.ssl_addr,
                Int(dst.unsafe_ptr()) + old_len,
                c_int(pend),
            )
        )
        if got < 0:
            got = 0
        dst.resize(unsafe_uninit_length=old_len + got)
        return got

    @always_inline
    def read_raw(mut self, dst_addr: Int, max_bytes: Int) -> Int:
        """Non-blocking ``SSL_read`` directly into caller-owned memory."""
        if max_bytes <= 0:
            return 0
        var n = Int(
            self._fns.read_ex(self.ssl_addr, dst_addr, c_int(max_bytes))
        )
        if n == SSL_IO_CLOSED or n == SSL_IO_FATAL:
            self.phase = TLS_CLOSED
        return n

    @always_inline
    def read_raw_mem(mut self, dst_addr: Int, max_bytes: Int) -> Int:
        """Fast memory-BIO ``SSL_read`` skipping OpenSSL when ``rbio`` is empty.
        """
        if max_bytes <= 0:
            return 0
        var n = Int(
            self._fns.read_raw_mem(self.ssl_addr, dst_addr, c_int(max_bytes))
        )
        if n == SSL_IO_CLOSED or n == SSL_IO_FATAL:
            self.phase = TLS_CLOSED
        return n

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
