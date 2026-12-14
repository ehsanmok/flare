"""Non-blocking server-side TLS connection state machine."""

from std.builtin.debug_assert import debug_assert
from std.ffi import c_int
from std.collections import List
from std.memory import Pointer

from flare.net import SocketAddr
from flare.runtime import Pool
from flare.tcp import TcpStream
from flare.tls._server_ffi import ServerCtx

from .keepalive_scan import StepResult
from .tls_transport import (
    TlsTransport,
    TLS_HANDSHAKE,
    TLS_ESTABLISHED,
    TLS_CLOSED,
    HS_DONE,
    HS_WANT_READ,
    HS_WANT_WRITE,
)


struct TlsConnHandle(Movable):
    """Per-connection non-blocking TLS state for a reactor-managed connection.
    """

    var _stream: TcpStream
    var peer: SocketAddr
    var transport: TlsTransport
    var alpn: String
    var sni: String
    var last_interest: Int
    var wire_buf: List[UInt8]
    var wire_pos: Int
    var send_in_flight: Bool

    def __init__(out self, var stream: TcpStream, ctx: ServerCtx) raises:
        """Construct a handle owning ``stream``, with a fresh accept-state ``SSL`` bound to ``stream``'s fd.
        """
        self.peer = stream.peer_addr()
        stream._socket.set_nonblocking(True)
        var fd = Int(stream._socket.fd)
        self._stream = stream^
        self.transport = TlsTransport(ctx, fd)
        self.alpn = ""
        self.sni = ""
        self.last_interest = 1  # INTEREST_READ, matching accept-time arm
        self.wire_buf = List[UInt8]()
        self.wire_pos = 0
        self.send_in_flight = False

    def __init__(
        out self,
        var stream: TcpStream,
        ctx: ServerCtx,
        mem_bio: Bool,
    ) raises:
        """Construct a memory-BIO handle for the unified ``io_uring`` reactor.
        """
        self.peer = stream.peer_addr()
        self._stream = stream^
        self.transport = TlsTransport.new_mem(ctx)
        self.alpn = ""
        self.sni = ""
        self.last_interest = 1
        self.wire_buf = List[UInt8]()
        self.wire_pos = 0
        self.send_in_flight = False

    @always_inline
    def fd(self) -> c_int:
        """Underlying fd. Fast accessor; does not check phase."""
        return self._stream._socket.fd

    @always_inline
    def phase(self) -> Int:
        """Current TLS phase; see the ``TLS_*`` tags."""
        return self.transport.phase

    def handshake_done(self) -> Bool:
        """True once the handshake has completed successfully."""
        return self.transport.established()

    def drive_handshake(mut self) raises -> StepResult:
        """Advance ``SSL_accept`` one step and return the reactor interest."""
        if self.transport.established():
            return StepResult(want_read=True, want_write=False)
        if self.transport.closed():
            return StepResult(want_read=False, want_write=False, done=True)

        var rc = self.transport.do_handshake()
        if rc == HS_DONE:
            self.alpn = self.transport.read_alpn()
            self.sni = self.transport.read_sni()
            return StepResult(want_read=True, want_write=False)
        elif rc == HS_WANT_READ:
            return StepResult(want_read=True, want_write=False)
        elif rc == HS_WANT_WRITE:
            return StepResult(want_read=False, want_write=True)
        else:
            return StepResult(want_read=False, want_write=False, done=True)

    def recv(mut self, mut buf: List[UInt8], max_bytes: Int) raises -> Int:
        """Non-blocking ``SSL_read`` of up to ``max_bytes`` into ``buf``."""
        return self.transport.recv(buf, max_bytes)

    def send(mut self, bytes: Span[UInt8, _], off: Int = 0) raises -> Int:
        """Non-blocking ``SSL_write`` of ``bytes[off:]``."""
        return self.transport.send(bytes, off)

    def close(mut self) -> None:
        """Explicitly close the underlying stream. Idempotent."""
        self._stream.close()


def _tls_conn_alloc_addr(var stream: TcpStream, ctx: ServerCtx) raises -> Int:
    var addr = Pool[TlsConnHandle].alloc_move(TlsConnHandle(stream^, ctx))
    debug_assert[assert_mode="safe"](
        addr != 0,
        "_tls_conn_alloc_addr: Pool returned 0",
    )
    return addr


def _tls_conn_alloc_addr_mem(
    var stream: TcpStream, ctx: ServerCtx
) raises -> Int:
    var addr = Pool[TlsConnHandle].alloc_move(TlsConnHandle(stream^, ctx, True))
    debug_assert[assert_mode="safe"](
        addr != 0,
        "_tls_conn_alloc_addr_mem: Pool returned 0",
    )
    return addr


def _tls_conn_free_addr(addr: Int):
    debug_assert[assert_mode="safe"](
        addr != 0,
        "_tls_conn_free_addr: addr must be non-zero (double-free?)",
    )
    Pool[TlsConnHandle].free(addr)


def _tls_conn_ptr_from_int(
    addr: Int,
) -> Pointer[TlsConnHandle, MutUntrackedOrigin]:
    return Pointer[UInt8, MutUntrackedOrigin](
        unsafe_from_address=addr
    ).unsafe_bitcast[TlsConnHandle]()
