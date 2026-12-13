"""Typed streaming-handler surface."""

from std.collections import Optional
from std.ffi import c_int, c_size_t, get_errno, ErrNo
from std.memory import unsafe_memcpy

from .async_body import ChunkPoll, UpstreamChunkSource
from .cancel import Cancel, CancelCell, CancelReason
from .response import Response
from ._server.write import frame_h1_stream_head_into
from flare.net import NetworkError
from flare.net._libc import _recv, _send, _strerror, MSG_NOSIGNAL
from flare.tcp import TcpStream


comptime DEFAULT_HI_WATERMARK: Int = 256 * 1024
"""Default high watermark for the per-connection relay buffer."""

comptime DEFAULT_LO_WATERMARK: Int = 64 * 1024
"""Default low watermark."""


# ── StreamConn ─────────────────────────────────────────────────────────────


struct StreamConn(Movable):
    """Framework-owned per-connection handle."""

    var client: TcpStream
    """The accepted client connection. Sole owner; closed on drop."""
    var _id: Int
    """Stable per-connection id assigned by the framework."""
    var _cancel_cell: CancelCell
    """Per-connection cancel cell."""
    var _close_requested: Bool
    """Set by the front via ``request_close()`` once it has finished with the connection; the driver / reactor tears the connection down"""
    var out_buf: List[UInt8]
    """Pending outbound bytes."""
    var out_pos: Int
    """Bytes of ``out_buf`` already written to the socket."""
    var _upstream_fd: Int
    """Upstream fd the front wants the reactor to watch, or ``-1`` for none."""
    var _reg_upstream_fd: Int
    """Reactor bookkeeping: the upstream fd currently registered (or ``-1``)."""
    var _hi_watermark: Int
    """Relay-buffer high watermark: at this occupancy upstream read interest is dropped."""
    var _lo_watermark: Int
    """Relay-buffer low watermark: below this, upstream read interest is re-armed."""
    var _upstream_paused: Bool
    """Backpressure state: True while upstream reads are gated off because the client write buffer is above the high watermark."""
    var _reg_upstream_interest: Int
    """Reactor bookkeeping: interest bits currently registered for the upstream fd (``-1`` unknown)."""
    var _pause_count: Int
    """Number of high-watermark crossings (upstream paused)."""
    var _resume_count: Int
    """Number of low-watermark crossings (upstream resumed)."""
    var _inbound_enabled: Bool
    """Inbound opt-in: when True the front consumes the inbound request body itself via ``read_body`` and the reactor stops draining-and-discarding"""
    var _write_syscalls: Int
    """Count of ``send(2)`` calls issued by ``drain_nonblocking`` / ``flush_blocking``."""
    var _upstream: Optional[UpstreamChunkSource]
    """Framework-owned upstream source, set by the source-taking ``attach_upstream`` overload."""

    def __init__(out self, var client: TcpStream, id: Int = 0) raises:
        """Adopt ``client`` into a fresh per-connection handle."""
        self.client = client^
        self._id = id
        self._cancel_cell = CancelCell()
        self._close_requested = False
        self.out_buf = List[UInt8]()
        self.out_pos = 0
        self._upstream_fd = -1
        self._reg_upstream_fd = -1
        self._hi_watermark = DEFAULT_HI_WATERMARK
        self._lo_watermark = DEFAULT_LO_WATERMARK
        self._upstream_paused = False
        self._reg_upstream_interest = -1
        self._pause_count = 0
        self._resume_count = 0
        self._inbound_enabled = False
        self._write_syscalls = 0
        self._upstream = None

    @always_inline
    def id(self) -> Int:
        """Stable per-connection id (key for handler-owned per-conn state)."""
        return self._id

    @always_inline
    def fd(self) -> c_int:
        """Underlying client fd. Fast accessor; does not check state."""
        return self.client._socket.fd

    @always_inline
    def cancel(mut self) -> Cancel:
        """Return a ``Cancel`` handle bound to this connection's cell."""
        return self._cancel_cell.handle()

    @always_inline
    def flip_cancel(mut self, reason: Int):
        """Flip the connection's cancel cell (framework-internal)."""
        self._cancel_cell.flip(reason)

    @always_inline
    def request_close(mut self):
        """Ask the framework to close this connection after the current lifecycle step returns.
        """
        self._close_requested = True

    @always_inline
    def is_closing(self) -> Bool:
        """True once ``request_close`` has been called."""
        return self._close_requested

    # ── Upstream attachment ────────────────────────────────────────

    def attach_upstream(mut self, var src: UpstreamChunkSource):
        """Attach an upstream source and let the framework run it."""
        self._upstream_fd = Int(src.fd())
        self._upstream = src^

    @always_inline
    def attach_upstream(mut self, fd: Int):
        """Low-level: ask the reactor to watch a raw ``fd`` (a front-owned upstream socket / pipe / eventfd) for readability.
        """
        self._upstream_fd = fd

    @always_inline
    def detach_upstream(mut self):
        """Stop watching the attached upstream and drop any framework-owned source.
        """
        self._upstream_fd = -1
        self._upstream = None

    @always_inline
    def has_upstream(self) -> Bool:
        """True if an upstream fd is currently attached."""
        return self._upstream_fd != -1

    @always_inline
    def has_attached_source(self) -> Bool:
        """True if a framework-owned ``UpstreamChunkSource`` is attached (via the source-taking ``attach_upstream``).
        """
        return Bool(self._upstream)

    def upstream(
        mut self,
    ) -> ref[origin_of(self._upstream.value())] UpstreamChunkSource:
        """The framework-owned upstream source, for fronts that want to poll it directly instead of using ``relay_upstream``.
        """
        return self._upstream.value()

    @always_inline
    def _poll_upstream(mut self, cancel: Cancel) raises -> ChunkPoll:
        """Poll the framework-owned source once, isolating its mutable borrow so the caller can ``send`` in the same step without an
        """
        return self._upstream.value().poll(cancel)

    def relay_upstream(mut self) raises:
        """Drain the attached source into the client with backpressure."""
        if not self._upstream:
            return
        var cancel = self.cancel()
        while not self.write_buffer_full():
            var p = self._poll_upstream(cancel)
            if p.is_ready():
                self.send(p.take_chunk())
            elif p.is_eof():
                self.request_close()
                break
            else:
                break

    def _maybe_cancel_upstream(mut self):
        """Framework-internal: on teardown, if the connection was cancelled (client FIN / deadline / drain) and owns a source,
        """
        if not self._upstream:
            return
        if not self.cancel().cancelled():
            return
        try:
            self._upstream.value().send_cancel()
        except:
            pass

    @always_inline
    def upstream_fd(self) -> Int:
        """The attached upstream fd, or ``-1`` if none."""
        return self._upstream_fd

    @always_inline
    def reg_upstream_fd(self) -> Int:
        """Framework-internal: the upstream fd currently registered with the reactor, or ``-1``.
        """
        return self._reg_upstream_fd

    @always_inline
    def _set_reg_upstream_fd(mut self, fd: Int):
        """Framework-internal: record the reactor's registered upstream fd after a reconcile.
        """
        self._reg_upstream_fd = fd

    # ── Backpressure watermarks ────────────────────────────────────

    def set_watermarks(mut self, hi: Int, lo: Int):
        """Tune the relay-buffer hi/lo watermarks for this connection."""
        var h = hi if hi > 0 else 1
        var l = lo if lo >= 0 else 0
        if l >= h:
            l = h - 1
        self._hi_watermark = h
        self._lo_watermark = l

    @always_inline
    def hi_watermark(self) -> Int:
        """The high watermark in bytes."""
        return self._hi_watermark

    @always_inline
    def lo_watermark(self) -> Int:
        """The low watermark in bytes."""
        return self._lo_watermark

    @always_inline
    def write_buffer_full(self) -> Bool:
        """True once unwritten outbound bytes reach the high watermark."""
        return self.pending_out() >= self._hi_watermark

    @always_inline
    def upstream_paused(self) -> Bool:
        """True while upstream reads are gated off by backpressure."""
        return self._upstream_paused

    @always_inline
    def pause_count(self) -> Int:
        """How many times upstream reads were paused (hi crossings)."""
        return self._pause_count

    @always_inline
    def resume_count(self) -> Int:
        """How many times upstream reads were resumed (lo crossings)."""
        return self._resume_count

    def apply_backpressure(mut self) -> Bool:
        """Recompute the upstream read gate from buffer occupancy with hi/lo hysteresis; update the paused flag and crossing counters.
        """
        var occ = self.pending_out()
        if not self._upstream_paused:
            if occ >= self._hi_watermark:
                self._upstream_paused = True
                self._pause_count += 1
        else:
            if occ <= self._lo_watermark:
                self._upstream_paused = False
                self._resume_count += 1
        return not self._upstream_paused

    @always_inline
    def reg_upstream_interest(self) -> Int:
        """Framework-internal: upstream interest bits currently registered (``-1`` unknown).
        """
        return self._reg_upstream_interest

    @always_inline
    def _set_reg_upstream_interest(mut self, interest: Int):
        """Framework-internal: record registered upstream interest after a reconcile.
        """
        self._reg_upstream_interest = interest

    @always_inline
    def set_nonblocking(mut self, enabled: Bool) raises:
        """Toggle non-blocking mode on the client socket (reactor path sets this once at accept).
        """
        self.client._socket.set_nonblocking(enabled)

    def send(mut self, data: Span[UInt8, _]):
        """Queue ``data`` for delivery to the client."""
        var n = len(data)
        if n == 0:
            return
        var old = len(self.out_buf)
        self.out_buf.resize(old + n, UInt8(0))
        unsafe_memcpy(
            dest=self.out_buf.unsafe_ptr().unsafe_offset(old),
            src=data.unsafe_ptr(),
            count=n,
        )

    @always_inline
    def send(mut self, data: List[UInt8]):
        """Queue an owned byte list for the client (no ``Span`` wrap)."""
        self.send(Span[UInt8, _](data))

    @always_inline
    def send(mut self, text: StringSlice):
        """Queue a UTF-8 string for the client (no byte juggling)."""
        self.send(text.as_bytes())

    def send_response(mut self, resp: Response, keep_alive: Bool = False):
        """Queue a ``Handler``-produced ``Response`` as this stream's response head (and fixed body, if any).
        """
        var head = List[UInt8]()
        if resp.is_deferred():
            # The streaming loop cannot park a deferred response: 500 and
            # close. The caller still owns the placeholder; dropping it
            # releases its ``Pending`` with ``REJECTED``.
            frame_h1_stream_head_into(
                head,
                Response(status=500, reason="Internal Server Error"),
                False,
            )
            self.send(Span[UInt8, _](head))
            return
        frame_h1_stream_head_into(head, resp, keep_alive)
        self.send(Span[UInt8, _](head))
        if len(resp.body) > 0:
            self.send(Span[UInt8, _](resp.body))

    @always_inline
    def pending_out(self) -> Int:
        """Unwritten outbound bytes (``len(out_buf) - out_pos``)."""
        return len(self.out_buf) - self.out_pos

    @always_inline
    def has_pending_out(self) -> Bool:
        """True if there are unwritten outbound bytes."""
        return self.out_pos < len(self.out_buf)

    @always_inline
    def write_syscalls(self) -> Int:
        """Number of ``send(2)`` calls issued so far by the drain path."""
        return self._write_syscalls

    @always_inline
    def reset_write_syscalls(mut self):
        """Reset the write-syscall counter (for microbenches)."""
        self._write_syscalls = 0

    @always_inline
    def _reset_out(mut self):
        """Drop the outbound buffer (fully flushed)."""
        self.out_buf.clear()
        self.out_pos = 0

    def _compact(mut self):
        """Reclaim the already-written prefix of ``out_buf`` so a slow client cannot make the buffer grow without bound.
        """
        if self.out_pos == 0:
            return
        var rem = len(self.out_buf) - self.out_pos
        if rem == 0:
            self._reset_out()
            return
        var nb = List[UInt8](capacity=rem)
        nb.resize(rem, UInt8(0))
        unsafe_memcpy(
            dest=nb.unsafe_ptr(),
            src=self.out_buf.unsafe_ptr().unsafe_offset(self.out_pos),
            count=rem,
        )
        self.out_buf = nb^
        self.out_pos = 0

    def flush_blocking(mut self) raises:
        """Write all pending outbound bytes, blocking. Used by the single-connection driver.
        """
        if self.out_pos < len(self.out_buf):
            var rem = Span[UInt8, _](
                unsafe_ptr=self.out_buf.unsafe_ptr().unsafe_offset(
                    self.out_pos
                ),
                length=len(self.out_buf) - self.out_pos,
            )
            self.client.write_all(rem)
        self._reset_out()

    def drain_nonblocking(mut self) raises -> Bool:
        """Write as much of the pending buffer as the socket accepts without blocking.
        """
        while self.out_pos < len(self.out_buf):
            var ptr = self.out_buf.unsafe_ptr().unsafe_offset(self.out_pos)
            var n_to = len(self.out_buf) - self.out_pos
            self._write_syscalls += 1
            var sent = _send(
                self.client._socket.fd, ptr, c_size_t(n_to), MSG_NOSIGNAL
            )
            if sent > 0:
                self.out_pos += Int(sent)
                continue
            if sent == 0:
                break
            var e = get_errno()
            if e == ErrNo.EINTR:
                continue
            if e == ErrNo.EAGAIN or e == ErrNo.EWOULDBLOCK:
                self._compact()
                return False
            raise NetworkError(
                _strerror(e.value) + " (stream send)", Int(e.value)
            )
        self._reset_out()
        return True

    def recv(mut self, mut buf: List[UInt8], max_bytes: Int) raises -> Int:
        """Append up to ``max_bytes`` bytes read from the client onto ``buf``.
        """
        var old = len(buf)
        buf.resize(old + max_bytes, UInt8(0))
        var n = self.client.read(buf.unsafe_ptr().unsafe_offset(old), max_bytes)
        buf.resize(old + n, UInt8(0))
        return n

    # ── Incremental inbound body ───────────────────────────────────

    @always_inline
    def enable_inbound(mut self, enabled: Bool = True):
        """Opt into front-owned inbound body consumption."""
        self._inbound_enabled = enabled

    @always_inline
    def inbound_enabled(self) -> Bool:
        """True if the front owns inbound body consumption."""
        return self._inbound_enabled

    def read_body(mut self, max_bytes: Int = 65536) raises -> ChunkPoll:
        """Read up to ``max_bytes`` of the inbound request body, without blocking.
        """
        while True:
            var buf = List[UInt8](capacity=max_bytes)
            buf.resize(max_bytes, UInt8(0))
            var n = _recv(
                self.client._socket.fd,
                buf.unsafe_ptr(),
                c_size_t(max_bytes),
                c_int(0),
            )
            if n > 0:
                buf.resize(Int(n), UInt8(0))
                return ChunkPoll.ready(buf^)
            if n == 0:
                return ChunkPoll.eof()
            var e = get_errno()
            if e == ErrNo.EINTR:
                continue
            if e == ErrNo.EAGAIN or e == ErrNo.EWOULDBLOCK:
                return ChunkPoll.pending(self.client._socket.fd)
            raise NetworkError(
                _strerror(e.value) + " (inbound body recv)", Int(e.value)
            )


# ── StreamHandler ──────────────────────────────────────────────────────────


trait StreamHandler(Deinitable, Movable):
    """Lifecycle callbacks for one logical stream."""

    def on_open(mut self, mut conn: StreamConn) raises:
        """Called once when the connection is accepted."""
        ...

    def on_upstream(mut self, mut conn: StreamConn) raises:
        """Called when the attached upstream is readable."""
        pass

    def on_writable(mut self, mut conn: StreamConn) raises:
        """Called on a writable edge."""
        pass

    def on_close(mut self, mut conn: StreamConn) raises:
        """Called once as the connection is torn down (front FIN, deadline, or ``request_close``).
        """
        pass


# ── Single-connection blocking driver ──────────────────────────────────────


def run_stream_connection[
    H: StreamHandler
](mut handler: H, var client: TcpStream, id: Int = 0) raises:
    """Drive one accepted ``client`` connection through the handler lifecycle, blocking.
    """
    var conn = StreamConn(client^, id)
    handler.on_open(conn)
    conn.flush_blocking()
    while not conn.is_closing():
        handler.on_writable(conn)
        conn.flush_blocking()
    handler.on_close(conn)
