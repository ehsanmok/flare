"""HTTP/1.1 server with buffered reads, keep-alive, and per-connection handler callbacks."""

# TODO(2026-08-31, track-http-server): this module is dominated by the
# single ``HttpServer`` struct (the public serve/serve_static/serve_view
# surface). Mojo cannot split one struct's methods across files, so the
# file stays over the 1000-line bar until the blocking serve loops here
# are reworked into the reactor-backed path and this struct shrinks to a
# thin facade. Allowlisted in tests/tools/check_reactor_size.sh until then.

from std.memory import unsafe_memcpy, stack_allocation
from std.ffi import c_int, c_uint, external_call

from json import dumps, Value as JsonValue

from ..runtime._libc_time import libc_nanosleep_ms, monotonic_now_ms

from std.collections import Optional
from std.sys import stderr

from .handler import Handler, CancelHandler, ViewHandler
from .cancel import Cancel
from .streaming_server import StreamHandler
from .intern import intern_method_bytes
from .request import Request, Method
from .response import Response, Status
from .headers import HeaderMap
from .proto.ascii import ascii_unchecked_string, ascii_eq_ignore_case
from .static_response import StaticResponse
from ._server.config import (
    ServerConfig,
    WsUpgrade,
    _resolve_bufring_handler_env,
    bufring_gap,
)
from .alpn_dispatch import (
    ALPN_HTTP_1_1,
    ALPN_HTTP_2,
    ALPN_HTTP_3,
    WireProtocol,
    dispatch_alpn,
)
from ..http2.server import Http2Config
from ..ws.server_h2 import WsH2Handler, WsH2Hooks
from ..ws.server_h3 import WsH3Handler, WsH3Hooks
from ..errors import map_handler_error, log_handler_error
from .deferred import (
    PARK_CTL_DRAIN,
    ParkStats,
    park_ctl_free,
    park_ctl_new,
    park_ctl_set,
    park_stats_read,
)
from ..net import IpAddr, SocketAddr, NetworkError, BrokenPipe, Timeout
from ..net._libc import SHUT_RDWR, _shutdown
from ..tcp import TcpListener, TcpStream
from ..quic.server import QuicListener, QuicServerConfig
from ._h3_workers import (
    _serve_h3_stream,
    free_h3_control,
    h3_control_set,
    new_h3_control,
    pump_h3_requests,
    serve_h3,
)
from ..tls._server_ffi import ServerCtx
from ..tls.acceptor import TlsAcceptor, TlsServerConfig, TlsSniCert


# ── ShutdownReport ───────────────────────────────────────────────────────────
#
# The canonical type lives in :mod:`flare.runtime.scheduler` (a runtime
# primitive: it represents the result of joining N pthread workers).
# Re-exported here so the public ``flare.http.ShutdownReport`` surface
# is unchanged for users who imported it from the HTTP module.

from flare.runtime.scheduler import ShutdownReport


# ── HttpServer ────────────────────────────────────────────────────────────────


struct HttpServer(Movable):
    """A non-blocking reactor HTTP server: HTTP/1.1, HTTP/2, HTTP/3, TLS."""

    var _listener: TcpListener
    var _extra_listener_fds: List[Int]
    """Raw fds of additional listeners attached via the list overload of :meth:`bind`."""
    var _extra_local_addrs: List[SocketAddr]
    """Local addresses for the extras in :attr:`_extra_listener_fds`, in the same order."""
    var config: ServerConfig
    var _stopping: Bool
    """Set by ``close()`` to break the reactor loop. Read from the loop itself each iteration."""
    var _h3_ctl: Int
    """Control cell the HTTP/3 loop (every worker) reads: stop flag and drain window; 0 while no loop runs."""
    var _h3_drain_ms: Int
    """Grace window :meth:`drain` asked the HTTP/3 loop for; -1 when no drain was requested."""
    var _park_ctl: Int
    """Heap block every worker shares: the deferred-response counters (:meth:`park_stats`) and the drain-requested flag."""
    var _http3_listener: Optional[QuicListener]
    """Optional HTTP/3 UDP listener."""
    var _http3_addr: Optional[SocketAddr]
    """Where the HTTP/3 listener is bound; fixed at bind, so it stays readable while :meth:`serve_http3` holds the listener."""
    var _tls_ctx: Optional[ServerCtx]
    """Optional server-side ``SSL_CTX`` for the HTTPS (TLS-terminated) path."""
    var _tls_certs: List[TlsSniCert]
    """Every certificate pair the TLS context serves (host ``""`` is the default), re-read by :meth:`reload_tls`."""

    var _ws_h3_hooks: Optional[WsH3Hooks]
    """Boxed RFC 9220 WebSocket-over-h3 sidecar, set by :meth:`attach_ws_h3`; freed when :meth:`serve_http3` returns."""
    var _ws_h2_hooks: Optional[WsH2Hooks]
    """Boxed RFC 8441 WebSocket-over-h2 sidecar, set by :meth:`attach_ws_h2` and consumed by :meth:`serve`."""

    @always_inline
    def _tls_ctx_addr(self) -> Int:
        """Address of the shared ``SSL_CTX``, or 0 when plaintext."""
        if self._tls_ctx:
            return Int(Pointer(to=self._tls_ctx.value()))
        return 0

    def __init__(
        out self,
        var listener: TcpListener,
        var config: ServerConfig = ServerConfig(),
    ):
        self._listener = listener^
        self._extra_listener_fds = List[Int]()
        self._extra_local_addrs = List[SocketAddr]()
        self.config = config^
        self._stopping = False
        self._h3_drain_ms = -1
        self._h3_ctl = 0
        self._park_ctl = park_ctl_new()
        self._http3_listener = None
        self._http3_addr = None
        self._tls_ctx = None
        self._tls_certs = List[TlsSniCert]()
        self._ws_h2_hooks = None
        self._ws_h3_hooks = None

    def __deinit__(deinit self):
        park_ctl_free(self._park_ctl)
        self._listener.close()
        self._close_extras()
        # The Optional[QuicListener] field's destructor closes
        # the UDP fd + tears down the QUIC connection slab + the
        # timer wheel via QuicListener.__deinit__. No-op when no h3
        # listener is bound.
        _ = self._http3_listener^
        # The Optional[ServerCtx] destructor runs flare_ssl_ctx_free
        # when an HTTPS context was bound; no-op otherwise.
        _ = self._tls_ctx^

    def _close_extras(mut self):
        """Close every fd in :attr:`_extra_listener_fds` via libc ``close(2)``.
        """
        for i in range(len(self._extra_listener_fds)):
            var fd = self._extra_listener_fds[i]
            if fd >= 0:
                _ = external_call["close", Int32](Int32(fd))
        self._extra_listener_fds.clear()
        self._extra_local_addrs.clear()

    def _release_listeners(mut self):
        """Shut down and close every listener ``bind`` created, so the workers can bind their own ``SO_REUSEPORT`` listeners there.
        """
        _ = _shutdown(self._listener.as_raw_fd(), SHUT_RDWR)
        for i in range(len(self._extra_listener_fds)):
            _ = _shutdown(c_int(self._extra_listener_fds[i]), SHUT_RDWR)
        self._listener.close()
        self._close_extras()

    @staticmethod
    def bind(
        addr: SocketAddr,
        var config: ServerConfig = ServerConfig(),
    ) raises -> HttpServer:
        """Bind an HTTP server on ``addr``."""
        var listener = TcpListener.bind(addr)
        return HttpServer(listener^, config^)

    @staticmethod
    def bind(
        var addrs: List[SocketAddr],
        var config: ServerConfig = ServerConfig(),
    ) raises -> HttpServer:
        """Bind an HTTP server on multiple addresses simultaneously."""
        from flare.net.socket import INVALID_FD

        if len(addrs) == 0:
            raise Error("HttpServer.bind: addrs must be non-empty")
        var primary = TcpListener.bind(addrs[0])
        # Bind extras up-front; if any fails, the partially-bound
        # ``TcpListener`` instances we already moved to ``primary``
        # / consumed in this loop close themselves via __deinit__.
        var extra_fds = List[Int]()
        var extra_addrs = List[SocketAddr]()
        for i in range(1, len(addrs)):
            var l = TcpListener.bind(addrs[i])
            extra_fds.append(Int(l._socket.fd))
            extra_addrs.append(l._socket.local_addr())
            # Detach the fd from ``l`` so its __deinit__ doesn't close
            # what HttpServer now owns. RawSocket lacks an explicit
            # ``release_fd()``; setting ``fd = INVALID_FD`` is the
            # equivalent contract used elsewhere (e.g. the move
            # constructor) so the destructor sees "already closed".
            l._socket.fd = INVALID_FD
        var srv = HttpServer(primary^, config^)
        srv._extra_listener_fds = extra_fds^
        srv._extra_local_addrs = extra_addrs^
        return srv^

    def local_addrs(self) -> List[SocketAddr]:
        """Return the bound addresses, primary first then extras in the order they were passed to :meth:`bind`.
        """
        var out = List[SocketAddr]()
        out.append(self._listener.local_addr())
        for i in range(len(self._extra_local_addrs)):
            out.append(self._extra_local_addrs[i].copy())
        return out^

    @staticmethod
    def bind_with_http3(
        tcp_addr: SocketAddr,
        var udp_cfg: QuicServerConfig,
        var config: ServerConfig = ServerConfig(),
    ) raises -> HttpServer:
        """Bind an HTTP server that speaks h1 / h2c / h2 over TCP on ``tcp_addr`` AND h3 over QUIC/UDP on the address in
        """
        var tcp_listener = TcpListener.bind(tcp_addr)
        var quic_listener = QuicListener.bind(udp_cfg)
        var srv = HttpServer(tcp_listener^, config^)
        srv._http3_addr = quic_listener.local_addr()
        srv._http3_listener = quic_listener^
        return srv^

    @staticmethod
    def bind_tls(
        addr: SocketAddr,
        cert_file: String,
        key_file: String,
        var alpn: List[String] = List[String](),
        var config: ServerConfig = ServerConfig(),
    ) raises -> HttpServer:
        """Bind an HTTPS (TLS-terminated HTTP/1.1) server on ``addr``."""
        var listener = TcpListener.bind(addr)
        var ctx = ServerCtx.new(cert_file, key_file)
        if len(alpn) > 0:
            var wire = List[UInt8]()
            for i in range(len(alpn)):
                var p = alpn[i]
                if p.byte_length() == 0 or p.byte_length() > 255:
                    raise Error(
                        "HttpServer.bind_tls: each ALPN id must be 1..255 bytes"
                    )
                wire.append(UInt8(p.byte_length()))
                for b in p.as_bytes():
                    wire.append(b)
            ctx.set_alpn(wire)
        var srv = HttpServer(listener^, config^)
        srv._tls_ctx = Optional[ServerCtx](ctx^)
        srv._tls_certs.append(TlsSniCert("", cert_file, key_file))
        return srv^

    @staticmethod
    def bind_tls(
        addr: SocketAddr,
        var tls: TlsServerConfig,
        var config: ServerConfig = ServerConfig(),
    ) raises -> HttpServer:
        """Bind an HTTPS server from a full :class:`TlsServerConfig`."""
        var listener = TcpListener.bind(addr)
        var certs = tls.sni_certs.copy()
        certs.append(TlsSniCert("", tls.cert_file, tls.key_file))
        var ctx = TlsAcceptor(tls^).into_ctx()
        var srv = HttpServer(listener^, config^)
        srv._tls_ctx = Optional[ServerCtx](ctx^)
        srv._tls_certs = certs^
        return srv^

    def reload_tls(self) raises:
        """Re-read every certificate and key file the server was bound with and serve them to new handshakes.
        """
        if not self._tls_ctx:
            raise Error("HttpServer.reload_tls: not a TLS server")
        for i in range(len(self._tls_certs)):
            ref c = self._tls_certs[i]
            self._tls_ctx.value().set_cert(c.host, c.cert_file, c.key_file)

    def has_http3(self) -> Bool:
        """Whether this server has an h3 UDP listener bound."""
        return self._http3_listener is not None

    def local_http3_addr(self) raises -> SocketAddr:
        """Return the local address of the h3 UDP listener."""
        if not self._http3_addr:
            raise Error("HttpServer.local_http3_addr: no h3 listener bound")
        return self._http3_addr.value().copy()

    def advertised_alpn_protocols(self) -> List[String]:
        """Return the ALPN identifier list this server expects to advertise on its TLS handshakes.
        """
        var out = List[String]()
        if self.has_http3():
            out.append(ALPN_HTTP_3)
        out.append(ALPN_HTTP_2)
        out.append(ALPN_HTTP_1_1)
        return out^

    def route_alpn(self, alpn: String) raises -> Int:
        """Map a negotiated ALPN identifier to a :class:`flare.http.alpn_dispatch.WireProtocol` codepoint,
        """
        var decision = dispatch_alpn(alpn)
        if decision == WireProtocol.HTTP_3 and not self.has_http3():
            raise Error(
                "HttpServer.route_alpn: peer negotiated 'h3' but no h3 "
                "listener is bound"
            )
        return decision

    def tick_http3_once(mut self, now_ms: UInt64) raises -> Int:
        """Advance the h3 listener's timer wheel one tick."""
        if not self.has_http3():
            raise Error("HttpServer.tick_http3_once: no h3 listener bound")
        var listener = self._http3_listener.take()
        _ = listener.advance_timers(now_ms)
        var count = listener.connection_count()
        self._http3_listener = listener^
        return count

    def pump_http3_handler_once[
        H: Handler & Copyable
    ](mut self, mut handler: H) raises -> Int:
        """Drain every connection's H3 dispatcher once: for each completed request stream the handler is invoked with the
        """
        if not self.has_http3():
            raise Error(
                "HttpServer.pump_http3_handler_once: no h3 listener bound"
            )
        var listener = self._http3_listener.take()
        var dispatched = 0
        for slot in range(listener.connection_count()):
            var ready = listener.take_http3_completed_streams(slot)
            for j in range(len(ready)):
                var stream_id = ready[j]
                _serve_h3_stream[H](listener, slot, stream_id, handler)
                dispatched += 1
        self._http3_listener = listener^
        return dispatched

    def serve_http3[H: Handler & Copyable](mut self, var handler: H) raises:
        """Run the QUIC reactor with H3 handler dispatch as a single-threaded loop.
        """
        if not self.has_http3():
            raise Error("HttpServer.serve_http3: no h3 listener bound")
        var listener = self._http3_listener.take()
        var ctl = new_h3_control()
        h3_control_set(ctl, 1, self._h3_drain_ms)
        if self._stopping:
            h3_control_set(ctl, 0, 1)
        self._h3_ctl = ctl
        try:
            serve_h3[H](
                listener,
                handler,
                ctl,
                self._ws_h3_hooks.copy(),
                self.config,
                self._park_ctl,
            )
        except e:
            self._h3_ctl = 0
            free_h3_control(ctl)
            self._http3_listener = listener^
            self._drop_ws_h3_hooks()
            raise e^
        self._h3_ctl = 0
        free_h3_control(ctl)
        self._http3_listener = listener^
        self._drop_ws_h3_hooks()

    def attach_ws_h3[W: WsH3Handler](mut self, var ws_handler: W) raises:
        """Serve WebSocket over HTTP/3 (RFC 9220) through ``ws_handler``: extended CONNECT is advertised, and ``:protocol: websocket``
        """
        from flare.ws.server_h3 import make_ws_h3_hooks

        if not self.has_http3():
            raise Error("HttpServer.attach_ws_h3: no h3 listener bound")
        if self._ws_h3_hooks:
            raise Error("HttpServer.attach_ws_h3: a sidecar is attached")
        self._http3_listener.value().config.http3.enable_connect_protocol = True
        self._ws_h3_hooks = make_ws_h3_hooks[W](ws_handler^)

    def _drop_ws_h3_hooks(mut self):
        if self._ws_h3_hooks:
            var h = self._ws_h3_hooks.value().copy()
            h.destroy(h.addr)
            self._ws_h3_hooks = None

    @staticmethod
    def _pump_listener_h3[
        H: Handler & Copyable
    ](mut listener: QuicListener, mut handler: H) raises -> Int:
        """Internal helper: drain every connection's H3 dispatcher once on a borrowed listener. Mirrors
        """
        return pump_h3_requests[H](listener, handler)

    def serve(
        mut self,
        handler: def(Request) raises thin -> Response,
        num_workers: Int = 1,
        pin_cores: Bool = True,
    ) raises:
        """Run the reactor loop, calling ``handler`` per request."""
        from .handler import FnHandler

        var h = FnHandler(handler)
        if num_workers <= 1:
            self._serve_one(h)
        else:
            self._serve_multicore[FnHandler](h^, num_workers, pin_cores)

    def serve[H: Handler](mut self, var handler: H) raises:
        """Run the single-worker reactor loop with any ``Handler``."""
        self._serve_one(handler)

    def _resolve_bufring(mut self):
        """Decide once, at startup, whether the io_uring buffer-ring loop serves: when opted into (``FLARE_BUFRING_HANDLER=1`` or
        """
        if not self.config.use_bufring:
            self.config.use_bufring = _resolve_bufring_handler_env()
        if not self.config.use_bufring:
            return
        var gap = bufring_gap(self.config)
        if not gap and self._ws_h2_hooks:
            gap = "WebSocket upgrades"
        if gap:
            print(
                "flare: the io_uring buffer ring does not enforce",
                gap + "; serving with the reactor loop",
                file=stderr,
            )
            self.config.use_bufring = False

    def _serve_one[H: Handler](mut self, ref handler: H) raises:
        """The single-worker reactor: io_uring buffer ring when opted in, else the unified h1/h2 loop over every bound listener, with the
        """
        from ._server_reactor_impl import run_uring_bufring_reactor_loop
        from ._unified_reactor_impl import run_unified_reactor_loop
        from flare.runtime.uring_reactor import use_uring_backend
        from std.sys.info import CompilationTarget

        self._stopping = False
        park_ctl_set(self._park_ctl, PARK_CTL_DRAIN, 0)
        self._resolve_bufring()
        comptime if CompilationTarget.is_linux():
            if (
                use_uring_backend()
                and self.config.use_bufring
                and len(self._extra_listener_fds) == 0
                and not self._tls_ctx
                and not self._ws_h2_hooks
            ):
                run_uring_bufring_reactor_loop[H](
                    self._listener, self.config, handler, self._stopping
                )
                return
        var hooks = Optional[WsH2Hooks](None)
        if self._ws_h2_hooks:
            hooks = Optional[WsH2Hooks](self._ws_h2_hooks.value().copy())
        try:
            run_unified_reactor_loop(
                self._listener,
                self.config,
                self.config.h2.copy(),
                handler,
                self._stopping,
                hooks,
                self._tls_ctx_addr(),
                self._extra_listener_fds,
                self._park_ctl,
            )
        finally:
            self._drop_ws_h2_hooks()

    def _drop_ws_h2_hooks(mut self):
        """Release the boxed WS-over-h2 sidecar, if one was attached."""
        if self._ws_h2_hooks:
            var h = self._ws_h2_hooks.value().copy()
            h.destroy_thunk(h.addr)
            self._ws_h2_hooks = None

    def _reject_extra_listeners(self, method: String) raises:
        """Raise when :meth:`bind` was given several addresses."""
        if len(self._extra_listener_fds) > 0:
            raise Error(
                "HttpServer."
                + method
                + " serves a single listener and cannot serve the extra"
                " addresses given to bind(List[SocketAddr]); bind one"
                " address, or use serve(), which serves every listener"
            )

    def attach_ws_h2[W: WsH2Handler](mut self, var ws_handler: W) raises:
        """Bridge RFC 8441 Extended CONNECT tunnels to ``ws_handler``."""
        from flare.ws.server_h2 import make_ws_h2_hooks

        if self._ws_h2_hooks:
            raise Error(
                "HttpServer.attach_ws_h2: a sidecar is already attached"
            )
        self.config.h2.enable_connect_protocol = True
        var hooks = make_ws_h2_hooks[W](ws_handler^)
        self._ws_h2_hooks = Optional[WsH2Hooks](hooks.copy())

    def serve_streaming[
        H: StreamHandler
    ](
        mut self,
        var handler: H,
        max_in_flight: Int = 0,
        retry_after_s: Int = 1,
    ) raises:
        """Run the single-threaded streaming reactor loop."""
        from ._stream_reactor_impl import run_stream_reactor_loop

        if len(self._extra_listener_fds) > 0:
            raise Error(
                "HttpServer.serve_streaming is single-listener only; bind"
                " with HttpServer.bind(addr), not a list of addresses."
            )
        self._stopping = False
        run_stream_reactor_loop(
            self._listener,
            handler,
            self._stopping,
            max_in_flight=max_in_flight,
            retry_after_s=retry_after_s,
        )

    def serve_streaming[
        H: StreamHandler & Copyable
    ](
        mut self,
        var handler: H,
        num_workers: Int,
        pin_cores: Bool = True,
        max_in_flight: Int = 0,
        retry_after_s: Int = 1,
    ) raises:
        """Multi-worker streaming reactor (N workers over the scheduler)."""
        if num_workers <= 1:
            self.serve_streaming[H](
                handler^,
                max_in_flight=max_in_flight,
                retry_after_s=retry_after_s,
            )
            return
        if len(self._extra_listener_fds) > 0:
            raise Error(
                "HttpServer.serve_streaming multi-worker is single-listener"
                " only; bind with HttpServer.bind(addr), not a list of"
                " addresses."
            )
        self._serve_streaming_multicore[H](
            handler^, num_workers, pin_cores, max_in_flight, retry_after_s
        )

    def _serve_streaming_multicore[
        H: StreamHandler & Copyable
    ](
        mut self,
        var handler: H,
        num_workers: Int,
        pin_cores: Bool,
        max_in_flight: Int,
        retry_after_s: Int,
    ) raises:
        """Internal: run the multicore streaming path (mirror of :meth:`_serve_multicore` with a :class:`StreamFrontend`).
        """
        from ..runtime import Scheduler
        from .frontend import StreamFrontend

        var addr = self._listener.local_addr()
        self._release_listeners()
        self._stopping = False

        var frontend = StreamFrontend[H](
            handler^,
            max_in_flight=max_in_flight,
            retry_after_s=retry_after_s,
        )
        var scheduler = Scheduler[StreamFrontend[H]].start(
            addr=addr,
            frontend=frontend^,
            num_workers=num_workers,
            pin_cores=pin_cores,
        )
        while not self._stopping and scheduler.is_running():
            _ = libc_nanosleep_ms(50)
        scheduler.shutdown()

    def serve[
        H: Handler & Copyable
    ](
        mut self,
        var handler: H,
        num_workers: Int,
        pin_cores: Bool = True,
    ) raises:
        """Run the multi-worker reactor loop with a ``Copyable Handler``."""
        if num_workers <= 1:
            self._serve_one(handler)
        else:
            self._serve_multicore[H](handler^, num_workers, pin_cores)

    def _serve_multicore[
        H: Handler & Copyable
    ](mut self, var handler: H, num_workers: Int, pin_cores: Bool) raises:
        """Internal: run the multicore (N-worker) path."""
        from ..runtime import Scheduler
        from .frontend import HttpFrontend

        var addr = self._listener.local_addr()
        # N x M: each worker binds its own SO_REUSEPORT listener on
        # every address, so every listener bound by a multi-address bind has to be
        # closed first -- SO_REUSEPORT only composes with other
        # SO_REUSEPORT sockets, and the list-bind originals are plain
        # binds holding the address.
        var extra_addrs = self._extra_local_addrs.copy()
        self._release_listeners()

        # Before the config is handed to the worker threads.
        self._resolve_bufring()

        var frontend = HttpFrontend[H](
            handler^,
            self.config.copy(),
            self.config.h2.copy(),
            auto_protocol=True,
            tls_ctx_addr=self._tls_ctx_addr(),
            ws_hooks=self._ws_h2_hooks.copy(),
            park_ctl=self._park_ctl,
        )
        park_ctl_set(self._park_ctl, PARK_CTL_DRAIN, 0)
        var scheduler = Scheduler[HttpFrontend[H]].start(
            addr=addr,
            frontend=frontend^,
            num_workers=num_workers,
            pin_cores=pin_cores,
            extra_addrs=extra_addrs,
        )

        # Block until the caller flips _stopping via close() or until
        # all workers exit (an external close() on each listener via
        # the scheduler's own shutdown path is the normal exit).
        #
        # Routes through ``libc_nanosleep_ms`` (50ms) rather than
        # the inferred-signature ``usleep`` because Mojo mis-passes
        # the c_uint argument and ends up sleeping ~50 seconds
        # instead of 50 ms — the rolled-own FFI in
        # ``flare.runtime._libc_time`` has explicit Int32 /
        # pointer-to-Int64 signatures.
        while not self._stopping and scheduler.is_running():
            # Coarse wait: the HttpServer loop on the main thread
            # doesn't need to be responsive the way the worker reactor
            # is. Sleep for a short interval, then re-check.
            _ = libc_nanosleep_ms(50)

        scheduler.shutdown()
        self._drop_ws_h2_hooks()

    def serve_cancellable[
        CH: CancelHandler
    ](mut self, var handler: CH,) raises:
        """Run the cancel-aware reactor loop with a ``CancelHandler``."""
        if self._tls_ctx:
            raise Error(
                "HttpServer.serve_cancellable: TLS is not wired into this loop;"
                " use serve() on a bind_tls server"
            )
        self._reject_extra_listeners("serve_cancellable")
        from ._server_reactor_impl import run_reactor_loop_cancel

        self._stopping = False
        run_reactor_loop_cancel(
            self._listener, self.config, handler, self._stopping
        )

    def serve_view[
        VH: ViewHandler
    ](mut self, var handler: VH,) raises:
        """Run the view-aware reactor loop with a ``ViewHandler``."""
        if self._tls_ctx:
            raise Error(
                "HttpServer.serve_view: TLS is not wired into this loop; use"
                " serve() on a bind_tls server"
            )
        self._reject_extra_listeners("serve_view")
        from ._server_reactor_impl import run_reactor_loop_view

        self._stopping = False
        run_reactor_loop_view(
            self._listener, self.config, handler, self._stopping
        )

    def serve_static(
        mut self,
        resp: StaticResponse,
        num_workers: Int = 1,
        pin_cores: Bool = True,
    ) raises:
        """Run the reactor loop in static-response mode."""
        if self._tls_ctx:
            raise Error(
                "HttpServer.serve_static: TLS is not wired into this loop; use"
                " serve() on a bind_tls server"
            )
        self._reject_extra_listeners("serve_static")
        if num_workers > 1:
            self._serve_static_multicore(resp.copy(), num_workers, pin_cores)
            return
        from ._server_reactor_impl import (
            run_reactor_loop_static,
            run_uring_reactor_loop_static,
        )
        from flare.runtime.uring_reactor import use_uring_backend
        from std.sys.info import CompilationTarget

        self._stopping = False
        # Route the static-response path through
        # the io_uring reactor when the kernel exposes io_uring AND
        # the contributor hasn't set ``FLARE_DISABLE_IO_URING=1`` for
        # an A/B comparison run. The two loops are functional twins:
        # same on_readable_static / on_writable per-conn state
        # machine, same StaticResponse memcpy, same keep-alive
        # framing — only the readiness notifier differs (epoll_wait
        # / kqueue vs IORING_OP_POLL_ADD multishot). See the long
        # comment above ``run_uring_reactor_loop_static`` for the
        # design tradeoffs.
        comptime if CompilationTarget.is_linux():
            if use_uring_backend():
                run_uring_reactor_loop_static(
                    self._listener, self.config, resp, self._stopping
                )
                return
        run_reactor_loop_static(
            self._listener, self.config, resp, self._stopping
        )

    def _serve_static_multicore(
        mut self,
        var resp: StaticResponse,
        num_workers: Int,
        pin_cores: Bool = True,
    ) raises:
        """Multi-worker twin of :meth:`serve_static`."""
        from ..runtime import Scheduler
        from ..runtime._libc_time import libc_nanosleep_ms
        from .frontend import StaticHttpFrontend

        var addr = self._listener.local_addr()
        self._release_listeners()

        var frontend = StaticHttpFrontend(self.config.copy(), resp^)
        var scheduler = Scheduler[StaticHttpFrontend].start(
            addr=addr,
            frontend=frontend^,
            num_workers=num_workers,
            pin_cores=pin_cores,
        )

        # Block until self._stopping flips. Same 50 ms sleep loop the
        # generic _serve_multicore uses (see the long comment there
        # for why libc_nanosleep_ms beats the inferred-signature
        # usleep).
        while not self._stopping and scheduler.is_running():
            _ = libc_nanosleep_ms(50)

        scheduler.shutdown()

    def local_addr(self) -> SocketAddr:
        """Return the local address the server is bound to."""
        return self._listener.local_addr()

    def park_stats(self) -> ParkStats:
        """Deferred-response counters summed over this server's workers."""
        return park_stats_read(self._park_ctl)

    def close(mut self):
        """Stop accepting new connections and break the reactor loop."""
        self._stopping = True
        h3_control_set(self._h3_ctl, 0, 1)
        self._listener.close()

    def drain(mut self, timeout_ms: Int) raises -> ShutdownReport:
        """Graceful shutdown."""
        # Step 1: close the listener so new accepts fail; an HTTP/3 loop
        # sends GOAWAY and closes each connection once it is idle.
        self._h3_drain_ms = timeout_ms if timeout_ms > 0 else 0
        h3_control_set(self._h3_ctl, 1, self._h3_drain_ms)
        # Parked deferred requests see Cancel.SHUTDOWN from now on.
        park_ctl_set(self._park_ctl, PARK_CTL_DRAIN, 1)
        self._listener.close()

        # Step 2: hold the reactor open for the grace window. The wait
        # is bounded by the monotonic clock, with 1 ms sleeps, so a
        # misbehaving sleep can only make it poll more often, never
        # overshoot the deadline by a multiple.
        var wait_ms = timeout_ms
        if wait_ms < 0:
            wait_ms = 0
        # The clock is truncated to whole milliseconds, so a deadline taken
        # mid-millisecond arrives up to 1 ms early; one extra millisecond
        # keeps "at least timeout_ms" true.
        var deadline = monotonic_now_ms() + wait_ms + (1 if wait_ms > 0 else 0)
        while monotonic_now_ms() < deadline:
            _ = libc_nanosleep_ms(1)

        # Step 3: signal the reactor loop to stop on its next poll
        # iteration, where it flips Cancel.SHUTDOWN on every live
        # connection before closing it.
        self._stopping = True
        h3_control_set(self._h3_ctl, 0, 1)
        return ShutdownReport(
            drained=0, timed_out=0, in_flight_at_deadline=0, crashed=0
        )


# ── Re-exported helpers (moved to flare.http._server.*) ───────────────────────
# The request parser, response constructors, and response serializer
# used to trail ``HttpServer`` in this file; they now live in the
# ``flare.http._server`` sub-package (kept under the size budget so the
# reactor-size lint can guard them). Re-export every symbol here under
# its original name so all existing ``from flare.http.server import ...``
# call sites across flare/http, flare/http2, the reactor, the gRPC
# adapter, the public ``flare`` / ``flare.prelude`` surfaces, the test
# suite, and the fuzz corpus keep resolving unchanged.
from ._server.parse import (
    _parse_http_request,
    _parse_http_request_bytes,
    _parse_http_request_bytes_minimal,
)
from ._server.parse_util import (
    _ascii_safe,
    _ascii_strip_slice,
    _ascii_unchecked_string,
    _find_crlfcrlf,
    _is_field_value_char,
    _is_token_char,
    _parse_int_str,
    _read_line_buf,
    _read_line_buf_lenient,
    _scan_content_length,
)
from ._server.responses import (
    _string_to_bytes,
    bad_request,
    forbidden,
    internal_error,
    not_found,
    ok,
    ok_json,
    ok_json_value,
    ok_json_of,
    redirect,
    unauthorized,
)
from ._server.write import (
    _append_int,
    _append_str,
    _ascii_lower,
    _status_reason,
    _write_response,
    _write_response_buffered,
)
