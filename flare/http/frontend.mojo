"""HTTP frontends for the multicore :class:`flare.runtime.Scheduler`."""

from std.os import getenv
from std.sys.info import CompilationTarget

from flare.http.handler import Handler
from flare.http.server import ServerConfig
from flare.http._server_reactor_impl import (
    run_reactor_loop_shared,
    run_reactor_loop_static_shared,
    run_uring_bufring_reactor_loop_shared,
)
from flare.http._stream_reactor_impl import run_stream_reactor_loop_shared
from flare.http._unified_reactor_impl import run_unified_reactor_loop_shared
from flare.http._unified_uring_impl import run_uring_unified_reactor_loop_shared
from flare.http.static_response import StaticResponse
from flare.http.streaming_server import StreamHandler
from flare.http2.server import Http2Config
from flare.runtime.frontend import Frontend
from flare.runtime.uring_reactor import use_uring_backend
from flare.ws.server_h2 import WsH2Hooks


struct HttpFrontend[H: Handler & Copyable](Copyable, Frontend):
    """Dynamic-handler HTTP frontend for the multicore scheduler."""

    var handler: Self.H
    var config: ServerConfig
    var h2_config: Http2Config
    var auto_protocol: Bool
    var tls_ctx_addr: Int
    var ws_hooks: Optional[WsH2Hooks]
    var park_ctl: Int

    def __init__(
        out self,
        var handler: Self.H,
        var config: ServerConfig,
        var h2_config: Http2Config = Http2Config(),
        auto_protocol: Bool = False,
        tls_ctx_addr: Int = 0,
        ws_hooks: Optional[WsH2Hooks] = None,
        park_ctl: Int = 0,
    ):
        """Build a frontend with the given handler + config combo."""
        self.handler = handler^
        self.config = config^
        self.h2_config = h2_config^
        self.auto_protocol = auto_protocol
        self.tls_ctx_addr = tls_ctx_addr
        self.ws_hooks = ws_hooks.copy()
        self.park_ctl = park_ctl

    def requires_per_worker_listener(self) -> Bool:
        """The io_uring buffer-ring path needs per-worker listeners."""
        comptime if CompilationTarget.is_linux():
            if (
                use_uring_backend()
                and (
                    self.config.use_bufring
                    or self.config.use_uring_unified
                    or getenv("FLARE_URING_UNIFIED") == "1"
                )
                and self.tls_ctx_addr == 0
            ):
                return True
        return False

    def run_worker(
        mut self,
        listener_fd: Int,
        mut stopping: Bool,
        stats_addr: Int,
        extra_fds: List[Int] = List[Int](),
    ):
        """Pick the reactor entry point and run it until ``stopping`` flips."""
        try:
            comptime if CompilationTarget.is_linux():
                if (
                    use_uring_backend()
                    and (
                        self.config.use_uring_unified
                        or getenv("FLARE_URING_UNIFIED") == "1"
                    )
                    and self.tls_ctx_addr == 0
                    and len(extra_fds) == 0
                ):
                    var ws = Optional[WsH2Hooks](None)
                    if self.ws_hooks:
                        ws = self.ws_hooks.value().clone()
                    try:
                        run_uring_unified_reactor_loop_shared[Self.H](
                            listener_fd,
                            self.config,
                            self.h2_config.copy(),
                            self.handler,
                            stopping,
                            stats_addr,
                            ws,
                        )
                    finally:
                        if ws:
                            ws.value().destroy_thunk(ws.value().addr)
                    return
                if (
                    use_uring_backend()
                    and self.config.use_bufring
                    and self.tls_ctx_addr == 0
                    and len(extra_fds) == 0
                ):
                    run_uring_bufring_reactor_loop_shared[Self.H](
                        listener_fd,
                        self.config,
                        self.handler,
                        stopping,
                        stats_addr,
                    )
                    return
            if self.auto_protocol or self.tls_ctx_addr != 0 or extra_fds:
                var ws = Optional[WsH2Hooks](None)
                if self.ws_hooks:
                    ws = self.ws_hooks.value().clone()
                try:
                    run_unified_reactor_loop_shared[Self.H](
                        listener_fd,
                        self.config,
                        self.h2_config.copy(),
                        self.handler,
                        stopping,
                        stats_addr,
                        self.tls_ctx_addr,
                        extra_fds,
                        ws,
                        self.park_ctl,
                    )
                finally:
                    if ws:
                        ws.value().destroy_thunk(ws.value().addr)
            else:
                run_reactor_loop_shared[Self.H](
                    listener_fd,
                    self.config,
                    self.handler,
                    stopping,
                    stats_addr,
                )
        except:
            pass


struct StreamFrontend[H: StreamHandler & Copyable](Copyable, Frontend):
    """Typed-streaming frontend for the multicore scheduler."""

    var handler: Self.H
    var max_in_flight: Int
    var retry_after_s: Int

    def __init__(
        out self,
        var handler: Self.H,
        max_in_flight: Int = 0,
        retry_after_s: Int = 1,
    ):
        self.handler = handler^
        self.max_in_flight = max_in_flight
        self.retry_after_s = retry_after_s

    def requires_per_worker_listener(self) -> Bool:
        """Streaming is fine with either listener strategy (honours the ``FLARE_REUSEPORT_WORKERS`` knob via the scheduler).
        """
        return False

    def run_worker(
        mut self,
        listener_fd: Int,
        mut stopping: Bool,
        stats_addr: Int,
        extra_fds: List[Int] = List[Int](),
    ):
        """Drive the shared streaming reactor loop."""
        if extra_fds:
            return
        try:
            run_stream_reactor_loop_shared[Self.H](
                listener_fd,
                self.handler,
                stopping,
                stats_addr=stats_addr,
                max_in_flight=self.max_in_flight,
                retry_after_s=self.retry_after_s,
            )
        except:
            pass


struct StaticHttpFrontend(Copyable, Frontend):
    """Pre-encoded :class:`StaticResponse` frontend."""

    var config: ServerConfig
    var resp: StaticResponse

    def __init__(
        out self,
        var config: ServerConfig,
        var resp: StaticResponse,
    ):
        """Build a static-response frontend."""
        self.config = config^
        self.resp = resp^

    def requires_per_worker_listener(self) -> Bool:
        """The static path is fine with either listener strategy."""
        return False

    def run_worker(
        mut self,
        listener_fd: Int,
        mut stopping: Bool,
        stats_addr: Int,
        extra_fds: List[Int] = List[Int](),
    ):
        """Drive the static-response fast path."""
        if extra_fds:
            return
        try:
            run_reactor_loop_static_shared(
                listener_fd,
                self.config,
                self.resp,
                stopping,
                stats_addr,
            )
        except:
            pass
