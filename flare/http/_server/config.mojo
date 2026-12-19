"""``flare.http._server.config`` -- HTTP server configuration carrier."""

from std.os import getenv
from std.collections import Optional

from ..proto.h1_leniency import H1LeniencyConfig
from ..proto.h2_config import Http2Config

# WebSocket upgrade seam. ``WsConnection`` is named here so
# :attr:`WsUpgrade.handler` can carry the per-connection callback.
# No import cycle: ``flare.ws.server`` reaches into ``flare.http`` only
# for ``flare.http.response`` (a leaf) -- never for the server or this
# package.
from ...ws.server import DEFAULT_MAX_OFFLOADED_WS, WsConnection
from ...ws.server_reactor import (
    WsReactorHandler,
    WsReactorHooks,
    make_ws_reactor_hooks,
)

comptime WsHandlerFn = def(mut WsConnection) raises thin -> None


@fieldwise_init
struct WsUpgrade(Copyable, Defaultable):
    """Opt-in WebSocket upgrade handling on the same port as HTTP."""

    var handler: Optional[WsHandlerFn]

    var offload: Bool

    var max_offloaded: Int

    var reactor: Optional[WsReactorHooks]

    def __init__(out self):
        """No WebSocket handling."""
        self.handler = None
        self.offload = False
        self.max_offloaded = DEFAULT_MAX_OFFLOADED_WS
        self.reactor = None

    @staticmethod
    def on_reactor[
        W: WsReactorHandler
    ](
        var handler: W,
        max_message: Int = 16 * 1024 * 1024,
        max_outbox: Int = 4 * 1024 * 1024,
        idle_timeout_ms: Int = 60_000,
    ) raises -> WsUpgrade:
        """Handle upgrades with an event-driven ``handler`` on the reactor worker: no thread per connection, the RFC 6455 rules enforced for
        """
        var out = WsUpgrade()
        out.reactor = make_ws_reactor_hooks(
            handler^, max_message, max_outbox, idle_timeout_ms
        )
        return out^

    def __init__(
        out self,
        handler: WsHandlerFn,
        offload: Bool = True,
        max_offloaded: Int = DEFAULT_MAX_OFFLOADED_WS,
    ):
        """Handle WebSocket upgrades with ``handler``."""
        self.handler = Optional[WsHandlerFn](handler)
        self.offload = offload
        self.max_offloaded = max_offloaded
        self.reactor = None


struct ServerConfig(Copyable):
    """Configuration for the HTTP server."""

    var read_buffer_size: Int
    var max_header_size: Int
    var max_body_size: Int
    var max_uri_length: Int
    var keep_alive: Bool
    var max_keepalive_requests: Int
    var idle_timeout_ms: Int
    var write_timeout_ms: Int
    var shutdown_timeout_ms: Int
    var expose_error_messages: Bool
    var read_body_timeout_ms: Int
    var handler_timeout_ms: Int
    var request_timeout_ms: Int
    var skip_header_decode_for_short_requests: Bool
    var use_bufring: Bool
    var use_uring_unified: Bool
    var h2c_only: Bool
    var h1_leniency: H1LeniencyConfig
    var max_connections: Int
    var max_parked_per_conn: Int
    var max_parked_per_worker: Int
    var ws: WsUpgrade

    var h2: Http2Config

    def __init__(
        out self,
        read_buffer_size: Int = 8192,
        max_header_size: Int = 8192,
        max_body_size: Int = 10 * 1024 * 1024,
        max_uri_length: Int = 8192,
        keep_alive: Bool = True,
        max_keepalive_requests: Int = 1000,
        idle_timeout_ms: Int = 500,
        write_timeout_ms: Int = 5000,
        shutdown_timeout_ms: Int = 5000,
        expose_error_messages: Bool = False,
        read_body_timeout_ms: Int = 30_000,
        handler_timeout_ms: Int = 30_000,
        request_timeout_ms: Int = 60_000,
        skip_header_decode_for_short_requests: Bool = False,
        use_bufring: Bool = False,
        use_uring_unified: Bool = False,
        h2c_only: Bool = False,
        var h1_leniency: H1LeniencyConfig = H1LeniencyConfig(),
        max_connections: Int = 0,
        var ws: WsUpgrade = WsUpgrade(),
        var h2: Http2Config = Http2Config(),
        max_parked_per_conn: Int = 100,
        max_parked_per_worker: Int = 16_384,
    ):
        self.read_buffer_size = read_buffer_size
        self.max_header_size = max_header_size
        self.max_body_size = max_body_size
        self.max_uri_length = max_uri_length
        self.keep_alive = keep_alive
        self.max_keepalive_requests = max_keepalive_requests
        self.idle_timeout_ms = idle_timeout_ms
        self.write_timeout_ms = write_timeout_ms
        self.shutdown_timeout_ms = shutdown_timeout_ms
        self.expose_error_messages = expose_error_messages
        self.read_body_timeout_ms = read_body_timeout_ms
        self.handler_timeout_ms = handler_timeout_ms
        self.request_timeout_ms = request_timeout_ms
        self.skip_header_decode_for_short_requests = (
            skip_header_decode_for_short_requests
        )
        self.use_bufring = use_bufring
        self.use_uring_unified = use_uring_unified
        self.h2c_only = h2c_only
        self.h1_leniency = h1_leniency^
        self.max_connections = max_connections
        self.max_parked_per_conn = max_parked_per_conn
        self.max_parked_per_worker = max_parked_per_worker
        self.ws = ws^
        self.h2 = h2^

    @staticmethod
    def check[cfg: ServerConfig]() -> None:
        """Validate a comptime ``ServerConfig`` at compile time."""
        comptime assert (
            cfg.read_buffer_size > 0
        ), "ServerConfig.read_buffer_size must be > 0"
        comptime assert (
            cfg.max_header_size > 0
        ), "ServerConfig.max_header_size must be > 0"
        comptime assert (
            cfg.max_uri_length > 0
        ), "ServerConfig.max_uri_length must be > 0"
        comptime assert (
            cfg.max_body_size >= cfg.max_header_size
        ), "ServerConfig.max_body_size must be >= ServerConfig.max_header_size"
        comptime assert (
            cfg.max_keepalive_requests >= 1
        ), "ServerConfig.max_keepalive_requests must be >= 1"
        comptime assert (
            cfg.idle_timeout_ms >= 0
        ), "ServerConfig.idle_timeout_ms must be >= 0"
        comptime assert (
            cfg.write_timeout_ms >= 0
        ), "ServerConfig.write_timeout_ms must be >= 0"
        comptime assert (
            cfg.read_body_timeout_ms >= 0
        ), "ServerConfig.read_body_timeout_ms must be >= 0 (0 disables)"
        comptime assert (
            cfg.handler_timeout_ms >= 0
        ), "ServerConfig.handler_timeout_ms must be >= 0 (0 disables)"
        comptime assert (
            cfg.request_timeout_ms >= 0
        ), "ServerConfig.request_timeout_ms must be >= 0 (0 disables)"
        comptime assert (
            cfg.max_parked_per_conn >= 1
        ), "ServerConfig.max_parked_per_conn must be >= 1"
        comptime assert cfg.max_parked_per_worker >= cfg.max_parked_per_conn, (
            "ServerConfig.max_parked_per_worker must be >="
            " ServerConfig.max_parked_per_conn"
        )
        comptime assert (
            cfg.request_timeout_ms == 0
            or cfg.handler_timeout_ms == 0
            or cfg.request_timeout_ms >= cfg.handler_timeout_ms
        ), (
            "ServerConfig.request_timeout_ms must be >="
            " ServerConfig.handler_timeout_ms (or one must be 0 to"
            " disable)"
        )
        comptime assert (
            cfg.request_timeout_ms == 0
            or cfg.read_body_timeout_ms == 0
            or cfg.request_timeout_ms >= cfg.read_body_timeout_ms
        ), (
            "ServerConfig.request_timeout_ms must be >="
            " ServerConfig.read_body_timeout_ms (or one must be 0 to"
            " disable)"
        )


def bufring_gap(cfg: ServerConfig) -> String:
    """What ``cfg`` needs that the io_uring buffer-ring loop does not do, or ``""`` when that loop can serve it.
    """
    if cfg.ws.handler or cfg.ws.reactor:
        return "WebSocket upgrades"
    if (
        cfg.idle_timeout_ms > 0
        or cfg.write_timeout_ms > 0
        or cfg.read_body_timeout_ms > 0
        or cfg.request_timeout_ms > 0
    ):
        return "timeouts"
    if cfg.max_connections > 0:
        return "max_connections"
    return ""


def _resolve_bufring_handler_env() -> Bool:
    return getenv("FLARE_BUFRING_HANDLER") == "1"
