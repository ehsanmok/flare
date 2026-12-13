"""`flare.ws.auto_client` -- ALPN-driven WebSocket client dispatcher."""

from std.collections import List, Optional
from std.memory import Pointer

from ..http.url import Url
from ..http2.client import Http2ClientConnection
from ..tls import TlsConfig, TlsStream
from .client import (
    WsClient,
    WsHandshakeError,
    _UpgradeResponse,
    _compute_accept,
    _generate_ws_key,
    _subprotocol_header,
    _ws_url_to_http,
)
from .client_h2 import WsOverH2Stream, bootstrap_ws_over_h2


struct WsWireChoice:
    """Stable codepoints for the wire :class:`WsAutoClient` picks after the runtime negotiation completes.
    """

    comptime UNDETERMINED: Int = 0

    comptime HTTP_1_1: Int = 1

    comptime HTTP_2: Int = 2

    comptime FAILED: Int = 3


struct WsAutoClientConfig(Copyable, Defaultable):
    """Inputs to :class:`WsAutoClient`'s wire-selection."""

    var url: String

    var prefer_h2: Bool

    var subprotocols: List[String]

    var extensions: List[String]

    var tls_config: TlsConfig

    def __init__(out self):
        self.url = String("")
        self.prefer_h2 = True
        self.subprotocols = List[String]()
        self.extensions = List[String]()
        self.tls_config = TlsConfig()


def decide_wire(
    url_scheme: String,
    prefer_h2: Bool,
    negotiated_alpn: String,
    h2_advertises_connect_protocol: Bool,
) -> Int:
    """The pure WS-wire decision the dispatcher executes after the TLS handshake completes.
    """
    if url_scheme == "ws":
        return WsWireChoice.HTTP_1_1
    if url_scheme != "wss":
        return WsWireChoice.FAILED
    if not prefer_h2:
        return WsWireChoice.HTTP_1_1
    if negotiated_alpn == "h2":
        if h2_advertises_connect_protocol:
            return WsWireChoice.HTTP_2
        return WsWireChoice.HTTP_1_1
    if negotiated_alpn == "http/1.1":
        return WsWireChoice.HTTP_1_1
    if negotiated_alpn == "":
        return WsWireChoice.HTTP_1_1
    return WsWireChoice.FAILED


struct _WsAutoH2Carrier(Movable):
    """Owns the live h2 carriers an h2-path connect produces."""

    var tls: TlsStream
    var h2: Http2ClientConnection
    var stream: WsOverH2Stream
    var stream_id: Int
    var sec_websocket_key: String

    def __init__(
        out self,
        var tls: TlsStream,
        var h2: Http2ClientConnection,
        var stream: WsOverH2Stream,
        stream_id: Int,
        sec_websocket_key: String,
    ):
        self.tls = tls^
        self.h2 = h2^
        self.stream = stream^
        self.stream_id = stream_id
        self.sec_websocket_key = sec_websocket_key


struct WsAutoClient(Movable):
    """High-level WebSocket client that picks the carrying wire at runtime based on negotiated ALPN + h2 SETTINGS.
    """

    var config: WsAutoClientConfig

    var chosen_wire: Int

    var last_error: String

    var subprotocol: String

    var _h1_client: Optional[WsClient]

    var _h2_carrier: Optional[_WsAutoH2Carrier]

    def __init__(out self, var config: WsAutoClientConfig):
        self.config = config^
        self.chosen_wire = WsWireChoice.UNDETERMINED
        self.last_error = String("")
        self.subprotocol = String("")
        self._h1_client = None
        self._h2_carrier = None

    def url_scheme(self) -> String:
        """Return ``"ws"`` or ``"wss"`` -- the parsed scheme from ``config.url``.
        """
        var bytes = self.config.url.as_bytes()
        if len(bytes) >= 6:
            if (
                bytes[0] == UInt8(0x77)
                and bytes[1] == UInt8(0x73)
                and bytes[2] == UInt8(0x73)
                and bytes[3] == UInt8(0x3A)
                and bytes[4] == UInt8(0x2F)
                and bytes[5] == UInt8(0x2F)
            ):
                return String("wss")
        if len(bytes) >= 5:
            if (
                bytes[0] == UInt8(0x77)
                and bytes[1] == UInt8(0x73)
                and bytes[2] == UInt8(0x3A)
                and bytes[3] == UInt8(0x2F)
                and bytes[4] == UInt8(0x2F)
            ):
                return String("ws")
        return String("")

    def is_h1_path(self) -> Bool:
        """``True`` after a successful connect picked HTTP/1.1. Pairs with :meth:`take_h1_client`.
        """
        return self.chosen_wire == WsWireChoice.HTTP_1_1

    def is_h2_path(self) -> Bool:
        """``True`` after a successful connect picked HTTP/2 Extended CONNECT.
        """
        return self.chosen_wire == WsWireChoice.HTTP_2

    def take_h1_client(mut self) raises -> WsClient:
        """Consume + return the HTTP/1.1 :class:`WsClient` the dispatcher opened.
        """
        if self.chosen_wire != WsWireChoice.HTTP_1_1:
            raise Error(
                "WsAutoClient.take_h1_client: dispatcher did not pick"
                " the HTTP/1.1 path (chosen_wire = "
                + String(self.chosen_wire)
                + ")"
            )
        if not self._h1_client:
            raise Error(
                "WsAutoClient.take_h1_client: HTTP/1.1 carrier already"
                " consumed (idempotent guard)"
            )
        var carrier = self._h1_client.take()
        self._h1_client = None
        return carrier^

    def take_h2_carrier(
        mut self,
    ) raises -> _WsAutoH2Carrier:
        """Consume + return the h2 path carrier (TLS stream + h2 driver + WS-over-h2 adapter).
        """
        if self.chosen_wire != WsWireChoice.HTTP_2:
            raise Error(
                "WsAutoClient.take_h2_carrier: dispatcher did not pick"
                " the HTTP/2 path (chosen_wire = "
                + String(self.chosen_wire)
                + ")"
            )
        if not self._h2_carrier:
            raise Error(
                "WsAutoClient.take_h2_carrier: HTTP/2 carrier already"
                " consumed (idempotent guard)"
            )
        var c = self._h2_carrier.take()
        self._h2_carrier = None
        return c^

    def connect(mut self) raises:
        """Run the runtime connection sequence."""
        try:
            self._connect_impl()
        except e:
            self.last_error = String(e)
            self.chosen_wire = WsWireChoice.FAILED
            raise e^

    def _connect_impl(mut self) raises:
        var scheme = self.url_scheme()
        if scheme == "":
            raise WsHandshakeError(
                "WsAutoClient.connect: URL must start with ws:// or"
                " wss://; got "
                + self.config.url
            )
        var protocols = _subprotocol_header(self.config.subprotocols)

        if scheme == "ws":
            var c = WsClient.connect(
                self.config.url, TlsConfig(), self.config.subprotocols
            )
            self.subprotocol = c.subprotocol
            self._h1_client = Optional[WsClient](c^)
            self.chosen_wire = WsWireChoice.HTTP_1_1
            return

        if not self.config.prefer_h2:
            var cfg = self.config.tls_config.copy()
            cfg.alpn = List[String]()
            cfg.alpn.append("http/1.1")
            var c = WsClient.connect(
                self.config.url, cfg, self.config.subprotocols
            )
            self.subprotocol = c.subprotocol
            self._h1_client = Optional[WsClient](c^)
            self.chosen_wire = WsWireChoice.HTTP_1_1
            return

        var u = Url.parse(_ws_url_to_http(self.config.url))
        var probe_cfg = self.config.tls_config.copy()
        probe_cfg.alpn = List[String]()
        probe_cfg.alpn.append("h2")
        probe_cfg.alpn.append("http/1.1")
        var tls = TlsStream.connect(u.host, u.port, probe_cfg)
        var alpn = tls.alpn_selected()

        if alpn == "h2":
            self._open_h2_path(tls^, u, protocols)
            self.chosen_wire = WsWireChoice.HTTP_2
            return

        _ = tls^
        var h1_cfg = self.config.tls_config.copy()
        h1_cfg.alpn = List[String]()
        h1_cfg.alpn.append("http/1.1")
        var c = WsClient.connect(
            self.config.url, h1_cfg, self.config.subprotocols
        )
        self.subprotocol = c.subprotocol
        self._h1_client = Optional[WsClient](c^)
        self.chosen_wire = WsWireChoice.HTTP_1_1

    def _open_h2_path(
        mut self, var tls: TlsStream, u: Url, protocols: String
    ) raises:
        """Drive the h2 connection preface + SETTINGS exchange, then bootstrap the Extended CONNECT stream.
        """
        var h2 = Http2ClientConnection()

        # 1. Flush the client preface + initial SETTINGS.
        var preface = h2.drain()
        if len(preface) > 0:
            tls.write_all(Span[UInt8, _](preface))

        var scratch = List[UInt8](capacity=4096)
        scratch.resize(4096, 0)
        var settings_advertised = False
        for _ in range(16):
            var n = tls.read(scratch.unsafe_ptr(), 4096)
            if n <= 0:
                break
            h2.receive(
                Span[UInt8, _](unsafe_ptr=scratch.unsafe_ptr(), length=n)
            )
            var auto_out = h2.drain()
            if len(auto_out) > 0:
                tls.write_all(Span[UInt8, _](auto_out))
            if h2.peer_supports_extended_connect():
                settings_advertised = True
                break

        if not settings_advertised:
            raise WsHandshakeError(
                "WsAutoClient: peer did not advertise"
                " SETTINGS_ENABLE_CONNECT_PROTOCOL=1"
                " (RFC 8441 §3) before bounded read budget"
                " ran out; retry with prefer_h2 = False"
            )

        # 3. Bootstrap the Extended CONNECT stream.
        var sid = h2.next_stream_id()
        var ws_key = _generate_ws_key()
        var authority = u.host
        if u.port != UInt16(443):
            authority = authority + ":" + String(Int(u.port))
        bootstrap_ws_over_h2(
            h2,
            sid,
            authority,
            u.request_target(),
            ws_key,
            protocols,
            String(""),
            String("https"),
        )
        var post_bootstrap = h2.drain()
        if len(post_bootstrap) > 0:
            tls.write_all(Span[UInt8, _](post_bootstrap))

        #    stream. Per RFC 8441 §5.2 the server confirms the
        var response_ready = False
        for _ in range(32):
            var n = tls.read(scratch.unsafe_ptr(), 4096)
            if n <= 0:
                break
            h2.receive(
                Span[UInt8, _](unsafe_ptr=scratch.unsafe_ptr(), length=n)
            )
            var auto_out = h2.drain()
            if len(auto_out) > 0:
                tls.write_all(Span[UInt8, _](auto_out))
            if h2.response_ready(sid):
                response_ready = True
                break
        if not response_ready:
            raise WsHandshakeError(
                "WsAutoClient: timed out waiting for Extended CONNECT"
                " response on stream "
                + String(sid)
            )

        var resp = h2.take_response(sid)
        if resp.status < 200 or resp.status >= 300:
            raise WsHandshakeError(
                "WsAutoClient: Extended CONNECT rejected, status = "
                + String(resp.status)
            )
        var picked = _UpgradeResponse()
        for h in resp.headers:
            picked.observe(h.name, String(h.value.strip()))
        self.subprotocol = picked.selected_protocol(self.config.subprotocols)

        var stream = WsOverH2Stream(sid)
        self._h2_carrier = Optional[_WsAutoH2Carrier](
            _WsAutoH2Carrier(tls^, h2^, stream^, sid, ws_key)
        )
