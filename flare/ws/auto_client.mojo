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


# ── Wire choice codepoints ─────────────────────────────────────────────


struct WsWireChoice:
    """Stable codepoints for the wire :class:`WsAutoClient` picks after the runtime negotiation completes.
    """

    comptime UNDETERMINED: Int = 0
    """The dispatcher hasn't run :meth:`WsAutoClient.connect` yet. The initial carrier state."""

    comptime HTTP_1_1: Int = 1
    """RFC 6455 over an HTTP/1.1 Upgrade stream.  Used when:"""

    comptime HTTP_2: Int = 2
    """RFC 8441 Extended CONNECT over an HTTP/2 stream."""

    comptime FAILED: Int = 3
    """The dispatcher attempted to connect but the underlying TCP / TLS / h2 handshake failed before reaching the"""


# ── Configuration carrier ──────────────────────────────────────────────


struct WsAutoClientConfig(Copyable, Defaultable):
    """Inputs to :class:`WsAutoClient`'s wire-selection."""

    var url: String
    """The target URL."""

    var prefer_h2: Bool
    """When True (default), the client advertises both ``h2`` and ``http/1.1`` in ALPN and runs WS-over-h2 if the server"""

    var subprotocols: List[String]
    """RFC 6455 §1.9 / RFC 8441 §5.1 Sec-WebSocket-Protocol candidates."""

    var extensions: List[String]
    """RFC 6455 §9.1 / RFC 8441 §5.1 Sec-WebSocket-Extensions candidates (e.g."""

    var tls_config: TlsConfig
    """Caller-supplied TLS configuration."""

    def __init__(out self):
        self.url = String("")
        self.prefer_h2 = True
        self.subprotocols = List[String]()
        self.extensions = List[String]()
        self.tls_config = TlsConfig()


# ── Decision function ──────────────────────────────────────────────────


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


# ── Internal h2 carrier ────────────────────────────────────────────────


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


# ── Client carrier ─────────────────────────────────────────────────────


struct WsAutoClient(Movable):
    """High-level WebSocket client that picks the carrying wire at runtime based on negotiated ALPN + h2 SETTINGS.
    """

    var config: WsAutoClientConfig
    """The inputs the dispatcher consults."""

    var chosen_wire: Int
    """Set by :meth:`connect` once the wire-selection completes."""

    var last_error: String
    """Per-connection-attempt failure reason."""

    var subprotocol: String
    """The subprotocol the server selected, ``""`` for none. Set by :meth:`connect` on either wire."""

    var _h1_client: Optional[WsClient]
    """The HTTP/1.1 WS carrier when the dispatcher picked the h1 path."""

    var _h2_carrier: Optional[_WsAutoH2Carrier]
    """The HTTP/2 Extended CONNECT carrier when the dispatcher picked the h2 path."""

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

    # ── Public state accessors ─────────────────────────────────────────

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

    # ── Connect ────────────────────────────────────────────────────────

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

        # ALPN not h2 -- close the probe TLS + reconnect on http/1.1.
        # The reconnect costs a second TLS handshake but it's the
        # cleanest split: WsClient.connect owns its TCP / TLS setup
        # + its own response-line + Sec-WebSocket-Accept parse.
        # Production callers that want zero-cost negotiation should
        # set prefer_h2 = False up front when they know the peer
        # only speaks h1.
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

        # 2. Read until we observe the peer's initial SETTINGS.
        #    A bounded read loop (16 iterations x 4096 bytes ~=
        #    64 KiB max) is comfortably larger than any peer's
        #    initial SETTINGS + identifying frames; the dispatcher
        #    is intentionally non-clever here. If the peer never
        #    sends SETTINGS the TLS read either returns 0 (clean
        #    EOF) -- which we treat as a protocol error -- or
        #    blocks until the OS times out.
        var scratch = List[UInt8](capacity=4096)
        scratch.resize(4096, 0)
        # Bounded read loop: 16 iterations x 4096 bytes ~= 64 KiB
        # cap is comfortably larger than any peer's
        # initial SETTINGS + identifying frames. The h2 driver
        # doesn't expose a "peer SETTINGS received" signal, so
        # we use the latched `peer_supports_extended_connect`
        # bit as our terminator. If after N iterations the bit
        # is still false we treat that as "peer SETTINGS didn't
        # advertise it" -- the loop's outer guard captures both
        # "no SETTINGS yet" and "SETTINGS but no bit" cases.
        var settings_advertised = False
        for _ in range(16):
            var n = tls.read(scratch.unsafe_ptr(), 4096)
            if n <= 0:
                break
            # Destructor scheduling drops the temporary
            # ``scratch[:n]`` List before ``h2.feed`` returns, letting
            # the heap reuse the storage and double the parsed bytes
            # on the next ``tls.read`` (same shape as the fix in
            # ``flare/http/client.mojo`` line ~1948). Construct the
            # ``Span`` directly over ``scratch``'s backing storage so
            # the lifetime is the named local, not the slice's
            # anonymous temporary.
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

        # 4. Read until the server responds with HEADERS on this
        #    stream. Per RFC 8441 §5.2 the server confirms the
        #    tunnel with a 2xx response.
        var response_ready = False
        for _ in range(32):
            var n = tls.read(scratch.unsafe_ptr(), 4096)
            if n <= 0:
                break
            # Same destructor-ordering hazard as above; use the
            # explicit ptr+length Span form to keep the lifetime
            # tied to the named ``scratch`` rather than a slice
            # temporary that the heap may reuse.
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
