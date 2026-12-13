"""HTTP/1.1 client with optional TLS support."""

# TODO(2026-12-31, track-http-client): this module is dominated by the single
# ``HttpClient`` struct (h1/h2c/h2/h3 dial + redirect/cookie/retry/decompress +
# pool checkout). Mojo cannot split one struct's methods across files, so the
# file sits over the 1000-line Pass-B cap. Planned decomposition: move the
# free helpers + per-wire dial bodies into ``flare/http/_client/`` once the
# struct-method-split language support lands. Allowlisted in
# tests/tools/check_reactor_size.sh until then.
from .request import Request, Method
from .response import Response, Status
from .headers import HeaderMap
from .url import Url
from .auth import Auth, BasicAuth, BearerAuth
from .error import HttpError, TooManyRedirects
from .redirect_policy import RedirectPolicy, RedirectAction, RedirectMode
from .reliability import RetryPolicy, _backoff_sleep_ms
from .encoding import DEFAULT_MAX_DECOMPRESSED_BYTES, decode_content
from ._client.cookie_store import CookieStore
from .body import ChunkSource
from .cancel import Cancel
from ..runtime._libc_time import libc_nanosleep_ms
from ..tcp import TcpStream
from ..tcp.stream import _connect_with_fallback
from ..tls import TlsStream, TlsConfig
from ..net import NetworkError
from json import dumps, Value as JsonValue
from ..net import SocketAddr
from ..dns import resolve

from ..http2.client import Http2ClientConnection
from ..http2.hpack import HpackHeader
from ..quic.client import QuicClientConnection
from ..http3.client import Http3ClientConnection
from ..tls.rustls_quic import RustlsQuicConnector
from ..qpack import QpackHeader
from std.os import getenv
from std.memory import Pointer
from .client_pool import ClientPool
from ._client.parse import (
    _decode_chunked,
    _extract_body_and_trailers,
    _parse_http_response,
    _read_http_response_framed_tcp,
    _wire_method,
    NO_REPLY_ERROR,
    _read_http_response_framed_tls,
    _read_http_response_tcp,
    _read_http_response_tls,
)
from ._client.download import HttpDownload
from ..runtime.pool import Pool
from ._client.stream_request import prepare_stream_headers
from ._client.stream_response import HttpStreamResponse
from ._client.h2_download import Http2Download
from ._client.h2_transport import _H2Transport
from ._client.h2_send import (
    H2Link,
    h2_roundtrip,
    _build_h2_request_headers,
    _send_h2c_via_upgrade,
)
from ._client.alt_svc import (
    AltSvcStore,
    Http3WireChoice,
    decide_http3_wire,
    monotonic_now_s,
)
from ._client.quic_pool import IdleConnPool, QuicConnectionPool
from ._client.tls_pool import TlsConnectionPool
from ._client.h3_race import (
    RACE_H3,
    RACE_NONE,
    race_http3_h2_connect,
)
from ..net.socket import RawSocket
from ..net._libc import (
    AF_INET,
    SOCK_STREAM,
    INVALID_FD,
)
from std.ffi import c_int


def _chunk_frame_prefix(n: Int) -> String:
    """Return the chunked-transfer size line for a chunk of ``n`` bytes: the lowercase hex length followed by CRLF (RFC 7230 sec 4.1).
    """
    if n <= 0:
        return String("0\r\n")
    var digits = String("0123456789abcdef")
    var rev = List[UInt8]()
    var v = n
    while v > 0:
        rev.append(digits.as_bytes()[v & 0xF])
        v = v >> 4
    var out = String("")
    for i in range(len(rev) - 1, -1, -1):
        out += String(unsafe_from_utf8=Span[UInt8, _](rev)[i : i + 1])
    return out + "\r\n"


comptime _H3_SENT_ERROR: String = "HTTP/3 request failed after sending: "
"""Prefix marking an h3 failure after the request reached a connection: the caller must not fall back to another wire and send it again."""


def _same_origin(a: String, b: String) -> Bool:
    """Scheme, host and port all equal (RFC 6454). Unparseable means not the same.
    """
    try:
        var ua = Url.parse(a)
        var ub = Url.parse(b)
        return (
            ua.scheme.lower() == ub.scheme.lower()
            and ua.host.lower() == ub.host.lower()
            and ua.port == ub.port
        )
    except:
        return False


def _is_idempotent(method: String) -> Bool:
    """Whether ``method`` is idempotent per RFC 9110 sec 9.2.2 (safe to send more than once with the same effect).
    """
    from flare.http.reliability import _is_idempotent_method

    return _is_idempotent_method(method.upper())


def _may_replay(method: String, write_failed: Bool, err: String) -> Bool:
    """Whether a request that failed on a reused connection may be sent again on a fresh one (RFC 9112 sec 9.3.1).
    """
    if write_failed:
        return True
    # ``in``, not ``startswith``: String(e) prefixes the error type.
    return NO_REPLY_ERROR in err and _is_idempotent(method)


def _race_connect_leg(
    client_addr: Int,
    is_h3: Bool,
    url: String,
) raises -> Bool:
    """Happy-eyeballs connect-leg trampoline: re-materialise the :class:`HttpClient` from its address, parse ``url`` (Url is move-only
    """
    var client = Pointer[HttpClient, MutUntrackedOrigin](
        unsafe_from_address=client_addr
    )
    var u = Url.parse(url)
    if is_h3:
        return client[]._connect_http3(u)
    return client[]._connect_h2(u)


@fieldwise_init
struct PoolStats(Copyable):
    """A point-in-time view of an ``HttpClient``'s connection pools."""

    var h1_idle: Int
    """Idle cleartext HTTP/1.1 connections."""
    var tls_idle: Int
    """Idle HTTPS HTTP/1.1 connections."""
    var quic_idle: Int
    """Idle QUIC connections available for HTTP/3."""
    var quic_dials: Int
    """QUIC connections dialled over this client's lifetime."""


comptime FLARE_VERSION: String = "0.13.1"
"""The library version, as reported in the default ``User-Agent``."""

comptime DEFAULT_USER_AGENT: String = "flare/" + FLARE_VERSION
"""Default ``User-Agent`` sent when the caller does not set one."""


struct HttpClient(Movable):
    """A blocking HTTP client (HTTP/1.1, HTTP/2, and HTTP/3)."""

    var _config: TlsConfig
    var _max_redirects: Int
    var _timeout_ms: Int
    var _user_agent: String
    var _base_url: String
    var _auth_header: String  # "" = no auth; "Basic ..." or "Bearer ..."
    var _prefer_h2c: Bool
    """When ``True``, ``http://`` requests speak HTTP/2 cleartext via prior knowledge (RFC 9113 §3.4 connection preface"""
    var _h2c_upgrade: Bool
    """When ``True``, ``http://`` requests negotiate HTTP/2 over cleartext via the RFC 7540 §3.2 Upgrade dance: send the"""
    var _pool: ClientPool
    """Idle HTTP/1.1 connection pool keyed on ``(scheme, host, port)``."""
    var _prefer_http3: Bool
    """When ``True`` the client prefers HTTP/3 over QUIC for ``https://`` requests (RFC 9114)."""
    var _alt_svc: AltSvcStore
    """Per-origin ``Alt-Svc`` (RFC 7838) discovery cache, behind a pointer-backed interior-mutable handle so a read-``self`` request"""
    var _h2_pool: IdleConnPool[H2Link]
    """Idle HTTP/2 connections (h2 over TLS, and h2c prior knowledge) keyed by ``scheme://host:port``."""
    var _quic_pool: QuicConnectionPool
    """Idle HTTP/3 (QUIC) connection pool keyed on ``host:port``, behind a pointer-backed interior-mutable handle so the read-``self``"""
    var _tls_pool: TlsConnectionPool
    """Idle HTTPS (TLS HTTP/1.1) connection pool keyed on ``scheme://host:port``, behind a pointer-backed interior-mutable"""
    var _redirect_policy: RedirectPolicy
    """Redirect-following policy (RFC 9110 sec 15.4)."""
    var _auto_decompress: Bool
    """When ``True`` (default), the client advertises ``Accept-Encoding: gzip, deflate, br`` (unless the caller set one)"""
    var _max_decompressed_bytes: Int
    """Decompressed-size ceiling for auto-decompressed response bodies (zip-bomb guard). Defaults to"""
    var _retry: RetryPolicy
    """Client request-level retry policy (distinct from the server-side :class:`flare.http.reliability.Retry` middleware)."""
    var _retry_enabled: Bool
    """Whether :meth:`with_retry` opted this client into request retries."""
    var _proxy: String
    """Explicit proxy URL (``http://host:port``) set via :meth:`with_proxy`."""
    var _cookies: CookieStore
    """Per-client cookie jar behind a pointer-backed interior-mutable handle (mirrors :attr:`_alt_svc`)."""
    var _read_timeout_ms: Int
    """Opt-in read timeout applied to every TCP and TLS connection this client dials, via ``SO_RCVTIMEO`` on the underlying socket."""

    def __init__(
        out self,
        base_url: String = "",
        max_redirects: Int = 10,
        timeout_ms: Int = 30_000,
        user_agent: String = DEFAULT_USER_AGENT,
        prefer_h2c: Bool = False,
        h2c_upgrade: Bool = False,
        prefer_http3: Bool = False,
        auto_decompress: Bool = True,
    ):
        """Initialise an ``HttpClient`` with secure defaults."""
        self._config = TlsConfig()
        self._max_redirects = max_redirects
        self._timeout_ms = timeout_ms
        self._user_agent = user_agent
        self._base_url = base_url
        self._auth_header = ""
        self._prefer_h2c = prefer_h2c
        self._h2c_upgrade = h2c_upgrade
        self._pool = ClientPool.disabled()
        self._prefer_http3 = prefer_http3
        self._alt_svc = AltSvcStore.new()
        self._quic_pool = QuicConnectionPool.new()
        self._h2_pool = IdleConnPool[H2Link].new()
        self._tls_pool = TlsConnectionPool.disabled()
        self._redirect_policy = RedirectPolicy.follow_all(max_redirects)
        self._auto_decompress = auto_decompress
        self._max_decompressed_bytes = DEFAULT_MAX_DECOMPRESSED_BYTES
        self._retry = RetryPolicy()
        self._retry_enabled = False
        self._cookies = CookieStore.disabled()
        self._proxy = String("")
        self._read_timeout_ms = 0

    def __init__(
        out self,
        tls: TlsConfig,
        base_url: String = "",
        max_redirects: Int = 10,
        timeout_ms: Int = 30_000,
        user_agent: String = DEFAULT_USER_AGENT,
        prefer_h2c: Bool = False,
        h2c_upgrade: Bool = False,
        prefer_http3: Bool = False,
        auto_decompress: Bool = True,
    ):
        """Initialise an ``HttpClient`` with custom TLS configuration."""
        self = Self(
            base_url=base_url,
            max_redirects=max_redirects,
            timeout_ms=timeout_ms,
            user_agent=user_agent,
            prefer_h2c=prefer_h2c,
            h2c_upgrade=h2c_upgrade,
            prefer_http3=prefer_http3,
            auto_decompress=auto_decompress,
        )
        self._config = tls.copy()

    def __init__[
        A: Auth
    ](
        out self,
        auth: A,
        base_url: String = "",
        max_redirects: Int = 10,
        timeout_ms: Int = 30_000,
        user_agent: String = DEFAULT_USER_AGENT,
        prefer_h2c: Bool = False,
        h2c_upgrade: Bool = False,
        prefer_http3: Bool = False,
        auto_decompress: Bool = True,
    ) raises:
        """Initialise an ``HttpClient`` with authentication."""
        self = Self(
            base_url=base_url,
            max_redirects=max_redirects,
            timeout_ms=timeout_ms,
            user_agent=user_agent,
            prefer_h2c=prefer_h2c,
            h2c_upgrade=h2c_upgrade,
            prefer_http3=prefer_http3,
            auto_decompress=auto_decompress,
        )
        var auth_headers = HeaderMap()
        auth.apply(auth_headers)
        self._auth_header = auth_headers.get("Authorization")

    def __init__[
        A: Auth
    ](
        out self,
        base_url: String,
        auth: A,
        max_redirects: Int = 10,
        timeout_ms: Int = 30_000,
        user_agent: String = DEFAULT_USER_AGENT,
        prefer_h2c: Bool = False,
        h2c_upgrade: Bool = False,
        prefer_http3: Bool = False,
        auto_decompress: Bool = True,
    ) raises:
        """Initialise an ``HttpClient`` with a base URL and authentication."""
        self = Self(
            auth,
            base_url=base_url,
            max_redirects=max_redirects,
            timeout_ms=timeout_ms,
            user_agent=user_agent,
            prefer_h2c=prefer_h2c,
            h2c_upgrade=h2c_upgrade,
            prefer_http3=prefer_http3,
            auto_decompress=auto_decompress,
        )

    def __deinit__(deinit self):
        """Free the pooled fds + the ``Alt-Svc`` store owned by this client."""
        try:
            self._pool.free()
        except:
            pass
        try:
            self._alt_svc.free()
        except:
            pass
        try:
            self._quic_pool.free()
            self._h2_pool.free()
        except:
            pass
        try:
            self._tls_pool.free()
        except:
            pass
        try:
            self._cookies.free()
        except:
            pass

    def with_pool(
        var self,
        max_idle_per_host: Int = 8,
        max_idle_total: Int = 64,
        idle_timeout_ms: Int = 90_000,
    ) raises -> HttpClient:
        """Enable connection pooling on this client."""
        try:
            self._pool.free()
        except:
            pass
        self._pool = ClientPool.new(
            max_idle_per_host=max_idle_per_host,
            max_idle_total=max_idle_total,
            idle_timeout_ms=idle_timeout_ms,
        )
        try:
            self._tls_pool.free()
        except:
            pass
        self._tls_pool = TlsConnectionPool.new(
            max_idle_per_host=max_idle_per_host,
            idle_timeout_ms=idle_timeout_ms,
        )
        return self^

    def idle_count(imm self) -> Int:
        """Return the total number of connections currently sitting idle across both keep-alive pools (cleartext HTTP/1.1 fds + HTTPS
        """
        return self._pool.total_idle() + self._tls_pool.idle_count()

    def tls_idle_count(imm self) -> Int:
        """Return the number of idle HTTPS (TLS HTTP/1.1) connections in the pool.
        """
        return self._tls_pool.idle_count()

    def quic_dials(imm self) -> Int:
        """Number of fresh HTTP/3 (QUIC) connections this client has had to dial (pool misses).
        """
        return self._quic_pool.dials()

    def quic_idle_count(imm self) -> Int:
        """Number of established HTTP/3 connections currently idle in the QUIC pool.
        """
        return self._quic_pool.idle_count()

    def with_prefer_http3(var self, enabled: Bool = True) -> HttpClient:
        """Opt this client into HTTP/3 (move-in / move-out so it chains off the constructor like :meth:`with_pool`).
        """
        self._prefer_http3 = enabled
        return self^

    def with_h2c(
        var self, prior_knowledge: Bool = True, upgrade: Bool = False
    ) -> HttpClient:
        """Choose how cleartext HTTP/2 is reached."""
        self._prefer_h2c = prior_knowledge
        self._h2c_upgrade = upgrade
        return self^

    def pool_stats(imm self) -> PoolStats:
        """Idle-connection counts and dial totals across all three pools."""
        return PoolStats(
            h1_idle=self._pool.total_idle(),
            tls_idle=self._tls_pool.idle_count(),
            quic_idle=self._quic_pool.idle_count(),
            quic_dials=self._quic_pool.dials(),
        )

    def with_read_timeout(var self, ms: Int) -> HttpClient:
        """Bound body reads, not just ``connect(2)`` (move-in / move-out so it chains off the constructor like
        """
        self._read_timeout_ms = ms
        return self^

    def _arm_read_timeout(self, stream: TcpStream) raises:
        """Apply :attr:`_read_timeout_ms` to a TCP connection about to carry a request -- a fresh dial, or a pooled fd rewrapped on
        """
        if self._read_timeout_ms > 0:
            stream.set_recv_timeout(self._read_timeout_ms)

    def _arm_read_timeout(self, stream: TlsStream) raises:
        """Apply :attr:`_read_timeout_ms` to a freshly dialled TLS connection (it delegates to the underlying TCP socket).
        """
        if self._read_timeout_ms > 0:
            stream.set_recv_timeout(self._read_timeout_ms)

    def with_redirect_policy(var self, policy: RedirectPolicy) -> HttpClient:
        """Set the redirect-following policy (move-in / move-out so it chains off the constructor like :meth:`with_pool`).
        """
        self._redirect_policy = policy.copy()
        return self^

    def with_retry(var self, policy: RetryPolicy = RetryPolicy()) -> HttpClient:
        """Opt into request-level retries on transient failure (move-in / move-out, chains off the constructor).
        """
        self._retry = policy.copy()
        self._retry_enabled = True
        return self^

    def with_max_decompressed_bytes(var self, n: Int) -> HttpClient:
        """Set the decompressed-size ceiling for auto-decompressed response bodies (move-in / move-out, chains off the constructor).
        """
        self._max_decompressed_bytes = n
        return self^

    def with_proxy(var self, proxy_url: String) raises -> HttpClient:
        """Route every request through the HTTP proxy at ``proxy_url`` (move-in / move-out, chains off the constructor).
        """
        self._proxy = proxy_url
        return self^

    def with_cookies(var self) raises -> HttpClient:
        """Enable a per-client cookie jar (move-in / move-out, chains off the constructor).
        """
        try:
            self._cookies.free()
        except:
            pass
        self._cookies = CookieStore.new()
        return self^

    def cookie_header(imm self, url: String) raises -> String:
        """The ``Cookie`` request header value the jar would send to ``url``, or ``""`` when cookies are disabled / none match.
        """
        return self._cookies.request_header(self._resolve_url(url))

    def record_alt_svc(self, origin: String, alt_svc_header: String) raises:
        """Record an origin's ``Alt-Svc`` response header (RFC 7838) into the discovery cache.
        """
        self._alt_svc.record(origin, alt_svc_header, monotonic_now_s())

    def http3_wire_choice(
        self, scheme: String, host: String, port: UInt16
    ) -> Int:
        """The transparent h3-vs-h2 decision for one request."""
        var origin = host + ":" + String(Int(port))
        var available = self._alt_svc.has_fresh_h3(origin, monotonic_now_s())
        return decide_http3_wire(
            scheme,
            self._prefer_http3,
            available,
            quic_supported=True,
        )

    def _resolve_quic_ca_pem(self) raises -> String:
        """Return the trusted-roots PEM bundle (contents) for the QUIC connector.
        """
        if self._config.ca_bundle.byte_length() > 0:
            with open(self._config.ca_bundle, "r") as f:
                return f.read()
        var prefix = getenv("CONDA_PREFIX", "")
        if prefix == "":
            raise Error(
                "h3: no CA bundle -- set TlsConfig.ca_bundle or run inside"
                " the pixi env that provides $CONDA_PREFIX/ssl/cacert.pem"
            )
        var path = String("")
        path += prefix
        path += "/ssl/cacert.pem"
        with open(path, "r") as f:
            return f.read()

    def _dial_http3(self, u: Url) raises -> Http3ClientConnection:
        """Open a fresh established :class:`Http3ClientConnection` to ``u``'s origin (DNS -> rustls QUIC connector -> blocking QUIC
        """
        var target = self._h3_dial_target(u)
        var dial_host = target[0]
        var dial_port = target[1]
        var addrs = resolve(dial_host)
        var alpn = List[String]()
        alpn.append("h3")
        # Empty ca_bundle parity with the OpenSSL h1/h2 path: fall back
        # to the OS trust store (rustls-native-certs) instead of
        # requiring a concrete PEM. An explicit ca_bundle still wins.
        var connector: RustlsQuicConnector
        if self._config.ca_bundle.byte_length() > 0:
            connector = RustlsQuicConnector(self._resolve_quic_ca_pem(), alpn^)
        else:
            connector = RustlsQuicConnector.with_system_roots(alpn^)
        var last_err = String("")
        for i in range(len(addrs)):
            var peer = SocketAddr(addrs[i], dial_port)
            try:
                # SNI and certificate checks stay on the *origin* host:
                # RFC 7838 sec 2.1 requires the alternative to be
                # authoritative for the origin, not for itself.
                var quic = QuicClientConnection.connect(
                    peer,
                    connector,
                    u.host,
                    token=self._quic_pool.token(
                        QuicConnectionPool.build_key(u.host, Int(u.port))
                    ),
                )
                self._quic_pool.note_dial()
                return Http3ClientConnection(quic^)
            except e:
                last_err = String(e)
        raise NetworkError(
            "h3: all addresses failed for " + dial_host + ": " + last_err
        )

    def _h3_dial_target(self, u: Url) -> Tuple[String, UInt16]:
        """Where to send QUIC packets for ``u``'s origin: the endpoint its fresh ``Alt-Svc`` advert names, else the origin itself.
        """
        var origin = u.host + ":" + String(Int(u.port))
        var ep = self._alt_svc.h3_endpoint(origin, monotonic_now_s())
        if ep:
            var hp = ep.value().copy()
            var host = hp[0] if hp[0].byte_length() > 0 else u.host
            return (host, hp[1])
        return (u.host, u.port)

    def _run_http3_request(
        self,
        mut h3: Http3ClientConnection,
        u: Url,
        method: String,
        extra_headers: HeaderMap,
        body: List[UInt8],
        auth_header: String,
    ) raises -> Response:
        """Drive one request/response over an established (possibly reused) ``h3`` connection and lower the
        """
        var headers = List[QpackHeader]()
        headers.append(QpackHeader("user-agent", self._user_agent))
        if auth_header.byte_length() > 0:
            headers.append(QpackHeader("authorization", auth_header))
        for i in range(extra_headers.len()):
            var k = extra_headers._keys[i]
            var kl = k.lower()
            if kl == "host":
                continue  # :authority carries the host in h3
            if kl == "authorization" and auth_header.byte_length() > 0:
                continue  # stored auth wins, matching the h1/h2 paths
            headers.append(QpackHeader(kl, extra_headers._values[i]))

        var authority = u.host
        if u.port != 443:
            authority = authority + ":" + String(Int(u.port))
        var hr = h3.fetch(
            method, "https", authority, u.request_target(), headers, body
        )
        self._quic_pool.remember_token(
            QuicConnectionPool.build_key(u.host, Int(u.port)),
            h3.quic.address_token(),
        )
        var resp = Response(hr.status, "", hr.body.copy())
        for i in range(len(hr.headers)):
            resp.headers.set(hr.headers[i].name, hr.headers[i].value)
        return resp^

    def _connect_http3(self, u: Url) raises -> Bool:
        """Happy-eyeballs h3 leg: establish a QUIC/h3 connection to ``u``'s origin and leave it idle in the per-origin QUIC pool so a
        """
        var key = QuicConnectionPool.build_key(u.host, Int(u.port))
        var pooled = self._quic_pool.acquire(key)
        if pooled:
            var existing = pooled.take()
            if existing.is_usable():
                self._quic_pool.release(key, existing^)
                return True
            existing.close()
        var fresh = self._dial_http3(u)
        if fresh.is_established():
            self._quic_pool.release(key, fresh^)
            return True
        fresh.close()
        return False

    def _connect_h2(self, u: Url) raises -> Bool:
        """Happy-eyeballs h2/h1 leg: probe that the proven TLS path is reachable by establishing (and ALPN-negotiating) a TLS
        """
        var tls_cfg = self._config.copy()
        if len(tls_cfg.alpn) == 0:
            tls_cfg.alpn = List[String]()
            tls_cfg.alpn.append("h2")
            tls_cfg.alpn.append("http/1.1")
        var stream = TlsStream.connect_timeout(
            u.host, u.port, tls_cfg, self._timeout_ms
        )
        self._arm_read_timeout(stream)
        var negotiated = stream.alpn_selected()
        if self._tls_pool.enabled() and negotiated != "h2":
            var key = TlsConnectionPool.build_key(u.scheme, u.host, Int(u.port))
            self._tls_pool.release(key, stream^)
        else:
            stream.close()
        return True

    def _send_http3(
        self,
        u: Url,
        method: String,
        extra_headers: HeaderMap,
        body: List[UInt8],
        auth_header: String,
    ) raises -> Response:
        """Send one ``https://`` request over HTTP/3, reusing a pooled QUIC connection when one is idle for this origin.
        """
        var key = QuicConnectionPool.build_key(u.host, Int(u.port))
        var idempotent = _is_idempotent(method)
        var pooled = self._quic_pool.acquire(key)
        if pooled:
            var h3 = pooled.take()
            var failed = False
            var err = String("")
            var resp = Response(0, "", List[UInt8]())
            try:
                resp = self._run_http3_request(
                    h3, u, method, extra_headers, body, auth_header
                )
            except e:
                failed = True
                err = String(e)
            if not failed:
                if h3.is_usable():
                    self._quic_pool.release(key, h3^)
                else:
                    h3.close()
                return resp^
            h3.close()
            # The request went out on an established connection and may
            # have been processed; only an idempotent one is re-sent.
            if not idempotent:
                raise Error(_H3_SENT_ERROR + err)

        var fresh = self._dial_http3(u)
        if not idempotent:
            # From here on the request reaches the server: a failure must
            # not fall back to h2/h1 and send it a second time.
            var resp_ni = Response(0, "", List[UInt8]())
            var err_ni = String("")
            try:
                resp_ni = self._run_http3_request(
                    fresh, u, method, extra_headers, body, auth_header
                )
            except e:
                err_ni = String(e)
            if err_ni.byte_length() > 0:
                fresh.close()
                raise Error(_H3_SENT_ERROR + err_ni)
            if fresh.is_usable():
                self._quic_pool.release(key, fresh^)
            else:
                fresh.close()
            return resp_ni^
        var resp = self._run_http3_request(
            fresh, u, method, extra_headers, body, auth_header
        )
        if fresh.is_usable():
            self._quic_pool.release(key, fresh^)
        else:
            fresh.close()
        return resp^

    def _send_h2_or_h1_tls(
        self,
        u: Url,
        method: String,
        extra_headers: HeaderMap,
        body: List[UInt8],
        wire: String,
        auth_header: String,
    ) raises -> Response:
        """The proven TLS path: ALPN-negotiate ``["h2", "http/1.1"]`` and drive the request over HTTP/2 (via the internal
        """
        var proxy = self._resolve_proxy(u)
        # A proxy tunnel dials a fresh CONNECT each time; pooled direct
        # connections would bypass the proxy, so pooling is off when one
        # is active.
        var pool_on = self._tls_pool.enabled() and proxy.byte_length() == 0
        var key = TlsConnectionPool.build_key(u.scheme, u.host, Int(u.port))

        # 0. Reuse a pooled h2 connection to this origin.
        if proxy.byte_length() == 0:
            var reused_h2 = self._h2_pooled(
                key, u, method, extra_headers, body, auth_header
            )
            if reused_h2:
                return reused_h2.take()

        # 1. Reuse a pooled http/1.1-over-TLS connection if available.
        #    The helper owns the moved-in stream so a stale connection
        #    is closed there and signalled back as a miss (None).
        if pool_on:
            var pooled = self._tls_pool.acquire(key)
            if pooled:
                var reused = self._send_h1_tls_pooled_once(
                    key, pooled.take(), wire, body
                )
                if reused:
                    return reused.take()
                # Stale pooled connection: dial fresh below.

        # 2. Fresh dial with ALPN negotiation.
        var tls_cfg = self._config.copy()
        if len(tls_cfg.alpn) == 0:
            tls_cfg.alpn = List[String]()
            tls_cfg.alpn.append("h2")
            tls_cfg.alpn.append("http/1.1")
        var stream: TlsStream
        if proxy.byte_length() > 0:
            var tcp = self._connect_tunnel(proxy, u.host, u.port)
            stream = TlsStream.connect_over_tcp(tcp^, u.host, tls_cfg)
        else:
            stream = TlsStream.connect_timeout(
                u.host, u.port, tls_cfg, self._timeout_ms
            )
        self._arm_read_timeout(stream)
        var negotiated = stream.alpn_selected()
        if negotiated == "h2":
            var link = H2Link(stream^)
            var resp_h2 = h2_roundtrip(
                link,
                method,
                u,
                extra_headers,
                body,
                self._user_agent,
                auth_header,
            )
            self._h2_release(key, link^, proxy.byte_length() == 0)
            return resp_h2^
        # HTTP/1.1 over TLS.
        var wire_bytes = wire.as_bytes()
        stream.write_all(Span[UInt8, _](wire_bytes))
        if len(body) > 0:
            stream.write_all(Span[UInt8, _](body))
        if pool_on:
            # Framed read so the connection can return to the pool.
            var can_reuse2 = False
            var resp_f = _read_http_response_framed_tls(
                stream, can_reuse2, method
            )
            if can_reuse2:
                self._tls_pool.release(key, stream^)
            else:
                stream.close()
            return resp_f^
        var resp = _read_http_response_tls(stream, method)
        stream.close()
        return resp^

    def _h2_pooled(
        self,
        key: String,
        u: Url,
        method: String,
        extra_headers: HeaderMap,
        body: List[UInt8],
        auth_header: String,
    ) raises -> Optional[Response]:
        """Run the request on a pooled HTTP/2 connection to ``key``, if one is idle and usable; None means dial a fresh one.
        """
        var pooled = self._h2_pool.acquire(key)
        if not pooled:
            return None
        var link = pooled.take()
        if not link.usable():
            link.retire()
            return None
        var resp: Response
        try:
            resp = h2_roundtrip(
                link,
                method,
                u,
                extra_headers,
                body,
                self._user_agent,
                auth_header,
            )
        except e:
            link.close()
            if not _is_idempotent(method):
                raise e^
            return None
        self._h2_release(key, link^, True)
        return Optional(resp^)

    def _h2_release(self, key: String, var link: H2Link, poolable: Bool) raises:
        """Keep ``link`` for the next request to ``key`` (when it can take one), else GOAWAY and close it.
        """
        if poolable and link.usable():
            self._h2_pool.release(key, link^)
        else:
            link.retire()

    def _send_h1_tls_pooled_once(
        self,
        key: String,
        var st: TlsStream,
        wire: String,
        body: List[UInt8],
    ) raises -> Optional[Response]:
        """Drive one HTTP/1.1 request over a pooled ``TlsStream``."""
        var io_failed = False
        try:
            var wb = wire.as_bytes()
            st.write_all(Span[UInt8, _](wb))
            if len(body) > 0:
                st.write_all(Span[UInt8, _](body))
        except:
            io_failed = True
        var read_err = String("")
        if not io_failed:
            var can_reuse = False
            var parsed = True
            var resp = Response(0, "", List[UInt8]())
            try:
                resp = _read_http_response_framed_tls(
                    st, can_reuse, _wire_method(wire)
                )
            except e:
                parsed = False
                read_err = String(e)
            if parsed:
                if can_reuse:
                    self._tls_pool.release(key, st^)
                else:
                    st.close()
                return Optional(resp^)
        st.close()
        # Signal a pool miss (the caller dials fresh and re-sends) only
        # when re-sending cannot repeat the request's effect.
        if not _may_replay(_wire_method(wire), io_failed, read_err):
            raise NetworkError("HTTPS/1.1 request failed: " + read_err)
        return None

    # ── Streaming request body ────────────────────────────────────────────────

    def send_chunked[
        B: ChunkSource
    ](
        self,
        method: String,
        url: String,
        mut source: B,
        content_type: String = "application/octet-stream",
        body_size: Int = -1,
        cancel: Cancel = Cancel.never(),
    ) raises -> Response:
        """Send a request whose body is streamed from a ``ChunkSource`` using ``Transfer-Encoding: chunked``, without materializing the
        """
        var u = Url.parse(self._resolve_url(url))

        var host_header = u.host
        if (u.scheme == "http" and u.port != 80) or (
            u.scheme == "https" and u.port != 443
        ):
            host_header = host_header + ":" + String(Int(u.port))

        var wire = method + " " + u.request_target() + " HTTP/1.1\r\n"
        wire += "Host: " + host_header + "\r\n"
        wire += "User-Agent: " + self._user_agent + "\r\n"
        wire += "Accept: */*\r\n"
        wire += "Content-Type: " + content_type + "\r\n"
        if body_size >= 0:
            # Known length: Content-Length is cheaper on the wire than
            # chunk framing and lets the origin size its buffer up front.
            wire += "Content-Length: " + String(body_size) + "\r\n"
        else:
            wire += "Transfer-Encoding: chunked\r\n"
        # Streaming uploads do not pool the connection.
        wire += "Connection: close\r\n"
        wire += "\r\n"

        if u.is_tls():
            return self._send_chunked_tls(u, wire, source, body_size, cancel)
        return self._send_chunked_tcp(u, wire, source, body_size, cancel)

    def _send_chunked_tcp[
        B: ChunkSource
    ](
        self,
        u: Url,
        wire: String,
        mut source: B,
        body_size: Int,
        cancel: Cancel,
    ) raises -> Response:
        var stream = _connect_with_fallback(u.host, u.port, self._timeout_ms)
        self._arm_read_timeout(stream)
        var wb = wire.as_bytes()
        stream.write_all(Span[UInt8, _](wb))
        # One chunk in flight at a time -- the body is never materialized.
        while True:
            var chunk_opt = source.next(cancel)
            if not chunk_opt:
                break
            var chunk = chunk_opt.take()
            if len(chunk) == 0:
                continue
            if body_size >= 0:
                stream.write_all(Span[UInt8, _](chunk))
            else:
                var frame = _chunk_frame_prefix(len(chunk))
                var fb = frame.as_bytes()
                stream.write_all(Span[UInt8, _](fb))
                stream.write_all(Span[UInt8, _](chunk))
                var crlf = String("\r\n")
                var cb = crlf.as_bytes()
                stream.write_all(Span[UInt8, _](cb))
        if body_size < 0:
            # Chunked only: a Content-Length body ends at its length.
            # Reaching here means the source completed, so the
            # terminator is owed. A source that raised never gets here,
            # which is deliberate -- a truncated body must not be framed
            # as a complete one.
            var last = String("0\r\n\r\n")
            var lb = last.as_bytes()
            stream.write_all(Span[UInt8, _](lb))
        var resp = _read_http_response_tcp(stream)
        stream.close()
        return resp^

    def _send_chunked_tls[
        B: ChunkSource
    ](
        self,
        u: Url,
        wire: String,
        mut source: B,
        body_size: Int,
        cancel: Cancel,
    ) raises -> Response:
        # Force http/1.1 -- a chunked upload is an h1 construct.
        var tls_cfg = self._config.copy()
        tls_cfg.alpn = List[String]()
        tls_cfg.alpn.append("http/1.1")
        var stream = TlsStream.connect_timeout(
            u.host, u.port, tls_cfg, self._timeout_ms
        )
        self._arm_read_timeout(stream)
        var wb = wire.as_bytes()
        stream.write_all(Span[UInt8, _](wb))
        while True:
            var chunk_opt = source.next(cancel)
            if not chunk_opt:
                break
            var chunk = chunk_opt.take()
            if len(chunk) == 0:
                continue
            if body_size >= 0:
                stream.write_all(Span[UInt8, _](chunk))
            else:
                var frame = _chunk_frame_prefix(len(chunk))
                var fb = frame.as_bytes()
                stream.write_all(Span[UInt8, _](fb))
                stream.write_all(Span[UInt8, _](chunk))
                var crlf = String("\r\n")
                var cb = crlf.as_bytes()
                stream.write_all(Span[UInt8, _](cb))
        if body_size < 0:
            # Chunked only: a Content-Length body ends at its length.
            # Reaching here means the source completed, so the
            # terminator is owed. A source that raised never gets here,
            # which is deliberate -- a truncated body must not be framed
            # as a complete one.
            var last = String("0\r\n\r\n")
            var lb = last.as_bytes()
            stream.write_all(Span[UInt8, _](lb))
        var resp = _read_http_response_tls(stream)
        stream.close()
        return resp^

    # ── Context manager ───────────────────────────────────────────────────────

    def __enter__(var self) -> HttpClient:
        """Transfer ownership of ``self`` into the ``with`` block."""
        return self^

    # ── Factory ───────────────────────────────────────────────────────────────

    @staticmethod
    def default() -> HttpClient:
        """Return a client with secure defaults (TLS verification enabled)."""
        return HttpClient()

    # ── URL resolution ────────────────────────────────────────────────────────

    def _resolve_url(self, url: String) -> String:
        """Prepend ``_base_url`` if ``url`` is a relative path."""
        if self._base_url.byte_length() == 0:
            return url
        if url.startswith("http://") or url.startswith("https://"):
            return url
        return self._base_url + url

    # ── Proxy (CONNECT tunnel + env policy) ────────────────────────────────────

    def _resolve_proxy(self, u: Url) raises -> String:
        """Return the proxy URL to use for ``u`` per the standard env policy, or ``""`` for a direct connection.
        """
        var host = u.host.lower()
        var no = getenv("NO_PROXY", getenv("no_proxy", ""))
        if no.byte_length() > 0:
            if no == "*":
                return ""
            for entry in no.split(","):
                var e = String(entry).strip().lower()
                if e.byte_length() == 0:
                    continue
                if host == e or host.endswith("." + e):
                    return ""
        # Explicit with_proxy() overrides env.
        if self._proxy.byte_length() > 0:
            return self._proxy
        if u.is_tls():
            var ph = getenv("HTTPS_PROXY", getenv("https_proxy", ""))
            if ph.byte_length() > 0:
                return ph
        else:
            var ph = getenv("HTTP_PROXY", getenv("http_proxy", ""))
            if ph.byte_length() > 0:
                return ph
        return getenv("ALL_PROXY", getenv("all_proxy", ""))

    def _connect_tunnel(
        self, proxy_url: String, host: String, port: UInt16
    ) raises -> TcpStream:
        """Open a TCP connection to ``proxy_url`` and establish a ``CONNECT host:port`` tunnel, returning the tunneled stream ready
        """
        var pu = Url.parse(proxy_url)
        var tcp = _connect_with_fallback(pu.host, pu.port, self._timeout_ms)
        self._arm_read_timeout(tcp)
        var target = host + ":" + String(Int(port))
        var req = String("CONNECT ") + target + " HTTP/1.1\r\n"
        req += "Host: " + target + "\r\n"
        req += "Proxy-Connection: keep-alive\r\n\r\n"
        var rb = req.as_bytes()
        tcp.write_all(Span[UInt8, _](rb))
        # Read the proxy response head (until CRLFCRLF) and require 2xx.
        var buf = List[UInt8](capacity=1024)
        buf.resize(1024, 0)
        var acc = List[UInt8]()
        var hdr_end = -1
        while hdr_end < 0:
            var n = tcp.read(buf.unsafe_ptr(), 1024)
            if n == 0:
                raise NetworkError("proxy CONNECT: closed before reply")
            for i in range(n):
                acc.append(buf[i])
            var m = len(acc)
            if m >= 4:
                for j in range(m - 3):
                    if (
                        acc[j] == 13
                        and acc[j + 1] == 10
                        and acc[j + 2] == 13
                        and acc[j + 3] == 10
                    ):
                        hdr_end = j
                        break
        # Status line: "HTTP/1.1 200 ...". Require the code to start '2'.
        var line_end = 0
        while line_end < len(acc) and acc[line_end] != 13:
            line_end += 1
        var sp = 0
        while sp < line_end and acc[sp] != 32:
            sp += 1
        if sp + 1 >= line_end or acc[sp + 1] != UInt8(ord("2")):
            raise NetworkError("proxy CONNECT: non-2xx from proxy")
        return tcp^

    # ── High-level helpers ────────────────────────────────────────────────────

    def get(self, url: String) raises -> Response:
        """Perform a GET request."""
        var req = Request(method=Method.GET, url=self._resolve_url(url))
        return self.send(req)

    def get_streaming(self, url: String) raises -> HttpStreamResponse:
        """Stream a GET response body without buffering it."""
        var req = Request(method=String("GET"), url=self._resolve_url(url))
        return self.send_streaming(req^)

    def post_streaming(
        self, url: String, body: String
    ) raises -> HttpStreamResponse:
        """POST a JSON body and stream the response."""
        var req = Request(method=String("POST"), url=self._resolve_url(url))
        req.headers.set("content-type", "application/json")
        req.body = List[UInt8](body.as_bytes())
        return self.send_streaming(req^)

    def send_streaming(self, var req: Request) raises -> HttpStreamResponse:
        """Send ``req`` and stream the response body."""
        var u = Url.parse(self._resolve_url(req.url))
        var headers = prepare_stream_headers(
            req.method,
            u,
            req.headers,
            self._user_agent,
            len(req.body) if len(req.body) > 0 else -1,
        )
        if self._auth_header != "":
            headers.set("authorization", self._auth_header)
        if self._cookies.enabled():
            var cookie = self._cookies.request_header(
                self._resolve_url(req.url)
            )
            if cookie != "":
                headers.set("cookie", cookie)

        if u.is_tls():
            return self._stream_tls(u, req.method, headers^, req.body)
        return self._stream_cleartext(u, req.method, headers^, req.body)

    def _stream_head_wire(
        self, method: String, u: Url, headers: HeaderMap, default_port: Int
    ) -> String:
        """Serialise an HTTP/1.1 request head for a streaming request."""
        var host_header = u.host
        if Int(u.port) != default_port:
            host_header += ":" + String(u.port)
        var wire = method.upper() + " " + u.request_target() + " HTTP/1.1\r\n"
        wire += "Host: " + host_header + "\r\n"
        for i in range(headers.len()):
            wire += headers._keys[i] + ": " + headers._values[i] + "\r\n"
        # Exclusive connection: the reader owns it until the body ends.
        wire += "Connection: close\r\n\r\n"
        return wire^

    def _stream_cleartext(
        self,
        u: Url,
        method: String,
        var headers: HeaderMap,
        body: List[UInt8],
    ) raises -> HttpStreamResponse:
        """Open a cleartext streaming response, h2c or HTTP/1.1."""
        var wire = self._stream_head_wire(method, u, headers, 80)
        var proxy = self._resolve_proxy(u)
        var tcp: TcpStream
        if proxy.byte_length() > 0:
            tcp = self._connect_tunnel(proxy, u.host, u.port)
        else:
            tcp = _connect_with_fallback(u.host, u.port, self._timeout_ms)
        self._arm_read_timeout(tcp)
        if self._prefer_h2c:
            # Prior knowledge (RFC 9113 sec 3.4): the preface goes out
            # first and the whole exchange is h2 from byte one. The
            # ``Upgrade: h2c`` dance is deliberately not taken here --
            # see the note on :meth:`with_h2c`.
            return self._stream_h2(
                _H2Transport.from_tcp(tcp^),
                u,
                method,
                headers^,
                String("http"),
                body,
            )
        var wb = wire.as_bytes()
        tcp.write_all(Span[UInt8, _](wb))
        if len(body) > 0:
            tcp.write_all(Span[UInt8, _](body))
        var t = _H2Transport.from_tcp(tcp^)
        var dl = HttpDownload[_H2Transport](t^, method.upper())
        return self._wrap_h1(dl^, String("http/1.1"))

    def _stream_tls(
        self,
        u: Url,
        method: String,
        var headers: HeaderMap,
        body: List[UInt8],
    ) raises -> HttpStreamResponse:
        """Open a streaming response over TLS, h2 or HTTP/1.1 by ALPN."""
        var wire = self._stream_head_wire(method, u, headers, 443)
        var tls_cfg = self._config.copy()
        tls_cfg.alpn = List[String]()
        tls_cfg.alpn.append("h2")
        tls_cfg.alpn.append("http/1.1")
        var stream: TlsStream
        var proxy = self._resolve_proxy(u)
        if proxy.byte_length() > 0:
            var tcp = self._connect_tunnel(proxy, u.host, u.port)
            stream = TlsStream.connect_over_tcp(tcp^, u.host, tls_cfg)
        else:
            stream = TlsStream.connect_timeout(
                u.host, u.port, tls_cfg, self._timeout_ms
            )
        self._arm_read_timeout(stream)
        var negotiated = stream.alpn_selected()
        if negotiated == "h2":
            return self._stream_h2(
                _H2Transport.from_tls(stream^),
                u,
                method,
                headers^,
                String("https"),
                body,
            )
        var wb = wire.as_bytes()
        stream.write_all(Span[UInt8, _](wb))
        if len(body) > 0:
            stream.write_all(Span[UInt8, _](body))
        var t = _H2Transport.from_tls(stream^)
        var dl = HttpDownload[_H2Transport](t^, method.upper())
        return self._wrap_h1(dl^, String("http/1.1"))

    def _wrap_h1(
        self, var dl: HttpDownload[_H2Transport], var wire: String
    ) raises -> HttpStreamResponse:
        """Move a finished HTTP/1.1 head into an HttpStreamResponse."""
        var status = dl.status
        var reason = dl.reason
        var headers = dl.headers.copy()
        var addr = Pool[HttpDownload[_H2Transport]].alloc_move(dl^)
        return HttpStreamResponse(status, reason, headers^, wire^, h1_addr=addr)

    def _stream_h2(
        self,
        var t: _H2Transport,
        u: Url,
        method: String,
        var headers: HeaderMap,
        scheme: String,
        body: List[UInt8],
    ) raises -> HttpStreamResponse:
        """Open an h2 stream and read its head, leaving the body unread."""
        var conn = Http2ClientConnection()
        var preface = conn.drain()
        if len(preface) > 0:
            t.write_all(Span[UInt8, _](preface))
        var sid = conn.next_stream_id()
        var extra = List[HpackHeader]()
        for i in range(headers.len()):
            extra.append(HpackHeader(headers._keys[i], headers._values[i]))
        conn.send_request_open(
            sid,
            method.upper(),
            scheme,
            u.host,
            u.request_target(),
            extra,
        )
        if len(body) > 0:
            conn.send_data(sid, Span[UInt8, _](body), True)
        else:
            conn.finish_upload(sid)
        conn.enable_response_streaming(sid)
        var out = conn.drain()
        if len(out) > 0:
            t.write_all(Span[UInt8, _](out))

        # Read until the response head lands, leaving the body for the
        # reader to pull.
        var buf = List[UInt8](capacity=16384)
        buf.resize(16384, 0)
        while not conn.headers_received(sid):
            var err = conn.stream_error(sid)
            if err:
                raise NetworkError(
                    "h2 streaming request: stream reset with code "
                    + String(err.value())
                )
            var n = t.read(Pointer(to=buf[0]), 16384)
            if n <= 0:
                raise NetworkError(
                    "h2 streaming request: peer closed before response headers"
                )
            conn.receive(Span[UInt8, _](buf)[0:n])
            var pending = conn.drain()
            if len(pending) > 0:
                t.write_all(Span[UInt8, _](pending))

        var hdrs = conn.initial_response_headers(sid)
        var status = 0
        var rh = HeaderMap()
        for i in range(len(hdrs)):
            if hdrs[i].name == ":status":
                status = Int(hdrs[i].value)
            elif not hdrs[i].name.startswith(":"):
                rh.append(hdrs[i].name, hdrs[i].value)
        var dl = Http2Download(t^, conn^, sid)
        var addr = Pool[Http2Download].alloc_move(dl^)
        return HttpStreamResponse(
            status, String(""), rh^, String("h2"), h2_addr=addr
        )

    def _send_json(
        self, method: String, url: String, body: String
    ) raises -> Response:
        var req = Request(
            method=method,
            url=self._resolve_url(url),
            body=List[UInt8](body.as_bytes()),
        )
        req.headers.set("Content-Type", "application/json")
        return self.send(req)

    def _send_bytes(
        self, method: String, url: String, body: List[UInt8]
    ) raises -> Response:
        return self.send(
            Request(method=method, url=self._resolve_url(url), body=body.copy())
        )

    def post(self, url: String, body: String) raises -> Response:
        """POST with a JSON string body (sets ``Content-Type: application/json``).
        """
        return self._send_json(Method.POST, url, body)

    def post(self, url: String, body: JsonValue) raises -> Response:
        """POST with a ``json.Value`` body."""
        return self._send_json(Method.POST, url, dumps(body))

    def post(self, url: String, body: List[UInt8]) raises -> Response:
        """POST with raw bytes (no automatic ``Content-Type``)."""
        return self._send_bytes(Method.POST, url, body)

    def put(self, url: String, body: String) raises -> Response:
        """PUT with a JSON string body."""
        return self._send_json(Method.PUT, url, body)

    def put(self, url: String, body: JsonValue) raises -> Response:
        """PUT with a ``json.Value`` body."""
        return self._send_json(Method.PUT, url, dumps(body))

    def put(self, url: String, body: List[UInt8]) raises -> Response:
        """PUT with raw bytes."""
        return self._send_bytes(Method.PUT, url, body)

    def delete(self, url: String) raises -> Response:
        """Perform a DELETE request."""
        return self.send(
            Request(method=Method.DELETE, url=self._resolve_url(url))
        )

    def head(self, url: String) raises -> Response:
        """Perform a HEAD request."""
        return self.send(
            Request(method=Method.HEAD, url=self._resolve_url(url))
        )

    def patch(self, url: String, body: String) raises -> Response:
        """PATCH with a JSON string body."""
        return self._send_json(Method.PATCH, url, body)

    def patch(self, url: String, body: JsonValue) raises -> Response:
        """PATCH with a ``json.Value`` body."""
        return self._send_json(Method.PATCH, url, dumps(body))

    def patch(self, url: String, body: List[UInt8]) raises -> Response:
        """PATCH with raw bytes."""
        return self._send_bytes(Method.PATCH, url, body)

    # ── Core ──────────────────────────────────────────────────────────────────

    def send(self, req: Request) raises -> Response:
        """Send an HTTP request and return the response."""
        if self._retry_enabled:
            return self._send_with_retry(req)
        return self._send_once(req)

    def _send_with_retry(self, req: Request) raises -> Response:
        """Run :meth:`_send_once` under the client retry policy."""
        var attempts = self._retry.max_attempts
        if attempts < 1:
            attempts = 1
        var gate = (not self._retry.retry_only_idempotent) or _is_idempotent(
            req.method.upper()
        )
        if not gate:
            return self._send_once(req)
        var attempt = 1
        while True:
            try:
                var resp = self._send_once(req)
                if resp.status < 500 or attempt >= attempts:
                    return resp^
            except e:
                if attempt >= attempts:
                    raise e^
            var sleep_ms = _backoff_sleep_ms(self._retry, attempt + 1)
            if sleep_ms > 0:
                _ = libc_nanosleep_ms(sleep_ms)
            attempt += 1

    def _send_once(self, req: Request) raises -> Response:
        """One redirect-following exchange (no retry wrapper)."""
        var current_url = req.url
        var hops = 0
        var method = req.method
        var body = req.body.copy()
        var auth_header = self._auth_header
        var headers = req.headers.copy()
        if self._auto_decompress and not headers.contains("Accept-Encoding"):
            headers.set("Accept-Encoding", "gzip, deflate, br")

        while True:
            # Attach session cookies for this hop (jar wins over a stale
            # caller-supplied Cookie since it carries the live session).
            var cookie_hdr = self._cookies.request_header(
                self._resolve_url(current_url)
            )
            if cookie_hdr.byte_length() > 0:
                headers.set("Cookie", cookie_hdr)

            var resp = self._do_request(
                method, current_url, headers, body, auth_header
            )

            # Capture Set-Cookie(s) into the jar (no-op if disabled).
            if self._cookies.enabled():
                var set_cookies = resp.headers.get_all("Set-Cookie")
                for i in range(len(set_cookies)):
                    self._cookies.record_set_cookie(
                        set_cookies[i], self._resolve_url(current_url)
                    )

            # Transparent Alt-Svc discovery (RFC 7838).
            var alt_svc = resp.headers.get("Alt-Svc")
            if alt_svc.byte_length() > 0:
                try:
                    var pu = Url.parse(current_url)
                    var origin = pu.host + ":" + String(Int(pu.port))
                    self._alt_svc.record(origin, alt_svc, monotonic_now_s())
                except:
                    pass  # malformed header / parse error: ignore

            if not resp.is_redirect():
                return self._maybe_decompress(resp^)

            var location = resp.headers.get("Location")
            var decision = self._redirect_policy.decide(
                current_url, method, resp.status, location, hops
            )

            if decision.action == RedirectAction.FOLLOW:
                # Credentials the *caller* attached were meant for the
                # origin they asked for. Authorization is handled by the
                # policy below; Cookie and Proxy-Authorization used to
                # ride along to any origin a 3xx pointed at. Jar cookies
                # are re-selected per hop by URL, so they stay scoped.
                if not _same_origin(
                    self._resolve_url(current_url),
                    self._resolve_url(decision.next_url),
                ):
                    _ = headers.remove("Cookie")
                    _ = headers.remove("Proxy-Authorization")
                current_url = decision.next_url
                method = decision.next_method
                if decision.next_body_dropped:
                    body = List[UInt8]()
                    _ = headers.remove("Content-Type")
                if not decision.forward_authorization:
                    auth_header = String("")
                    _ = headers.remove("Authorization")
                hops += 1
                continue

            if decision.action == RedirectAction.REJECT:
                raise Error(
                    String("RedirectPolicy: cross-origin redirect to '")
                    + location
                    + String("' refused (same_origin_only)")
                )

            # STOP: empty Location or DENY -> surface the 3xx unchanged;
            # otherwise the hop cap was hit -> raise (legacy behaviour).
            if (
                location.byte_length() == 0
                or self._redirect_policy.mode == RedirectMode.DENY
            ):
                return self._maybe_decompress(resp^)
            raise TooManyRedirects(current_url, hops)

    def _maybe_decompress(self, var resp: Response) raises -> Response:
        """Decode a compressed response body in place when ``auto_decompress`` is on.
        """
        if not self._auto_decompress:
            return resp^
        var enc = resp.headers.get("Content-Encoding")
        if enc.byte_length() == 0:
            return resp^
        var el = String(enc.strip()).lower()
        if el == "identity" or el == "":
            return resp^
        if el.find(",") >= 0:
            return resp^  # stacked encodings unsupported: leave raw
        try:
            var decoded = decode_content(
                Span[UInt8, _](resp.body), el, self._max_decompressed_bytes
            )
            resp.body = decoded^
            _ = resp.headers.remove("Content-Encoding")
            resp.headers.set("Content-Length", String(len(resp.body)))
        except:
            pass  # unsupported / corrupt payload: leave the raw bytes
        return resp^

    def _do_request(
        self,
        method: String,
        url: String,
        extra_headers: HeaderMap,
        body: List[UInt8],
        auth_header: String,
    ) raises -> Response:
        """Perform a single HTTP/1.1 request (no redirect handling)."""
        var u = Url.parse(url)

        # Pooling is enabled only for cleartext h1. The TLS path
        # always full-handshakes (TLS resumption keeps that cheap;
        # pool key-with-ALPN lands in a follow-up).
        var pool_enabled = (
            self._pool._addr != 0
            and not u.is_tls()
            and not self._prefer_h2c
            and not self._h2c_upgrade
        )
        # The HTTPS pool keeps the http/1.1-over-TLS connection alive;
        # the wire below must then advertise keep-alive (an h2 dial
        # ignores the h1 wire entirely, so this is harmless there).
        var tls_pool_enabled = (
            self._tls_pool._addr != 0
            and u.is_tls()
            and not self._prefer_h2c
            and not self._h2c_upgrade
        )

        # ── Build wire request ─────────────────────────────────────────────
        var wire = method + " " + u.request_target() + " HTTP/1.1\r\n"
        # Host header (RFC 7230 §5.4 — required)
        var host_header = u.host
        if (u.scheme == "http" and u.port != 80) or (
            u.scheme == "https" and u.port != 443
        ):
            host_header = host_header + ":" + String(Int(u.port))
        wire += "Host: " + host_header + "\r\n"
        wire += "User-Agent: " + self._user_agent + "\r\n"
        if pool_enabled or tls_pool_enabled:
            wire += "Connection: keep-alive\r\n"
        else:
            wire += "Connection: close\r\n"
        wire += "Accept: */*\r\n"

        # Authorization header from the effective (redirect-gated) auth
        if auth_header.byte_length() > 0:
            wire += "Authorization: " + auth_header + "\r\n"

        # Forward caller-supplied headers (skip Host — already set)
        for i in range(extra_headers.len()):
            var k = extra_headers._keys[i]
            if k.lower() != "host":
                # Only skip caller's Authorization when the effective auth
                # is set, matching the h2/h2c paths (_build_h2_request_headers).
                if (
                    k.lower() == "authorization"
                    and auth_header.byte_length() > 0
                ):
                    continue
                wire += k + ": " + extra_headers._values[i] + "\r\n"

        if len(body) > 0:
            wire += "Content-Length: " + String(len(body)) + "\r\n"

        wire += "\r\n"  # end of headers

        # ── Connect and send ───────────────────────────────────────────────
        if u.is_tls():
            # HTTP/3 when the policy says so (prefer_http3 or a fresh
            # cached Alt-Svc advert). For idempotent methods we race h3
            # against the h2/h1 TLS path concurrently (happy-eyeballs):
            # whichever establishes + completes first wins, and a dead
            # h3 path never stalls the request. For non-idempotent
            # methods we must not duplicate the request, so we try h3
            # then fall back sequentially. Any QUIC/h3 failure falls
            # through transparently to the proven h2/h1 path.
            if (
                self.http3_wire_choice("https", u.host, u.port)
                == Http3WireChoice.HTTP_3
            ):
                if _is_idempotent(method):
                    # Happy-eyeballs: race only the *connection*
                    # establishment, then send the request once on the
                    # winner (h3 preferred). Racing connects -- not whole
                    # requests -- means the idempotent request is never
                    # duplicated on the wire.
                    var winner = race_http3_h2_connect(
                        _race_connect_leg,
                        Int(Pointer(to=self)),
                        url,
                    )
                    if winner == RACE_H3:
                        try:
                            return self._send_http3(
                                u, method, extra_headers, body, auth_header
                            )
                        except:
                            pass  # h3 dropped post-connect: fall back
                    # RACE_H2 or RACE_NONE (or an h3 post-connect drop):
                    # use the proven TLS path. On RACE_NONE both connects
                    # failed; _send_h2_or_h1_tls re-dials and surfaces the
                    # real error.
                    return self._send_h2_or_h1_tls(
                        u, method, extra_headers, body, wire, auth_header
                    )
                try:
                    return self._send_http3(
                        u, method, extra_headers, body, auth_header
                    )
                except e:
                    # Fall back to h2/h1 only when the request never
                    # reached an h3 connection; otherwise that would send
                    # a non-idempotent request twice.
                    if _H3_SENT_ERROR in String(e):
                        raise e^
            return self._send_h2_or_h1_tls(
                u, method, extra_headers, body, wire, auth_header
            )
        else:
            var proxy = self._resolve_proxy(u)
            if (
                pool_enabled
                and proxy.byte_length() == 0
                and not self._prefer_h2c
                and not self._h2c_upgrade
            ):
                # Pooled keep-alive path with one stale-conn retry
                # (RFC 9112 sec 9.3.1; see _may_replay). Decided before
                # dialing: this branch used to open a fresh connection
                # first and close it unused, so every pooled request
                # paid a TCP handshake and the server saw twice the
                # connections. Skipped when a proxy tunnel is active
                # (pooled direct connections would bypass the proxy).
                var key = ClientPool.build_key(u.scheme, u.host, Int(u.port))
                return self._send_h1_pooled(key, u.host, u.port, wire, body)
            var h2c_key = ClientPool.build_key(u.scheme, u.host, Int(u.port))
            if self._prefer_h2c and proxy.byte_length() == 0:
                var reused = self._h2_pooled(
                    h2c_key, u, method, extra_headers, body, auth_header
                )
                if reused:
                    return reused.take()
            var stream: TcpStream
            if proxy.byte_length() > 0:
                stream = self._connect_tunnel(proxy, u.host, u.port)
            else:
                stream = _connect_with_fallback(
                    u.host, u.port, self._timeout_ms
                )
            self._arm_read_timeout(stream)
            if self._prefer_h2c:
                # h2c via prior knowledge (RFC 9113 §3.4):
                # send the connection preface immediately and
                # drive the request through Http2ClientConnection
                # over the cleartext TCP stream. The response
                # comes back lowered to a regular Response.
                var link = H2Link(stream^)
                var resp_h2c = h2_roundtrip(
                    link,
                    method,
                    u,
                    extra_headers,
                    body,
                    self._user_agent,
                    auth_header,
                )
                self._h2_release(h2c_key, link^, proxy.byte_length() == 0)
                return resp_h2c^
            if self._h2c_upgrade:
                # h2c via the RFC 7540 §3.2 Upgrade dance: send the
                # request as h1 with ``Upgrade: h2c`` +
                # ``HTTP2-Settings``; if the server replies 101 the
                # response arrives over h2 on stream id 1, otherwise
                # the helper returns the plain h1 response.
                var resp_upg = _send_h2c_via_upgrade(
                    stream^,
                    method,
                    u,
                    extra_headers,
                    body,
                    self._user_agent,
                    auth_header,
                )
                return resp_upg^
            var wire_bytes = wire.as_bytes()
            stream.write_all(Span[UInt8, _](wire_bytes))
            if len(body) > 0:
                stream.write_all(Span[UInt8, _](body))
            var resp = _read_http_response_tcp(stream, method)
            stream.close()
            return resp^

    def _send_h1_pooled(
        self,
        key: String,
        host: String,
        port: UInt16,
        wire: String,
        body: List[UInt8],
    ) raises -> Response:
        """Send one HTTP/1.1 request through the connection pool."""
        # First try a pooled fd.
        var pooled_fd = self._pool.acquire(key)
        var attempted_pooled = pooled_fd >= 0
        var stream: TcpStream
        if attempted_pooled:
            var sock = RawSocket(
                c_int(pooled_fd), AF_INET, SOCK_STREAM, _wrap=True
            )
            stream = TcpStream(sock^, SocketAddr.localhost(port))
        else:
            stream = _connect_with_fallback(host, port, self._timeout_ms)
        self._arm_read_timeout(stream)

        var wire_bytes = wire.as_bytes()
        var io_failed = False
        try:
            stream.write_all(Span[UInt8, _](wire_bytes))
            if len(body) > 0:
                stream.write_all(Span[UInt8, _](body))
        except:
            io_failed = True

        var read_err = String("")
        if not io_failed:
            var can_reuse = False
            try:
                var resp = _read_http_response_framed_tcp(
                    stream, can_reuse, _wire_method(wire)
                )
                if can_reuse:
                    # Release fd to pool: capture fd, neutralise the
                    # RawSocket so its destructor is a no-op, then
                    # push.
                    var fd = Int(stream._socket.fd)
                    stream._socket.fd = INVALID_FD
                    self._pool.release(key, fd)
                else:
                    stream.close()
                return resp^
            except e:
                read_err = String(e)

        # A failure on a *pooled* fd may be a stale keep-alive, and the
        # request is re-sent on a fresh connection only when that cannot
        # repeat its effect (see _may_replay). A read timeout after a
        # POST was processed used to be replayed like any other error.
        # Failure on a *fresh* fd is a real error.
        stream.close()
        if not attempted_pooled:
            raise NetworkError("HTTP/1.1 pooled request failed: " + read_err)
        if not _may_replay(_wire_method(wire), io_failed, read_err):
            raise NetworkError("HTTP/1.1 request failed: " + read_err)

        var fresh = _connect_with_fallback(host, port, self._timeout_ms)
        self._arm_read_timeout(fresh)
        fresh.write_all(Span[UInt8, _](wire_bytes))
        if len(body) > 0:
            fresh.write_all(Span[UInt8, _](body))
        var can_reuse2 = False
        var resp2 = _read_http_response_framed_tcp(
            fresh, can_reuse2, _wire_method(wire)
        )
        if can_reuse2:
            var fd2 = Int(fresh._socket.fd)
            fresh._socket.fd = INVALID_FD
            self._pool.release(key, fd2)
        else:
            fresh.close()
        return resp2^
