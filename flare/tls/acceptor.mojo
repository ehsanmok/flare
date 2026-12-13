"""Server-side TLS acceptor."""

from std.format import Writable, Writer

from std.collections import Optional
from std.ffi import c_int, c_uint
from std.memory import Pointer, stack_allocation

from ..net._libc import _setsockopt, SOL_SOCKET, SO_RCVTIMEO, SO_SNDTIMEO
from ._server_ffi import (
    ServerCtx,
    server_ssl_new_accept,
    server_ssl_do_handshake,
    server_ssl_get_alpn_selected,
    server_ssl_get_sni_host,
    server_ssl_free,
)


def _set_fd_recv_send_timeout(fd: Int, ms: Int):
    """Best-effort ``SO_RCVTIMEO`` + ``SO_SNDTIMEO`` on a raw fd."""
    if ms <= 0:
        return
    var tv = stack_allocation[16, UInt8]()
    for i in range(16):
        tv.unsafe_offset(i).unsafe_write(0)
    tv.unsafe_bitcast[Int64]().unsafe_write(Int64(ms // 1000))
    tv.unsafe_offset(8).unsafe_bitcast[Int64]().unsafe_write(
        Int64((ms % 1000) * 1000)
    )
    _ = _setsockopt(c_int(fd), SOL_SOCKET, SO_RCVTIMEO, tv, c_uint(16))
    _ = _setsockopt(c_int(fd), SOL_SOCKET, SO_SNDTIMEO, tv, c_uint(16))


# ── Server-side errors ─────────────────────────────────────────────────────


struct TlsServerError(Copyable, Writable):
    """Generic server-side TLS failure (handshake, cert load, etc.)."""

    var message: String
    var code: Int

    def __init__(out self, message: String, code: Int = 0):
        self.message = message
        self.code = code

    def write_to[W: Writer](self, mut writer: W):
        writer.write(
            "TlsServerError(",
            self.message,
            " code=",
            String(self.code),
            ")",
        )


struct TlsServerNotImplemented(Copyable, Writable):
    """Marker raised to signal that the reactor-side handshake state machine is not available.
    """

    var message: String

    def __init__(out self):
        self.message = (
            "TlsAcceptor reactor-side SSL_accept state machine is"
            " not available; use the blocking handshake_fd path."
        )

    def write_to[W: Writer](self, mut writer: W):
        writer.write(self.message)


# ── TlsServerConfig ────────────────────────────────────────────────────────


@fieldwise_init
struct TlsSniCert(Copyable):
    """A certificate served to clients whose SNI matches ``host`` (an exact name, or ``*.example.com`` for one label).
    """

    var host: String
    var cert_file: String
    var key_file: String


struct TlsServerConfig(Copyable):
    """Server-side TLS policy."""

    var cert_file: String
    var key_file: String
    var alpn: List[String]
    var require_client_cert: Bool
    var client_ca_bundle: String
    var min_protocol: Int
    var enable_session_tickets: Bool
    """Opt-in; default ``False``."""
    var ticket_lifetime_s: Int
    """Session ticket lifetime in seconds."""
    var sni_certs: List[TlsSniCert]
    """Certificates chosen by SNI; a client whose SNI matches none, or that sends none, gets ``cert_file``."""
    var handshake_timeout_ms: Int
    """Wall-clock cap (milliseconds) on a single blocking ``SSL_accept`` drive in ``TlsAcceptor.handshake_fd``."""

    def __init__(
        out self,
        cert_file: String,
        key_file: String,
        var alpn: List[String] = List[String](),
        require_client_cert: Bool = False,
        client_ca_bundle: String = "",
        min_protocol: Int = TLS_PROTOCOL_TLS12,
        enable_session_tickets: Bool = False,
        ticket_lifetime_s: Int = 7200,
        handshake_timeout_ms: Int = 10_000,
        var sni_certs: List[TlsSniCert] = List[TlsSniCert](),
    ) raises:
        """Construct the config; validates inter-field invariants."""
        if require_client_cert and client_ca_bundle == "":
            raise Error(
                "TlsServerConfig: require_client_cert=True needs a"
                " non-empty client_ca_bundle (path to PEM trust"
                " anchors); mTLS without trust anchors is"
                " meaningless"
            )
        self.cert_file = cert_file
        self.key_file = key_file
        self.alpn = alpn^
        self.require_client_cert = require_client_cert
        self.client_ca_bundle = client_ca_bundle
        self.min_protocol = min_protocol
        self.enable_session_tickets = enable_session_tickets
        self.ticket_lifetime_s = ticket_lifetime_s
        self.handshake_timeout_ms = handshake_timeout_ms
        for i in range(len(sni_certs)):
            if sni_certs[i].host.byte_length() == 0:
                raise Error("TlsServerConfig: an SNI certificate needs a host")
        self.sni_certs = sni_certs^


# Protocol version constants. Mirror OpenSSL's
# ``TLS1_VERSION`` / ``TLS1_2_VERSION`` / ``TLS1_3_VERSION``.

comptime TLS_PROTOCOL_TLS12: Int = 0x0303
comptime TLS_PROTOCOL_TLS13: Int = 0x0304


# ── TlsInfo ────────────────────────────────────────────────────────────────


struct TlsInfo(Copyable):
    """Per-connection TLS metadata returned by :meth:`TlsAcceptor.handshake_fd`.
    """

    var protocol: String
    var cipher: String
    var sni_host: String
    var alpn_protocol: String
    var client_cert_subject: String

    def __init__(
        out self,
        protocol: String = "",
        cipher: String = "",
        sni_host: String = "",
        alpn_protocol: String = "",
        client_cert_subject: String = "",
    ):
        self.protocol = protocol
        self.cipher = cipher
        self.sni_host = sni_host
        self.alpn_protocol = alpn_protocol
        self.client_cert_subject = client_cert_subject


# ── TlsAcceptor ────────────────────────────────────────────────────────────


struct TlsAcceptor(Movable):
    """Server-side TLS acceptor."""

    var config: TlsServerConfig
    """The acceptor's policy. Mutable via ``reload()`` for cert rotation without restart."""

    var _ctx: ServerCtx
    """Underlying ``SSL_CTX``. Owned for the acceptor's lifetime."""

    def __init__(out self, var config: TlsServerConfig) raises:
        """Construct an acceptor."""
        self._ctx = ServerCtx.new(config.cert_file, config.key_file)

        # ALPN: convert the List[String] into wire format
        # (len_byte || proto_bytes || ...).
        if len(config.alpn) > 0:
            var alpn_blob = List[UInt8]()
            for i in range(len(config.alpn)):
                var p = config.alpn[i]
                if p.byte_length() == 0 or p.byte_length() > 255:
                    raise Error(
                        "ALPN protocol must be 1..255 bytes: '" + p + "'"
                    )
                alpn_blob.append(UInt8(p.byte_length()))
                for b in p.as_bytes():
                    alpn_blob.append(b)
            self._ctx.set_alpn(alpn_blob)

        # Minimum protocol version. It was stored and never applied, so a
        # TLS 1.3-only configuration still accepted TLS 1.2.
        if config.min_protocol != TLS_PROTOCOL_TLS12:
            self._ctx.set_min_protocol(config.min_protocol)

        # mTLS.
        if config.require_client_cert:
            self._ctx.set_verify_client_cert(config.client_ca_bundle)

        # Session resumption (RFC 5077 / RFC 8446 §4.6.1) is opt-in.
        # ``ServerCtx.new`` starts every context with tickets and the
        # server session cache off; enabling is the only way to turn
        # them on.
        if config.enable_session_tickets:
            self._ctx.enable_session_tickets(config.ticket_lifetime_s)

        for i in range(len(config.sni_certs)):
            ref c = config.sni_certs[i]
            self._ctx.set_cert(c.host, c.cert_file, c.key_file)

        self.config = config^

    def into_ctx(deinit self) -> ServerCtx:
        """Hand over the configured ``SSL_CTX`` (ALPN, mTLS, minimum version, session-ticket policy applied), e.g.
        """
        return self._ctx^

    def reload(mut self) raises:
        """Re-read the cert + key files from ``config`` and swap in a freshly built ``SSL_CTX``.
        """
        var fresh = TlsAcceptor(self.config.copy())
        self = fresh^

    def handshake_fd(mut self, fd: Int) raises -> Tuple[Int, TlsInfo]:
        """Drive the ``SSL_accept`` state machine on ``fd`` to completion (or fatal error) in blocking-poll mode.
        """
        from ..runtime._libc_time import libc_nanosleep_ms, monotonic_now_ms

        var ssl_addr = server_ssl_new_accept(self._ctx, fd)
        if ssl_addr == 0:
            raise Error("flare_ssl_new_accept failed")

        # Blocking handshake loop. Spec semantics: server_ssl_do_handshake
        # returns 0 (done) / 1 (WANT_READ) / 2 (WANT_WRITE) / -1
        # (fatal). For blocking mode we just sleep on WANT_*
        # since the underlying fd will block in SSL_accept's read
        # / write anyway — but with explicit yields we don't
        # peg a CPU on transient EAGAIN.
        #
        # Deadline is measured against a monotonic clock (not an
        # iteration count) so a slow/stalled client cannot hold the
        # worker past ``handshake_timeout_ms`` even if the 1ms sleeps
        # dilate under the libc-sleep multiplier. The reactor follow-up
        # replaces this with poll-driven WANT_*-aware state transitions.
        var timeout_ms = self.config.handshake_timeout_ms
        # Bound a blocking SSL_accept read/write so a stalled client
        # cannot pin the worker inside the syscall past the deadline.
        _set_fd_recv_send_timeout(fd, timeout_ms)
        var deadline_ms = monotonic_now_ms() + timeout_ms
        while True:
            var rc = server_ssl_do_handshake(self._ctx, ssl_addr)
            if rc == 0:
                break
            if rc < 0:
                server_ssl_free(self._ctx, ssl_addr)
                raise Error("TLS handshake failed")
            # WANT_READ or WANT_WRITE — yield and retry until the
            # deadline (0 disables the cap).
            if timeout_ms > 0 and monotonic_now_ms() >= deadline_ms:
                server_ssl_free(self._ctx, ssl_addr)
                raise Error(
                    "TLS handshake timed out (" + String(timeout_ms) + "ms)"
                )
            _ = libc_nanosleep_ms(1)

        # Pull live info.
        var alpn = server_ssl_get_alpn_selected(self._ctx, ssl_addr)
        var sni = server_ssl_get_sni_host(self._ctx, ssl_addr)
        var info = TlsInfo(alpn_protocol=alpn, sni_host=sni)
        return (ssl_addr, info^)

    def info_placeholder(self) -> TlsInfo:
        """Return a default ``TlsInfo`` value with empty strings in every field.
        """
        return TlsInfo()
