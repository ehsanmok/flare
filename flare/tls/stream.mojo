"""TLS stream: encrypts a TcpStream via OpenSSL FFI.

Opaque C pointers (``SSL_CTX*``, ``SSL*``) are held as ``Int``. Security
defaults enforced unconditionally: TLS 1.2+, forward-secret AEAD ciphers,
certificate verification required unless ``TlsConfig.insecure()``, and SNI
sent on every hostname target.
"""

from std.sys import stderr
from std.ffi import OwnedDLHandle, c_char, c_int, CStringSpan
from std.memory import Pointer, stack_allocation
from ..dns import resolve
from ..net import SocketAddr, NetworkError, _find_flare_lib
from ..utils.dylib import dl_sym
from ..tcp import TcpStream
from ..tcp.stream import _connect_with_fallback
from ..io import Readable
from ..runtime.pool import PoolableConn
from .config import TlsConfig, TlsVerify
from ..net.error import Timeout
from ..net.cstr import EMPTY_NULL, EMPTY_REJECT, c_str_addr
from ._server_ffi import (
    SSL_IO_CLOSED,
    SSL_IO_EOF_UNCLEAN,
    SSL_IO_WANT_READ,
    SSL_IO_WANT_WRITE,
    _FnSslIoEx,
    _TlsHotFns,
)
from .error import (
    TlsHandshakeError,
    CertificateExpired,
    CertificateHostnameMismatch,
    CertificateUntrusted,
)

comptime _CERT_SUBJ_LEN: Int = 512
comptime _FnCStr0 = def() thin abi("C") -> Pointer[UInt8, MutUntrackedOrigin]
comptime _FnCStr1 = def(Int) thin abi("C") -> Pointer[UInt8, MutUntrackedOrigin]
comptime _FnInt1 = def(Int) thin abi("C") -> c_int
comptime _FnInt2 = def(Int, Int) thin abi("C") -> c_int
comptime _FnPtr1 = def(Int) thin abi("C") -> Int
comptime _FnVoid1 = def(Int) thin abi("C") -> None


# ── Borrow helpers (keep OwnedDLHandle mapped across each FFI call) ──────────


def _ptr_to_string(p: Pointer[UInt8, MutUntrackedOrigin]) -> String:
    return String(
        StringSlice(
            unsafe_from_utf8=CStringSpan(
                unsafe_from_ptr=p.unsafe_bitcast[c_char]()
            )
        )
    )


def _c_err(imm lib: OwnedDLHandle) raises -> String:
    return _ptr_to_string(dl_sym[_FnCStr0](lib, "flare_ssl_last_error")())


def _do_ssl_ctx_free(imm lib: OwnedDLHandle, ctx: Int) raises:
    if ctx != 0:
        dl_sym[_FnVoid1](lib, "flare_ssl_ctx_free")(ctx)


def _do_ssl_free(imm lib: OwnedDLHandle, ssl: Int) raises:
    if ssl != 0:
        dl_sym[_FnVoid1](lib, "flare_ssl_free")(ssl)


def _do_ssl_ctx_load_ca_bundle(
    imm lib: OwnedDLHandle, ctx: Int, var ca_path: String
) raises -> Int:
    var f = dl_sym[_FnInt2](lib, "flare_ssl_ctx_load_ca_bundle")
    var ca_c = c_str_addr(ca_path, EMPTY_NULL, "TlsConfig.ca_bundle")
    var rc = Int(f(ctx, ca_c))
    _ = ca_path^
    return rc


def _do_ssl_ctx_load_cert_key(
    imm lib: OwnedDLHandle,
    ctx: Int,
    var cert_path: String,
    var key_path: String,
) raises -> Int:
    var f = dl_sym[def(Int, Int, Int) thin abi("C") -> c_int](
        lib, "flare_ssl_ctx_load_cert_key"
    )
    var cert_c = c_str_addr(cert_path, EMPTY_REJECT, "TlsConfig.cert_file")
    var key_c = c_str_addr(key_path, EMPTY_REJECT, "TlsConfig.key_file")
    var rc = Int(f(ctx, cert_c, key_c))
    _ = cert_path^
    _ = key_path^
    return rc


def _do_ssl_connect(
    imm lib: OwnedDLHandle, ssl: Int, var sni: String
) raises -> Int:
    var f = dl_sym[_FnInt2](lib, "flare_ssl_connect")
    var cstr = c_str_addr(sni, EMPTY_REJECT, "TLS server name")
    var rc = Int(f(ssl, cstr))
    _ = sni^
    return rc


def _do_ssl_connect_ex(
    imm lib: OwnedDLHandle, ssl: Int, var sni: String
) raises -> Int:
    var f = dl_sym[_FnInt2](lib, "flare_ssl_connect_ex")
    var cstr = c_str_addr(sni, EMPTY_REJECT, "TLS server name")
    var rc = Int(f(ssl, cstr))
    _ = sni^
    return rc


def _do_ssl_session_free(imm lib: OwnedDLHandle, sess: Int) raises:
    if sess != 0:
        dl_sym[_FnVoid1](lib, "flare_ssl_session_free")(sess)


# ── Error classification & shared client setup ──────────────────────────────


def _classify_tls_error(err: String, host: String) raises:
    if err.startswith("verify:"):
        var reason = String(unsafe_from_utf8=err.as_bytes()[7:])
        if (
            "certificate has expired" in reason
            or "certificate is not yet valid" in reason
        ):
            raise CertificateExpired(reason)
        if "hostname mismatch" in reason or "IP address mismatch" in reason:
            raise CertificateHostnameMismatch(host, reason)
        raise CertificateUntrusted(reason)
    raise TlsHandshakeError(err)


def _warn_if_insecure(config: TlsConfig):
    if config.verify == TlsVerify.NONE:
        print(
            (
                "[flare TLS SECURITY WARNING] Certificate verification is"
                " disabled. This connection is vulnerable to"
                " man-in-the-middle attacks. Never use TlsConfig.insecure()"
                " in production."
            ),
            file=stderr,
        )


def _build_ssl_ctx(imm lib: OwnedDLHandle, config: TlsConfig) raises -> Int:
    var ctx = dl_sym[def() thin abi("C") -> Int](lib, "flare_ssl_ctx_new")()
    if ctx == 0:
        raise TlsHandshakeError(_c_err(lib))

    if Int(dl_sym[_FnInt1](lib, "flare_ssl_ctx_set_security_policy")(ctx)) != 0:
        var err = _c_err(lib)
        _do_ssl_ctx_free(lib, ctx)
        raise TlsHandshakeError("Security policy error: " + err)

    _ = dl_sym[def(Int, c_int) thin abi("C") -> c_int](
        lib, "flare_ssl_ctx_set_verify_peer"
    )(ctx, c_int(config.verify))

    if config.verify != TlsVerify.NONE:
        if _do_ssl_ctx_load_ca_bundle(lib, ctx, config.ca_bundle) != 0:
            var err = _c_err(lib)
            _do_ssl_ctx_free(lib, ctx)
            raise TlsHandshakeError("CA bundle load failed: " + err)

    if config.enable_session_resumption:
        if (
            Int(
                dl_sym[_FnInt1](
                    lib, "flare_ssl_ctx_enable_client_session_cache"
                )(ctx)
            )
            != 0
        ):
            var err = _c_err(lib)
            _do_ssl_ctx_free(lib, ctx)
            raise TlsHandshakeError("Session cache setup failed: " + err)

    if config.cert_file != "":
        if (
            _do_ssl_ctx_load_cert_key(
                lib, ctx, config.cert_file, config.key_file
            )
            != 0
        ):
            var err = _c_err(lib)
            _do_ssl_ctx_free(lib, ctx)
            raise TlsHandshakeError("mTLS cert/key load failed: " + err)

    if len(config.alpn) > 0:
        var blob = List[UInt8]()
        for protocol in config.alpn:
            var n = protocol.byte_length()
            if n == 0 or n > 255:
                _do_ssl_ctx_free(lib, ctx)
                raise TlsHandshakeError(
                    "TlsConfig.alpn: each protocol id must be 1..255 bytes"
                )
            blob.append(UInt8(n))
            blob.extend(List[UInt8](protocol.as_bytes()))
        if len(blob) > 255:
            _do_ssl_ctx_free(lib, ctx)
            raise TlsHandshakeError(
                "TlsConfig.alpn: wire-format protos blob must be <= 255 bytes"
                " total"
            )
        var rc = Int(
            dl_sym[_FnSslIoEx](lib, "flare_ssl_ctx_set_alpn_protos")(
                ctx, Int(blob.unsafe_ptr()), c_int(len(blob))
            )
        )
        _ = blob^
        if rc != 0:
            var err = _c_err(lib)
            _do_ssl_ctx_free(lib, ctx)
            raise TlsHandshakeError("ALPN setup failed: " + err)

    return ctx


def _setup_client_ssl(
    imm lib: OwnedDLHandle, fd: c_int, config: TlsConfig
) raises -> Tuple[Int, Int]:
    var ctx = _build_ssl_ctx(lib, config)
    var ssl = dl_sym[def(Int, c_int) thin abi("C") -> Int](
        lib, "flare_ssl_new"
    )(ctx, fd)
    if ssl == 0:
        var err = _c_err(lib)
        _do_ssl_ctx_free(lib, ctx)
        raise TlsHandshakeError(err)
    return (ctx, ssl)


struct TlsSession(Movable):
    """Opaque, reusable TLS session handle (RFC 5077 / RFC 8446 §4.6.1)."""

    var _addr: Int
    var _lib: OwnedDLHandle
    var origin: String

    def __init__(
        out self, var lib: OwnedDLHandle, addr: Int, var origin: String = ""
    ):
        self._lib = lib^
        self._addr = addr
        self.origin = origin^

    def __deinit__(deinit self):
        if self._addr != 0:
            try:
                _do_ssl_session_free(self._lib, self._addr)
            except:
                pass

    def session_addr(self) -> Int:
        return self._addr

    def is_empty(self) -> Bool:
        return self._addr == 0


struct TlsStream(Movable, PoolableConn, Readable):
    """An encrypted TLS 1.2 / 1.3 stream wrapping a ``TcpStream``."""

    var _ctx: Int
    var _ssl: Int
    var _tcp: TcpStream
    var _origin: String
    var _unclean_eof: Bool
    var _sni: String
    var _lib: OwnedDLHandle
    var _fns: _TlsHotFns
    var _fn_read_blocking: _FnSslIoEx
    var _fn_write: _FnSslIoEx

    def __init__(
        out self,
        var tcp: TcpStream,
        ctx: Int,
        ssl: Int,
        var origin: String = "",
    ) raises:
        var lib = OwnedDLHandle(_find_flare_lib())
        self._fns = _TlsHotFns(lib)
        self._fn_read_blocking = dl_sym[_FnSslIoEx](
            lib, "flare_ssl_read_blocking"
        )
        self._fn_write = dl_sym[_FnSslIoEx](lib, "flare_ssl_write")
        self._lib = lib^
        self._tcp = tcp^
        self._ctx = ctx
        self._ssl = ssl
        self._origin = origin^
        self._unclean_eof = False
        self._sni = String("")

    def __deinit__(deinit self):
        if self._ssl != 0:
            try:
                _ = dl_sym[_FnInt1](self._lib, "flare_ssl_shutdown")(self._ssl)
                _do_ssl_free(self._lib, self._ssl)
                _do_ssl_ctx_free(self._lib, self._ctx)
            except:
                pass

    def __enter__(var self) -> TlsStream:
        return self^

    # ── Factories ─────────────────────────────────────────────────────────────

    @staticmethod
    def connect(
        host: String, port: UInt16, config: TlsConfig
    ) raises -> TlsStream:
        """Open a TLS connection to ``host:port``."""
        _warn_if_insecure(config)
        var tcp = _connect_with_fallback(host, port, 5000)
        return TlsStream._handshake_blocking(tcp^, host, port, config, 0, 0)

    @staticmethod
    def connect_timeout(
        host: String, port: UInt16, config: TlsConfig, timeout_ms: Int
    ) raises -> TlsStream:
        """Connect with TLS, bounding both TCP connect and handshake."""
        _warn_if_insecure(config)
        var tcp = _connect_with_fallback(host, port, timeout_ms)
        return TlsStream._handshake_blocking(
            tcp^, host, port, config, timeout_ms, 0
        )

    @staticmethod
    def connect_over_tcp(
        var tcp: TcpStream, host: String, config: TlsConfig
    ) raises -> TlsStream:
        """Run the client TLS handshake over an already-connected ``tcp``."""
        _warn_if_insecure(config)
        return TlsStream._handshake_blocking(tcp^, host, 0, config, 0, 0)

    @staticmethod
    def _handshake_blocking(
        var tcp: TcpStream,
        host: String,
        port: UInt16,
        config: TlsConfig,
        timeout_ms: Int,
        sess_addr: Int,
    ) raises -> TlsStream:
        var lib = OwnedDLHandle(_find_flare_lib())
        var pair = _setup_client_ssl(lib, tcp._socket.fd, config)
        var ctx = pair[0]
        var ssl = pair[1]
        if sess_addr != 0:
            if (
                Int(
                    dl_sym[_FnInt2](lib, "flare_ssl_set_session")(
                        ssl, sess_addr
                    )
                )
                != 0
            ):
                var err = _c_err(lib)
                _do_ssl_free(lib, ssl)
                _do_ssl_ctx_free(lib, ctx)
                raise TlsHandshakeError("SSL_set_session failed: " + err)
        if timeout_ms > 0:
            tcp.set_recv_timeout(timeout_ms)
        var sni = config.server_name if config.server_name != "" else host
        var rc = _do_ssl_connect_ex(
            lib, ssl, sni
        ) if timeout_ms > 0 else _do_ssl_connect(lib, ssl, sni)
        if rc != 0:
            var err = _c_err(lib)
            _do_ssl_free(lib, ssl)
            _do_ssl_ctx_free(lib, ctx)
            if timeout_ms > 0 and (
                rc == SSL_IO_WANT_READ or rc == SSL_IO_WANT_WRITE
            ):
                raise Timeout("tls_handshake", timeout_ms)
            _classify_tls_error(err, host)
            raise TlsHandshakeError(err)
        if timeout_ms > 0:
            tcp.set_recv_timeout(0)
        var origin = sni + ":" + String(port) if port != 0 else String("")
        return TlsStream(tcp^, ctx, ssl, origin^)

    @staticmethod
    def client_nonblocking(
        var tcp: TcpStream, host: String, config: TlsConfig
    ) raises -> TlsStream:
        """A client TLS stream over a non-blocking ``tcp``; drive with ``handshake_step``.
        """
        _warn_if_insecure(config)
        var lib = OwnedDLHandle(_find_flare_lib())
        var pair = _setup_client_ssl(lib, tcp._socket.fd, config)
        var sni = config.server_name if config.server_name != "" else host
        var port = tcp.peer_addr().port
        var out = TlsStream(tcp^, pair[0], pair[1], sni + ":" + String(port))
        out._sni = sni
        return out^

    def handshake_step(mut self) raises -> Int:
        """Advance a ``client_nonblocking`` handshake: 0 done, or ``SSL_IO_WANT_*``.
        """
        if self._ssl == 0:
            raise TlsHandshakeError("TLS handshake on a closed stream")
        var rc = _do_ssl_connect_ex(self._lib, self._ssl, self._sni)
        if rc == 0 or rc == SSL_IO_WANT_READ or rc == SSL_IO_WANT_WRITE:
            return rc
        var err = _c_err(self._lib)
        _classify_tls_error(err, self._sni)
        raise TlsHandshakeError(err)

    def try_read(mut self, buf: Pointer[UInt8, _], size: Int) raises -> Int:
        if self._ssl == 0:
            raise NetworkError("TLS read on a closed stream")
        var n = Int(self._fns.read_ex(self._ssl, Int(buf), c_int(size)))
        if n > 0 or n == SSL_IO_WANT_READ or n == SSL_IO_WANT_WRITE:
            return n
        if n == SSL_IO_CLOSED:
            return 0
        raise NetworkError("TLS read error: " + _c_err(self._lib))

    def try_write(mut self, data: Span[UInt8, _]) raises -> Int:
        if self._ssl == 0:
            raise NetworkError("TLS write on a closed stream")
        if len(data) == 0:
            return 0
        var n = Int(
            self._fns.write_ex(
                self._ssl, Int(data.unsafe_ptr()), c_int(len(data))
            )
        )
        if n > 0 or n == SSL_IO_WANT_READ or n == SSL_IO_WANT_WRITE:
            return n
        raise NetworkError("TLS write error: " + _c_err(self._lib))

    def fd(self) -> c_int:
        return self._tcp.fd()

    # ── Blocking I/O ──────────────────────────────────────────────────────────

    def read(mut self, buf: Pointer[UInt8, _], size: Int) raises -> Int:
        if self._ssl == 0:
            raise NetworkError("TLS read on a closed stream")
        var n = Int(self._fn_read_blocking(self._ssl, Int(buf), c_int(size)))
        if n >= 0:
            return n
        if n == SSL_IO_EOF_UNCLEAN:
            self._unclean_eof = True
            return 0
        if n == SSL_IO_WANT_READ:
            raise Timeout("recv")
        if n == SSL_IO_WANT_WRITE:
            raise Timeout("send")
        raise NetworkError("TLS read error: " + _c_err(self._lib))

    def eof_was_unclean(self) -> Bool:
        return self._unclean_eof

    def read_exact(mut self, buf: Pointer[UInt8, _], size: Int) raises:
        var received = 0
        while received < size:
            var n = self.read(buf.unsafe_offset(received), size - received)
            if n == 0:
                raise NetworkError("TLS EOF before buffer full")
            received += n

    def set_recv_timeout(self, ms: Int) raises:
        self._tcp.set_recv_timeout(ms)

    def write(self, data: Span[UInt8, _]) raises -> Int:
        if self._ssl == 0:
            raise NetworkError("TLS write on a closed stream")
        if len(data) == 0:
            return 0
        var n = Int(
            self._fn_write(self._ssl, Int(data.unsafe_ptr()), c_int(len(data)))
        )
        if n <= 0:
            raise NetworkError("TLS write error: " + _c_err(self._lib))
        return n

    def write_all(self, data: Span[UInt8, _]) raises:
        var total = len(data)
        var sent = 0
        var ptr = data.unsafe_ptr()
        while sent < total:
            sent += self.write(
                Span[UInt8, _](
                    unsafe_ptr=ptr.unsafe_offset(sent), length=total - sent
                )
            )

    # ── Introspection & ALPN ──────────────────────────────────────────────────

    def tls_version(self) -> String:
        if self._ssl == 0:
            return "unknown"
        try:
            return _ptr_to_string(
                dl_sym[_FnCStr1](self._lib, "flare_ssl_get_version")(self._ssl)
            )
        except:
            return "unknown"

    def cipher_suite(self) -> String:
        if self._ssl == 0:
            return "unknown"
        try:
            return _ptr_to_string(
                dl_sym[_FnCStr1](self._lib, "flare_ssl_get_cipher")(self._ssl)
            )
        except:
            return "unknown"

    def peer_cert_subject(self) raises -> String:
        if self._ssl == 0:
            raise NetworkError("peer_cert_subject: stream is closed")
        var buf = stack_allocation[_CERT_SUBJ_LEN, UInt8]()
        var rc = Int(
            dl_sym[_FnSslIoEx](self._lib, "flare_ssl_get_peer_cert_subject")(
                self._ssl, Int(buf), c_int(_CERT_SUBJ_LEN)
            )
        )
        if rc != 0:
            raise NetworkError("peer_cert_subject: " + _c_err(self._lib))
        return _ptr_to_string(buf)

    def alpn_selected(self) raises -> String:
        if self._ssl == 0:
            return String("")
        var buf = stack_allocation[64, UInt8]()
        var rc = Int(
            dl_sym[_FnSslIoEx](self._lib, "flare_ssl_get_alpn_selected")(
                self._ssl, Int(buf), c_int(64)
            )
        )
        if rc < 0:
            raise NetworkError("alpn_selected: " + _c_err(self._lib))
        if rc == 0:
            return String("")
        return _ptr_to_string(buf)

    # ── Session resumption ─────────────────────────────────────────────────

    def session(self) raises -> TlsSession:
        if self._ctx == 0:
            raise NetworkError("session: stream is closed")
        var lib = OwnedDLHandle(_find_flare_lib())
        var addr = dl_sym[_FnPtr1](lib, "flare_ssl_ctx_take_session")(self._ctx)
        return TlsSession(lib^, addr, self._origin.copy())

    def was_session_reused(self) -> Bool:
        if self._ssl == 0:
            return False
        try:
            return (
                Int(
                    dl_sym[_FnInt1](self._lib, "flare_ssl_session_reused")(
                        self._ssl
                    )
                )
                == 1
            )
        except:
            return False

    @staticmethod
    def connect_resumed(
        host: String,
        port: UInt16,
        config: TlsConfig,
        var session: TlsSession,
    ) raises -> TlsStream:
        """Open a TLS connection and offer ``session`` for same-origin resumption.
        """
        _warn_if_insecure(config)
        var tcp = _connect_with_fallback(host, port, 5000)
        var sni = config.server_name if config.server_name != "" else host
        var sess_addr = session.session_addr()
        if session.origin != sni + ":" + String(port):
            sess_addr = 0
        var out = TlsStream._handshake_blocking(
            tcp^, host, port, config, 0, sess_addr
        )
        _ = session^
        return out^

    # ── Lifecycle ─────────────────────────────────────────────────────────────

    def close(mut self):
        if self._ssl != 0:
            try:
                _ = dl_sym[_FnInt1](self._lib, "flare_ssl_shutdown")(self._ssl)
                _do_ssl_free(self._lib, self._ssl)
                _do_ssl_ctx_free(self._lib, self._ctx)
            except:
                pass
            self._ssl = 0
            self._ctx = 0
        self._tcp.close()

    def retire(mut self):
        self.close()
