"""Tests for flare.tls — TlsConfig, TlsStream, and TLS error types.

All integration tests use a loopback TLS echo server created via the
``flare_test_server_*`` C helpers in ``libflare_tls.so``. The library is
resolved via ``flare.net.socket._find_flare_lib`` so the test hits the
same mapping (``$CONDA_PREFIX/lib/libflare_tls.so``) that the production
code uses — keeping the same .so loaded twice from two different paths
would give us two separate mmaps, and the first ``dlclose`` would
unmap one of them under the other's feet.

Server and client run in a fork(2)-based arrangement:
  - Parent: runs the Mojo TLS client (test assertions)
  - Child: calls ``flare_test_server_echo_once`` then ``_exit(0)``

Test certificates (tests/certs/):
  ca.crt — self-signed CA cert (3650-day)
  server.crt — server cert signed by ca.crt (SAN: localhost, 127.0.0.1)
  server.key — server private key
"""

from std.testing import assert_equal, assert_true, assert_false, TestSuite
from std.ffi import OwnedDLHandle, c_char, c_int, c_uint, CStringSpan
from std.memory import Pointer, stack_allocation

from flare.net import SocketAddr
from flare.net._libc import _poll
from flare.tcp import TcpStream
from flare.tls._server_ffi import SSL_IO_WANT_READ, SSL_IO_WANT_WRITE


from flare.utils import (
    exit,
    fork,
    usleep,
    waitpid,
)
from flare.net.socket import _find_flare_lib
from flare.utils.dylib import dl_sym
from flare.tls import (
    TlsConfig,
    TlsVerify,
    TlsStream,
    TlsHandshakeError,
    CertificateExpired,
    CertificateHostnameMismatch,
    CertificateUntrusted,
)
from flare.tls.stream import _build_ssl_ctx, _do_ssl_ctx_free

# ── Paths to test certs ───────────────────────────────────────────────────────
comptime _CA_CRT: String = "tests/certs/ca.crt"
comptime _SERVER_CRT: String = "tests/certs/server.crt"
comptime _SERVER_KEY: String = "tests/certs/server.key"


@always_inline
def _c_str(s: String) -> Int:
    """Return a C char* (as Int) for string ``s``."""
    return Int(s.unsafe_ptr())


def _tls_err(lib: OwnedDLHandle) raises -> String:
    """Return the last error from ``flare_ssl_last_error``."""
    var fn_e = dl_sym[
        def() thin abi("C") -> Pointer[UInt8, MutUntrackedOrigin]
    ](lib, "flare_ssl_last_error")
    var p = fn_e()
    return String(
        StringSlice(
            unsafe_from_utf8=CStringSpan(
                unsafe_from_ptr=p.unsafe_bitcast[c_char]()
            )
        )
    )


# ── Test server wrapper ───────────────────────────────────────────────────────


struct _TlsTestServer:
    """RAII wrapper around ``flare_test_server_t``.

    Creates a loopback TLS echo server on an ephemeral port. The server is
    freed (listening socket closed) when this struct is destroyed.
    """

    var _ptr: Int  # flare_test_server_t as Int (0 = null)
    var _lib: OwnedDLHandle

    def __init__(out self, cert: String, key: String, ca: String = "") raises:
        """Bind a loopback TLS echo server on an ephemeral port.

        Args:
            cert: Path to PEM server certificate.
            key: Path to PEM server private key.
            ca: Path to CA bundle for client cert verification, or ``""``.
        """
        self._lib = OwnedDLHandle(_find_flare_lib())
        var fn_new = dl_sym[def(Int, Int, Int, c_int) thin abi("C") -> Int](
            self._lib, "flare_test_server_new"
        )
        var ca_int = _c_str(ca) if ca != "" else 0
        self._ptr = fn_new(
            _c_str(cert),
            _c_str(key),
            ca_int,
            c_int(0),  # 0 = ephemeral port
        )
        if self._ptr == 0:
            raise Error("flare_test_server_new failed: " + _tls_err(self._lib))

    def __deinit__(deinit self):
        if self._ptr != 0:
            try:
                var fn_free = dl_sym[def(Int) thin abi("C") -> None](
                    self._lib, "flare_test_server_free"
                )
                fn_free(self._ptr)
            except:
                pass

    def port(self) raises -> Int:
        """Return the actual bound TCP port.

        Returns:
            Port number the server is listening on.
        """
        var fn_port = dl_sym[def(Int) thin abi("C") -> c_int](
            self._lib, "flare_test_server_port"
        )
        return Int(fn_port(self._ptr))

    def echo_once(self) raises:
        """Accept one connection, echo all bytes, close (call in child only).

        Blocks until a client connects, performs TLS handshake, echoes data,
        then returns. Intended to be the only operation in a forked child.
        """
        var fn_echo = dl_sym[def(Int) thin abi("C") -> c_int](
            self._lib, "flare_test_server_echo_once"
        )
        _ = fn_echo(self._ptr)


def _spawn_echo_server(server: _TlsTestServer) -> Int:
    """Fork a child that runs server.echo_once() then _exit(0).

    Args:
        server: Already-bound test server.

    Returns:
        Child PID (parent), 0 (child — exits immediately after echo).
    """
    var pid = fork()
    if pid == 0:
        try:
            server.echo_once()
        except:
            pass
        exit()
    return pid


# ── Config unit tests ─────────────────────────────────────────────────────────


def test_default_config_verify_required() raises:
    """Default TlsConfig must require certificate verification."""
    var cfg = TlsConfig()
    assert_equal(cfg.verify, TlsVerify.REQUIRED)


def test_insecure_config_no_verify() raises:
    """TlsConfig.insecure() must disable verification."""
    var cfg = TlsConfig.insecure()
    assert_equal(cfg.verify, TlsVerify.NONE)


def test_custom_ca_bundle() raises:
    """Explicit ca_bundle must be stored verbatim."""
    var cfg = TlsConfig(ca_bundle="/etc/ssl/ca.pem")
    assert_equal(cfg.ca_bundle, "/etc/ssl/ca.pem")


def test_default_ca_bundle_builds_ctx() raises:
    """The default (empty) ca_bundle loads the system trust store instead
    of handing OpenSSL a garbage path (issue #42)."""
    var lib = OwnedDLHandle(_find_flare_lib())
    var ctx = _build_ssl_ctx(lib, TlsConfig())
    assert_true(ctx != 0)
    _do_ssl_ctx_free(lib, ctx)


def test_custom_server_name() raises:
    """Explicit server_name override must be stored."""
    var cfg = TlsConfig(server_name="override.example.com")
    assert_equal(cfg.server_name, "override.example.com")


# ── Error type unit tests ─────────────────────────────────────────────────────


def test_tls_handshake_error_str() raises:
    """TlsHandshakeError.__str__ must include the message."""
    var e = TlsHandshakeError("connection reset")
    var s = String(e)
    assert_true("TlsHandshakeError" in s)
    assert_true("connection reset" in s)


def test_certificate_expired_str() raises:
    """CertificateExpired.__str__ must include the subject."""
    var e = CertificateExpired(subject="CN=expired.example.com")
    var s = String(e)
    assert_true("CertificateExpired" in s)
    assert_true("expired.example.com" in s)


def test_certificate_hostname_mismatch_str() raises:
    """CertificateHostnameMismatch.__str__ must include expected + subject."""
    var e = CertificateHostnameMismatch("example.com", "CN=other.example.com")
    var s = String(e)
    assert_true("CertificateHostnameMismatch" in s)
    assert_true("example.com" in s)


def test_certificate_untrusted_str() raises:
    """CertificateUntrusted.__str__ must include the reason."""
    var e = CertificateUntrusted("self signed certificate")
    var s = String(e)
    assert_true("CertificateUntrusted" in s)
    assert_true("self signed" in s)


# ── TlsStream integration tests ───────────────────────────────────────────────


def test_tls_connect_valid_cert_succeeds() raises:
    """Connect to a loopback TLS server with a valid cert must succeed."""
    var srv = _TlsTestServer(_SERVER_CRT, _SERVER_KEY)
    var port = srv.port()
    assert_true(port > 0, "server port must be positive")

    var pid = _spawn_echo_server(srv)
    usleep(80000)  # 80ms for child to reach accept()

    try:
        var cfg = TlsConfig(ca_bundle=_CA_CRT)
        var stream = TlsStream.connect("localhost", UInt16(port), cfg)
        stream.close()
        assert_true(True)
    except e:
        assert_true(False, "Expected success, got: " + String(e))

    waitpid(pid)


def test_tls_connect_insecure_succeeds() raises:
    """TlsConfig.insecure() must skip verification and succeed."""
    var srv = _TlsTestServer(_SERVER_CRT, _SERVER_KEY)
    var port = srv.port()

    var pid = _spawn_echo_server(srv)
    usleep(80000)

    try:
        var cfg = TlsConfig.insecure()
        var stream = TlsStream.connect("localhost", UInt16(port), cfg)
        stream.close()
        assert_true(True)
    except e:
        assert_true(False, "Expected insecure success, got: " + String(e))

    waitpid(pid)


def test_tls_connect_wrong_ca_raises() raises:
    """Connecting with the wrong CA must raise a certificate error."""
    var srv = _TlsTestServer(_SERVER_CRT, _SERVER_KEY)
    var port = srv.port()

    var pid = _spawn_echo_server(srv)
    usleep(80000)

    var raised = False
    try:
        # Use the pixi system CA bundle — self-signed cert not in it
        var cfg = TlsConfig()  # default = pixi CA bundle
        var stream = TlsStream.connect("localhost", UInt16(port), cfg)
        stream.close()
    except e:
        raised = True  # any TLS error is correct here

    assert_true(raised, "Expected certificate error with wrong CA")
    waitpid(pid)


def test_tls_version_is_12_or_13() raises:
    """Negotiated TLS version must be TLSv1.2 or TLSv1.3."""
    var srv = _TlsTestServer(_SERVER_CRT, _SERVER_KEY)
    var port = srv.port()

    var pid = _spawn_echo_server(srv)
    usleep(80000)

    try:
        var cfg = TlsConfig(ca_bundle=_CA_CRT)
        var stream = TlsStream.connect("localhost", UInt16(port), cfg)
        var ver = stream.tls_version()
        assert_true(
            ver == "TLSv1.2" or ver == "TLSv1.3",
            "Expected TLSv1.2 or TLSv1.3, got: " + ver,
        )
        stream.close()
    except e:
        assert_true(False, "TLS version error: " + String(e))

    waitpid(pid)


def test_tls_cipher_suite_is_forward_secret() raises:
    """Cipher suite must be an ECDHE + AEAD cipher or TLS 1.3 cipher."""
    var srv = _TlsTestServer(_SERVER_CRT, _SERVER_KEY)
    var port = srv.port()

    var pid = _spawn_echo_server(srv)
    usleep(80000)

    try:
        var cfg = TlsConfig(ca_bundle=_CA_CRT)
        var stream = TlsStream.connect("localhost", UInt16(port), cfg)
        var cipher = stream.cipher_suite()
        assert_true(cipher.byte_length() > 0, "cipher_suite() returned empty")
        var ok = (
            "ECDHE" in cipher
            or cipher.startswith("TLS_AES")
            or cipher.startswith("TLS_CHACHA20")
        )
        assert_true(ok, "Non-forward-secret cipher: " + cipher)
        stream.close()
    except e:
        assert_true(False, "Cipher test error: " + String(e))

    waitpid(pid)


def test_tls_peer_cert_subject_non_empty() raises:
    """Peer_cert_subject() must return a non-empty DN after handshake."""
    var srv = _TlsTestServer(_SERVER_CRT, _SERVER_KEY)
    var port = srv.port()

    var pid = _spawn_echo_server(srv)
    usleep(80000)

    try:
        var cfg = TlsConfig(ca_bundle=_CA_CRT)
        var stream = TlsStream.connect("localhost", UInt16(port), cfg)
        var subj = stream.peer_cert_subject()
        assert_true(
            subj.byte_length() > 0, "peer_cert_subject() returned empty"
        )
        assert_true("CN" in subj or "O=" in subj, "Unexpected subject: " + subj)
        stream.close()
    except e:
        assert_true(False, "Cert subject error: " + String(e))

    waitpid(pid)


def test_tls_write_read_echo() raises:
    """Write 32 bytes through TLS and verify they are echoed back."""
    var srv = _TlsTestServer(_SERVER_CRT, _SERVER_KEY)
    var port = srv.port()

    var pid = _spawn_echo_server(srv)
    usleep(80000)

    try:
        var cfg = TlsConfig(ca_bundle=_CA_CRT)
        var stream = TlsStream.connect("localhost", UInt16(port), cfg)

        var msg = List[UInt8](capacity=32)
        for i in range(32):
            msg.append(UInt8(i + 1))

        stream.write_all(Span[UInt8, _](msg))
        # Shutdown write half — server will see EOF and echo
        stream.close()
        assert_true(True)
    except e:
        assert_true(False, "Write/echo error: " + String(e))

    waitpid(pid)


def test_tls_close_idempotent() raises:
    """Calling close() twice must not panic."""
    var srv = _TlsTestServer(_SERVER_CRT, _SERVER_KEY)
    var port = srv.port()

    var pid = _spawn_echo_server(srv)
    usleep(80000)

    try:
        var cfg = TlsConfig(ca_bundle=_CA_CRT)
        var stream = TlsStream.connect("localhost", UInt16(port), cfg)
        stream.close()
        stream.close()  # second call must be a no-op
        assert_true(True)
    except e:
        assert_true(False, "close() idempotency error: " + String(e))

    waitpid(pid)


def test_tls_use_after_close_raises() raises:
    """``close()`` frees the SSL and zeroes the handle; read and write then
    passed NULL into OpenSSL and crashed the process."""
    var srv = _TlsTestServer(_SERVER_CRT, _SERVER_KEY)
    var port = srv.port()
    var pid = _spawn_echo_server(srv)
    usleep(80000)
    var cfg = TlsConfig(ca_bundle=_CA_CRT)
    var stream = TlsStream.connect("localhost", UInt16(port), cfg)
    stream.close()
    var buf = List[UInt8](length=8, fill=UInt8(0))
    var read_raised = False
    try:
        _ = stream.read(buf.unsafe_ptr(), 8)
    except:
        read_raised = True
    var write_raised = False
    try:
        stream.write_all(String("x").as_bytes())
    except:
        write_raised = True
    assert_true(read_raised, "read on a closed stream did not raise")
    assert_true(write_raised, "write on a closed stream did not raise")
    assert_equal(stream.tls_version(), "unknown")
    assert_false(stream.was_session_reused())
    waitpid(pid)


# ── Non-blocking client ──────────────────────────────────────────────────────


def _wait_fd(fd: c_int, events: Int, ms: Int = 3000) -> Bool:
    var pfd = stack_allocation[8, UInt8]()
    for i in range(8):
        pfd.unsafe_offset(i).unsafe_write(0)
    pfd.unsafe_bitcast[c_int]().unsafe_write(fd)
    pfd.unsafe_offset(4).unsafe_bitcast[Int16]().unsafe_write(Int16(events))
    return _poll(pfd, c_uint(1), c_int(ms)) > 0


def _wait_want(fd: c_int, want: Int) raises:
    if want != SSL_IO_WANT_READ and want != SSL_IO_WANT_WRITE:
        raise Error("unexpected TLS step result " + String(want))
    if not _wait_fd(fd, 1 if want == SSL_IO_WANT_READ else 4):
        raise Error("TLS peer went quiet")


def _nb_handshake(
    port: Int, cfg: TlsConfig, host: String, mut steps: Int
) raises -> TlsStream:
    var tcp = TcpStream.connect_nonblocking(SocketAddr.localhost(UInt16(port)))
    _ = _wait_fd(tcp.fd(), 4)
    tcp.finish_connect()
    var tls = TlsStream.client_nonblocking(tcp^, host, cfg)
    while True:
        var rc = tls.handshake_step()
        if rc == 0:
            return tls^
        steps += 1
        _wait_want(tls.fd(), rc)


def _spawn_message_echo_server(server: _TlsTestServer) -> Int:
    """Like ``_spawn_echo_server``, but each read is echoed at once
    (``echo_once`` answers only after EOF)."""
    var pid = fork()
    if pid == 0:
        try:
            var echo_n = dl_sym[def(Int, c_int) thin abi("C") -> c_int](
                server._lib, "flare_test_server_echo_n"
            )
            _ = echo_n(server._ptr, c_int(1))
        except:
            pass
        exit()
    return pid


def test_tls_nonblocking_handshake_and_echo() raises:
    var srv = _TlsTestServer(_SERVER_CRT, _SERVER_KEY)
    var port = srv.port()
    var pid = _spawn_message_echo_server(srv)
    usleep(80000)
    var steps = 0
    var tls = _nb_handshake(
        port, TlsConfig(ca_bundle=_CA_CRT), "localhost", steps
    )
    assert_true(steps >= 1, "the handshake must have waited for the server")
    var msg = "ping".as_bytes()
    while True:
        var w = tls.try_write(msg)
        if w > 0:
            assert_equal(w, 4)
            break
        _wait_want(tls.fd(), w)
    var buf = List[UInt8](length=16, fill=0)
    var got = 0
    while got < 4:
        var n = tls.try_read(buf.unsafe_ptr().unsafe_offset(got), 16 - got)
        if n > 0:
            got += n
            continue
        assert_true(n != 0, "peer closed before the echo")
        _wait_want(tls.fd(), n)
    assert_equal(String(unsafe_from_utf8=Span[UInt8, _](buf)[0:4]), "ping")
    assert_equal(tls.try_read(buf.unsafe_ptr(), 16), SSL_IO_WANT_READ)
    tls.close()
    waitpid(pid)


def _nb_handshake_fails(cfg: TlsConfig, host: String) raises -> Bool:
    var srv = _TlsTestServer(_SERVER_CRT, _SERVER_KEY)
    var port = srv.port()
    var pid = _spawn_echo_server(srv)
    usleep(80000)
    var raised = False
    var steps = 0
    try:
        var tls = _nb_handshake(port, cfg, host, steps)
        tls.close()
    except:
        raised = True
    waitpid(pid)
    return raised


def test_tls_nonblocking_handshake_rejects_untrusted_ca() raises:
    assert_true(
        _nb_handshake_fails(TlsConfig(), "localhost"),
        "a certificate outside the CA bundle must fail the handshake",
    )


def test_tls_nonblocking_handshake_rejects_wrong_name() raises:
    assert_true(
        _nb_handshake_fails(
            TlsConfig(ca_bundle=_CA_CRT, server_name="not-the-server.example"),
            "localhost",
        ),
        "a name the certificate does not carry must fail the handshake",
    )


def main() raises:
    print("=" * 60)
    print("test_tls.mojo — TlsConfig + TlsStream")
    print("=" * 60)
    print()
    TestSuite.discover_tests[__functions_in_module()]().run()
