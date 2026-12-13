"""TLS/SSL layer — wraps `TcpStream` with OpenSSL encryption."""

from .config import TlsConfig, TlsVerify
from .stream import TlsStream, TlsSession
from .error import (
    TlsHandshakeError,
    CertificateExpired,
    CertificateHostnameMismatch,
    CertificateUntrusted,
)
from .acceptor import (
    TlsAcceptor,
    TlsServerConfig,
    TlsSniCert,
    TlsInfo,
    TlsServerError,
    TlsServerNotImplemented,
    TLS_PROTOCOL_TLS12,
    TLS_PROTOCOL_TLS13,
)
from ._server_ffi import (
    ServerCtx,
    server_ssl_new_accept,
    server_ssl_do_handshake,
    server_ssl_get_alpn_selected,
    server_ssl_get_sni_host,
    server_ssl_free,
)
from .rustls_quic import (
    QuicEncryptionLevel,
    RustlsQuicAcceptor,
    RustlsQuicConfig,
    RustlsQuicConnector,
    RustlsQuicError,
    RustlsQuicErrorKind,
    RustlsQuicSession,
)
