"""TLS configuration: certificates, keys, and verification policy."""


struct TlsVerify:
    """Peer certificate verification mode constants."""

    comptime NONE: Int = 0
    """Skip all certificate verification. Insecure — for testing only."""

    comptime REQUIRED: Int = 1
    """Verify peer certificate against the trusted CA bundle. Default."""


struct TlsConfig(Copyable):
    """Configuration for a TLS connection."""

    var verify: Int
    var ca_bundle: String
    var cert_file: String
    var key_file: String
    var server_name: String
    var alpn: List[String]
    var enable_session_resumption: Bool
    """When True, the client ``SSL_CTX`` is configured to capture every session OpenSSL surfaces via ``new_session_cb``;"""

    def __init__(
        out self,
        verify: Int = TlsVerify.REQUIRED,
        ca_bundle: String = "",
        cert_file: String = "",
        key_file: String = "",
        server_name: String = "",
        var alpn: List[String] = List[String](),
        enable_session_resumption: Bool = True,
    ):
        self.verify = verify
        # Empty ca_bundle is fine: the C wrapper
        # (flare_ssl_ctx_load_ca_bundle) routes empty paths to
        # SSL_CTX_set_default_verify_paths, which discovers
        # $CONDA_PREFIX/ssl/cacert.pem via OpenSSL's compiled-in
        # OPENSSLDIR. See the module docstring for the full rationale.
        self.ca_bundle = ca_bundle
        self.cert_file = cert_file
        self.key_file = key_file
        self.server_name = server_name
        self.alpn = alpn^
        self.enable_session_resumption = enable_session_resumption

    @staticmethod
    def insecure() -> TlsConfig:
        """Return a config that skips certificate verification entirely."""
        return TlsConfig(verify=TlsVerify.NONE)
