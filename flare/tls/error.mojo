"""TLS-specific error types for ``flare.tls``."""

from std.format import Writable, Writer


struct TlsHandshakeError(Copyable, Writable):
    """The TLS handshake failed (generic failure not covered by cert errors)."""

    var message: String

    def __init__(out self, message: String):
        """Create a TlsHandshakeError."""
        self.message = message

    def write_to[W: Writer](self, mut writer: W):
        """Write ``"TlsHandshakeError: <message>"`` to ``writer``."""
        writer.write("TlsHandshakeError: ", self.message)


struct CertificateExpired(Copyable, Writable):
    """The server certificate has passed its ``notAfter`` date."""

    var subject: String

    def __init__(out self, subject: String = ""):
        """Create a CertificateExpired error."""
        self.subject = subject

    def write_to[W: Writer](self, mut writer: W):
        """Write the error to ``writer``."""
        writer.write("CertificateExpired: subject=", self.subject)


struct CertificateHostnameMismatch(Copyable, Writable):
    """The server certificate's CN/SAN does not match the target hostname."""

    var expected: String
    var subject: String

    def __init__(out self, expected: String, subject: String = ""):
        """Create a CertificateHostnameMismatch error."""
        self.expected = expected
        self.subject = subject

    def write_to[W: Writer](self, mut writer: W):
        """Write the error to ``writer``."""
        writer.write(
            "CertificateHostnameMismatch: expected=",
            self.expected,
            " subject=",
            self.subject,
        )


struct CertificateUntrusted(Copyable, Writable):
    """The server certificate is not trusted by any CA in the bundle."""

    var reason: String

    def __init__(out self, reason: String = ""):
        """Create a CertificateUntrusted error."""
        self.reason = reason

    def write_to[W: Writer](self, mut writer: W):
        """Write the error to ``writer``."""
        writer.write("CertificateUntrusted: ", self.reason)
