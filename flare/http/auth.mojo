"""HTTP authentication helpers."""

from std.format import Writable, Writer

from flare.crypto.base64 import base64_encode as _b64_encode

from .headers import HeaderMap


# ── BasicAuth uses RFC 4648 §4 base64 from flare.crypto.base64 ────────────────
#
# The standard-alphabet base64 implementation lives in
# :mod:`flare.crypto.base64`; the local ``_b64_encode`` alias keeps
# call-site readability while routing through the canonical
# helper. (The previous private table + chunk-of-3 loop is gone
# in favour of the single source of truth shared with the WS
# handshake helpers.)


# ── Auth trait ────────────────────────────────────────────────────────────────


trait Auth:
    """Authentication strategy that sets one or more request headers."""

    def apply(self, mut headers: HeaderMap) raises:
        """Apply authentication credentials to ``headers``."""
        ...


# ── BasicAuth ─────────────────────────────────────────────────────────────────


struct BasicAuth(Auth, Copyable):
    """HTTP Basic authentication (RFC 7617)."""

    var username: String
    var password: String

    def __init__(out self, username: String, password: String):
        """Initialise ``BasicAuth`` with ``username`` and ``password``."""
        self.username = username
        self.password = password

    def apply(self, mut headers: HeaderMap) raises:
        """Set ``Authorization: Basic <credentials>`` on ``headers``."""
        var credential = self.username + ":" + self.password
        var encoded = _b64_encode(credential.as_bytes())
        headers.set("Authorization", "Basic " + encoded)


# ── BearerAuth ────────────────────────────────────────────────────────────────


struct BearerAuth(Auth, Copyable):
    """HTTP Bearer token authentication (RFC 6750)."""

    var token: String

    def __init__(out self, token: String):
        """Initialise ``BearerAuth`` with ``token``."""
        self.token = token

    def apply(self, mut headers: HeaderMap) raises:
        """Set ``Authorization: Bearer <token>`` on ``headers``."""
        headers.set("Authorization", "Bearer " + self.token)
