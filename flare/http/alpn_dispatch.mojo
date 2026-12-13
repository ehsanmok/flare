"""``flare.http.alpn_dispatch`` -- ALPN-driven wire dispatcher."""

from std.collections import List


# ── Wire protocol codepoints ───────────────────────────────────────────


struct WireProtocol:
    """Stable integer codepoints for the wires :class:`HttpServer` dispatches between.
    """

    comptime UNKNOWN: Int = 0
    """ALPN negotiation produced no match or the input is empty."""

    comptime HTTP_1_1: Int = 1
    """HTTP/1.1 -- ALPN ``"http/1.1"`` or no ALPN advertised."""

    comptime H2C: Int = 2
    """HTTP/2 cleartext upgrade via h1's ``Upgrade: h2c`` header."""

    comptime HTTP_2: Int = 3
    """HTTP/2 over TLS -- ALPN ``"h2"`` (RFC 9113 §3.3)."""

    comptime HTTP_3: Int = 4
    """HTTP/3 over QUIC -- ALPN ``"h3"`` (RFC 9114 §3.1)."""

    # ── ALPN identifiers (RFC 7301) ────────────────────────────────────
    #
    # Hosted on the struct in v0.11 so the codepoint and the wire string
    # for a protocol sit together. The module-level ``ALPN_*`` names
    # remain as aliases.

    comptime ALPN_HTTP_1_1: String = "http/1.1"
    """RFC 7301-registered identifier for HTTP/1.1."""

    comptime ALPN_HTTP_2: String = "h2"
    """RFC 7540 sec 3.3 identifier for HTTP/2 over TLS."""

    comptime ALPN_HTTP_3: String = "h3"
    """RFC 9114 sec 3.1 identifier for HTTP/3 over QUIC."""


# ── ALPN identifiers ───────────────────────────────────────────────────


comptime ALPN_HTTP_1_1: String = WireProtocol.ALPN_HTTP_1_1
"""Alias for :attr:`WireProtocol.ALPN_HTTP_1_1` (pre-0.11 spelling)."""

comptime ALPN_HTTP_2: String = WireProtocol.ALPN_HTTP_2
"""Alias for :attr:`WireProtocol.ALPN_HTTP_2` (pre-0.11 spelling)."""

comptime ALPN_HTTP_3: String = WireProtocol.ALPN_HTTP_3
"""Alias for :attr:`WireProtocol.ALPN_HTTP_3` (pre-0.11 spelling)."""


# ── Decision functions ─────────────────────────────────────────────────


def dispatch_alpn(alpn: String) -> Int:
    """Map a negotiated ALPN identifier to a :data:`WireProtocol` codepoint."""
    if alpn == "":
        return WireProtocol.HTTP_1_1
    if alpn == ALPN_HTTP_1_1:
        return WireProtocol.HTTP_1_1
    if alpn == ALPN_HTTP_2:
        return WireProtocol.HTTP_2
    if alpn == ALPN_HTTP_3:
        return WireProtocol.HTTP_3
    return WireProtocol.UNKNOWN


def dispatch_h2c_upgrade(detected: Bool) -> Int:
    """Map the h1-parser's ``Upgrade: h2c`` detection to a wire codepoint."""
    if detected:
        return WireProtocol.H2C
    return WireProtocol.HTTP_1_1


def negotiate_alpn(
    client_advertised: List[String], server_supports: List[String]
) -> String:
    """RFC 7301 §3.2 -- pick the highest-priority protocol that both sides support.
    """
    for i in range(len(server_supports)):
        var s = server_supports[i]
        for j in range(len(client_advertised)):
            if client_advertised[j] == s:
                return s
    return String("")


# ── Reverse mapping (for diagnostics) ──────────────────────────────────


def wire_protocol_name(protocol: Int) -> String:
    """Return a human-readable label for a :class:`WireProtocol` codepoint."""
    if protocol == WireProtocol.HTTP_1_1:
        return String("HTTP/1.1")
    if protocol == WireProtocol.H2C:
        return String("h2c")
    if protocol == WireProtocol.HTTP_2:
        return String("HTTP/2")
    if protocol == WireProtocol.HTTP_3:
        return String("HTTP/3")
    return String("unknown")
