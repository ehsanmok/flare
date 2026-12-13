"""``flare.http.alpn_dispatch`` -- ALPN-driven wire dispatcher."""

from std.collections import List


# ── Wire protocol codepoints ───────────────────────────────────────────


struct WireProtocol:
    """Stable integer codepoints for the wires :class:`HttpServer` dispatches between.
    """

    comptime UNKNOWN: Int = 0

    comptime HTTP_1_1: Int = 1

    comptime H2C: Int = 2

    comptime HTTP_2: Int = 3

    comptime HTTP_3: Int = 4

    comptime ALPN_HTTP_1_1: String = "http/1.1"

    comptime ALPN_HTTP_2: String = "h2"

    comptime ALPN_HTTP_3: String = "h3"


comptime ALPN_HTTP_1_1: String = WireProtocol.ALPN_HTTP_1_1

comptime ALPN_HTTP_2: String = WireProtocol.ALPN_HTTP_2

comptime ALPN_HTTP_3: String = WireProtocol.ALPN_HTTP_3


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
