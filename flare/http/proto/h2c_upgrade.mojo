"""HTTP/1.1 -> HTTP/2 cleartext (h2c) upgrade detection (RFC 7540 §3.2)."""

from flare.http.headers import HeaderMap


@always_inline
def detect_h2c_upgrade(headers: HeaderMap) -> Bool:
    """Detect an inbound RFC 7540 §3.2 ``Upgrade: h2c`` request."""
    var upg = headers.get("upgrade")
    if upg.byte_length() == 0:
        return False
    if upg != "h2c":
        return False
    return headers.get("http2-settings").byte_length() > 0
