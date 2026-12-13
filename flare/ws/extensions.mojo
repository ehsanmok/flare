"""``Sec-WebSocket-Extensions`` header parser + emitter (RFC 6455
§9 + RFC 7692 §7).

The header is a comma-separated list of *extension offers*; each
offer has a token name and an optional ``;``-separated list of
``key`` or ``key=value`` parameters. Whitespace around tokens is
folded; quoted-string parameter values are unquoted on parse and
re-quoted on emit when they contain bytes outside the RFC 6455
``token`` set.

This module deliberately stays narrow: it only emits / accepts
the parameters used by ``permessage-deflate`` (RFC 7692 §7.1.1):

- ``server_no_context_takeover``        (flag)
- ``client_no_context_takeover``        (flag)
- ``server_max_window_bits``            (int 8..15)
- ``client_max_window_bits``            (int 8..15, may also be a
  flag with no value when offered by the client)

Public surface:

- :class:`ExtensionOffer` -- one parsed offer.
- :func:`parse_extensions(header)` -> ``List[ExtensionOffer]``.
- :func:`build_permessage_deflate_offer(cfg)` -> ``String`` (client
  side: emit our offer).
- :func:`negotiate_permessage_deflate(offers, cfg)` -> the
  ``(accepted_header_value, negotiated_cfg)`` pair (server side:
  pick the first acceptable offer; raises if none match).
"""

from .permessage_deflate import PermessageDeflateConfig


struct ExtensionParameter(Copyable, Defaultable):
    """One ``;``-separated parameter inside an
    :class:`ExtensionOffer`."""

    var name: String
    """Lowercased parameter token (e.g. ``"client_max_window_bits"``)."""
    var value: String
    """Parameter value; empty string when the parameter is a flag.
    Quoted-string values have surrounding quotes stripped."""

    def __init__(out self):
        self.name = ""
        self.value = ""

    def __init__(out self, name: String, value: String):
        self.name = name
        self.value = value


struct ExtensionOffer(Copyable, Defaultable):
    """One comma-separated extension offer + its parameters."""

    var name: String
    """Lowercased extension token (e.g. ``"permessage-deflate"``)."""
    var params: List[ExtensionParameter]
    """Parsed ``;``-separated parameters in declaration order."""

    def __init__(out self):
        self.name = ""
        self.params = List[ExtensionParameter]()

    def __init__(out self, name: String):
        self.name = name
        self.params = List[ExtensionParameter]()

    def get(imm self, name: String) raises -> Optional[String]:
        """Return the value for parameter ``name`` (case-folded)
        if present; ``None`` otherwise. Flag-shaped parameters
        return ``Some("")``."""
        for i in range(len(self.params)):
            if self.params[i].name == name:
                return Optional[String](self.params[i].value.copy())
        return None

    def has(imm self, name: String) raises -> Bool:
        """Return ``True`` if parameter ``name`` is present."""
        return Bool(self.get(name))


# ── Parsing ──────────────────────────────────────────────────────


def _ascii_lower(s: String) -> String:
    """ASCII lowercase a token (fast path; non-ASCII is left
    alone -- RFC 6455 tokens are ASCII-only anyway).

    Renamed from the older ``_lc`` for consistency with the
    rest of the codebase (which spells the helper
    ``_ascii_lower``).
    """
    var out = String(capacity_bytes=s.byte_length())
    for b in s.as_bytes():
        var c = Int(b)
        if c >= 65 and c <= 90:
            out += chr(c + 32)
        else:
            out += chr(c)
    return out^


def _strip(s: StringSlice[_]) raises -> String:
    """Strip ASCII whitespace from both ends."""
    var bytes = s.as_bytes()
    var n = len(bytes)
    var i = 0
    while i < n and (
        bytes[i] == UInt8(0x20)
        or bytes[i] == UInt8(0x09)
        or bytes[i] == UInt8(0x0A)
        or bytes[i] == UInt8(0x0D)
    ):
        i += 1
    var j = n
    while j > i and (
        bytes[j - 1] == UInt8(0x20)
        or bytes[j - 1] == UInt8(0x09)
        or bytes[j - 1] == UInt8(0x0A)
        or bytes[j - 1] == UInt8(0x0D)
    ):
        j -= 1
    return String(unsafe_from_utf8=bytes[i:j])


def _parse_one_offer(piece: String) raises -> ExtensionOffer:
    """Parse one comma-delimited offer (``name; key=value; flag``)."""
    var parts = piece.split(";")
    if len(parts) == 0:
        raise Error("Sec-WebSocket-Extensions: empty offer")
    var name = _ascii_lower(_strip(parts[0]))
    if name.byte_length() == 0:
        raise Error("Sec-WebSocket-Extensions: missing extension token")
    var offer = ExtensionOffer(name)
    for i in range(1, len(parts)):
        var p = _strip(parts[i])
        if p.byte_length() == 0:
            continue
        var eq = p.find("=")
        var pname: String
        var pvalue: String
        if eq < 0:
            pname = _ascii_lower(_strip(p))
            pvalue = ""
        else:
            pname = _ascii_lower(
                _strip(String(unsafe_from_utf8=p.as_bytes()[:eq]))
            )
            pvalue = _strip(String(unsafe_from_utf8=p.as_bytes()[eq + 1 :]))
            # Strip surrounding quotes if present.
            if pvalue.byte_length() >= 2:
                var first = pvalue.as_bytes()[0]
                var last = pvalue.as_bytes()[pvalue.byte_length() - 1]
                if first == UInt8(0x22) and last == UInt8(0x22):
                    var unquoted = String(
                        unsafe_from_utf8=pvalue.as_bytes()[
                            1 : pvalue.byte_length() - 1
                        ]
                    )
                    pvalue = unquoted^
        offer.params.append(ExtensionParameter(pname, pvalue))
    return offer^


def parse_extensions(header: String) raises -> List[ExtensionOffer]:
    """Parse one ``Sec-WebSocket-Extensions`` header value into
    its constituent offers.

    Multiple header values are comma-joined per RFC 6455 §9.1.
    The empty header returns an empty list (no offers).

    Args:
        header: The raw ``Sec-WebSocket-Extensions`` value.
    """
    var trimmed = _strip(header)
    if trimmed.byte_length() == 0:
        return List[ExtensionOffer]()
    var pieces = trimmed.split(",")
    var out = List[ExtensionOffer]()
    for i in range(len(pieces)):
        var p = _strip(pieces[i])
        if p.byte_length() == 0:
            continue
        out.append(_parse_one_offer(p))
    return out^


# ── Emit / negotiate ─────────────────────────────────────────────


def build_permessage_deflate_offer(cfg: PermessageDeflateConfig) -> String:
    """Build the client-side ``Sec-WebSocket-Extensions`` value for
    a ``permessage-deflate`` offer.

    Always emits ``permessage-deflate`` plus any parameters that
    differ from the RFC default. The offer always carries
    ``client_no_context_takeover`` and
    ``server_no_context_takeover`` so the negotiated mode is
    deterministic.

    Args:
        cfg: The :class:`PermessageDeflateConfig` to translate.

    Returns:
        The header value (e.g.
        ``"permessage-deflate; client_no_context_takeover; server_no_context_takeover"``).
    """
    if not cfg.enabled:
        return ""
    var out = String("permessage-deflate")
    if cfg.client_no_context_takeover:
        out += "; client_no_context_takeover"
    if cfg.server_no_context_takeover:
        out += "; server_no_context_takeover"
    if cfg.client_max_window_bits != 15:
        out += "; client_max_window_bits=" + String(cfg.client_max_window_bits)
    if cfg.server_max_window_bits != 15:
        out += "; server_max_window_bits=" + String(cfg.server_max_window_bits)
    return out^


def _parse_window_bits(val: String) -> Int:
    """Parse strict RFC 7692 §7.1.2 window-bits integer (8..15, no leading 0).

    Returns the integer in 8..15, or -1 if invalid.
    """
    var b = val.as_bytes()
    var n = len(b)
    if n == 0 or n > 2:
        return -1
    if n == 2 and b[0] == UInt8(ord("0")):
        return -1
    var acc = 0
    for i in range(n):
        var c = b[i]
        if c < UInt8(ord("0")) or c > UInt8(ord("9")):
            return -1
        acc = acc * 10 + (Int(c) - ord("0"))
    if acc < 8 or acc > 15:
        return -1
    return acc


def negotiate_permessage_deflate(
    offers: List[ExtensionOffer], cfg: PermessageDeflateConfig
) raises -> Optional[Tuple[String, PermessageDeflateConfig]]:
    """Server-side negotiation (RFC 7692 §7.1): pick the first acceptable
    ``permessage-deflate`` offer.

    Returns ``None`` if the client offered nothing acceptable or
    the server has the extension disabled. Otherwise returns the
    ``(Sec-WebSocket-Extensions response value, negotiated_cfg)``
    pair the caller writes into the 101 response.

    RFC 7692 §7.1.2 window-bits compliance:
    - Unknown or duplicate parameters, or values attached to
      ``*_no_context_takeover``, decline the offer.
    - ``server_max_window_bits`` MUST carry an integer in ``8..15``;
      because the no-context compressor operates at 15 bits, any
      offer requesting ``server_max_window_bits < 15`` (or an invalid
      / missing value) is declined rather than silently upgraded.
    - ``client_max_window_bits`` may be a bare flag or an integer in
      ``8..15``; valid values are honoured (an inflater at 15 bits
      decodes any 8..15-bit stream), while out-of-range / non-numeric
      values decline the offer.
    """
    if not cfg.enabled:
        return None
    for i in range(len(offers)):
        if offers[i].name != "permessage-deflate":
            continue
        var negotiated = cfg.copy()
        negotiated.client_no_context_takeover = True
        negotiated.server_no_context_takeover = True
        negotiated.server_max_window_bits = 15
        negotiated.client_max_window_bits = 15

        var seen_snct = False
        var seen_cnct = False
        var seen_smw = False
        var seen_cmw = False
        var ok = True

        for p_idx in range(len(offers[i].params)):
            var pname = offers[i].params[p_idx].name
            var pval = offers[i].params[p_idx].value
            if pname == "server_no_context_takeover":
                if seen_snct or pval.byte_length() > 0:
                    ok = False
                    break
                seen_snct = True
            elif pname == "client_no_context_takeover":
                if seen_cnct or pval.byte_length() > 0:
                    ok = False
                    break
                seen_cnct = True
            elif pname == "server_max_window_bits":
                if seen_smw or pval.byte_length() == 0:
                    ok = False
                    break
                seen_smw = True
                var bits = _parse_window_bits(pval)
                if bits != 15:
                    # Compressor uses windowBits=-15; decline < 15 or invalid
                    # per RFC 7692 §7.1.2.1.
                    ok = False
                    break
                negotiated.server_max_window_bits = 15
            elif pname == "client_max_window_bits":
                if seen_cmw:
                    ok = False
                    break
                seen_cmw = True
                if pval.byte_length() > 0:
                    var bits = _parse_window_bits(pval)
                    if bits < 0:
                        ok = False
                        break
                    negotiated.client_max_window_bits = min(
                        bits, cfg.client_max_window_bits
                    )
                else:
                    negotiated.client_max_window_bits = (
                        cfg.client_max_window_bits
                    )
            else:
                ok = False
                break

        if not ok:
            continue

        return Optional[Tuple[String, PermessageDeflateConfig]](
            (
                build_permessage_deflate_offer(negotiated),
                negotiated^,
            )
        )
    return None
