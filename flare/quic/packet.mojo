"""QUIC v1 packet header codec (RFC 9000 §17)."""

from std.collections import List
from std.collections.span import Span

from .varint import decode_varint


comptime QUIC_VERSION_1: UInt32 = 0x00000001
"""RFC 9000's "version 1" wire constant."""

comptime QUIC_VERSION_NEGOTIATION: UInt32 = 0x00000000
"""Version negotiation packets (RFC 9000 §17.2.1) carry version=0 in the long header."""

comptime PACKET_TYPE_INITIAL: Int = 0
comptime PACKET_TYPE_ZERO_RTT: Int = 1
comptime PACKET_TYPE_HANDSHAKE: Int = 2
comptime PACKET_TYPE_RETRY: Int = 3
"""Long-header packet types (§17.2)."""

comptime MAX_CID_LENGTH: Int = 20
"""Maximum Connection ID length (§5.1.1)."""


@fieldwise_init
struct ConnectionId(Copyable):
    """A QUIC connection identifier (0..20 octets per §5.1.1)."""

    var bytes: List[UInt8]

    def length(self) -> Int:
        return len(self.bytes)

    def copy(self) -> Self:
        """Return a deep copy of this CID (so callers can move the original into a parent struct without invalidating
        """
        return Self(bytes=self.bytes.copy())


@fieldwise_init
struct _CidRead(Copyable):
    """Internal pair: CID plus the number of wire bytes it occupied (length prefix + payload).
    """

    var cid: ConnectionId
    var consumed: Int


def _read_cid(buf: Span[UInt8, _], offset: Int) raises -> _CidRead:
    """Read a length-prefixed CID at ``offset``."""
    if offset >= len(buf):
        raise Error("quic packet: CID length byte beyond buffer")
    var n = Int(buf[offset])
    if n > MAX_CID_LENGTH:
        raise Error(
            "quic packet: CID length "
            + String(n)
            + " exceeds RFC 9000 §5.1.1 limit of 20"
        )
    var end = offset + 1 + n
    if end > len(buf):
        raise Error("quic packet: CID payload truncated")
    var bytes = List[UInt8]()
    for i in range(offset + 1, end):
        bytes.append(buf[i])
    return _CidRead(cid=ConnectionId(bytes=bytes^), consumed=1 + n)


@fieldwise_init
struct LongHeader(Copyable):
    """Parsed long-header fields."""

    var packet_type: Int
    var version: UInt32
    var dcid: ConnectionId
    var scid: ConnectionId
    var payload_offset: Int


def parse_long_header(buf: Span[UInt8, _]) raises -> LongHeader:
    """Parse a long-header packet's public fields."""
    if len(buf) < 7:
        raise Error("quic packet: long header truncated (< 7 bytes)")
    var first = buf[0]
    if (Int(first) & 0x80) == 0:
        raise Error("quic packet: long-header bit not set")
    if (Int(first) & 0x40) == 0:
        raise Error("quic packet: fixed bit (0x40) not set")
    var packet_type = (Int(first) >> 4) & 0x3
    # Version is a fixed 32-bit big-endian field at offset 1.
    var version = (
        (UInt32(buf[1]) << 24)
        | (UInt32(buf[2]) << 16)
        | (UInt32(buf[3]) << 8)
        | UInt32(buf[4])
    )
    var offset = 5
    var dcid_pair = _read_cid(buf, offset)
    offset += dcid_pair.consumed
    var scid_pair = _read_cid(buf, offset)
    offset += scid_pair.consumed
    # Copy the CIDs out of the pair wrappers; transferring out
    # of an inner field would leave the wrapper undeinit-able.
    return LongHeader(
        packet_type=packet_type,
        version=version,
        dcid=dcid_pair.cid.copy(),
        scid=scid_pair.cid.copy(),
        payload_offset=offset,
    )


@fieldwise_init
struct InitialExtras(Copyable):
    """Initial-specific extras that follow the long-header common prefix (§17.2.2): a length-prefixed token, then a varint
    """

    var token: List[UInt8]
    var payload_length: UInt64
    var consumed: Int


def parse_initial_extras(
    buf: Span[UInt8, _], offset: Int
) raises -> InitialExtras:
    """Parse the Initial-specific token + length fields starting at ``offset`` (typically the ``payload_offset`` returned by
    """
    if offset >= len(buf):
        raise Error("quic initial: token-length offset beyond buffer")
    # Token length is varint-encoded.
    var tok_len_var = decode_varint(buf[offset:])
    var token_start = offset + tok_len_var.consumed
    var token_end = token_start + Int(tok_len_var.value)
    if token_end > len(buf):
        raise Error("quic initial: token payload truncated")
    var token = List[UInt8]()
    for i in range(token_start, token_end):
        token.append(buf[i])
    # Payload length is also varint-encoded.
    if token_end >= len(buf):
        raise Error("quic initial: payload-length varint missing")
    var len_var = decode_varint(buf[token_end:])
    var consumed = (token_end + len_var.consumed) - offset
    return InitialExtras(
        token=token^,
        payload_length=len_var.value,
        consumed=consumed,
    )


@fieldwise_init
struct ShortHeader(Copyable):
    """Parsed short-header (1-RTT) public fields."""

    var spin_bit: Bool
    var key_phase: Bool
    var dcid: ConnectionId
    var payload_offset: Int


def parse_short_header(
    buf: Span[UInt8, _], dcid_length: Int
) raises -> ShortHeader:
    """Parse a short-header (1-RTT) packet's public fields."""
    if dcid_length < 0 or dcid_length > MAX_CID_LENGTH:
        raise Error(
            "quic packet: dcid_length "
            + String(dcid_length)
            + " out of [0, 20]"
        )
    if len(buf) < 1 + dcid_length:
        raise Error("quic packet: short header truncated")
    var first = buf[0]
    if (Int(first) & 0x80) != 0:
        raise Error("quic packet: long-header bit set, not short")
    if (Int(first) & 0x40) == 0:
        raise Error("quic packet: fixed bit (0x40) not set")
    var spin = (Int(first) & 0x20) != 0
    var kp = (Int(first) & 0x04) != 0
    var bytes = List[UInt8](capacity=dcid_length)
    bytes.extend(buf[1 : 1 + dcid_length])
    return ShortHeader(
        spin_bit=spin,
        key_phase=kp,
        dcid=ConnectionId(bytes=bytes^),
        payload_offset=1 + dcid_length,
    )


def packet_number_length(
    pn: UInt64, largest_acked: UInt64, any_acked: Bool
) -> Int:
    """Bytes needed to encode ``pn`` so the peer can recover it (RFC 9000 sec 17.1, appendix A.2): enough bits for twice the distance from the
    """
    var unacked = pn - largest_acked if any_acked and pn > largest_acked else (
        pn + 1
    )
    var n = 2
    while n < 4 and (unacked << 1) >= (UInt64(1) << UInt64(8 * n)):
        n += 1
    return n


def encode_long_header(
    packet_type: Int,
    version: UInt32,
    dcid: ConnectionId,
    scid: ConnectionId,
    type_specific_bits: Int = 0,
) raises -> List[UInt8]:
    """Encode the long-header public prefix."""
    if packet_type < 0 or packet_type > 3:
        raise Error("quic packet: packet_type out of [0, 3]")
    if dcid.length() > MAX_CID_LENGTH or scid.length() > MAX_CID_LENGTH:
        raise Error("quic packet: CID length exceeds 20")
    if type_specific_bits < 0 or type_specific_bits > 0xF:
        raise Error("quic packet: type_specific_bits out of 4 bits")
    var first = 0xC0 | (packet_type << 4) | type_specific_bits
    var out = List[UInt8]()
    out.append(UInt8(first))
    out.append(UInt8((Int(version) >> 24) & 0xFF))
    out.append(UInt8((Int(version) >> 16) & 0xFF))
    out.append(UInt8((Int(version) >> 8) & 0xFF))
    out.append(UInt8(Int(version) & 0xFF))
    out.append(UInt8(dcid.length()))
    for i in range(dcid.length()):
        out.append(dcid.bytes[i])
    out.append(UInt8(scid.length()))
    for i in range(scid.length()):
        out.append(scid.bytes[i])
    return out^


def encode_short_header(
    dcid: ConnectionId,
    spin_bit: Bool,
    key_phase: Bool,
    pn_length: Int = 1,
) raises -> List[UInt8]:
    """Encode the short-header public prefix."""
    var out = List[UInt8](capacity=1 + dcid.length())
    encode_short_header_into(dcid, spin_bit, key_phase, pn_length, out)
    return out^


def encode_short_header_into(
    dcid: ConnectionId,
    spin_bit: Bool,
    key_phase: Bool,
    pn_length: Int,
    mut out: List[UInt8],
) raises:
    """Append the short-header public prefix to ``out``; see :func:`encode_short_header`.
    """
    if dcid.length() > MAX_CID_LENGTH:
        raise Error("quic packet: dcid length exceeds 20")
    if pn_length < 1 or pn_length > 4:
        raise Error("quic packet: pn_length out of [1, 4]")
    var first = 0x40
    if spin_bit:
        first |= 0x20
    if key_phase:
        first |= 0x04
    first |= (pn_length - 1) & 0x3
    out.append(UInt8(first))
    for i in range(dcid.length()):
        out.append(dcid.bytes[i])
