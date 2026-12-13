"""Variable-length integer codec for QUIC (RFC 9000 §16)."""

from std.collections import List
from std.collections.span import Span


comptime VARINT_MAX: Int = (1 << 62) - 1
"""Largest representable varint value (``2 ** 62 - 1`` per RFC 9000 §16)."""


@fieldwise_init
struct Varint(Copyable):
    """A decoded QUIC varint together with the number of wire bytes that produced it.
    """

    var value: UInt64
    var consumed: Int


def varint_encoded_length(value: UInt64) raises -> Int:
    """Return the wire length (1, 2, 4, or 8 bytes) required to encode ``value``.
    """
    if value > UInt64(VARINT_MAX):
        raise Error("quic varint: value exceeds 2^62 - 1")
    if value < UInt64(64):
        return 1
    if value < UInt64(1 << 14):
        return 2
    if value < UInt64(1 << 30):
        return 4
    return 8


def encode_varint(value: UInt64) raises -> List[UInt8]:
    """Encode ``value`` into a fresh byte buffer."""
    var out = List[UInt8](capacity=8)
    encode_varint_into(value, out)
    return out^


def encode_varint_into(value: UInt64, mut out: List[UInt8]) raises:
    """Append the encoding of ``value`` to ``out``; see :func:`encode_varint`.
    """
    var n = varint_encoded_length(value)
    if n == 1:
        # 1-byte: 00xxxxxx
        out.append(UInt8(value & UInt64(0x3F)))
    elif n == 2:
        # 2-byte: 01xxxxxx xxxxxxxx
        out.append(UInt8(((value >> 8) & UInt64(0x3F)) | UInt64(0x40)))
        out.append(UInt8(value & UInt64(0xFF)))
    elif n == 4:
        # 4-byte: 10xxxxxx xxxxxxxx xxxxxxxx xxxxxxxx
        out.append(UInt8(((value >> 24) & UInt64(0x3F)) | UInt64(0x80)))
        out.append(UInt8((value >> 16) & UInt64(0xFF)))
        out.append(UInt8((value >> 8) & UInt64(0xFF)))
        out.append(UInt8(value & UInt64(0xFF)))
    else:
        # 8-byte: 11xxxxxx <7 more bytes big-endian>
        out.append(UInt8(((value >> 56) & UInt64(0x3F)) | UInt64(0xC0)))
        out.append(UInt8((value >> 48) & UInt64(0xFF)))
        out.append(UInt8((value >> 40) & UInt64(0xFF)))
        out.append(UInt8((value >> 32) & UInt64(0xFF)))
        out.append(UInt8((value >> 24) & UInt64(0xFF)))
        out.append(UInt8((value >> 16) & UInt64(0xFF)))
        out.append(UInt8((value >> 8) & UInt64(0xFF)))
        out.append(UInt8(value & UInt64(0xFF)))


def decode_varint(buf: Span[UInt8, _]) raises -> Varint:
    """Decode the varint at the start of ``buf``."""
    var n = len(buf)
    if n == 0:
        raise Error("quic varint: empty buffer")
    var first = buf[0]
    # The top two bits of the first byte determine the length.
    var tag = Int(first >> 6) & 0x3
    var length: Int
    if tag == 0:
        length = 1
    elif tag == 1:
        length = 2
    elif tag == 2:
        length = 4
    else:
        length = 8
    if n < length:
        raise Error("quic varint: truncated; need " + String(length) + " bytes")
    # The remaining 6 bits of the first byte are the high bits of
    # the value. Subsequent bytes contribute 8 bits each, big-endian.
    var value = UInt64(first) & UInt64(0x3F)
    for i in range(1, length):
        value = (value << 8) | UInt64(buf[i])
    return Varint(value=value, consumed=length)
