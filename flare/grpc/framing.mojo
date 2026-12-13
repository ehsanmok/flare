"""``gRPC`` length-prefix-message (LPM) framing codec."""

from std.collections import List
from std.collections.span import Span


comptime GRPC_COMPRESSION_NONE: UInt8 = 0x00
comptime GRPC_COMPRESSION_COMPRESSED: UInt8 = 0x01
"""LPM flag-byte values."""


@fieldwise_init
struct GrpcCompressionFlag(Copyable):
    """Typed wrapper around the LPM flag byte."""

    var raw: UInt8

    def is_compressed(self) -> Bool:
        return (Int(self.raw) & 0x01) == 0x01

    def has_reserved_bits(self) -> Bool:
        """Return True if any reserved bit (bits 1..7) is set."""
        return (Int(self.raw) & 0xFE) != 0


@fieldwise_init
struct GrpcMessage(Copyable):
    """A decoded LPM frame: flag + opaque payload bytes."""

    var flag: GrpcCompressionFlag
    var payload: List[UInt8]


@fieldwise_init
struct GrpcDecodeResult(Copyable):
    """Outcome of an LPM decode attempt."""

    var message: GrpcMessage
    var consumed: Int
    var needs_more: Bool


def encode_grpc_message(
    payload: Span[UInt8, _],
    mut out: List[UInt8],
    compressed: Bool = False,
) raises:
    """Append a length-prefix-message (LPM) frame to ``out``."""
    var n = len(payload)
    if n > 0xFFFFFFFF:
        raise Error("grpc framing: payload exceeds 2^32 - 1 bytes")
    out.append(UInt8(0x01) if compressed else UInt8(0x00))
    # Length: 4 bytes, big-endian.
    out.append(UInt8((n >> 24) & 0xFF))
    out.append(UInt8((n >> 16) & 0xFF))
    out.append(UInt8((n >> 8) & 0xFF))
    out.append(UInt8(n & 0xFF))
    out.extend(payload)


def decode_grpc_message(buf: Span[UInt8, _]) raises -> GrpcDecodeResult:
    """Decode the first complete LPM frame at the start of ``buf``."""
    var total = _frame_size(buf)
    if total < 0:
        return GrpcDecodeResult(
            message=_empty_message(),
            consumed=0,
            needs_more=True,
        )
    var payload = List[UInt8](capacity=total - 5)
    payload.extend(buf[5:total])
    return GrpcDecodeResult(
        message=GrpcMessage(
            flag=GrpcCompressionFlag(raw=buf[0]), payload=payload^
        ),
        consumed=total,
        needs_more=False,
    )


def _frame_size(buf: Span[UInt8, _]) -> Int:
    """Return the byte size (5-byte header plus payload) of the LPM frame at the start of ``buf``, or ``-1`` when ``buf`` does not yet
    """
    if len(buf) < 5:
        return -1
    # Length is unsigned 32-bit big-endian; Int is 64-bit, so the sum
    # cannot overflow.
    var length = (
        (Int(buf[1]) << 24)
        | (Int(buf[2]) << 16)
        | (Int(buf[3]) << 8)
        | Int(buf[4])
    )
    var total = 5 + length
    if total > len(buf):
        return -1
    return total


def _empty_message() -> GrpcMessage:
    return GrpcMessage(
        flag=GrpcCompressionFlag(raw=UInt8(0)),
        payload=List[UInt8](),
    )
