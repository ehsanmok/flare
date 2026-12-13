"""``gRPC`` length-prefix-message (LPM) framing codec."""

from std.collections import List
from std.collections.span import Span
from std.memory import unsafe_memcpy


comptime GRPC_COMPRESSION_NONE: UInt8 = 0x00
comptime GRPC_COMPRESSION_COMPRESSED: UInt8 = 0x01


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
    var old = len(out)
    out.resize(unsafe_uninit_length=old + 5 + n)
    var dst = out.unsafe_ptr().unsafe_offset(old)
    dst[unsafe_offset=0] = UInt8(0x01) if compressed else UInt8(0x00)
    dst[unsafe_offset=1] = UInt8((n >> 24) & 0xFF)
    dst[unsafe_offset=2] = UInt8((n >> 16) & 0xFF)
    dst[unsafe_offset=3] = UInt8((n >> 8) & 0xFF)
    dst[unsafe_offset=4] = UInt8(n & 0xFF)
    if n > 0:
        unsafe_memcpy(
            dest=dst.unsafe_offset(5), src=payload.unsafe_ptr(), count=n
        )


def decode_grpc_message(buf: Span[UInt8, _]) raises -> GrpcDecodeResult:
    """Decode the first complete LPM frame at the start of ``buf``."""
    var total = _frame_size(buf)
    if total < 0:
        return GrpcDecodeResult(
            message=_empty_message(),
            consumed=0,
            needs_more=True,
        )
    var plen = total - 5
    var payload = List[UInt8]()
    if plen > 0:
        payload.resize(unsafe_uninit_length=plen)
        unsafe_memcpy(
            dest=payload.unsafe_ptr(),
            src=buf.unsafe_ptr().unsafe_offset(5),
            count=plen,
        )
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
