"""HTTP/2 frame codec (RFC 9113 §4)."""

from std.collections import Optional
from std.memory import unsafe_memcpy


# ── Constants (RFC 9113 §4.2 / §6.5) ─────────────────────────────────────

comptime H2_PREFACE: StaticString = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

comptime H2_DEFAULT_FRAME_SIZE: Int = 16384

comptime H2_MAX_FRAME_SIZE: Int = 16777215


struct FrameType(Copyable, Defaultable):
    """RFC 9113 §6 frame type codes (Table 1)."""

    var value: UInt8

    def __init__(out self):
        self.value = UInt8(0)

    def __init__(out self, v: UInt8):
        self.value = v

    @staticmethod
    def DATA() -> FrameType:
        return FrameType(UInt8(0x0))

    @staticmethod
    def HEADERS() -> FrameType:
        return FrameType(UInt8(0x1))

    @staticmethod
    def PRIORITY() -> FrameType:
        return FrameType(UInt8(0x2))

    @staticmethod
    def RST_STREAM() -> FrameType:
        return FrameType(UInt8(0x3))

    @staticmethod
    def SETTINGS() -> FrameType:
        return FrameType(UInt8(0x4))

    @staticmethod
    def PUSH_PROMISE() -> FrameType:
        return FrameType(UInt8(0x5))

    @staticmethod
    def PING() -> FrameType:
        return FrameType(UInt8(0x6))

    @staticmethod
    def GOAWAY() -> FrameType:
        return FrameType(UInt8(0x7))

    @staticmethod
    def WINDOW_UPDATE() -> FrameType:
        return FrameType(UInt8(0x8))

    @staticmethod
    def CONTINUATION() -> FrameType:
        return FrameType(UInt8(0x9))

    def name(self) -> String:
        if self.value == UInt8(0x0):
            return "DATA"
        if self.value == UInt8(0x1):
            return "HEADERS"
        if self.value == UInt8(0x2):
            return "PRIORITY"
        if self.value == UInt8(0x3):
            return "RST_STREAM"
        if self.value == UInt8(0x4):
            return "SETTINGS"
        if self.value == UInt8(0x5):
            return "PUSH_PROMISE"
        if self.value == UInt8(0x6):
            return "PING"
        if self.value == UInt8(0x7):
            return "GOAWAY"
        if self.value == UInt8(0x8):
            return "WINDOW_UPDATE"
        if self.value == UInt8(0x9):
            return "CONTINUATION"
        return "UNKNOWN"


struct FrameFlags(Copyable, Defaultable):
    """RFC 9113 §6 per-type flag bits."""

    var bits: UInt8

    def __init__(out self):
        self.bits = UInt8(0)

    def __init__(out self, b: UInt8):
        self.bits = b

    def has(self, mask: UInt8) -> Bool:
        return (self.bits & mask) != UInt8(0)

    @staticmethod
    def END_STREAM() -> UInt8:
        return UInt8(0x1)

    @staticmethod
    def END_HEADERS() -> UInt8:
        return UInt8(0x4)

    @staticmethod
    def PADDED() -> UInt8:
        return UInt8(0x8)

    @staticmethod
    def PRIORITY() -> UInt8:
        return UInt8(0x20)

    @staticmethod
    def ACK() -> UInt8:
        return UInt8(0x1)


struct FrameHeader(Copyable, Defaultable):
    """The 9-octet HTTP/2 frame header (RFC 9113 §4.1)."""

    var length: Int
    var type: FrameType
    var flags: FrameFlags
    var stream_id: Int

    def __init__(out self):
        self.length = 0
        self.type = FrameType()
        self.flags = FrameFlags()
        self.stream_id = 0


struct Frame(Copyable, Defaultable):
    """A complete frame: header + owned payload bytes."""

    var header: FrameHeader
    var payload: List[UInt8]

    def __init__(out self):
        self.header = FrameHeader()
        self.payload = List[UInt8]()


@always_inline
def parse_frame_header(buf: Span[UInt8, _]) raises -> Optional[FrameHeader]:
    """Parse one 9-octet HTTP/2 frame header when the complete frame is in ``buf``.
    """
    var n = len(buf)
    if n < 9:
        return Optional[FrameHeader]()
    var p = buf.unsafe_ptr()
    var length = (
        (Int(p[unsafe_offset=0]) << 16)
        | (Int(p[unsafe_offset=1]) << 8)
        | Int(p[unsafe_offset=2])
    )
    if length > H2_MAX_FRAME_SIZE:
        raise Error("h2: frame length exceeds 24-bit max")
    if n < 9 + length:
        return Optional[FrameHeader]()
    var hdr = FrameHeader()
    hdr.length = length
    hdr.type = FrameType(p[unsafe_offset=3])
    hdr.flags = FrameFlags(p[unsafe_offset=4])
    var sid = (
        (Int(p[unsafe_offset=5]) << 24)
        | (Int(p[unsafe_offset=6]) << 16)
        | (Int(p[unsafe_offset=7]) << 8)
        | Int(p[unsafe_offset=8])
    )
    hdr.stream_id = sid & 0x7FFFFFFF
    return Optional[FrameHeader](hdr^)


def parse_frame(buf: Span[UInt8, _]) raises -> Optional[Frame]:
    """Try to parse one frame from the front of ``buf``."""
    var maybe = parse_frame_header(buf)
    if not maybe:
        return Optional[Frame]()
    var f = Frame()
    f.header = maybe.take()
    var length = f.header.length
    if length > 0:
        f.payload = List[UInt8](capacity=length)
        f.payload.resize(unsafe_uninit_length=length)
        unsafe_memcpy(
            dest=f.payload.unsafe_ptr(),
            src=buf.unsafe_ptr().unsafe_offset(9),
            count=length,
        )
    return Optional[Frame](f^)


@always_inline
def encode_frame_header_into(
    ftype: FrameType,
    flags: FrameFlags,
    stream_id: Int,
    length: Int,
    mut out: List[UInt8],
):
    """Append the 9-octet frame header (RFC 9113 sec 4.1) for a payload of ``length`` bytes.
    """
    var old = len(out)
    out.resize(unsafe_uninit_length=old + 9)
    var p = out.unsafe_ptr().unsafe_offset(old)
    p[unsafe_offset=0] = UInt8((length >> 16) & 0xFF)
    p[unsafe_offset=1] = UInt8((length >> 8) & 0xFF)
    p[unsafe_offset=2] = UInt8(length & 0xFF)
    p[unsafe_offset=3] = ftype.value
    p[unsafe_offset=4] = flags.bits
    var sid = stream_id & 0x7FFFFFFF
    p[unsafe_offset=5] = UInt8((sid >> 24) & 0xFF)
    p[unsafe_offset=6] = UInt8((sid >> 16) & 0xFF)
    p[unsafe_offset=7] = UInt8((sid >> 8) & 0xFF)
    p[unsafe_offset=8] = UInt8(sid & 0xFF)


def patch_frame_length(mut out: List[UInt8], at: Int, length: Int) raises:
    """Rewrite the length of the frame header already at ``out[at]``."""
    if at < 0 or at + 9 > len(out):
        raise Error("h2: frame header offset out of range")
    if length < 0 or length >= (1 << 24):
        raise Error("h2: frame payload too large for the length field")
    out[at] = UInt8((length >> 16) & 0xFF)
    out[at + 1] = UInt8((length >> 8) & 0xFF)
    out[at + 2] = UInt8(length & 0xFF)


def encode_frame(f: Frame) -> List[UInt8]:
    """Emit the wire bytes for ``f`` (header + payload)."""
    var out = List[UInt8](capacity=9 + len(f.payload))
    encode_frame_into(f, out)
    return out^


def encode_frame_into(f: Frame, mut out: List[UInt8]):
    """Append the wire bytes for ``f`` (header + payload) to ``out``."""
    encode_frame_header_into(
        f.header.type, f.header.flags, f.header.stream_id, len(f.payload), out
    )
    out.extend(Span(f.payload))
