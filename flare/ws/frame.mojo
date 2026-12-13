"""WebSocket frame codec (RFC 6455 §5)."""

from flare.crypto.random import random_bytes
from std.format import Writable, Writer
from std.memory import Pointer, unsafe_memcpy

# SIMD chunk width for XOR masking (matches bench_ws_mask.mojo)
comptime _SIMD_W: Int = 32


struct WsOpcode:
    """WebSocket opcode byte constants (RFC 6455 §5.2)."""

    comptime CONTINUATION: UInt8 = 0x0
    comptime TEXT: UInt8 = 0x1
    comptime BINARY: UInt8 = 0x2
    comptime CLOSE: UInt8 = 0x8
    comptime PING: UInt8 = 0x9
    comptime PONG: UInt8 = 0xA


struct WsCloseCode:
    """WebSocket close status code constants (RFC 6455 §7.4.1)."""

    comptime NORMAL: UInt16 = 1000

    comptime GOING_AWAY: UInt16 = 1001

    comptime PROTOCOL_ERROR: UInt16 = 1002

    comptime UNSUPPORTED_DATA: UInt16 = 1003

    comptime NO_STATUS: UInt16 = 1005

    comptime ABNORMAL: UInt16 = 1006

    comptime INVALID_PAYLOAD: UInt16 = 1007

    comptime POLICY_VIOLATION: UInt16 = 1008

    comptime MESSAGE_TOO_BIG: UInt16 = 1009

    comptime INTERNAL_ERROR: UInt16 = 1011


comptime DEFAULT_MAX_FRAME_BYTES: Int = 16 * 1024 * 1024

comptime WS_TOO_BIG_MARKER: String = "frame too big"


struct WsProtocolError(Copyable, Writable):
    """Raised when an incoming frame violates RFC 6455."""

    var message: String

    def __init__(out self, message: String):
        self.message = message

    def write_to[W: Writer](self, mut writer: W):
        writer.write("WsProtocolError: ", self.message)


def _append_frame_header(
    mut out: List[UInt8],
    fin: Bool,
    rsv1: Bool,
    opcode: UInt8,
    masked: Bool,
    plen: Int,
) -> Int:
    var byte0 = UInt8(opcode)
    if fin:
        byte0 |= 0x80
    if rsv1:
        byte0 |= 0x40
    var byte1 = UInt8(0)
    if masked:
        byte1 |= 0x80
    out.append(byte0)
    if plen < 126:
        out.append(byte1 | UInt8(plen))
        return 2
    if plen < 65536:
        out.append(byte1 | 126)
        out.append(UInt8((plen >> 8) & 0xFF))
        out.append(UInt8(plen & 0xFF))
        return 4
    out.append(byte1 | 127)
    var n = UInt64(plen)
    out.append(UInt8((n >> 56) & 0xFF))
    out.append(UInt8((n >> 48) & 0xFF))
    out.append(UInt8((n >> 40) & 0xFF))
    out.append(UInt8((n >> 32) & 0xFF))
    out.append(UInt8((n >> 24) & 0xFF))
    out.append(UInt8((n >> 16) & 0xFF))
    out.append(UInt8((n >> 8) & 0xFF))
    out.append(UInt8(n & 0xFF))
    return 10


struct _DecodeResult(Movable):
    var frame: WsFrame
    var consumed: Int

    def __init__(out self, var frame: WsFrame, consumed: Int):
        self.frame = frame^
        self.consumed = consumed

    def take_frame(deinit self) -> WsFrame:
        """Consume this result and return the decoded frame."""
        return self.frame^


struct WsFrame(Movable, Writable):
    """A single WebSocket frame."""

    var fin: Bool
    var rsv1: Bool
    var opcode: UInt8
    var masked: Bool
    var payload: List[UInt8]

    def __init__(
        out self,
        opcode: UInt8,
        payload: List[UInt8],
        fin: Bool = True,
        rsv1: Bool = False,
        masked: Bool = False,
    ):
        self.opcode = opcode
        self.payload = payload.copy()
        self.fin = fin
        self.rsv1 = rsv1
        self.masked = masked

    @staticmethod
    def text(msg: String) -> WsFrame:
        """Create a text (UTF-8) frame."""
        return WsFrame(
            opcode=WsOpcode.TEXT, payload=List[UInt8](msg.as_bytes())
        )

    @staticmethod
    def binary(data: List[UInt8]) -> WsFrame:
        """Create a binary frame."""
        return WsFrame(opcode=WsOpcode.BINARY, payload=data)

    @staticmethod
    def ping(data: List[UInt8] = List[UInt8]()) -> WsFrame:
        """Create a PING control frame (max 125 bytes payload)."""
        return WsFrame(opcode=WsOpcode.PING, payload=data)

    @staticmethod
    def pong(data: List[UInt8] = List[UInt8]()) -> WsFrame:
        """Create a PONG control frame."""
        return WsFrame(opcode=WsOpcode.PONG, payload=data)

    @staticmethod
    def close(
        code: UInt16 = WsCloseCode.NORMAL, reason: String = ""
    ) -> WsFrame:
        """Create a CLOSE control frame."""
        var payload = List[UInt8](capacity=2 + reason.byte_length())
        payload.append(UInt8(code >> 8))
        payload.append(UInt8(code & 0xFF))
        for b in reason.as_bytes():
            payload.append(b)
        return WsFrame(opcode=WsOpcode.CLOSE, payload=payload)

    def encode(self, mask: Bool = False) raises -> List[UInt8]:
        """Encode this frame to its RFC 6455 wire representation."""
        if self.rsv1:
            raise WsProtocolError(
                "RSV1 bit requires an extension negotiation (e.g. per-message"
                " deflate)"
            )
        if self.is_control() and len(self.payload) > 125:
            raise WsProtocolError(
                "Control frame payload must be ≤ 125 bytes (got "
                + String(len(self.payload))
                + ")"
            )
        var key = SIMD[DType.uint8, 4](0, 0, 0, 0)
        if mask:
            var r = random_bytes(4)
            key = SIMD[DType.uint8, 4](r[0], r[1], r[2], r[3])
        return self.encode_with_key(mask, key)

    def encode_with_key(
        self, mask: Bool, key: SIMD[DType.uint8, 4]
    ) raises -> List[UInt8]:
        """Encode this frame with an explicit 4-byte masking key."""
        var plen = len(self.payload)

        # Pre-compute header size for capacity estimate
        var header_size = 2 if plen < 126 else (4 if plen < 65536 else 10)
        if mask:
            header_size += 4

        var out = List[UInt8](capacity=header_size + plen)
        _ = _append_frame_header(
            out, self.fin, self.rsv1, self.opcode, mask, plen
        )

        if mask:
            out.append(key[0])
            out.append(key[1])
            out.append(key[2])
            out.append(key[3])

        if not mask or (
            key[0] == 0 and key[1] == 0 and key[2] == 0 and key[3] == 0
        ):
            # No masking: copy payload bytes directly
            out.extend(Span[UInt8, _](self.payload))
        else:
            _append_masked(out, self.payload, key)

        return out^

    @staticmethod
    def decode_one(
        data: Span[UInt8, _],
        allow_rsv1: Bool = False,
        max_payload: Int = DEFAULT_MAX_FRAME_BYTES,
    ) raises -> _DecodeResult:
        """Parse one frame from ``data``."""
        var n = len(data)
        if n < 2:
            raise Error(
                "WsFrame.decode_one: need at least 2 bytes, got " + String(n)
            )

        var byte0 = data[0]
        var byte1 = data[1]

        var fin = (byte0 & 0x80) != 0
        var rsv1 = (byte0 & 0x40) != 0
        var rsv2 = (byte0 & 0x20) != 0
        var rsv3 = (byte0 & 0x10) != 0
        var opcode = byte0 & 0x0F
        var is_masked = (byte1 & 0x80) != 0
        var plen7 = Int(byte1 & 0x7F)

        if rsv2 or rsv3:
            raise WsProtocolError("RSV2/RSV3 must be zero without extension")
        if rsv1 and not allow_rsv1:
            raise WsProtocolError(
                "RSV1 must be zero without a negotiated extension (RFC 6455"
                " sec 5.2)"
            )
        # RFC 6455 sec 5.2: opcodes 0x3-0x7 and 0xB-0xF are reserved, and a
        if (
            opcode > WsOpcode.BINARY and opcode < WsOpcode.CLOSE
        ) or opcode > WsOpcode.PONG:
            raise WsProtocolError(
                "reserved WebSocket opcode " + String(Int(opcode))
            )

        var pos = 2
        var plen: Int
        if plen7 < 126:
            plen = plen7
        elif plen7 == 126:
            if n < pos + 2:
                raise Error("WsFrame.decode_one: truncated 16-bit length")
            plen = (Int(data[pos]) << 8) | Int(data[pos + 1])
            pos += 2
        else:  # plen7 == 127
            if n < pos + 8:
                raise Error("WsFrame.decode_one: truncated 64-bit length")
            # RFC 6455 §5.2: MSB of the 64-bit length MUST be 0.
            if (data[pos] & 0x80) != 0:
                raise WsProtocolError(
                    "64-bit frame length MSB must be zero (RFC 6455 §5.2)"
                )
            if (
                Int(data[pos])
                | Int(data[pos + 1])
                | Int(data[pos + 2])
                | Int(data[pos + 3])
            ) != 0:
                raise WsProtocolError(
                    "64-bit payload length exceeds 32-bit range; not supported"
                )
            plen = (
                (Int(data[pos + 4]) << 24)
                | (Int(data[pos + 5]) << 16)
                | (Int(data[pos + 6]) << 8)
                | Int(data[pos + 7])
            )
            pos += 8

        if plen > max_payload:
            raise WsProtocolError(
                WS_TOO_BIG_MARKER
                + ": "
                + String(plen)
                + " bytes declared, limit "
                + String(max_payload)
            )

        var key = SIMD[DType.uint8, 4](0, 0, 0, 0)
        if is_masked:
            if n < pos + 4:
                raise Error("WsFrame.decode_one: truncated masking key")
            key[0] = data[pos]
            key[1] = data[pos + 1]
            key[2] = data[pos + 2]
            key[3] = data[pos + 3]
            pos += 4

        if (opcode & 0x8) != 0:
            if not fin:
                raise WsProtocolError("Control frames must not be fragmented")
            if plen > 125:
                raise WsProtocolError(
                    "Control frame payload exceeds 125 bytes: " + String(plen)
                )

        if n < pos + plen:
            raise Error(
                "WsFrame.decode_one: need "
                + String(pos + plen)
                + " bytes, got "
                + String(n)
            )

        var payload = List[UInt8](capacity=plen)
        payload.resize(unsafe_uninit_length=plen)
        var src = data.unsafe_ptr().unsafe_offset(pos)
        var dst = payload.unsafe_ptr()
        if is_masked:
            var tiled = SIMD[DType.uint8, _SIMD_W]()
            comptime for t in range(_SIMD_W):
                tiled[t] = key[t & 3]
            var i = 0
            while i + _SIMD_W <= plen:
                dst.unsafe_offset(i).unsafe_store(
                    src.unsafe_offset(i).unsafe_load[width=_SIMD_W]() ^ tiled
                )
                i += _SIMD_W
            while i < plen:
                dst[unsafe_offset=i] = src[unsafe_offset=i] ^ key[i & 3]
                i += 1
        elif plen > 0:
            unsafe_memcpy(dest=dst, src=src, count=plen)

        var consumed = pos + plen
        var frame = WsFrame(
            opcode=opcode,
            payload=List[UInt8](),
            fin=fin,
            rsv1=rsv1,
            masked=is_masked,
        )
        swap(frame.payload, payload)
        return _DecodeResult(frame^, consumed)

    def is_control(self) -> Bool:
        """Return True if this is a control frame (CLOSE, PING, or PONG)."""
        return (self.opcode & 0x8) != 0

    def text_payload(self) raises -> String:
        """Decode the payload as a UTF-8 string with validation."""
        if not _is_valid_utf8(self.payload):
            raise WsProtocolError("TEXT frame payload is not valid UTF-8")
        return String(unsafe_from_utf8=Span[UInt8, _](self.payload))

    def write_to[W: Writer](self, mut writer: W):
        writer.write(
            "WsFrame(opcode=",
            Int(self.opcode),
            ", fin=",
            self.fin,
            ", payload_len=",
            len(self.payload),
            ")",
        )


@always_inline
def _unmask_in_place(
    ptr: Pointer[UInt8, MutAnyOrigin],
    plen: Int,
    key: SIMD[DType.uint8, 4],
):
    """XOR-unmask ``ptr[:plen]`` in place using SIMD-32/16/8/4 + scalar tail."""
    var i = 0
    if plen >= _SIMD_W:
        var tiled = SIMD[DType.uint8, _SIMD_W]()
        comptime for t in range(_SIMD_W):
            tiled[t] = key[t & 3]
        while i + _SIMD_W <= plen:
            ptr.unsafe_offset(i).unsafe_store(
                ptr.unsafe_offset(i).unsafe_load[width=_SIMD_W]() ^ tiled
            )
            i += _SIMD_W
    if i + 16 <= plen:
        var k16 = SIMD[DType.uint8, 16]()
        comptime for t in range(16):
            k16[t] = key[t & 3]
        ptr.unsafe_offset(i).unsafe_store(
            ptr.unsafe_offset(i).unsafe_load[width=16]() ^ k16
        )
        i += 16
    if i + 8 <= plen:
        var k8 = SIMD[DType.uint8, 8](
            key[0], key[1], key[2], key[3], key[0], key[1], key[2], key[3]
        )
        ptr.unsafe_offset(i).unsafe_store(
            ptr.unsafe_offset(i).unsafe_load[width=8]() ^ k8
        )
        i += 8
    if i + 4 <= plen:
        ptr.unsafe_offset(i).unsafe_store(
            ptr.unsafe_offset(i).unsafe_load[width=4]() ^ key
        )
        i += 4
    while i < plen:
        ptr[unsafe_offset=i] ^= key[i & 3]
        i += 1


@always_inline
def _unmask_and_check_utf8_in_place(
    ptr: Pointer[UInt8, MutAnyOrigin],
    plen: Int,
    key: SIMD[DType.uint8, 4],
) -> Bool:
    """XOR-unmask ``ptr[:plen]`` in place and validate UTF-8 in a single pass for ASCII.
    """
    var i = 0
    var hi = UInt8(0)
    if plen >= _SIMD_W:
        var tiled = SIMD[DType.uint8, _SIMD_W]()
        comptime for t in range(_SIMD_W):
            tiled[t] = key[t & 3]
        var hi_v = SIMD[DType.uint8, _SIMD_W](0)
        while i + _SIMD_W <= plen:
            var v = ptr.unsafe_offset(i).unsafe_load[width=_SIMD_W]() ^ tiled
            ptr.unsafe_offset(i).unsafe_store(v)
            hi_v |= v
            i += _SIMD_W
        hi |= (hi_v & SIMD[DType.uint8, _SIMD_W](0x80)).reduce_or()
    if i + 16 <= plen:
        var k16 = SIMD[DType.uint8, 16]()
        comptime for t in range(16):
            k16[t] = key[t & 3]
        var v16 = ptr.unsafe_offset(i).unsafe_load[width=16]() ^ k16
        ptr.unsafe_offset(i).unsafe_store(v16)
        hi |= (v16 & SIMD[DType.uint8, 16](0x80)).reduce_or()
        i += 16
    if i + 8 <= plen:
        var k8 = SIMD[DType.uint8, 8](
            key[0], key[1], key[2], key[3], key[0], key[1], key[2], key[3]
        )
        var v8 = ptr.unsafe_offset(i).unsafe_load[width=8]() ^ k8
        ptr.unsafe_offset(i).unsafe_store(v8)
        hi |= (v8 & SIMD[DType.uint8, 8](0x80)).reduce_or()
        i += 8
    if i + 4 <= plen:
        var v4 = ptr.unsafe_offset(i).unsafe_load[width=4]() ^ key
        ptr.unsafe_offset(i).unsafe_store(v4)
        hi |= (v4 & SIMD[DType.uint8, 4](0x80)).reduce_or()
        i += 4
    while i < plen:
        var b = ptr[unsafe_offset=i] ^ key[i & 3]
        ptr[unsafe_offset=i] = b
        hi |= b
        i += 1
    if (hi & 0x80) == 0:
        return True
    return _is_valid_utf8_ptr(ptr.unsafe_mut_cast[False](), plen)


def _is_valid_utf8_ptr(p: Pointer[UInt8, _], n: Int) -> Bool:
    var i = 0
    while i < n:
        while i + _SIMD_W <= n:
            var chunk = p.unsafe_offset(i).unsafe_load[width=_SIMD_W]()
            if (chunk & SIMD[DType.uint8, _SIMD_W](0x80)).reduce_or() != 0:
                break
            i += _SIMD_W
        if i >= n:
            break
        var b = p[unsafe_offset=i]
        if b <= 0x7F:
            i += 1
        elif b >= 0xC2 and b <= 0xDF:
            if i + 1 >= n:
                return False
            var b1 = p[unsafe_offset=i + 1]
            if b1 < 0x80 or b1 > 0xBF:
                return False
            i += 2
        elif b >= 0xE0 and b <= 0xEF:
            if i + 2 >= n:
                return False
            var b1 = p[unsafe_offset=i + 1]
            var b2 = p[unsafe_offset=i + 2]
            if b1 < 0x80 or b1 > 0xBF or b2 < 0x80 or b2 > 0xBF:
                return False
            if b == 0xE0 and b1 < 0xA0:
                return False
            if b == 0xED and b1 > 0x9F:
                return False
            i += 3
        elif b >= 0xF0 and b <= 0xF4:
            if i + 3 >= n:
                return False
            var b1 = p[unsafe_offset=i + 1]
            var b2 = p[unsafe_offset=i + 2]
            var b3 = p[unsafe_offset=i + 3]
            if (
                b1 < 0x80
                or b1 > 0xBF
                or b2 < 0x80
                or b2 > 0xBF
                or b3 < 0x80
                or b3 > 0xBF
            ):
                return False
            if b == 0xF0 and b1 < 0x90:
                return False
            if b == 0xF4 and b1 > 0x8F:
                return False
            i += 4
        else:
            return False
    return True


def _is_valid_utf8(data: List[UInt8]) -> Bool:
    return _is_valid_utf8_ptr(data.unsafe_ptr(), len(data))


def ws_frame_length(data: Span[UInt8, _]) -> Int:
    """Total length of the frame starting at ``data[0]`` once its header is in ``data``, or -1 while the header is still incomplete.
    """
    var n = len(data)
    if n < 2:
        return -1
    var plen7 = Int(data[1] & 0x7F)
    var mask = 4 if (data[1] & 0x80) != 0 else 0
    if plen7 < 126:
        return 2 + mask + plen7
    if plen7 == 126:
        if n < 4:
            return -1
        return 4 + mask + ((Int(data[2]) << 8) | Int(data[3]))
    if n < 10:
        return -1
    var plen = 0
    for i in range(2, 10):
        plen = (plen << 8) | Int(data[i])
        if plen > (1 << 40):
            return Int.MAX
    return 10 + mask + plen


def _append_masked(
    mut out: List[UInt8],
    payload: List[UInt8],
    key: SIMD[DType.uint8, 4],
):
    var n = len(payload)
    if n == 0:
        return
    var old = len(out)
    out.resize(unsafe_uninit_length=old + n)
    var src = payload.unsafe_ptr()
    var dst = out.unsafe_ptr().unsafe_offset(old)

    var tiled = SIMD[DType.uint8, _SIMD_W]()

    comptime for k in range(_SIMD_W):
        tiled[k] = key[k & 3]

    var i = 0
    while i + _SIMD_W <= n:
        var chunk = src.unsafe_offset(i).unsafe_load[width=_SIMD_W]()
        dst.unsafe_offset(i).unsafe_store[width=_SIMD_W](chunk ^ tiled)
        i += _SIMD_W

    while i < n:
        dst[unsafe_offset=i] = src[unsafe_offset=i] ^ key[i & 3]
        i += 1
