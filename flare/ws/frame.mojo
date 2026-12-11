"""WebSocket frame codec (RFC 6455 §5).

Frame wire format (§5.2):

    0 1 2 3
    0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
   +-+-+-+-+-------+-+-------------+-------------------------------+
   |F|R|R|R| opcode|M| Payload len | Extended payload length |
   |I|S|S|S| (4) |A| (7) | (16/64) |
   |N|V|V|V| |S| | (if payload len==126/127) |
   | |1|2|3| |K| | |
   +-+-+-+-+-------+-+-------------+ - - - - - - - - - - - - - - -+
   | Extended payload length continued, if payload len == 127 |
   + - - - - - - - - - - - - - - -+-------------------------------+
   | |Masking-key, if MASK set to 1 |
   +-------------------------------+-------------------------------+
   | Masking-key (continued) | Payload Data |
   +-------------------------------- - - - - - - - - - - - - - - -+
   : Payload Data continued ... :
   +---------------------------------------------------------------+

Masking (§5.3):
    Every client→server frame payload byte is XOR'd with a rotating
    4-byte masking key. Server→client frames MUST NOT be masked.
    This implementation uses SIMD-32 masking for payloads ≥ 64 bytes.
"""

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
    """Clean, normal closure."""

    comptime GOING_AWAY: UInt16 = 1001
    """Endpoint going away (e.g. server restart)."""

    comptime PROTOCOL_ERROR: UInt16 = 1002
    """Protocol violation."""

    comptime UNSUPPORTED_DATA: UInt16 = 1003
    """Received unsupported data type."""

    comptime NO_STATUS: UInt16 = 1005
    """Reserved — must not be sent; used when code is absent in Close frame."""

    comptime ABNORMAL: UInt16 = 1006
    """Reserved — must not be sent; used when connection drops without Close."""

    comptime INVALID_PAYLOAD: UInt16 = 1007
    """Text frame contained invalid UTF-8."""

    comptime POLICY_VIOLATION: UInt16 = 1008
    """Message violates server policy."""

    comptime MESSAGE_TOO_BIG: UInt16 = 1009
    """Message exceeded configured size limit."""

    comptime INTERNAL_ERROR: UInt16 = 1011
    """Server encountered an internal error."""


comptime DEFAULT_MAX_FRAME_BYTES: Int = 16 * 1024 * 1024
"""Largest frame payload a receiver accepts by default (16 MiB), the
same bound :data:`DEFAULT_MAX_DECOMPRESSED_BYTES` puts on an inflated
message. :meth:`WsFrame.decode_one` checks the declared length before
any payload is buffered, so a header announcing a 4 GiB frame fails
at once instead of having the reader grow its buffer towards it."""

comptime WS_TOO_BIG_MARKER: String = "frame too big"
"""Text in the :class:`WsProtocolError` that :meth:`WsFrame.decode_one`
raises for a frame over its ``max_payload``. Readers look for it to
answer with CLOSE :data:`WsCloseCode.MESSAGE_TOO_BIG` (1009) before
they drop the connection."""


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
    """Append a frame's header (everything up to the masking key).

    The single writer of the FIN/RSV1/opcode byte and the 7/16/64-bit
    length encoding, shared by :meth:`WsFrame.encode_with_key` and the
    direct send path in :class:`flare.ws.WsProtocol`, so the two cannot
    disagree on the wire.

    Args:
        out: Destination list.
        fin: Whether this is the final fragment.
        rsv1: The RSV1 extension bit.
        opcode: The frame opcode.
        masked: Whether the MASK bit is set (the key itself is appended by
            the caller).
        plen: Payload length in bytes.

    Returns:
        The number of header bytes appended (2, 4 or 10), excluding the
        masking key.
    """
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
    """A single WebSocket frame.

    Represents the decoded wire form: header fields extracted and
    ``payload`` already de-masked (clients unmask on receive).

    Owns the payload buffer.

    Fields:
        fin: True if this is the final fragment of a message.
        rsv1: Extension bit RSV1 (must be False unless extension negotiated).
        opcode: Frame opcode (see ``WsOpcode.*``).
        masked: True if the payload was masked on the wire (client→server only).
        payload: The unmasked payload bytes.

    Example:
        ```mojo
        var frame = WsFrame.text("hello")
        var wire = frame.encode(mask=True) # client sending to server
        ```
    """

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

    # ── Factory helpers ───────────────────────────────────────────────────────

    @staticmethod
    def text(msg: String) -> WsFrame:
        """Create a text (UTF-8) frame.

        Args:
            msg: The UTF-8 text payload.

        Returns:
            A ``WsFrame`` with opcode ``TEXT`` and ``fin=True``.
        """
        return WsFrame(
            opcode=WsOpcode.TEXT, payload=List[UInt8](msg.as_bytes())
        )

    @staticmethod
    def binary(data: List[UInt8]) -> WsFrame:
        """Create a binary frame.

        Args:
            data: The raw binary payload.

        Returns:
            A ``WsFrame`` with opcode ``BINARY`` and ``fin=True``.
        """
        return WsFrame(opcode=WsOpcode.BINARY, payload=data)

    @staticmethod
    def ping(data: List[UInt8] = List[UInt8]()) -> WsFrame:
        """Create a PING control frame (max 125 bytes payload).

        Args:
            data: Optional PING payload (echo'd back in PONG, ≤125 bytes).

        Returns:
            A ``WsFrame`` with opcode ``PING``.
        """
        return WsFrame(opcode=WsOpcode.PING, payload=data)

    @staticmethod
    def pong(data: List[UInt8] = List[UInt8]()) -> WsFrame:
        """Create a PONG control frame.

        Args:
            data: The payload from the corresponding PING.

        Returns:
            A ``WsFrame`` with opcode ``PONG``.
        """
        return WsFrame(opcode=WsOpcode.PONG, payload=data)

    @staticmethod
    def close(
        code: UInt16 = WsCloseCode.NORMAL, reason: String = ""
    ) -> WsFrame:
        """Create a CLOSE control frame.

        Args:
            code: Close status code (see ``WsCloseCode.*``).
            reason: UTF-8 reason phrase (≤123 bytes after encoding).

        Returns:
            A ``WsFrame`` with opcode ``CLOSE``.
        """
        var payload = List[UInt8](capacity=2 + reason.byte_length())
        payload.append(UInt8(code >> 8))
        payload.append(UInt8(code & 0xFF))
        for b in reason.as_bytes():
            payload.append(b)
        return WsFrame(opcode=WsOpcode.CLOSE, payload=payload)

    # ── Wire encoding ─────────────────────────────────────────────────────────

    def encode(self, mask: Bool = False) raises -> List[UInt8]:
        """Encode this frame to its RFC 6455 wire representation.

        With ``mask=True`` the frame is masked with a fresh 4-byte key from
        the OS CSPRNG, as RFC 6455 sec 5.3 requires of every client frame.
        This used to be an all-zero key "for testing", and every client
        frame flare sent went out that way: masking with zeros leaves the
        payload unchanged on the wire, which is exactly what the mask exists
        to prevent (intermediary cache poisoning). Tests that need fixed
        bytes call ``encode_with_key``.

        Args:
            mask: True for a client-to-server frame.

        Returns:
            The complete frame bytes ready to write to the socket.

        Raises:
            WsProtocolError: If ``rsv1`` is set without a negotiated extension,
                             or if a control frame payload exceeds 125 bytes.
        """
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
        """Encode this frame with an explicit 4-byte masking key.

        Args:
            mask: True to apply the masking key.
            key: The 4-byte masking key (ignored when ``mask=False``).

        Returns:
            The complete frame bytes.

        Raises:
            WsProtocolError: If a control frame payload exceeds 125 bytes.
        """
        var plen = len(self.payload)

        # Pre-compute header size for capacity estimate
        var header_size = 2 if plen < 126 else (4 if plen < 65536 else 10)
        if mask:
            header_size += 4

        var out = List[UInt8](capacity=header_size + plen)
        _ = _append_frame_header(
            out, self.fin, self.rsv1, self.opcode, mask, plen
        )

        # ── Masking key ───────────────────────────────────────────────────────
        if mask:
            out.append(key[0])
            out.append(key[1])
            out.append(key[2])
            out.append(key[3])

        # ── Payload (with optional SIMD masking) ──────────────────────────────
        if not mask or (
            key[0] == 0 and key[1] == 0 and key[2] == 0 and key[3] == 0
        ):
            # No masking: copy payload bytes directly
            out.extend(Span[UInt8, _](self.payload))
        else:
            _append_masked(out, self.payload, key)

        return out^

    # ── Wire decoding ─────────────────────────────────────────────────────────

    @staticmethod
    def decode_one(
        data: Span[UInt8, _],
        allow_rsv1: Bool = False,
        max_payload: Int = DEFAULT_MAX_FRAME_BYTES,
    ) raises -> _DecodeResult:
        """Parse one frame from ``data``.

        Args:
            data: Raw bytes from the socket (may contain more than one frame).
            allow_rsv1: Accept a set RSV1 bit. Pass ``True`` only on a
                connection that negotiated an extension defining it
                (permessage-deflate, RFC 7692); the default rejects it
                per RFC 6455 sec 5.2, which requires a receiver to fail
                the connection on a reserved bit no negotiated extension
                gives meaning to.
            max_payload: Largest payload accepted, checked against the
                declared length as soon as it is parsed, before the
                payload has arrived.

        Returns:
            A ``_DecodeResult`` with the parsed frame and bytes consumed.

        Raises:
            WsProtocolError: If the frame violates RFC 6455 (bad RSV bits,
                             a reserved opcode, fragmented control frame,
                             etc.).
            Error: If ``data`` is too short to contain a complete frame.
        """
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
        # receiver of an unknown opcode MUST fail the connection.
        if (
            opcode > WsOpcode.BINARY and opcode < WsOpcode.CLOSE
        ) or opcode > WsOpcode.PONG:
            raise WsProtocolError(
                "reserved WebSocket opcode " + String(Int(opcode))
            )

        # ── Parse extended payload length ─────────────────────────────────────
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
            # We don't support payloads > 4 GiB: reject non-zero upper 32 bits
            # rather than silently discarding them (which would miscount consumed
            # bytes and break framing of subsequent frames in the stream).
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

        # Checked from the header alone: the readers loop on "need more
        # bytes", so without this a declared 4 GiB length had them
        # buffer the whole thing before anything looked at it.
        if plen > max_payload:
            raise WsProtocolError(
                WS_TOO_BIG_MARKER
                + ": "
                + String(plen)
                + " bytes declared, limit "
                + String(max_payload)
            )

        # ── Parse masking key ─────────────────────────────────────────────────
        var key = SIMD[DType.uint8, 4](0, 0, 0, 0)
        if is_masked:
            if n < pos + 4:
                raise Error("WsFrame.decode_one: truncated masking key")
            key[0] = data[pos]
            key[1] = data[pos + 1]
            key[2] = data[pos + 2]
            key[3] = data[pos + 3]
            pos += 4

        # ── Validate control frame constraints ────────────────────────────────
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

        # ── Extract and unmask payload ────────────────────────────────────────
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
        # The freshly unmasked list becomes the frame's payload by swap;
        # the constructor would copy it a second time for nothing.
        var frame = WsFrame(
            opcode=opcode,
            payload=List[UInt8](),
            fin=fin,
            rsv1=rsv1,
            masked=is_masked,
        )
        swap(frame.payload, payload)
        return _DecodeResult(frame^, consumed)

    # ── Helpers ───────────────────────────────────────────────────────────────

    def is_control(self) -> Bool:
        """Return True if this is a control frame (CLOSE, PING, or PONG).

        Control frames MUST NOT be fragmented (RFC 6455 §5.5).

        Returns:
            True for CLOSE (0x8), PING (0x9), and PONG (0xA) opcodes.
        """
        return (self.opcode & 0x8) != 0

    def text_payload(self) raises -> String:
        """Decode the payload as a UTF-8 string with validation.

        Validates that the payload is well-formed UTF-8 per RFC 6455 §8.1.
        Raises ``WsProtocolError`` on invalid sequences.

        Returns:
            Payload bytes decoded as a ``String``.

        Raises:
            WsProtocolError: If the payload contains invalid UTF-8.
        """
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


# ── UTF-8 validation ──────────────────────────────────────────────────────────


def _is_valid_utf8(data: List[UInt8]) -> Bool:
    """Validate that ``data`` is well-formed UTF-8.

    Checks byte sequences per RFC 3629: 1-byte (ASCII), 2-byte, 3-byte, and
    4-byte sequences. Rejects overlong encodings, surrogates (U+D800..U+DFFF),
    and codepoints above U+10FFFF.
    """
    var n = len(data)
    var i = 0
    while i < n:
        var b = data[i]
        if b <= 0x7F:
            i += 1
        elif b >= 0xC2 and b <= 0xDF:
            if i + 1 >= n:
                return False
            if data[i + 1] < 0x80 or data[i + 1] > 0xBF:
                return False
            i += 2
        elif b >= 0xE0 and b <= 0xEF:
            if i + 2 >= n:
                return False
            var b1 = data[i + 1]
            var b2 = data[i + 2]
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
            var b1 = data[i + 1]
            var b2 = data[i + 2]
            var b3 = data[i + 3]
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


def ws_frame_length(data: Span[UInt8, _]) -> Int:
    """Total length of the frame starting at ``data[0]`` once its header
    is in ``data``, or -1 while the header is still incomplete.

    Reads only the length fields; :meth:`WsFrame.decode_one` validates
    the frame. A receive loop reads until this many bytes are buffered
    instead of attempting a decode that raises on every short read.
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


# ── SIMD masking helper ───────────────────────────────────────────────────────


def _append_masked(
    mut out: List[UInt8],
    payload: List[UInt8],
    key: SIMD[DType.uint8, 4],
):
    """Append ``payload`` bytes XOR'd with ``key`` into ``out``.

    Uses SIMD-32 for chunks ≥ ``_SIMD_W`` bytes; scalar for the tail.

    Args:
        out: Destination list to append masked bytes into.
        payload: Unmasked payload bytes.
        key: 4-byte masking key.
    """
    var n = len(payload)
    var src = payload.unsafe_ptr()

    # Pre-tile the 4-byte key into a 32-byte SIMD vector
    var tiled = SIMD[DType.uint8, _SIMD_W]()

    comptime for i in range(_SIMD_W):
        tiled[i] = key[i & 3]

    # SIMD path for large chunks
    var i = 0
    while i + _SIMD_W <= n:
        var chunk = (src.unsafe_offset(i)).unsafe_load[width=_SIMD_W]()
        var masked = chunk ^ tiled
        for j in range(_SIMD_W):
            out.append(masked[j])
        i += _SIMD_W

    # Scalar tail
    while i < n:
        out.append(src[unsafe_offset=i] ^ key[i & 3])
        i += 1
