"""``flare.quic._server_support`` -- non-I/O helpers for the QUIC server reactor."""

from std.collections import List
from std.ffi import c_int, external_call
from std.memory import stack_allocation
from std.collections.span import Span
from std.os import getenv
from std.sys.info import CompilationTarget

from .frame import AckFrame, AckRange, EcnCounts

# CLOCK_MONOTONIC clock id: 1 on Linux, 6 on Darwin/macOS (id 1 is
# undefined there, so clock_gettime would fail and the clock read 0).
comptime _CLOCK_MONOTONIC: c_int = c_int(
    6
) if CompilationTarget.is_macos() else c_int(1)
from .varint import encode_varint, encode_varint_into
from ..tls.rustls_quic import QuicEncryptionLevel


def _bufsize_from_env(name: String, default: Int) -> Int:
    """Read a byte-count override from environment ``name``."""
    var raw = getenv(name)
    if raw.byte_length() == 0:
        return default
    try:
        var v = Int(raw)
        if v < 0:
            return default
        return v
    except:
        return default


# Cap on the number of disjoint ACK ranges tracked per connection.
# Bounds the per-slot memory; the oldest (lowest) ranges are dropped
# once the cap is hit (RFC 9000 sec 13.2.4 allows acking a subset), and
# a floor remembers them for duplicate detection (_ack_floor).
comptime _ACK_MAX_RANGES: Int = 32


def _ack_floor(flat: List[UInt64]) -> UInt64:
    """The floor stored in ``flat``: one above the highest packet number whose range :func:`_ack_record` ever dropped at the cap, or 0.
    """
    if len(flat) % 2 == 1:
        return flat[len(flat) - 1]
    return UInt64(0)


def _ack_contains(flat: List[UInt64], pn: UInt64) -> Bool:
    """Whether ``pn`` was already received, per the ranges :func:`_ack_record` keeps.
    """
    var i = 0
    while i + 1 < len(flat):
        if flat[i] <= pn and pn <= flat[i + 1]:
            return True
        i += 2
    return pn < _ack_floor(flat)


def _ack_record(mut flat: List[UInt64], pn: UInt64):
    """Insert ``pn`` into the disjoint received-pn ranges held in ``flat`` (a [low, high] pair list kept descending by ``high``).
    """
    # In-order arrival, the common case: extend the newest range in
    # place instead of rebuilding and re-sorting every range.
    if len(flat) >= 2 and pn >= flat[0]:
        if pn <= flat[1]:
            return
        if pn == flat[1] + UInt64(1):
            flat[1] = pn
            return
    var floor = _ack_floor(flat)
    var lows = List[UInt64]()
    var highs = List[UInt64]()
    var i = 0
    while i + 1 < len(flat):
        lows.append(flat[i])
        highs.append(flat[i + 1])
        i += 2
    lows.append(pn)
    highs.append(pn)
    var n = len(lows)
    # Insertion sort ascending by low (n is small, <= cap + 1).
    for a in range(1, n):
        var kl = lows[a]
        var kh = highs[a]
        var b = a - 1
        while b >= 0 and lows[b] > kl:
            lows[b + 1] = lows[b]
            highs[b + 1] = highs[b]
            b -= 1
        lows[b + 1] = kl
        highs[b + 1] = kh
    var ml = List[UInt64]()
    var mh = List[UInt64]()
    for a in range(n):
        if len(ml) > 0 and lows[a] <= mh[len(mh) - 1] + UInt64(1):
            if highs[a] > mh[len(mh) - 1]:
                mh[len(mh) - 1] = highs[a]
        else:
            ml.append(lows[a])
            mh.append(highs[a])
    var start = 0
    if len(ml) > _ACK_MAX_RANGES:
        start = len(ml) - _ACK_MAX_RANGES
        # ml is ascending: the highest dropped range is ml[start - 1].
        if mh[start - 1] + UInt64(1) > floor:
            floor = mh[start - 1] + UInt64(1)
    flat.clear()
    var c = len(ml) - 1
    while c >= start:
        flat.append(ml[c])
        flat.append(mh[c])
        c -= 1
    if floor > UInt64(0):
        flat.append(floor)


def _ack_from_ranges(flat: List[UInt64], ack_delay: UInt64) raises -> AckFrame:
    """Build an :class:`AckFrame` from the descending [low, high] pair list ``flat`` produced by :func:`_ack_record`.
    """
    if len(flat) < 2:
        raise Error("_ack_from_ranges: empty range set")
    var largest = flat[1]
    var first_low = flat[0]
    var ranges = List[AckRange]()
    var prev_low = first_low
    var i = 2
    while i + 1 < len(flat):
        var low = flat[i]
        var high = flat[i + 1]
        # gap = prev_smallest - this_largest - 2; length = high - low.
        var gap = prev_low - high - UInt64(2)
        var length = high - low
        ranges.append(AckRange(gap=gap, length=length))
        prev_low = low
        i += 2
    return AckFrame(
        largest_acknowledged=largest,
        ack_delay=ack_delay,
        first_ack_range=largest - first_low,
        ranges=ranges^,
        ecn=List[EcnCounts](),
    )


def _encode_h3_stream_frame(
    mut out: List[UInt8],
    stream_id: UInt64,
    offset: UInt64,
    stream_bytes: Span[UInt8, _],
    fin: Bool,
) raises:
    """Append one QUIC STREAM frame (RFC 9000 sec 19.8) carrying ``stream_bytes`` for ``stream_id`` at byte ``offset`` to ``out``.
    """
    _encode_h3_stream_header(out, stream_id, offset, len(stream_bytes), fin)
    out.extend(stream_bytes)


def _encode_h3_stream_header(
    mut out: List[UInt8],
    stream_id: UInt64,
    offset: UInt64,
    length: Int,
    fin: Bool,
) raises:
    """Append the header of a STREAM frame (see :func:`_encode_h3_stream_frame`) whose ``length`` data bytes the
    """
    var frame_type: Int = 0x08 | 0x04 | 0x02
    if fin:
        frame_type |= 0x01
    out.append(UInt8(frame_type))
    encode_varint_into(stream_id, out)
    encode_varint_into(offset, out)
    encode_varint_into(UInt64(length), out)


def _inbound_level_for_datagram(datagram: Span[UInt8, _]) -> Int:
    """Derive the QUIC encryption level of an inbound datagram from its first byte.
    """
    if len(datagram) < 1:
        return QuicEncryptionLevel.INITIAL
    var first = Int(datagram[0])
    var is_long = (first & 0x80) != 0
    if not is_long:
        return QuicEncryptionLevel.APPLICATION
    var pt = (first & 0x30) >> 4
    if pt == 0:
        return QuicEncryptionLevel.INITIAL
    if pt == 1:
        return QuicEncryptionLevel.EARLY_DATA
    if pt == 2:
        return QuicEncryptionLevel.HANDSHAKE
    return QuicEncryptionLevel.INITIAL  # Retry -- moot for CRYPTO dispatch


def _ready_sentinel() -> List[UInt8]:
    """Single-byte readiness marker stamped onto :attr:`QuicConnection.rx_handshake_secret` /
    """
    var out = List[UInt8]()
    out.append(UInt8(0xFF))
    return out^


def _effective_idle_ms(
    local_ms: UInt64, peer_ms: UInt64, pto_ms: UInt64
) -> UInt64:
    """The effective idle timeout in ms, or 0 for none (RFC 9000 sec 10.1, 18.2): the minimum of the two advertised values, the sole non-zero one
    """
    var m: UInt64
    if local_ms == UInt64(0):
        m = peer_ms
    elif peer_ms == UInt64(0):
        m = local_ms
    else:
        m = min(local_ms, peer_ms)
    if m == UInt64(0):
        return UInt64(0)
    return max(m, UInt64(3) * pto_ms)


def _monotonic_ms() -> UInt64:
    """Return the monotonic clock in milliseconds."""
    var buf = stack_allocation[16, UInt8]()
    for i in range(16):
        buf.unsafe_offset(i).unsafe_write(UInt8(0))
    _ = external_call["clock_gettime", c_int](
        _CLOCK_MONOTONIC, buf.unsafe_bitcast[NoneType]()
    )
    var sec: Int64 = 0
    var nsec: Int64 = 0
    for i in range(8):
        sec |= Int64(Int(buf.unsafe_offset(i).unsafe_load())) << Int64(8 * i)
    for i in range(8):
        nsec |= Int64(Int(buf.unsafe_offset(8 + i).unsafe_load())) << Int64(
            8 * i
        )
    return UInt64(Int(sec) * 1000 + Int(nsec) // 1_000_000)


def _random_bytes(n: Int) raises -> List[UInt8]:
    """Return ``n`` bytes from the OS CSPRNG."""
    from flare.crypto.random import random_bytes

    return random_bytes(n)


# -- Per-slot rustls QUIC session carrier ------------------------------


@fieldwise_init
struct _SessionSlot(Copyable):
    """Per-slot rustls QUIC session state."""

    var handle: Int
    """Raw ``Box<Session>*`` (as ``Int``); 0 = NULL sentinel (empty-PEM config or acceptor-rejected accept)."""


comptime CRYPTO_REASM_WINDOW: Int = 65536
"""Most CRYPTO bytes buffered ahead of the contiguous prefix, per level."""
comptime CRYPTO_REASM_MAX_FRAGMENTS: Int = 256
"""Most out-of-order CRYPTO fragments held at once, per level."""
comptime QUIC_CRYPTO_BUFFER_EXCEEDED: UInt64 = 0x0D
comptime QUIC_TRANSPORT_PARAMETER_ERROR: UInt64 = 0x08


struct _CryptoStream(Copyable, Defaultable):
    """Per-level inbound CRYPTO reassembly buffer."""

    var expected: UInt64
    var frag_offsets: List[UInt64]
    var frag_data: List[List[UInt8]]
    var buffered: Int
    """Bytes held in out-of-order fragments."""

    def __init__(out self):
        self.expected = UInt64(0)
        self.frag_offsets = List[UInt64]()
        self.frag_data = List[List[UInt8]]()
        self.buffered = 0

    def insert(mut self, offset: UInt64, data: List[UInt8]) raises:
        """Buffer one CRYPTO fragment for later contiguous drain."""
        var end = offset + UInt64(len(data))
        if end <= self.expected:
            return
        if (
            end > self.expected + UInt64(CRYPTO_REASM_WINDOW)
            or self.buffered + len(data) > CRYPTO_REASM_WINDOW
            or len(self.frag_offsets) >= CRYPTO_REASM_MAX_FRAGMENTS
        ):
            raise Error("QUIC CRYPTO_BUFFER_EXCEEDED")
        self.frag_offsets.append(offset)
        self.frag_data.append(data.copy())
        self.buffered += len(data)

    def drain_contiguous(mut self) -> List[UInt8]:
        """Pop and concatenate every buffered fragment that extends the contiguous prefix from :attr:`expected`,
        """
        var out = List[UInt8]()
        var progress = True
        while progress:
            progress = False
            for idx in range(len(self.frag_offsets)):
                var o = self.frag_offsets[idx]
                var dlen = UInt64(len(self.frag_data[idx]))
                if o + dlen <= self.expected:
                    self._swap_remove(idx)
                    progress = True
                    break
                if o <= self.expected and o + dlen > self.expected:
                    var start = Int(self.expected - o)
                    for j in range(start, len(self.frag_data[idx])):
                        out.append(self.frag_data[idx][j])
                    self.expected = o + dlen
                    self._swap_remove(idx)
                    progress = True
                    break
        return out^

    def _swap_remove(mut self, idx: Int):
        self.buffered -= len(self.frag_data[idx])
        var last = len(self.frag_offsets) - 1
        if idx != last:
            self.frag_offsets[idx] = self.frag_offsets[last]
            self.frag_data[idx] = self.frag_data[last].copy()
        _ = self.frag_offsets.pop()
        _ = self.frag_data.pop()


struct _CryptoReasm(Copyable, Defaultable):
    """Per-slot CRYPTO reassembly across encryption levels."""

    var levels: List[_CryptoStream]

    def __init__(out self):
        self.levels = List[_CryptoStream]()
        for _ in range(4):
            self.levels.append(_CryptoStream())
