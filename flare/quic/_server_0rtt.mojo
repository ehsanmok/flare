"""Server-side 0-RTT (EarlyData) support helpers."""

from std.collections import Dict, List
from std.collections.span import Span

from .packet import decode_varint, parse_long_header


comptime _REPLAY_WINDOW_BITS: Int = 64
"""Width of the sliding anti-replay window, in packet numbers."""


struct EarlyDataReplayGuard(Copyable):
    """Per-connection 0-RTT admission control: anti-replay window + byte budget.
    """

    var max_bytes: UInt64
    """Maximum total 0-RTT payload bytes to accept on this connection (mirrors the rustls ``max_early_data_size``)."""
    var accepted_bytes: UInt64
    """Running total of admitted 0-RTT payload bytes."""
    var highest_pn: UInt64
    """Highest 0-RTT packet number admitted so far (valid only once :attr:`any_seen` is True)."""
    var window: UInt64
    """Sliding bitmask of admitted packet numbers; bit ``i`` set means ``highest_pn - i`` has been admitted."""
    var any_seen: Bool
    """False until the first 0-RTT packet is admitted."""

    def __init__(out self, max_bytes: UInt64 = UInt64(0)):
        self.max_bytes = max_bytes
        self.accepted_bytes = UInt64(0)
        self.highest_pn = UInt64(0)
        self.window = UInt64(0)
        self.any_seen = False

    @always_inline
    def enabled(self) -> Bool:
        """True iff this connection accepts 0-RTT (non-zero budget)."""
        return self.max_bytes > UInt64(0)

    def admit(mut self, pn: UInt64, payload_len: Int) -> Bool:
        """Decide whether a 0-RTT packet at ``pn`` carrying ``payload_len`` plaintext bytes may be processed.
        """
        if not self.enabled():
            return False
        if payload_len < 0:
            return False
        var add = UInt64(payload_len)
        if add > self.max_bytes - self.accepted_bytes:
            return False

        if not self.any_seen:
            self.any_seen = True
            self.highest_pn = pn
            self.window = UInt64(1)
            self.accepted_bytes += add
            return True

        if pn > self.highest_pn:
            var shift = pn - self.highest_pn
            if shift >= UInt64(_REPLAY_WINDOW_BITS):
                self.window = UInt64(0)
            else:
                self.window = self.window << shift
            self.window |= UInt64(1)
            self.highest_pn = pn
            self.accepted_bytes += add
            return True

        var diff = self.highest_pn - pn
        if diff >= UInt64(_REPLAY_WINDOW_BITS):
            return False  # older than the window: treat as replay
        var mask = UInt64(1) << diff
        if (self.window & mask) != UInt64(0):
            return False  # duplicate packet number: replay
        self.window |= mask
        self.accepted_bytes += add
        return True


comptime _STRIKE_MAX_ENTRIES: Int = 4096
"""Hard cap on live strike entries."""


struct EarlyDataStrikeSet(Movable):
    """Listener-level cross-connection 0-RTT replay defense (RFC 9001 sec 9.2).
    """

    var window_ms: UInt64
    """How long an accepted ODCID stays struck."""
    var seen: Dict[String, UInt64]
    """ODCID hex -> expiry (wall-clock ms). An entry is live while ``expiry > now``."""

    def __init__(out self, window_ms: UInt64 = UInt64(10_000)):
        self.window_ms = window_ms
        self.seen = Dict[String, UInt64]()

    def _prune(mut self, now_ms: UInt64) raises:
        """Drop every expired entry."""
        var dead = List[String]()
        for e in self.seen.items():
            if e.value <= now_ms:
                dead.append(e.key)
        for i in range(len(dead)):
            _ = self.seen.pop(dead[i])

    def strike(mut self, key: String, now_ms: UInt64) raises -> Bool:
        """Decide whether a connection whose ODCID is ``key`` may begin accepting 0-RTT, recording the ODCID when it may.
        """
        if key in self.seen:
            if self.seen[key] > now_ms:
                return False  # live strike: cross-connection replay
            # Expired strike for the same ODCID: refresh it below.
        elif len(self.seen) >= _STRIKE_MAX_ENTRIES:
            self._prune(now_ms)
            if len(self.seen) >= _STRIKE_MAX_ENTRIES:
                return False  # fail-closed: capacity reached
        var expiry = (
            UInt64.MAX if now_ms
            > UInt64.MAX - self.window_ms else now_ms + self.window_ms
        )
        self.seen[key] = expiry
        return True


def early_data_packet_len(packet: Span[UInt8, _]) raises -> Int:
    """Return the on-wire length of a coalesced 0-RTT (EarlyData) long-header packet at the start of ``packet``.
    """
    var lh = parse_long_header(packet)
    var lv = decode_varint(packet[lh.payload_offset :])
    var total = lh.payload_offset + lv.consumed + Int(lv.value)
    if total <= 0:
        raise Error("early_data_packet_len: non-positive length")
    return total
