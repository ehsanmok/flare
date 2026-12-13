"""``flare.quic.timers`` -- per-connection timer kinds + token encoding for the QUIC reactor."""


# -- Timer-kind codepoints --------------------------------------------


comptime TIMER_KIND_PTO: Int = 1

comptime TIMER_KIND_IDLE: Int = 2

comptime TIMER_KIND_ACK_DELAY: Int = 3


comptime _TIMER_KIND_MIN: Int = 1

comptime _TIMER_KIND_MAX: Int = 3


comptime _TIMER_SLOT_MASK: UInt64 = 0xFFFFFFFF

comptime _TIMER_KIND_SHIFT: UInt64 = 32


def encode_timer_token(kind: Int, slot: Int) raises -> UInt64:
    """Pack ``(kind, slot)`` into a single :class:`UInt64` token."""
    if kind < _TIMER_KIND_MIN or kind > _TIMER_KIND_MAX:
        raise Error(
            "encode_timer_token: kind " + String(kind) + " out of range"
        )
    if slot < 0:
        raise Error("encode_timer_token: negative slot " + String(slot))
    if UInt64(slot) > _TIMER_SLOT_MASK:
        raise Error(
            "encode_timer_token: slot " + String(slot) + " exceeds 2**32 - 1"
        )
    return (UInt64(kind) << _TIMER_KIND_SHIFT) | UInt64(slot)


@fieldwise_init
struct DecodedTimerToken(Copyable):
    """``(kind, slot)`` pair returned by :func:`decode_timer_token`."""

    var kind: Int
    var slot: Int


def decode_timer_token(token: UInt64) raises -> DecodedTimerToken:
    """Unpack the high-half kind + low-half slot."""
    var kind = Int(token >> _TIMER_KIND_SHIFT)
    var slot = Int(token & _TIMER_SLOT_MASK)
    if kind < _TIMER_KIND_MIN or kind > _TIMER_KIND_MAX:
        raise Error("decode_timer_token: unknown kind " + String(kind))
    return DecodedTimerToken(kind=kind, slot=slot)


def timer_kind_name(kind: Int) -> String:
    """Human-readable name for log + assertion messages."""
    if kind == TIMER_KIND_PTO:
        return String("PTO")
    if kind == TIMER_KIND_IDLE:
        return String("IDLE")
    if kind == TIMER_KIND_ACK_DELAY:
        return String("ACK_DELAY")
    return String("UNKNOWN")
