"""Tagged-pointer dispatch helpers for the unified HTTP/1+HTTP/2 reactor."""

# ── Tagged-pointer dispatch ───────────────────────────────────────────────
#
# All three per-conn state machines (PendingConnHandle / ConnHandle /
# Http2ConnHandle) live in a single ``conns: Dict[Int, Int]`` table where
# each value is a packed ``(kind << TAG_SHIFT) | addr`` int. Linux
# x86_64 limits user-space virtual addresses to 47 bits (canonical
# form), and macOS arm64 to 47 bits as well, so the top 17 bits of any
# real heap address are always zero -- safe to repurpose.
#
# Why a single dict instead of the three-dict shape (pending_conns +
# h1_conns + h2_conns): every reactor event paid 3× ``fd in dict``
# lookups under the three-dict shape, which cost ~3.8% steady-state
# throughput on the keep-alive plaintext benchmark vs the legacy
# HTTP/1.1-only loop. Tagged dispatch collapses that to one dict op
# plus a 1-cycle bitshift+mask -- recovers the regression in full.

comptime _TAG_SHIFT: Int = 56

comptime _ADDR_MASK: Int = (1 << _TAG_SHIFT) - 1

comptime KIND_PENDING: Int = 0

comptime KIND_H1: Int = 1

comptime KIND_H2: Int = 2

comptime KIND_TLS: Int = 3

comptime KIND_WS: Int = 4

comptime KIND_FRESH: Int = 5


@always_inline
def _pack(kind: Int, addr: Int) -> Int:
    return (kind << _TAG_SHIFT) | (addr & _ADDR_MASK)


@always_inline
def _kind(packed: Int) -> Int:
    return packed >> _TAG_SHIFT


@always_inline
def _addr(packed: Int) -> Int:
    return packed & _ADDR_MASK
