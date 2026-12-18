"""Cross-thread stop flag and per-worker stats cell."""

from std.atomic import Atomic, Ordering
from std.memory import Pointer


# ── Atomic stop-flag helpers ─────────────────────────────────────────────────
# The stopping flag is a heap-allocated byte written by the main
# thread and read by every worker. Release-store / acquire-load pair
# gives the workers a proper happens-before edge on shutdown; lowers
# to a plain ``mov`` on x86-64 (TSO) and to ``stlr`` / ``ldar`` on
# ARM64. Callers pass the raw heap address (the same ``Int`` the
# worker ctx carries) so the flag stays valid across struct moves.


@always_inline
def store_stop_flag(addr: Int, value: Bool):
    """Release-store ``value`` into the heap stop-flag byte at ``addr``."""
    if addr == 0:
        return
    var p = Pointer[UInt8, MutUntrackedOrigin](
        unsafe_from_address=addr
    ).unsafe_bitcast[Scalar[DType.uint8]]()
    Atomic[UInt8].store[ordering=Ordering.release](
        p, UInt8(1) if value else UInt8(0)
    )


@always_inline
def load_stop_flag(addr: Int) -> Bool:
    """Acquire-load the heap stop-flag byte at ``addr``."""
    if addr == 0:
        return False
    var p = Pointer[UInt8, MutUntrackedOrigin](
        unsafe_from_address=addr
    ).unsafe_bitcast[Scalar[DType.uint8]]()
    return Atomic[UInt8].load[ordering=Ordering.acquire](p) != UInt8(0)


comptime WORKER_STAT_INFLIGHT: Int = 0
comptime WORKER_STAT_STATUS: Int = 1
comptime WORKER_STAT_DONE: Int = 2
comptime WORKER_STAT_GROUP: Int = 3
comptime WORKER_STAT_INDEX: Int = 4
comptime WORKER_STAT_SLOTS: Int = 5

comptime WORKER_STATUS_RUNNING: Int = 0
comptime WORKER_STATUS_CLEAN: Int = 1
comptime WORKER_STATUS_CRASHED: Int = 2


@always_inline
def store_worker_stat(base_addr: Int, slot: Int, value: Int):
    """Release-store ``value`` into ``slot`` of the worker stats cell."""
    if base_addr == 0:
        return
    var p = Pointer[Int, MutUntrackedOrigin](
        unsafe_from_address=base_addr + slot * 8
    ).unsafe_bitcast[Scalar[DType.int64]]()
    Atomic[Int64].store[ordering=Ordering.release](p, Int64(value))


@always_inline
def load_worker_stat(base_addr: Int, slot: Int) -> Int:
    """Acquire-load ``slot`` of the worker stats cell (0 when disabled)."""
    if base_addr == 0:
        return 0
    var p = Pointer[Int, MutUntrackedOrigin](
        unsafe_from_address=base_addr + slot * 8
    ).unsafe_bitcast[Scalar[DType.int64]]()
    return Int(Atomic[Int64].load[ordering=Ordering.acquire](p))
