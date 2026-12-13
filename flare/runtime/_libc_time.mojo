"""libc time FFI."""

from std.ffi import external_call
from std.time import sleep
from std.memory import Pointer, stack_allocation
from std.sys.info import CompilationTarget

# ``CLOCK_MONOTONIC`` clock id is NOT portable: it is ``1`` on Linux but
# ``6`` on Darwin/macOS (where ``1`` is undefined, so ``clock_gettime``
# returns -1 and leaves the timespec at 0 -- the clock would read a
# constant 0 and elapsed math would silently collapse). Pick at compile
# time so each platform gets its real steady clock.
comptime _CLOCK_MONOTONIC: Int32 = Int32(
    6
) if CompilationTarget.is_macos() else Int32(1)


@always_inline
def monotonic_now_ms() -> Int:
    """Return the monotonic clock in milliseconds."""
    var ts = stack_allocation[2, Int64]()
    ts[unsafe_offset=0] = Int64(0)
    ts[unsafe_offset=1] = Int64(0)
    var ts_ext = Pointer[Int64, MutUntrackedOrigin](unsafe_from_address=Int(ts))
    _ = external_call[
        "clock_gettime",
        Int32,
        Int32,
        Pointer[Int64, MutUntrackedOrigin],
    ](_CLOCK_MONOTONIC, ts_ext)
    return (
        Int(ts[unsafe_offset=0]) * 1000 + Int(ts[unsafe_offset=1]) // 1_000_000
    )


@always_inline
def libc_usleep(microseconds: Int) -> Int:
    """Sleep for at least ``microseconds`` microseconds."""
    if microseconds <= 0:
        return 0
    var rc = external_call["usleep", Int32, Int32](Int32(microseconds))
    return Int(rc)


@always_inline
def libc_nanosleep_ms(ms: Int) -> Int:
    """Sleep for at least ``ms`` milliseconds."""
    if ms <= 0:
        return 0
    # ``std.time.sleep``, not our own ``nanosleep`` extern. The stdlib
    # already declares ``nanosleep`` with a different signature, and Mojo
    # declares one extern per signature, so any binary that reaches both
    # refuses to lower with "existing function with conflicting
    # signature". Nothing in flare imports ``std.time.sleep`` today, so
    # flare alone never hit it -- but anything linked alongside flare that
    # does, directly or through a dependency, could not build at all.
    #
    # The remainder was already being discarded here and the stdlib's
    # sleep is the same ``nanosleep`` underneath, so only the linkage
    # changes.
    sleep(Float64(ms) / 1000.0)
    return 0
