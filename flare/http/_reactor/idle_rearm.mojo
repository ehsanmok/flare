"""Lazy idle-timer re-arm for HTTP/1.1 connections."""

from std.collections import Dict
from std.memory import Pointer

from flare.runtime import TimerWheel

from .conn_handle import ConnHandle


@always_inline
def _set_idle_timer(
    fd: Int,
    timeout_ms: Int,
    mut wheel: TimerWheel,
    mut timers: Dict[Int, UInt64],
    conn_ptr: Pointer[ConnHandle, MutUntrackedOrigin],
) raises:
    """Give the connection ``timeout_ms`` (> 0) from now before it is idle."""
    if not conn_ptr[].idle.extend(wheel.now_ms(), timeout_ms):
        return
    if fd in timers:
        _ = wheel.cancel(timers[fd])
    timers[fd] = wheel.schedule(timeout_ms, UInt64(fd))


def _rearm_unexpired[
    h1_of: def(Int) thin -> Int
](
    mut wheel: TimerWheel,
    mut timers: Dict[Int, UInt64],
    conns: Dict[Int, Int],
    mut fired_fds: List[Int],
    mut fired_ids: List[UInt64],
) raises:
    """Take out of the fired lists the connections whose deadline has not passed, and arm each a timer for what is left of it.
    """
    if len(fired_fds) == 0:
        return
    var now = wheel.now_ms()
    var kept = 0
    for i in range(len(fired_fds)):
        var fd = fired_fds[i]
        var addr = h1_of(conns[fd]) if fd in conns else 0
        if addr != 0:
            var ch = Pointer[UInt8, MutUntrackedOrigin](
                unsafe_from_address=addr
            ).unsafe_bitcast[ConnHandle]()
            var left = ch[].idle.on_fire(now)
            if left > 0:
                try:
                    timers[fd] = wheel.schedule(left, UInt64(fd))
                    continue
                except:
                    # No timer could be armed: the connection stays a
                    # candidate for the reap instead of living unbounded.
                    ch[].idle.clear()
        fired_fds[kept] = fd
        fired_ids[kept] = fired_ids[i]
        kept += 1
    while len(fired_fds) > kept:
        _ = fired_fds.pop()
        _ = fired_ids.pop()


def _settle_idle_timer(
    fd: Int,
    mut wheel: TimerWheel,
    mut timers: Dict[Int, UInt64],
    conn_ptr: Pointer[ConnHandle, MutUntrackedOrigin],
) raises:
    """Make the connection's timer exact before the connection leaves its ``ConnHandle`` (protocol upgrade): the next owner of ``timers[fd]``
    """
    var left = conn_ptr[].idle.settle(wheel.now_ms())
    if left == 0:
        return
    if fd in timers:
        _ = wheel.cancel(timers[fd])
    timers[fd] = wheel.schedule(left, UInt64(fd))
