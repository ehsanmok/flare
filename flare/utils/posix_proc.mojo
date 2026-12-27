"""POSIX process-control helpers thin-wrapped over the ``libc`` package."""

from std.ffi import c_int, c_uint

import libc


# ── Signal numbers ──────────────────────────────────────────────────────────

comptime SIGKILL: Int = 9

comptime SIGTERM: Int = 15

comptime SIGINT: Int = 2


@always_inline
def fork() -> Int:
    """Thin wrapper around POSIX ``fork(2)``."""
    return Int(libc.fork())


@always_inline
def waitpid(pid: Int):
    """Thin wrapper around POSIX ``waitpid(2)`` with ``options=0``, ignoring the status.
    """
    var status: c_int = 0
    _ = libc.waitpid(c_int(pid), Pointer(to=status), 0)


@always_inline
def kill(pid: Int, sig: Int) -> Int:
    """Thin wrapper around POSIX ``kill(2)``."""
    if pid <= 0:
        return -1
    return Int(libc.kill(c_int(pid), c_int(sig)))


@always_inline
def exit(code: Int = 0):
    """Thin wrapper around POSIX ``_exit(2)``."""
    libc._exit(c_int(code))


@always_inline
def usleep(microseconds: Int):
    """Thin wrapper around POSIX ``usleep(3)``."""
    _ = libc.usleep(c_uint(microseconds))


@always_inline
def getpid() -> Int:
    """Thin wrapper around POSIX ``getpid(2)``."""
    return Int(libc.getpid())
