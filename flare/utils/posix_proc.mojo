"""POSIX process-control helpers thin-wrapped over ``external_call``."""

from std.ffi import c_int, external_call


# ── Signal numbers ──────────────────────────────────────────────────────────

comptime SIGKILL: Int = 9
"""POSIX ``SIGKILL`` signal number."""

comptime SIGTERM: Int = 15
"""POSIX ``SIGTERM`` signal number."""

comptime SIGINT: Int = 2
"""POSIX ``SIGINT`` signal number. Same shape as ``Ctrl-C`` from a terminal; can be caught."""


# ── Process control ────────────────────────────────────────────────────────


@always_inline
def fork() -> Int:
    """Thin wrapper around POSIX ``fork(2)``."""
    return Int(external_call["fork", c_int]())


@always_inline
def waitpid(pid: Int):
    """Thin wrapper around POSIX ``waitpid(2)`` with ``status=NULL`` and ``options=0``.
    """
    _ = external_call["waitpid", c_int](c_int(pid), 0, c_int(0))


@always_inline
def kill(pid: Int, sig: Int) -> Int:
    """Thin wrapper around POSIX ``kill(2)``."""
    if pid <= 0:
        return -1
    return Int(external_call["kill", c_int](c_int(pid), c_int(sig)))


@always_inline
def exit(code: Int = 0):
    """Thin wrapper around POSIX ``_exit(2)``."""
    _ = external_call["_exit", c_int](c_int(code))


@always_inline
def usleep(microseconds: Int):
    """Thin wrapper around POSIX ``usleep(3)``."""
    _ = external_call["usleep", c_int](c_int(microseconds))


@always_inline
def getpid() -> Int:
    """Thin wrapper around POSIX ``getpid(2)``."""
    return Int(external_call["getpid", c_int]())
