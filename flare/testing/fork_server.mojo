"""Fork-and-serve helpers for cookbook examples and integration tests."""

from flare.http import Handler, HttpServer, Request, Response
from flare.utils import (
    SIGKILL,
    exit,
    fork,
    kill,
    usleep,
    waitpid,
)


def fork_server(
    var srv: HttpServer,
    handler: def(Request) raises thin -> Response,
    startup_us: Int = 150_000,
) raises -> Int:
    """Fork a child, run ``srv.serve(handler)`` in it, return the child PID to the parent after a brief startup wait.
    """
    var pid = fork()
    if pid < 0:
        # It returned -1 to the caller, whose kill_forked_server(-1) then
        # sent SIGKILL to every process the user could signal.
        raise Error("fork_server: fork() failed")
    if pid == 0:
        try:
            srv.serve(handler)
        except:
            pass
        exit()
    usleep(startup_us)
    return pid


def fork_server[
    H: Handler
](
    var srv: HttpServer,
    var handler: H,
    startup_us: Int = 150_000,
) raises -> Int:
    """Fork-and-serve overload for ``Handler``-struct shapes."""
    var pid = fork()
    if pid < 0:
        # It returned -1 to the caller, whose kill_forked_server(-1) then
        # sent SIGKILL to every process the user could signal.
        raise Error("fork_server: fork() failed")
    if pid == 0:
        try:
            srv.serve(handler^)
        except:
            pass
        exit()
    usleep(startup_us)
    return pid


def kill_forked_server(pid: Int):
    """SIGKILL a forked-server child and ``waitpid`` for it."""
    if pid <= 0:
        return
    _ = kill(pid, SIGKILL)
    waitpid(pid)
