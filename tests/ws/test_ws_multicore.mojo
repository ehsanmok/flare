"""Smoke test for multi-worker :meth:`flare.ws.WsServer.serve(handler, num_workers=N)`.

Forks a child running ``WsServer.serve(echo_handler, num_workers=4)``
on an OS-assigned loopback port, opens 4 concurrent ``WsClient``
echoes in a loop from the parent (one per round), and verifies the
round-trip works end-to-end. The kernel hashes the new 4-tuples
across the SO_REUSEPORT listener set, so the test exercises the
fan-out path without needing per-worker observation.

The "concurrent" part is sequential here on purpose: spawning
multiple ``WsClient`` from a single Mojo thread is enough to
prove the multi-worker server's accept loops are all live; a
proper concurrency test would need ``pthread`` plumbing on the
client side that flare doesn't ship.
"""

from std.testing import assert_equal, assert_true

from flare.net import SocketAddr
from flare.utils import (
    SIGKILL,
    exit,
    fork,
    kill,
    usleep,
    waitpid,
)
from flare.ws import WsClient, WsConnection, WsOpcode, WsServer


def _echo(mut conn: WsConnection) raises:
    """Simplest possible WS handler: echo every text frame back.

    Signature matches :meth:`flare.ws.WsServer.serve`'s
    ``def(mut WsConnection) raises thin -> None`` exactly --
    ``mut`` so the body can call ``conn.recv()`` /
    ``conn.send_text()`` (both ``mut self``).
    """
    while True:
        var frame = conn.recv()
        if frame.opcode == WsOpcode.CLOSE:
            break
        if frame.opcode == WsOpcode.TEXT:
            conn.send_text(frame.text_payload())


def test_ws_multicore_serve_4_workers_echo_round_trip() raises:
    """Spawn a 4-worker WsServer, drive 4 sequential WsClient echoes
    against it, and verify each round-trip."""
    var srv = WsServer.bind(SocketAddr.localhost(0))
    var port = srv.local_addr().port
    # Drop the plain-bound listener before the fork. The child's
    # ``serve(num_workers=4)`` rebinds this port with SO_REUSEPORT, and
    # Linux refuses that while any socket without SO_REUSEPORT still holds
    # the port. A parent copy left open across the fork makes the child's
    # bind raise AddressInUse whenever it gets there first, and the
    # client's connect then lands in a backlog nothing accepts. The cached
    # ``local_addr`` above is what the child rebinds.
    srv.close()

    var pid = fork()
    if pid == 0:
        try:
            srv.serve(_echo, num_workers=4)
        except:
            pass
        exit()
    usleep(300_000)

    var url = String("ws://127.0.0.1:") + String(Int(port)) + String("/")
    var raised = False
    var n_echoed = 0
    try:
        for i in range(4):
            with WsClient.connect(url) as c:
                var msg = String("hello-") + String(i)
                c.send_text(msg)
                var f = c.recv()
                assert_equal(f.opcode, WsOpcode.TEXT)
                assert_equal(f.text_payload(), msg)
                n_echoed += 1
    except:
        raised = True

    _ = kill(pid, SIGKILL)
    waitpid(pid)
    assert_true(not raised, "WsClient round-trip raised")
    assert_equal(n_echoed, 4)


def main() raises:
    test_ws_multicore_serve_4_workers_echo_round_trip()
    print("test_ws_multicore: 1 passed")
