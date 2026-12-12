"""TLS session tickets are opt-in, on every server path.

A TLS 1.3 server can hand a client a session ticket (RFC 8446 §4.6.1) so
a later connection resumes instead of repeating the certificate exchange
and key derivation. flare keeps that off unless asked: every server
context, including the certificate/key form of ``HttpServer.bind_tls``,
starts with tickets and the server session cache disabled.

This example runs both paths against a loopback server and reports what
the client saw:

1. a certificate/key bind issues no ticket and nothing resumes;
2. ``TlsServerConfig(enable_session_tickets=True)`` issues a ticket and
   the second connection resumes.

Run:
    pixi run example-session-tickets
"""

from std.memory import stack_allocation

from flare.http import HttpServer, Request, Response, ok
from flare.net import IpAddr, SocketAddr
from flare.tls import TlsConfig, TlsServerConfig, TlsStream
from flare.utils import SIGKILL, exit, fork, kill, usleep, waitpid

comptime _CA: String = "tests/certs/ca.crt"
comptime _CRT: String = "tests/certs/server.crt"
comptime _KEY: String = "tests/certs/server.key"
comptime _GET: String = "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"


def _hello(req: Request) raises -> Response:
    return ok("hello")


def _serve(var srv: HttpServer) raises -> Tuple[Int, UInt16]:
    """Fork a child that serves ``srv`` and return ``(pid, port)``."""
    var port = UInt16(srv.local_addr().port)
    var pid = fork()
    if pid == 0:
        try:
            srv.serve(_hello)
        except:
            pass
        exit()
    usleep(300000)
    return (pid, port)


def _get_twice(mut s: TlsStream) raises -> Bool:
    """Send two requests; the second read lets a TLS 1.3 ticket land."""
    for _ in range(2):
        s.write_all(Span[UInt8, _](List[UInt8](_GET.as_bytes())))
        var buf = stack_allocation[4096, UInt8]()
        var n = s.read(buf, 4096)
        if n <= 0:
            return False
        if "HTTP/1.1 200" not in String(
            unsafe_from_utf8=Span[UInt8, _](unsafe_ptr=buf, length=n)
        ):
            return False
    return True


def _probe(var srv: HttpServer) raises -> Tuple[Bool, Bool]:
    """Serve ``srv`` and return ``(a session was issued, it resumed)``."""
    var server = _serve(srv^)
    var failure = String("")
    var issued = False
    var resumed = False
    try:
        var cfg = TlsConfig(ca_bundle=_CA)
        var s = TlsStream.connect("localhost", server[1], cfg)
        if not _get_twice(s):
            raise Error("the first connection did not get a 200")
        var session = s.session()
        issued = session.session_addr() != 0
        s.close()
        if issued:
            var again = TlsStream.connect_resumed(
                "localhost", server[1], cfg, session^
            )
            resumed = again.was_session_reused()
            again.close()
    except e:
        failure = String(e)
    _ = kill(server[0], SIGKILL)
    waitpid(server[0])
    if failure != "":
        raise Error(failure)
    return (issued, resumed)


def main() raises:
    print("=== flare example -- TLS session tickets ===")
    print()

    var cert_key = HttpServer.bind_tls(
        SocketAddr(IpAddr.parse("127.0.0.1"), UInt16(0)), _CRT, _KEY
    )
    var off = _probe(cert_key^)
    print("certificate/key bind:")
    print("  session issued:", "yes" if off[0] else "no")
    print("  session resumed:", "yes" if off[1] else "no")

    var config = HttpServer.bind_tls(
        SocketAddr(IpAddr.parse("127.0.0.1"), UInt16(0)),
        TlsServerConfig(_CRT, _KEY, enable_session_tickets=True),
    )
    var on = _probe(config^)
    print("TlsServerConfig(enable_session_tickets=True):")
    print("  session issued:", "yes" if on[0] else "no")
    print("  session resumed:", "yes" if on[1] else "no")
    print()

    if off[0] or off[1]:
        raise Error("a certificate/key bind issued or resumed a session")
    if not on[0] or not on[1]:
        raise Error("an opted-in server did not issue and resume a session")
    print("=== Example complete ===")
