"""Session tickets on ``HttpServer.bind_tls``.

A server bound with a certificate and key starts with session tickets off,
matching ``TlsServerConfig``'s off-by-default policy: a TLS 1.3 handshake
receives no NewSessionTicket, so the client captures no session and a
follow-up connection does a full handshake. Opting in through
``TlsServerConfig`` still issues tickets and resumes them.
"""

from std.memory import stack_allocation
from std.testing import TestSuite, assert_false, assert_true

from flare.http import HttpServer, Request, Response, ok
from flare.net import IpAddr, SocketAddr
from flare.tls import TlsConfig, TlsServerConfig, TlsSession, TlsStream
from flare.utils import SIGKILL, exit, fork, kill, usleep, waitpid

comptime _CA: String = "tests/certs/ca.crt"
comptime _CRT: String = "tests/certs/server.crt"
comptime _KEY: String = "tests/certs/server.key"

comptime _CLOSE_REQUEST: String = (
    "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
)
comptime _KEEPALIVE_REQUEST: String = (
    "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"
)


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


def _stop(pid: Int):
    _ = kill(pid, SIGKILL)
    waitpid(pid)


def _send(mut s: TlsStream, request: String) raises:
    s.write_all(Span[UInt8, _](List[UInt8](request.as_bytes())))


def _read_once(mut s: TlsStream) raises -> Bool:
    """Read one response and report whether it is a 200."""
    var buf = stack_allocation[4096, UInt8]()
    var n: Int
    try:
        n = s.read(buf, 4096)
    except:
        return False
    if n <= 0:
        return False
    return "HTTP/1.1 200" in String(
        unsafe_from_utf8=Span[UInt8, _](unsafe_ptr=buf, length=n)
    )


def _get(mut s: TlsStream, drain: Bool) raises -> Bool:
    """Complete a GET (draining: two GETs) on ``s``.

    Draining reads until the server closes, which guarantees that every
    record sent before its FIN (including a NewSessionTicket interleaved
    with the response) has been processed. The replay path keeps the
    connection open and reads twice, so a ticket sent after the first
    response is processed; a session captured after an unclean EOF does
    not resume.
    """
    if drain:
        _send(s, _CLOSE_REQUEST)
        var acc = List[UInt8]()
        var tmp = stack_allocation[4096, UInt8]()
        while True:
            var n: Int
            try:
                n = s.read(tmp, 4096)
            except:
                break
            if n <= 0:
                break
            for i in range(n):
                acc.append(tmp[unsafe_offset=i])
        return "HTTP/1.1 200" in String(unsafe_from_utf8=Span[UInt8, _](acc))
    _send(s, _KEEPALIVE_REQUEST)
    var ok = _read_once(s)
    _send(s, _KEEPALIVE_REQUEST)
    return _read_once(s) and ok


def _capture(port: UInt16, cfg: TlsConfig, drain: Bool) raises -> TlsSession:
    """Connect once, complete a GET, and return the captured session."""
    var s = TlsStream.connect("localhost", port, cfg)
    if not _get(s, drain):
        raise Error("connection did not get a 200")
    var session = s.session()
    s.close()
    return session^


def _resume_attempt(
    port: UInt16, cfg: TlsConfig, var session: TlsSession
) raises -> Bool:
    """Offer ``session`` to a second connection; whether it resumed."""
    var s = TlsStream.connect_resumed("localhost", port, cfg, session^)
    var resumed = s.was_session_reused()
    if not _get(s, drain=False):
        raise Error("resumption connection did not get a 200")
    s.close()
    return resumed


def _probe(var srv: HttpServer, drain: Bool) raises -> Tuple[Bool, Bool]:
    """Serve ``srv`` and run one connect/capture/resume probe.

    Returns ``(a session was issued, the replay resumed)``.
    """
    var t = _serve(srv^)
    var failure = String("")
    var issued = True
    var resumed = True
    try:
        var cfg = TlsConfig(ca_bundle=_CA)
        var session = _capture(t[1], cfg, drain)
        issued = session.session_addr() != 0
        resumed = _resume_attempt(t[1], cfg, session^)
    except e:
        failure = String(e)
    _stop(t[0])
    if failure != "":
        raise Error(failure)
    return (issued, resumed)


def test_cert_and_key_bind_issues_no_session() raises:
    """A certificate/key server sends no NewSessionTicket, so the client
    that drains the connection captures no session."""
    var t = _probe(
        HttpServer.bind_tls(
            SocketAddr(IpAddr.parse("127.0.0.1"), UInt16(0)), _CRT, _KEY
        ),
        drain=True,
    )
    assert_false(t[0], "a session was issued with session tickets off")


def test_cert_and_key_bind_does_not_resume() raises:
    """A session captured from a certificate/key server is not accepted
    again; the second connection does a full handshake."""
    var t = _probe(
        HttpServer.bind_tls(
            SocketAddr(IpAddr.parse("127.0.0.1"), UInt16(0)), _CRT, _KEY
        ),
        drain=False,
    )
    assert_false(t[1], "a second connection resumed a session")


def test_config_bind_default_issues_no_session() raises:
    """A server bound from a default ``TlsServerConfig`` keeps the
    off-by-default policy."""
    var t = _probe(
        HttpServer.bind_tls(
            SocketAddr(IpAddr.parse("127.0.0.1"), UInt16(0)),
            TlsServerConfig(_CRT, _KEY),
        ),
        drain=True,
    )
    assert_false(t[0], "a session was issued with session tickets off")
    assert_false(t[1], "a second connection resumed a session")


def test_config_bind_with_tickets_enabled_resumes() raises:
    """Control: opting in through ``TlsServerConfig`` still issues a
    ticket and resumes it."""
    var t = _probe(
        HttpServer.bind_tls(
            SocketAddr(IpAddr.parse("127.0.0.1"), UInt16(0)),
            TlsServerConfig(_CRT, _KEY, enable_session_tickets=True),
        ),
        drain=False,
    )
    assert_true(t[0], "an opted-in server issued no session")
    assert_true(t[1], "an opted-in server did not resume")


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
