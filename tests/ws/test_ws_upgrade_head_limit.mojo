"""The WebSocket upgrade head is read under the same 8 KiB cap as HTTP/1.1.

``WsServer`` reads the HTTP/1.1 upgrade request line by line before any
framing exists, so the head is the one place a WebSocket peer can ask the
server to buffer without limit: a request line that never ends, or an
endless run of short header lines, grows the reader's buffers without
bound. The head is bounded like the HTTP/1.1 ``max_header_size``: past the
cap the handshake is refused with ``431 Request Header Fields Too Large``
and the connection is closed, while a head just under the cap upgrades
normally. A peer that hangs up mid-head is a closed connection, not the
blank line that ends the headers.

Each test forks a real ``WsServer`` on an ephemeral port and drives it
with a raw ``TcpStream`` client, because the refusal bytes are written by
the serve loop, not by the handshake reader.
"""

from std.testing import TestSuite, assert_equal, assert_raises, assert_true

from flare.net import SocketAddr
from flare.tcp import TcpStream
from flare.utils import SIGKILL, exit, fork, kill, usleep, waitpid
from flare.ws import WsConnection, WsFrame, WsHandler, WsOpcode, WsServer
from flare.ws.server import _read_upgrade_request


comptime _HEAD_CAP: Int = 8192
"""The upgrade-head cap, matching the HTTP/1.1 ``max_header_size`` bound
in ``docs/security.md``."""


@fieldwise_init
struct _Echo(Copyable, WsHandler):
    """Echoes every text frame back, so a completed upgrade is observable
    from the client side of the socket."""

    def on_connection(mut self, mut conn: WsConnection) raises:
        while True:
            var frame = conn.recv()
            if frame.opcode == WsOpcode.CLOSE:
                break
            if frame.opcode == WsOpcode.TEXT:
                conn.send_text(frame.text_payload())


@fieldwise_init
struct _ForkedServer(Movable):
    """A ``WsServer`` serving echoes in a forked child."""

    var pid: Int
    var port: UInt16


@fieldwise_init
struct _FloodOutcome(Movable):
    """What a head flood produced: the server's status line (empty when it
    never answered) and how many bytes were sent before that."""

    var status: String
    var sent: Int


def _start_echo_server() raises -> _ForkedServer:
    """Bind a ``WsServer`` on an ephemeral port and serve it in a child.

    The child owns the listener from the fork on; the parent drops its
    copy so the only descriptor the child holds is the one it serves.
    """
    var srv = WsServer.bind(SocketAddr.localhost(0))
    var port = srv.local_addr().port
    var pid = fork()
    if pid == 0:
        try:
            srv.serve[_Echo](_Echo())
        except:
            pass
        exit()
    srv.close()
    usleep(200_000)
    return _ForkedServer(pid, port)


def _stop_server(pid: Int):
    """Kill the forked server and reap it."""
    _ = kill(pid, SIGKILL)
    waitpid(pid)


def _append(mut out: List[UInt8], s: String):
    for b in s.as_bytes():
        out.append(b)


def _fill(ch: UInt8, n: Int) -> List[UInt8]:
    var out = List[UInt8](capacity=n)
    for _ in range(n):
        out.append(ch)
    return out^


def _upgrade_head() -> List[UInt8]:
    """A valid upgrade head without the final blank line."""
    var out = List[UInt8]()
    _append(
        out,
        "GET / HTTP/1.1\r\n"
        + "Host: localhost\r\n"
        + "Upgrade: websocket\r\n"
        + "Connection: Upgrade\r\n"
        + "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        + "Sec-WebSocket-Version: 13\r\n",
    )
    return out^


def _read_some(mut s: TcpStream, buf: List[UInt8]) raises -> Int:
    """One ``read`` under the stream's current timeout.

    Returns the byte count, 0 on EOF, -1 on a timeout (nothing yet) and
    -2 on any other error (a peer that reset the connection).
    """
    try:
        return s.read(buf.unsafe_ptr(), 256)
    except e:
        if String(e).startswith("Timeout"):
            return -1
        return -2


def _read_line(mut s: TcpStream, timeout_ms: Int) raises -> String:
    """Read one CRLF-terminated line from the server.

    Returns whatever arrived before the line ended: a reset after bytes
    arrived still returns them, because a server that answers and then
    drops the connection with data still in flight has already said what
    it came to say. Nothing at all arrives as the empty string.
    """
    s.set_recv_timeout(timeout_ms)
    var acc = String(capacity_bytes=128)
    var buf = List[UInt8](capacity=256)
    buf.resize(256, 0)
    while True:
        var n = _read_some(s, buf)
        if n <= 0:
            return acc^
        for i in range(n):
            var c = buf[i]
            if c == 13:
                continue
            if c == 10:
                return acc^
            acc += chr(Int(c))


def _drain_to_blank_line(mut s: TcpStream, timeout_ms: Int) raises:
    """Read response lines until the blank one ends the head."""
    while True:
        var line = _read_line(s, timeout_ms)
        if line.byte_length() == 0:
            return


def _peer_hung_up(mut s: TcpStream) raises -> Bool:
    """Whether the server closed the connection.

    Reads until EOF or reset; a timeout means the connection is still
    open, which is exactly what this helper exists to detect.
    """
    s.set_recv_timeout(1000)
    var buf = List[UInt8](capacity=256)
    buf.resize(256, 0)
    while True:
        var n = _read_some(s, buf)
        if n == 0 or n == -2:
            return True
        if n == -1:
            return False


def _flood_for_answer(
    mut c: TcpStream,
    first: List[UInt8],
    chunk: List[UInt8],
    max_chunks: Int,
) raises -> _FloodOutcome:
    """Send ``first`` then up to ``max_chunks`` copies of ``chunk``,
    polling briefly for an answer between chunks.

    Returns the server's status line (empty when it never answered) and
    how many bytes were sent before that. A write that fails mid-flood
    means the server hung up; its answer is read next.
    """
    var sent = len(first)
    c.write_all(Span[UInt8, _](first))
    var acc = List[UInt8]()
    var buf = List[UInt8](capacity=256)
    buf.resize(256, 0)
    for _ in range(max_chunks):
        c.set_recv_timeout(50)
        var n = _read_some(c, buf)
        if n > 0:
            for i in range(n):
                acc.append(buf[i])
            break
        try:
            c.write_all(Span[UInt8, _](chunk))
        except:
            break
        sent += len(chunk)
    if len(acc) == 0:
        return _FloodOutcome(String(""), sent)
    # Drain the rest of the status line with a generous timeout.
    c.set_recv_timeout(2000)
    while True:
        var n = _read_some(c, buf)
        if n <= 0:
            break
        for i in range(n):
            acc.append(buf[i])
        var m = len(acc)
        if m >= 1 and acc[m - 1] == 10:
            break
    var status = String(capacity_bytes=len(acc))
    for i in range(len(acc)):
        if acc[i] == 13 or acc[i] == 10:
            break
        status += chr(Int(acc[i]))
    return _FloodOutcome(status^, sent)


def test_overlong_request_line_refused_with_431() raises:
    """A request line that never ends must be cut off at the head cap.

    The client sends ``GET / HTTP/1.1`` and then a run of bytes with no
    CR/LF, far past the cap, and keeps its write side open: the server
    must answer on its own and close, not keep reading.
    """
    var srv = _start_echo_server()
    try:
        var c = TcpStream.connect(SocketAddr.localhost(srv.port))
        var head = List[UInt8]()
        _append(head, "GET / HTTP/1.1\r\n")
        var flood = _fill(UInt8(65), _HEAD_CAP * 2)
        for b in flood:
            head.append(b)
        c.write_all(Span[UInt8, _](head))

        var line = _read_line(c, 3000)
        assert_true(
            line.startswith("HTTP/1.1 431"),
            "expected 431 for an over-cap upgrade head, got: '" + line + "'",
        )
        assert_true(_peer_hung_up(c), "server must close after the 431")
        c.close()
    finally:
        _stop_server(srv.pid)


def test_overlong_header_line_refused_with_431() raises:
    """A single header line far past the cap must be refused the same way
    as an overlong request line."""
    var srv = _start_echo_server()
    try:
        var c = TcpStream.connect(SocketAddr.localhost(srv.port))
        var head = _upgrade_head()
        _append(head, "X-Pad: ")
        var pad = _fill(UInt8(97), _HEAD_CAP)
        for b in pad:
            head.append(b)
        _append(head, "\r\n")
        c.write_all(Span[UInt8, _](head))

        var line = _read_line(c, 3000)
        assert_true(
            line.startswith("HTTP/1.1 431"),
            "expected 431 for an over-cap upgrade head, got: '" + line + "'",
        )
        assert_true(_peer_hung_up(c), "server must close after the 431")
        c.close()
    finally:
        _stop_server(srv.pid)


def test_endless_short_header_lines_refused_with_431() raises:
    """An endless run of short header lines must be refused too.

    Each line is small; the head as a whole grows past the cap.
    """
    var srv = _start_echo_server()
    try:
        var c = TcpStream.connect(SocketAddr.localhost(srv.port))
        var head = _upgrade_head()
        for _ in range(1200):
            _append(head, "X-Pad: a\r\n")
        c.write_all(Span[UInt8, _](head))

        var line = _read_line(c, 3000)
        assert_true(
            line.startswith("HTTP/1.1 431"),
            "expected 431 for an over-cap upgrade head, got: '" + line + "'",
        )
        assert_true(_peer_hung_up(c), "server must close after the 431")
        c.close()
    finally:
        _stop_server(srv.pid)


def test_head_flood_answered_before_it_ends() raises:
    """The server stops buffering near the cap instead of swallowing a
    whole flood.

    A flood of short header lines far larger than the cap must be
    answered while it is still in flight, with only cap-sized bytes
    consumed -- the reader may not buffer the entire flood before
    refusing.
    """
    var srv = _start_echo_server()
    try:
        var c = TcpStream.connect(SocketAddr.localhost(srv.port))
        var line_bytes = List[UInt8]()
        _append(line_bytes, "X-Pad: aaaa\r\n")
        var chunk = List[UInt8](capacity=4096)
        while len(chunk) < 4096:
            chunk.extend(Span[UInt8, _](line_bytes))
        var out = _flood_for_answer(c, _upgrade_head(), chunk, 64)
        assert_true(
            out.status.startswith("HTTP/1.1 431"),
            "expected 431 while the head flood was still in flight, got: '"
            + out.status
            + "'",
        )
        assert_true(
            out.sent <= _HEAD_CAP * 4,
            "the server consumed "
            + String(out.sent)
            + " bytes of head before answering; the cap is 8 KiB",
        )
        c.close()
    finally:
        _stop_server(srv.pid)


def test_head_just_under_the_cap_still_upgrades() raises:
    """A valid upgrade whose head is just under the cap must complete.

    The bound must refuse oversized heads, not heads that merely approach
    it: the 101 and a frame echo prove the handshake went through.
    """
    var srv = _start_echo_server()
    try:
        var c = TcpStream.connect(SocketAddr.localhost(srv.port))
        var head = _upgrade_head()
        # "X-Pad: <pad>\r\n" plus the final blank line, sized so the
        # whole head lands 64 bytes under the cap.
        var target = _HEAD_CAP - 64
        var pad = _fill(UInt8(97), target - len(head) - 11)
        _append(head, "X-Pad: ")
        for b in pad:
            head.append(b)
        _append(head, "\r\n\r\n")
        assert_equal(len(head), target)
        c.write_all(Span[UInt8, _](head))

        var line = _read_line(c, 3000)
        assert_true(
            line.startswith("HTTP/1.1 101"),
            "expected 101 for a head just under the cap, got: " + line,
        )
        _drain_to_blank_line(c, 3000)

        # The upgrade is real: a masked text frame comes back echoed.
        var wire = WsFrame.text("hi").encode(mask=True)
        c.write_all(Span[UInt8, _](wire))
        var echo = List[UInt8](capacity=4)
        echo.resize(4, 0)
        c.read_exact(echo.unsafe_ptr(), 4)
        assert_equal(Int(echo[0]), 0x81)
        assert_equal(Int(echo[1]), 2)
        assert_equal(Int(echo[2]), 104)  # 'h'
        assert_equal(Int(echo[3]), 105)  # 'i'
        c.close()
    finally:
        _stop_server(srv.pid)


def test_peer_close_mid_head_ends_the_handshake() raises:
    """EOF before the blank line must end the handshake, not finish it.

    A peer that sends a valid head's worth of headers and then hangs up
    has closed the connection; the reader must not treat the EOF as the
    empty line that terminates the headers and hand a half-dead socket
    to the handler as an upgraded connection.
    """
    var srv = WsServer.bind(SocketAddr.localhost(0))
    var port = srv.local_addr().port
    var c = TcpStream.connect(SocketAddr.localhost(port))
    var server_stream = srv._listener.accept()
    c.write_all(Span[UInt8, _](_upgrade_head()))
    c.shutdown_write()
    with assert_raises():
        _ = _read_upgrade_request(server_stream)

    c.close()
    srv.close()


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
