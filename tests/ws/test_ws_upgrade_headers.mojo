"""Opening-handshake decisions over the header fields (RFC 6455 sec 4.2).

Both Upgrade readers apply one rule: ``GET`` over HTTP/1.1, an
``Upgrade`` field with the ``websocket`` token, a ``Connection`` field
with the ``upgrade`` token, exactly one ``Sec-WebSocket-Key`` that is
base64 of 16 bytes, and exactly one ``Sec-WebSocket-Version`` of 13.
When it fails, the request is served as ordinary HTTP; a supported key
with a version other than 13 is answered 426 with the version the
server speaks. A repeated ``Origin`` keeps the last value.

These tests drive the rule directly, on the standalone parser (which
also returns ``Origin``) and through a real reactor server, including
the order in which the version check and the key check are applied.
"""

from std.testing import TestSuite, assert_equal, assert_false, assert_true

from flare.http import (
    HttpServer,
    Request,
    Response,
    ServerConfig,
    WsUpgrade,
)
from flare.net import SocketAddr
from flare.tcp import TcpStream
from flare.utils import SIGKILL, exit, fork, kill, usleep, waitpid
from flare.ws import WsFrame
from flare.ws.client import WsMessage
from flare.ws.server import (
    _parse_ws_upgrade_bytes,
    _ws_handshake_problem,
)
from flare.ws.server_reactor import WsReactorHandler, WsSession


comptime _KEY = "dGhlIHNhbXBsZSBub25jZQ=="


# ── The shared rule as a pure function of the collected fields ───────────────


def _problem(
    method: String,
    version: String,
    upgrades: List[String],
    connections: List[String],
    keys: List[String],
    versions: List[String],
) -> String:
    return _ws_handshake_problem(
        method, version, upgrades, connections, keys, versions
    )


def _one(v: String) -> List[String]:
    var out = List[String]()
    out.append(v)
    return out^


def test_the_rule_is_a_pure_function_of_the_fields() raises:
    var up = _one("websocket")
    var cn = _one("keep-alive, Upgrade")
    var ks = _one(_KEY)
    var vs = _one("13")
    assert_equal(_problem("GET", "HTTP/1.1", up, cn, ks, vs), "")

    var empty = List[String]()
    assert_true(_problem("GET", "HTTP/1.1", empty, cn, ks, vs) != "")
    assert_true(_problem("GET", "HTTP/1.1", up, empty, ks, vs) != "")
    assert_true(_problem("POST", "HTTP/1.1", up, cn, ks, vs) != "")
    assert_true(_problem("GET", "HTTP/1.0", up, cn, ks, vs) != "")
    assert_true(_problem("GET", "HTTP/1.1", up, cn, empty, vs) != "")
    assert_true(_problem("GET", "HTTP/1.1", up, cn, ks, empty) != "")


def test_connection_and_upgrade_are_tokens() raises:
    var cn = _one("noupgrade")
    assert_true(
        _problem(
            "GET", "HTTP/1.1", _one("websocket"), cn, _one(_KEY), _one("13")
        )
        != ""
    )
    cn = _one("keep-alive,Upgrade")
    assert_equal(
        _problem(
            "GET", "HTTP/1.1", _one("websocket"), cn, _one(_KEY), _one("13")
        ),
        "",
    )
    assert_equal(
        _problem(
            "GET",
            "HTTP/1.1",
            _one("h2c, websocket"),
            _one("Upgrade"),
            _one(_KEY),
            _one("13"),
        ),
        "",
    )


def test_key_and_version_appear_exactly_once() raises:
    var up = _one("websocket")
    var cn = _one("Upgrade")
    var two_keys = List[String]()
    two_keys.append(_KEY)
    two_keys.append("AAAAAAAAAAAAAAAAAAAAAA==")
    assert_true(_problem("GET", "HTTP/1.1", up, cn, two_keys, _one("13")) != "")

    var two_versions = List[String]()
    two_versions.append("13")
    two_versions.append("13")
    assert_true(
        _problem("GET", "HTTP/1.1", up, cn, _one(_KEY), two_versions) != ""
    )


def test_a_version_problem_is_reported_last_with_its_prefix() raises:
    var up = _one("websocket")
    var cn = _one("Upgrade")
    var v8 = _one("8")
    var msg = _problem("GET", "HTTP/1.1", up, cn, _one(_KEY), v8)
    assert_true(msg.startswith("unsupported Sec-WebSocket-Version"), msg)
    # A missing key is reported before the version.
    var empty = List[String]()
    var both = _problem("GET", "HTTP/1.1", up, cn, empty, v8)
    assert_false(both.startswith("unsupported Sec-WebSocket-Version"), both)


def test_key_is_base64_of_sixteen_bytes() raises:
    var up = _one("websocket")
    var cn = _one("Upgrade")
    for bad in [
        "x",
        "",
        "AAAAAAAAAAAAAAAAAAAA",
        "AAAAAAAAAAAAAAAAAAAAAAAAAA==",
        "not base64 at all!!",
        "AAAAAAAAAAAAAAAAAAAAAA=",
    ]:
        var ks = _one(bad)
        assert_true(
            _problem("GET", "HTTP/1.1", up, cn, ks, _one("13")) != "",
            "accepted key: '" + bad + "'",
        )


# ── Standalone parser: retained fields ──────────────────────────────────────


def _request(
    extra: String,
    key: String = _KEY,
    ws_version: String = "13",
    method: String = "GET",
    version: String = "HTTP/1.1",
    connection: String = "Connection: Upgrade",
) -> String:
    return (
        method
        + " /chat "
        + version
        + "\r\nHost: localhost\r\nUpgrade: websocket\r\n"
        + connection
        + "\r\nSec-WebSocket-Key: "
        + key
        + "\r\nSec-WebSocket-Version: "
        + ws_version
        + "\r\n"
        + extra
        + "\r\n"
    )


def _parse(raw: String) raises:
    var b = List[UInt8](raw.as_bytes())
    _ = _parse_ws_upgrade_bytes(Span[UInt8, _](b))


def test_standalone_parser_keeps_the_last_origin() raises:
    var raw = _request("Origin: https://first\r\nOrigin: https://second\r\n")
    var b = List[UInt8](raw.as_bytes())
    var up = _parse_ws_upgrade_bytes(Span[UInt8, _](b))
    assert_equal(up.origin, "https://second")
    assert_equal(up.key, _KEY)


def test_standalone_parser_accepts_one_origin_case_insensitively() raises:
    var raw = _request("ORIGIN:   https://one.example  \r\n")
    var b = List[UInt8](raw.as_bytes())
    var up = _parse_ws_upgrade_bytes(Span[UInt8, _](b))
    assert_equal(up.origin, "https://one.example")


def test_standalone_parser_reports_absent_origin_as_empty() raises:
    var raw = _request("")
    var b = List[UInt8](raw.as_bytes())
    var up = _parse_ws_upgrade_bytes(Span[UInt8, _](b))
    assert_equal(up.origin, "")


def test_standalone_parser_refuses_duplicate_key_and_version() raises:
    var duplicate_key = _request(
        "Sec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n"
    )
    var raised = 0
    try:
        _parse(duplicate_key)
    except:
        raised += 1
    var duplicate_version = _request("Sec-WebSocket-Version: 13\r\n")
    try:
        _parse(duplicate_version)
    except:
        raised += 1
    assert_equal(raised, 2)


# ── Reactor: the same rule over a live upgrade ──────────────────────────────


@fieldwise_init
struct _OriginReport(Copyable, WsReactorHandler):
    """Sends the ``Origin`` the handshake reader handed the session."""

    var unused: Int

    def on_open(mut self, mut ws: WsSession) raises:
        ws.send_text("origin:" + ws.origin)

    def on_message(mut self, mut ws: WsSession, var _msg: WsMessage) raises:
        pass

    def on_close(mut self, mut ws: WsSession, code: Int):
        pass


def _http(req: Request) raises -> Response:
    var r = Response(200)
    r.body = List[UInt8]("plain-http".as_bytes())
    return r^


def _serve() raises -> Tuple[Int, UInt16]:
    var cfg = ServerConfig()
    cfg.ws = WsUpgrade.on_reactor(_OriginReport(0), idle_timeout_ms=30_000)
    var srv = HttpServer.bind(SocketAddr.localhost(0), cfg^)
    var port = UInt16(srv.local_addr().port)
    var pid = fork()
    if pid == 0:
        try:
            srv.serve(_http)
        except:
            pass
        exit()
    usleep(300_000)
    return (pid, port)


def _head_end(buf: List[UInt8]) -> Int:
    """Index of the CR starting the blank line, or -1."""
    for i in range(len(buf) - 3):
        if (
            buf[i] == 13
            and buf[i + 1] == 10
            and buf[i + 2] == 13
            and buf[i + 3] == 10
        ):
            return i
    return -1


def _read_101_and_frame(
    port: UInt16, request: String
) raises -> Tuple[String, String]:
    """Send ``request``, return the 101 header block and the first frame."""
    var c = TcpStream.connect(SocketAddr.localhost(port))
    c.set_recv_timeout(5000)
    c.write_all(Span[UInt8, _](request.as_bytes()))
    var buf = List[UInt8]()
    var tmp = List[UInt8](capacity=4096)
    tmp.resize(4096, 0)
    while True:
        var end = _head_end(buf)
        if end >= 0:
            try:
                var r = WsFrame.decode_one(
                    Span[UInt8, _](buf)[end + 4 : len(buf)]
                )
                var frame = r^.take_frame()
                var head = String(
                    unsafe_from_utf8=Span[UInt8, _](buf)[: end + 4]
                )
                var payload = frame.text_payload()
                c.close()
                return (head, payload)
            except:
                pass
        var n = c.read(tmp.unsafe_ptr(), len(tmp))
        if n <= 0:
            break
        for i in range(n):
            buf.append(tmp[i])
    c.close()
    raise Error(
        "no 101 plus frame; got: "
        + String(unsafe_from_utf8=Span[UInt8, _](buf))
    )


def _read_http(port: UInt16, request: String, stop_at: String) raises -> String:
    var c = TcpStream.connect(SocketAddr.localhost(port))
    c.set_recv_timeout(5000)
    c.write_all(Span[UInt8, _](request.as_bytes()))
    var out = String("")
    var tmp = List[UInt8](capacity=4096)
    tmp.resize(4096, 0)
    var rounds = 0
    while rounds < 64:
        rounds += 1
        var n = c.read(tmp.unsafe_ptr(), len(tmp))
        if n <= 0:
            break
        for i in range(n):
            out += chr(Int(tmp[i]))
        if stop_at in out:
            break
    c.close()
    return out^


def _block(
    upgrade: String = "Upgrade: websocket",
    connection: String = "Connection: Upgrade",
    key_lines: String = "",
    version_lines: String = "Sec-WebSocket-Version: 13",
    extra: String = "",
    method: String = "GET",
    version: String = "HTTP/1.1",
) -> String:
    var keys = key_lines
    if keys.byte_length() == 0:
        keys = "Sec-WebSocket-Key: " + _KEY
    return (
        method
        + " /ws "
        + version
        + "\r\nHost: 127.0.0.1\r\n"
        + upgrade
        + "\r\n"
        + connection
        + "\r\n"
        + keys
        + "\r\n"
        + version_lines
        + "\r\n"
        + extra
        + "\r\n"
    )


def test_reactor_reports_the_last_origin() raises:
    var s = _serve()
    try:
        var pair = _read_101_and_frame(
            s[1],
            _block(
                extra=(
                    "Origin: https://first.example\r\n"
                    "Origin: https://last.example\r\n"
                )
            ),
        )
        assert_true(pair[0].startswith("HTTP/1.1 101"), pair[0])
        assert_equal(pair[1], "origin:https://last.example")
    finally:
        _ = kill(s[0], SIGKILL)
        _ = waitpid(s[0])


def test_reactor_reports_an_absent_origin_as_empty() raises:
    var s = _serve()
    try:
        var pair = _read_101_and_frame(s[1], _block())
        assert_true(pair[0].startswith("HTTP/1.1 101"), pair[0])
        assert_equal(pair[1], "origin:")
    finally:
        _ = kill(s[0], SIGKILL)
        _ = waitpid(s[0])


def test_reactor_accepts_token_lists() raises:
    var s = _serve()
    try:
        var pair = _read_101_and_frame(
            s[1],
            _block(
                upgrade="Upgrade: h2c, websocket",
                connection="Connection: keep-alive, UPGRADE",
            ),
        )
        assert_true(pair[0].startswith("HTTP/1.1 101"), pair[0])
        assert_equal(pair[1], "origin:")
    finally:
        _ = kill(s[0], SIGKILL)
        _ = waitpid(s[0])


def _served_as_http(port: UInt16, request: String) raises -> String:
    return _read_http(port, request, "plain-http")


def test_reactor_serves_a_failed_handshake_as_plain_http() raises:
    var s = _serve()
    var bodies = List[String]()
    try:
        # Two keys.
        var dup_key = _block(
            key_lines=(
                "Sec-WebSocket-Key: "
                + _KEY
                + "\r\nSec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA=="
            )
        )
        bodies.append(_served_as_http(s[1], dup_key))
        # Connection is not the token ``upgrade``.
        bodies.append(
            _served_as_http(s[1], _block(connection="Connection: noupgrade"))
        )
        # Upgrade does not carry the ``websocket`` token.
        bodies.append(_served_as_http(s[1], _block(upgrade="Upgrade: h2c")))
        # Not a GET.
        bodies.append(_served_as_http(s[1], _block(method="POST")))
        # Two version fields: the first is 13, so this is not the 426 path.
        bodies.append(
            _served_as_http(
                s[1],
                _block(
                    version_lines=(
                        "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Version: 8"
                    )
                ),
            )
        )
    finally:
        _ = kill(s[0], SIGKILL)
        _ = waitpid(s[0])
    assert_equal(len(bodies), 5)
    for body in bodies:
        assert_false("101" in body, body)
        assert_true("plain-http" in body, body)


def test_reactor_answers_an_unsupported_version_with_426() raises:
    var s = _serve()
    var responses = List[String]()
    try:
        # A well-formed key with version 8.
        responses.append(
            _read_http(
                s[1],
                _block(version_lines="Sec-WebSocket-Version: 8"),
                "426 Upgrade Required",
            )
        )
        # The version is checked before the key is validated: a non-empty
        # but invalid key still takes the 426 path.
        responses.append(
            _read_http(
                s[1],
                _block(
                    key_lines="Sec-WebSocket-Key: x",
                    version_lines="Sec-WebSocket-Version: 8",
                ),
                "426 Upgrade Required",
            )
        )
        # The first of two version fields is the one the pre-check sees.
        responses.append(
            _read_http(
                s[1],
                _block(
                    version_lines=(
                        "Sec-WebSocket-Version: 8\r\nSec-WebSocket-Version: 13"
                    )
                ),
                "426 Upgrade Required",
            )
        )
    finally:
        _ = kill(s[0], SIGKILL)
        _ = waitpid(s[0])
    assert_equal(len(responses), 3)
    for response in responses:
        assert_true(response.startswith("HTTP/1.1 426"), response)
        assert_true("Sec-WebSocket-Version: 13" in response, response)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
