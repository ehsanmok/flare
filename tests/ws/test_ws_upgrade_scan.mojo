"""The opening handshake over a live reactor server (RFC 6455 sec 4.2).

Pins the decision the server reaches for header fields that are spelled,
ordered or repeated unusually: names in any case, values padded with
spaces or tabs, the ``Connection`` token split across two fields, a key
padded with whitespace, a repeated ``Origin`` under mixed-case names, a
key repeated under two casings, and a version field repeated so that the
first value is not 13. A valid handshake answers 101 with the exact
``Sec-WebSocket-Accept`` for the RFC's sample key; a repeated key is
served as ordinary HTTP; an unsupported version answers 426 naming 13.
A non-GET request, a non-HTTP/1.1 request, a field whose value only
contains the required token, a missing key and a repeated version are
each decided the same way the RFC requires.
"""

from std.testing import TestSuite, assert_equal, assert_true

from flare.http import (
    HttpServer,
    Request,
    Response,
    ServerConfig,
    WsUpgrade,
)
from flare.net import SocketAddr
from flare.testing import fork_server, kill_forked_server
from flare.tcp import TcpStream
from flare.ws import WsFrame
from flare.ws.client import WsMessage
from flare.ws.server_reactor import WsReactorHandler, WsSession


comptime _KEY = "dGhlIHNhbXBsZSBub25jZQ=="
comptime _ACCEPT = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="


@fieldwise_init
struct _ReportAndEcho(Copyable, WsReactorHandler):
    """Sends the handshake ``Origin`` on open, then echoes text."""

    var unused: Int

    def on_open(mut self, mut ws: WsSession) raises:
        ws.send_text("origin:" + ws.origin)

    def on_message(mut self, mut ws: WsSession, var msg: WsMessage) raises:
        if msg.is_text:
            ws.send_text(msg.as_text())
        else:
            ws.send_binary(msg.as_binary())

    def on_close(mut self, mut ws: WsSession, code: Int):
        pass


def _http(req: Request) raises -> Response:
    var r = Response(200)
    r.body = List[UInt8]("plain-http".as_bytes())
    return r^


def _serve() raises -> Tuple[Int, UInt16]:
    var cfg = ServerConfig()
    cfg.ws = WsUpgrade.on_reactor(_ReportAndEcho(0), idle_timeout_ms=30_000)
    var srv = HttpServer.bind(SocketAddr.localhost(0), cfg^)
    var port = UInt16(srv.local_addr().port)
    var pid = fork_server(srv^, _http, startup_us=300_000)
    return (pid, port)


def _head_end(buf: List[UInt8]) -> Int:
    for i in range(len(buf) - 3):
        if (
            buf[i] == 13
            and buf[i + 1] == 10
            and buf[i + 2] == 13
            and buf[i + 3] == 10
        ):
            return i
    return -1


def _read_101_and_first_frame(
    port: UInt16, request: String
) raises -> Tuple[String, String]:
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


def _request(
    upgrade: String = "Upgrade: websocket",
    connection: String = "Connection: Upgrade",
    key_line: String = "",
    version: String = "Sec-WebSocket-Version: 13",
    extra: String = "",
    method: String = "GET",
    http_version: String = "HTTP/1.1",
) -> String:
    var key = key_line
    if key.byte_length() == 0:
        key = "Sec-WebSocket-Key: " + String(_KEY)
    return (
        method
        + " /ws "
        + http_version
        + "\r\nHost: 127.0.0.1\r\n"
        + upgrade
        + "\r\n"
        + connection
        + "\r\n"
        + key
        + "\r\n"
        + version
        + "\r\n"
        + extra
        + "\r\n"
    )


# ── Accepted handshakes ─────────────────────────────────────────────────────


def test_mixed_case_names_and_padded_values_upgrade() raises:
    var s = _serve()
    try:
        var pair = _read_101_and_first_frame(
            s[1],
            _request(
                upgrade="UPGRADE:   WebSocket  ",
                connection="connection:\tkeep-alive\r\nCONNECTION: Upgrade ",
                key_line="SEC-WEBSOCKET-KEY:   " + _KEY + "   ",
                version="Sec-WebSocket-Version:\t13  ",
            ),
        )
        assert_true(pair[0].startswith("HTTP/1.1 101"), pair[0])
        assert_true("Sec-WebSocket-Accept: " + _ACCEPT in pair[0], pair[0])
        assert_equal(pair[1], "origin:")
    finally:
        kill_forked_server(s[0])


def test_the_connection_token_may_arrive_in_a_second_field() raises:
    var s = _serve()
    try:
        var pair = _read_101_and_first_frame(
            s[1],
            _request(
                connection="Connection: keep-alive\r\nConnection: upgrade"
            ),
        )
        assert_true(pair[0].startswith("HTTP/1.1 101"), pair[0])
        assert_equal(pair[1], "origin:")
    finally:
        kill_forked_server(s[0])


def test_upgrade_and_connection_accept_comma_separated_tokens() raises:
    var s = _serve()
    try:
        var pair = _read_101_and_first_frame(
            s[1],
            _request(
                upgrade="Upgrade: h2c, WebSocket",
                connection="Connection: keep-alive, Upgrade",
            ),
        )
        assert_true(pair[0].startswith("HTTP/1.1 101"), pair[0])
        assert_equal(pair[1], "origin:")
    finally:
        kill_forked_server(s[0])


def test_the_last_origin_wins_across_mixed_case_names() raises:
    var s = _serve()
    try:
        var pair = _read_101_and_first_frame(
            s[1],
            _request(
                extra=(
                    "Origin: https://first.example\r\n"
                    "ORIGIN: https://middle.example\r\n"
                    "oRiGiN:\t https://last.example  \r\n"
                )
            ),
        )
        assert_true(pair[0].startswith("HTTP/1.1 101"), pair[0])
        assert_equal(pair[1], "origin:https://last.example")
    finally:
        kill_forked_server(s[0])


# ── Refused handshakes ──────────────────────────────────────────────────────


def test_a_key_repeated_under_two_casings_is_not_a_handshake() raises:
    var s = _serve()
    try:
        var response = _read_http(
            s[1],
            _request(
                key_line=(
                    "Sec-WebSocket-Key: "
                    + _KEY
                    + "\r\nSEC-WEBSOCKET-KEY: AAAAAAAAAAAAAAAAAAAAAA=="
                )
            ),
            "plain-http",
        )
        assert_true("101" not in response, response)
        assert_true("plain-http" in response, response)
    finally:
        kill_forked_server(s[0])


def test_an_invalid_key_is_not_a_handshake() raises:
    var s = _serve()
    try:
        for bad in ["x", "AAAAAAAAAAAAAAAAAAAA", "not base64 at all!!"]:
            var response = _read_http(
                s[1],
                _request(key_line="Sec-WebSocket-Key: " + bad),
                "plain-http",
            )
            assert_true("101" not in response, response)
            assert_true("plain-http" in response, response)
    finally:
        kill_forked_server(s[0])


def test_a_version_other_than_thirteen_answers_426() raises:
    var s = _serve()
    try:
        # The first version field is the one the pre-check sees.
        var response = _read_http(
            s[1],
            _request(
                version="Sec-WebSocket-Version: 8\r\nSec-WebSocket-Version: 13"
            ),
            "426 Upgrade Required",
        )
        assert_true(response.startswith("HTTP/1.1 426"), response)
        assert_true("Sec-WebSocket-Version: 13" in response, response)
    finally:
        kill_forked_server(s[0])


def test_a_repeated_version_that_starts_at_thirteen_is_plain_http() raises:
    var s = _serve()
    try:
        var response = _read_http(
            s[1],
            _request(
                version="Sec-WebSocket-Version: 13\r\nSec-WebSocket-Version: 8"
            ),
            "plain-http",
        )
        assert_true("101" not in response, response)
        assert_true("plain-http" in response, response)
    finally:
        kill_forked_server(s[0])


def test_a_non_get_or_non_http_11_request_is_plain_http() raises:
    var s = _serve()
    try:
        for req in [
            _request(method="POST"),
            _request(http_version="HTTP/1.0"),
        ]:
            var response = _read_http(s[1], req, "plain-http")
            assert_true("101" not in response, response)
            assert_true("plain-http" in response, response)
    finally:
        kill_forked_server(s[0])


def test_the_upgrade_and_connection_values_must_match_whole_tokens() raises:
    var s = _serve()
    try:
        # A token, not a substring, in both fields.
        for req in [
            _request(upgrade="Upgrade: xwebsocket"),
            _request(connection="Connection: keep-alive-upgrade"),
        ]:
            var response = _read_http(s[1], req, "plain-http")
            assert_true("101" not in response, response)
            assert_true("plain-http" in response, response)
    finally:
        kill_forked_server(s[0])


def test_missing_or_repeated_handshake_fields() raises:
    var s = _serve()
    try:
        # No key at all: not an upgrade, so ordinary HTTP.
        var response = _read_http(
            s[1], _request(key_line="X-No-Key: 1"), "plain-http"
        )
        assert_true("101" not in response, response)
        assert_true("plain-http" in response, response)

        # No version at all: the handshake names a version we do not
        # speak, so it is answered 426 rather than as plain HTTP.
        response = _read_http(
            s[1], _request(version="X-No-Version: 1"), "426 Upgrade Required"
        )
        assert_true(response.startswith("HTTP/1.1 426"), response)

        # Two version fields, even both 13: exactly one is required.
        response = _read_http(
            s[1],
            _request(
                version="Sec-WebSocket-Version: 13\r\nSec-WebSocket-Version: 13"
            ),
            "plain-http",
        )
        assert_true("101" not in response, response)
        assert_true("plain-http" in response, response)
    finally:
        kill_forked_server(s[0])


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
