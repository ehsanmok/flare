"""High-level ``WsMessage`` value semantics, including on the live reactor.

``WsMessage`` is what a handler sees for each complete message: a text
message carries its UTF-8 payload, a binary one the exact bytes. Its
public constructors copy what they are given, and the accessors return
fresh values, so a caller can mutate the input list or what
``as_binary`` returned without changing the message. The reactor's
delivery path is exercised end to end through ``WsClient.recv_message``
over a real server, for text, binary and fragmented text messages.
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
from flare.utils import SIGKILL, exit, fork, kill, usleep, waitpid
from flare.ws import WsClient, WsFrame, WsOpcode
from flare.ws.client import WsMessage
from flare.ws.server_reactor import WsReactorHandler, WsSession


# ── Value semantics of the public type ───────────────────────────────────────


def test_text_message_reports_text_and_no_binary() raises:
    var m = WsMessage("hello, wörld")
    assert_true(m.is_text)
    assert_equal(m.as_text(), "hello, wörld")
    assert_equal(len(m.as_binary()), 0)


def test_binary_message_reports_binary_and_no_text() raises:
    var data = List[UInt8]()
    data.append(UInt8(0))
    data.append(UInt8(255))
    data.append(UInt8(42))
    var m = WsMessage(data)
    assert_false(m.is_text)
    assert_equal(m.as_text(), "")
    var got = m.as_binary()
    assert_equal(len(got), 3)
    assert_equal(Int(got[0]), 0)
    assert_equal(Int(got[1]), 255)
    assert_equal(Int(got[2]), 42)


def test_binary_constructor_copies_the_input() raises:
    var data = List[UInt8]()
    data.append(UInt8(1))
    data.append(UInt8(2))
    var m = WsMessage(data)
    data.append(UInt8(3))
    data[0] = UInt8(9)
    var got = m.as_binary()
    assert_equal(len(got), 2)
    assert_equal(Int(got[0]), 1)
    assert_equal(Int(got[1]), 2)


def test_as_binary_returns_a_copy() raises:
    var data = List[UInt8]()
    data.append(UInt8(4))
    data.append(UInt8(5))
    var m = WsMessage(data)
    var first = m.as_binary()
    first.append(UInt8(6))
    first[0] = UInt8(0)
    var second = m.as_binary()
    assert_equal(len(second), 2)
    assert_equal(Int(second[0]), 4)
    assert_equal(Int(second[1]), 5)


def test_text_constructor_keeps_its_own_value() raises:
    var s = String("copy")
    var m = WsMessage(s)
    s = s + "-changed"
    assert_equal(m.as_text(), "copy")


def test_empty_text_message() raises:
    var m = WsMessage("")
    assert_true(m.is_text)
    assert_equal(m.as_text(), "")
    assert_equal(len(m.as_binary()), 0)


# ── End-to-end delivery through the reactor and a real client ────────────────


@fieldwise_init
struct _Echo(Copyable, WsReactorHandler):
    var seen: Int

    def on_open(mut self, mut ws: WsSession) raises:
        pass

    def on_message(mut self, mut ws: WsSession, var msg: WsMessage) raises:
        self.seen += 1
        if msg.is_text:
            ws.send_text(msg.as_text())
        else:
            ws.send_binary(msg.as_binary())

    def on_close(mut self, mut ws: WsSession, code: Int):
        pass


def _http(req: Request) raises -> Response:
    return Response(204)


def _serve() raises -> Tuple[Int, UInt16]:
    var cfg = ServerConfig()
    cfg.ws = WsUpgrade.on_reactor(_Echo(0), idle_timeout_ms=30_000)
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


def _url(port: UInt16) -> String:
    return "ws://127.0.0.1:" + String(Int(port)) + "/ws"


def test_text_messages_survive_the_round_trip() raises:
    var s = _serve()
    var got = List[String]()
    try:
        var ws = WsClient.connect(_url(s[1]))
        var cases = List[String]()
        cases.append(String(""))
        cases.append(String("hello"))
        cases.append(String("héllo, wörld — 日本語"))
        for msg in cases:
            ws.send_text(msg)
            var reply = ws.recv_message()
            assert_true(reply.is_text)
            got.append(reply.as_text())
        ws.close()
    finally:
        _ = kill(s[0], SIGKILL)
        _ = waitpid(s[0])
    assert_equal(len(got), 3)
    assert_equal(got[0], "")
    assert_equal(got[1], "hello")
    assert_equal(got[2], "héllo, wörld — 日本語")


def test_binary_message_bytes_survive_the_round_trip() raises:
    var s = _serve()
    var got = List[UInt8]()
    try:
        var ws = WsClient.connect(_url(s[1]))
        var payload = List[UInt8](capacity=256)
        for i in range(256):
            payload.append(UInt8(i))
        ws.send_binary(payload)
        var reply = ws.recv_message()
        assert_false(reply.is_text)
        got = reply.as_binary()
        ws.close()
    finally:
        _ = kill(s[0], SIGKILL)
        _ = waitpid(s[0])
    assert_equal(len(got), 256)
    for i in range(256):
        assert_equal(Int(got[i]), i)


def test_large_binary_message_survives_the_round_trip() raises:
    # Larger than 65535 bytes, so both directions use the 64-bit length
    # header and the payload spans many reads.
    var s = _serve()
    var sent = List[UInt8](capacity=70_000)
    for i in range(70_000):
        sent.append(UInt8((i * 13 + 5) & 0xFF))
    var got = List[UInt8]()
    try:
        var ws = WsClient.connect(_url(s[1]))
        ws.send_binary(sent)
        var reply = ws.recv_message()
        assert_false(reply.is_text)
        got = reply.as_binary()
        ws.close()
    finally:
        _ = kill(s[0], SIGKILL)
        _ = waitpid(s[0])
    assert_equal(len(got), 70_000)
    for i in range(70_000):
        assert_equal(Int(got[i]), Int(sent[i]))


def test_fragmented_text_message_is_delivered_whole() raises:
    var s = _serve()
    var got = String("")
    try:
        var ws = WsClient.connect(_url(s[1]))
        # Split a multi-byte code point across the fragment boundary.
        var e = "é".as_bytes()
        var first = WsFrame(
            opcode=WsOpcode.TEXT,
            payload=List[UInt8]("a".as_bytes()),
            fin=False,
        )
        first.payload.append(e[0])
        ws.send_frame(first)
        var tail = List[UInt8]()
        tail.append(e[1])
        var last = WsFrame(
            opcode=WsOpcode.CONTINUATION,
            payload=tail,
        )
        last.payload.append(UInt8(98))
        ws.send_frame(last)
        var reply = ws.recv_message()
        assert_true(reply.is_text)
        got = reply.as_text()
        ws.close()
    finally:
        _ = kill(s[0], SIGKILL)
        _ = waitpid(s[0])
    assert_equal(got, "aéb")


def test_one_connection_delivers_many_independent_messages() raises:
    var s = _serve()
    var types = List[Bool]()
    var texts = List[String]()
    var binaries = List[Int]()
    try:
        var ws = WsClient.connect(_url(s[1]))
        for i in range(6):
            if i % 2 == 0:
                ws.send_text("t" + String(i))
                var reply = ws.recv_message()
                types.append(reply.is_text)
                texts.append(reply.as_text())
                binaries.append(len(reply.as_binary()))
            else:
                var data = List[UInt8](length=i, fill=UInt8(i))
                ws.send_binary(data)
                var reply = ws.recv_message()
                types.append(reply.is_text)
                texts.append(reply.as_text())
                binaries.append(len(reply.as_binary()))
        ws.close()
    finally:
        _ = kill(s[0], SIGKILL)
        _ = waitpid(s[0])
    assert_equal(len(types), 6)
    for i in range(6):
        if i % 2 == 0:
            assert_true(types[i])
            assert_equal(texts[i], "t" + String(i))
            assert_equal(binaries[i], 0)
        else:
            assert_false(types[i])
            assert_equal(texts[i], "")
            assert_equal(binaries[i], i)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
