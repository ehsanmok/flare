"""The ``grpc-message`` percent-encoding pair, as a property.

gRPC's PROTOCOL-HTTP2 carries the status message percent-encoded: every
byte outside ``0x20..0x7E`` and ``%`` itself becomes ``%XX``. Sent raw,
a non-ASCII message reached clients as mojibake and a CR or LF in the
value was a header-injection vector on any transport that let it through.

Properties checked here, over randomised (fixed-seed) inputs:

- the encoded value holds only bytes ``0x20..0x7E``, and every ``%`` is
  followed by two hex digits, so no raw CR / LF / non-ASCII can reach
  the wire;
- ``decode(encode(m)) == m`` for any message;
- ``decode`` never raises and keeps a malformed escape literally;
- end to end: a handler's message with CR / LF / ``%`` / non-ASCII
  arrives on the trailers encoded, and a real client decodes it back
  to the original text.
"""

from std.collections import List
from std.collections.span import Span
from std.testing import assert_equal, assert_true, TestSuite

from flare.grpc import (
    GRPC_STATUS_NOT_FOUND,
    GrpcCallContext,
    GrpcClient,
    GrpcService,
    GrpcStatus,
    GrpcUnary,
    GrpcUnaryReply,
    grpc_message_decode,
    grpc_message_encode,
)
from flare.http import HttpServer, Request
from flare.net import SocketAddr
from flare.testing import fork_server, kill_forked_server


struct Rng(Movable):
    var s: UInt64

    def __init__(out self, seed: UInt64):
        self.s = seed

    def next(mut self) -> UInt64:
        var x = self.s
        x ^= x << 13
        x ^= x >> 7
        x ^= x << 17
        self.s = x
        return x

    def below(mut self, n: Int) -> Int:
        return Int(self.next() % UInt64(n))


def _hex_digit(b: UInt8) -> Bool:
    return (
        (b >= UInt8(ord("0")) and b <= UInt8(ord("9")))
        or (b >= UInt8(ord("a")) and b <= UInt8(ord("f")))
        or (b >= UInt8(ord("A")) and b <= UInt8(ord("F")))
    )


def _random_message(mut rng: Rng) -> String:
    """A random valid-UTF-8 string: printable ASCII, controls (CR / LF
    included), ``%``, and multi-byte sequences."""
    var out = List[UInt8]()
    var n = rng.below(40)
    for _ in range(n):
        var pick = rng.below(10)
        if pick < 5:
            out.append(UInt8(0x20 + rng.below(0x5F)))
        elif pick < 7:
            # Controls, CR and LF among them.
            out.append(UInt8(rng.below(0x20)))
        elif pick < 8:
            out.append(UInt8(ord("%")))
        elif pick < 9:
            # Two-byte UTF-8 (e.g. é, ö): 0xC2/0xC3 lead, any
            # continuation is a valid sequence.
            out.append(UInt8(0xC2 + rng.below(2)))
            out.append(UInt8(0x80 + rng.below(0x40)))
        else:
            # Three-byte UTF-8 (e.g. €, 中): 0xE1..0xEC lead, any
            # continuations are a valid sequence.
            out.append(UInt8(0xE1 + rng.below(12)))
            out.append(UInt8(0x80 + rng.below(0x40)))
            out.append(UInt8(0x80 + rng.below(0x40)))
    return String(unsafe_from_utf8=Span[UInt8, _](out))


def test_encoded_message_is_wire_safe() raises:
    """The encoded value holds only bytes 0x20..0x7E and every '%' is
    the start of a full %XX escape, so no raw CR, LF or non-ASCII byte
    can reach the wire whatever the handler put in the message."""
    var rng = Rng(0x243F6A8885A308D3)
    for _ in range(500):
        var m = _random_message(rng)
        var enc = grpc_message_encode(m)
        var b = enc.as_bytes()
        var i = 0
        while i < len(b):
            assert_true(b[i] >= 0x20 and b[i] <= 0x7E, "raw byte on the wire")
            if b[i] == UInt8(ord("%")):
                assert_true(i + 2 < len(b), "truncated escape")
                assert_true(_hex_digit(b[i + 1]), "bad high digit")
                assert_true(_hex_digit(b[i + 2]), "bad low digit")
                i += 3
            else:
                i += 1


def test_encode_decode_round_trip() raises:
    """decode(encode(m)) == m for any status message."""
    var rng = Rng(0x13198A2E03707344)
    for _ in range(500):
        var m = _random_message(rng)
        assert_equal(grpc_message_decode(grpc_message_encode(m)), m)


def test_decode_never_raises_and_keeps_malformed_escapes() raises:
    """A receiver must not fail on a malformed value: a '%' without two
    hex digits behind it stays as it is, a valid escape decodes."""
    assert_equal(grpc_message_decode(String("50%zz%4")), String("50%zz%4"))
    assert_equal(grpc_message_decode(String("100%")), String("100%"))
    assert_equal(grpc_message_decode(String("%G1")), String("%G1"))
    assert_equal(grpc_message_decode(String("%25")), String("%"))
    assert_equal(grpc_message_decode(String("%0D%0A")), String("\r\n"))
    var rng = Rng(0xA4093822299F31D0)
    for _ in range(500):
        var n = rng.below(30)
        var out = List[UInt8]()
        for _ in range(n):
            var pick = rng.below(4)
            if pick == 0:
                out.append(UInt8(ord("%")))
            elif pick == 1:
                out.append(UInt8(0x20 + rng.below(0x5F)))
            elif pick == 2:
                out.append(UInt8(ord("0") + rng.below(10)))
            else:
                out.append(UInt8(ord("a") + rng.below(6)))
        # Any received value decodes without raising.
        _ = grpc_message_decode(String(unsafe_from_utf8=Span[UInt8, _](out)))


@fieldwise_init
struct WeirdMessageUnary(Copyable, GrpcUnary):
    """Fails with a message full of characters the wire cannot carry
    raw: CR, LF, '%' and non-ASCII."""

    var message: String

    def serve_unary(
        mut self,
        ctx: GrpcCallContext,
        request_bytes: Span[UInt8, _],
    ) raises -> GrpcUnaryReply:
        return GrpcUnaryReply.err(
            GrpcStatus.err(GRPC_STATUS_NOT_FOUND, self.message)
        )


def _frame(s: String) -> List[UInt8]:
    var b = s.as_bytes()
    var out = List[UInt8]()
    out.append(UInt8(0))
    out.append(UInt8(0))
    out.append(UInt8(0))
    out.append(UInt8(0))
    out.append(UInt8(len(b)))
    out.extend(b)
    return out^


def test_service_trailers_carry_the_encoded_message() raises:
    """Through the mounted adapter the grpc-message trailer is the
    percent-encoded text -- wire-safe bytes -- and decodes back to the
    handler's original message."""
    var m = String("row 42: 100% gone\r\ncafé, über")
    var svc = GrpcService(WeirdMessageUnary(message=m))
    var req = Request("POST", "/svc/M", _frame("x"), version="HTTP/2")
    req.headers.append("content-type", "application/grpc")
    req.headers.append("te", "trailers")
    var resp = svc.serve(req)
    assert_equal(
        resp.trailers.get("grpc-status"), String(GRPC_STATUS_NOT_FOUND)
    )
    var enc = resp.trailers.get("grpc-message")
    assert_equal(enc, grpc_message_encode(m))
    for b in enc.as_bytes():
        assert_true(b >= 0x20 and b <= 0x7E, "raw byte in grpc-message")
    assert_equal(grpc_message_decode(enc), m)


def test_client_decodes_the_message_back() raises:
    """A real client on a real server reads the original text back:
    the server encodes on egress, the client decodes on ingress."""
    var m = String("no such row: 100%\r\nid café")
    var srv = HttpServer.bind(SocketAddr.localhost(0))
    var port = UInt16(srv.local_addr().port)
    var pid = fork_server(srv^, GrpcService(WeirdMessageUnary(message=m)))

    var code = -1
    var msg = String("")
    var raised = False
    try:
        var ch = GrpcClient(String("http://127.0.0.1:") + String(Int(port)))
        var r = ch.call("/svc/M", "x".as_bytes())
        code = r.status.code
        msg = r.status.message
    except:
        raised = True

    kill_forked_server(pid)
    assert_true(not raised, "client call raised")
    assert_equal(code, GRPC_STATUS_NOT_FOUND)
    assert_equal(msg, m)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
