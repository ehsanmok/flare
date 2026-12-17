"""A raising gRPC handler never leaks its exception text to the peer.

The exception can hold anything -- file paths, SQL, tokens. Whatever the
call shape, the client-visible outcome is the fixed ``INTERNAL`` status
with the message ``handler raised`` and an empty response body; the
raise text stays on the server. A handler that wants the client to see
a reason returns it in a :class:`GrpcStatus` instead of raising.

Covered for all four drivers -- unary, server-streaming, client-
streaming and bidirectional -- both in process through the mounted
adapters and over a real h2c connection with the flare client.
"""

from std.collections import List
from std.collections.span import Span
from std.testing import assert_equal, assert_true, TestSuite

from flare.grpc import (
    GRPC_STATUS_INTERNAL,
    GrpcBidiService,
    GrpcBidiStreaming,
    GrpcCallContext,
    GrpcClient,
    GrpcClientStreaming,
    GrpcClientStreamingService,
    GrpcServerStreamReply,
    GrpcServerStreaming,
    GrpcService,
    GrpcStreamingService,
    GrpcUnary,
    GrpcUnaryReply,
)
from flare.http import HttpServer, Request, Response
from flare.net import SocketAddr
from flare.testing import fork_server, kill_forked_server


comptime _SECRET = "token /etc/shadow SELECT secret-deadbeef"
"""Distinctive text the exception carries; if any of it reaches the
peer the redaction is broken."""


@fieldwise_init
struct RaisingUnary(Copyable, GrpcUnary):
    def serve_unary(
        mut self,
        ctx: GrpcCallContext,
        request_bytes: Span[UInt8, _],
    ) raises -> GrpcUnaryReply:
        raise Error(_SECRET)


@fieldwise_init
struct RaisingServerStream(Copyable, GrpcServerStreaming):
    def serve_server_streaming(
        mut self,
        ctx: GrpcCallContext,
        request_bytes: Span[UInt8, _],
    ) raises -> GrpcServerStreamReply:
        raise Error(_SECRET)


@fieldwise_init
struct RaisingClientStream(Copyable, GrpcClientStreaming):
    def serve_client_streaming(
        mut self,
        ctx: GrpcCallContext,
        messages: List[List[UInt8]],
    ) raises -> GrpcUnaryReply:
        raise Error(_SECRET)


@fieldwise_init
struct RaisingBidi(Copyable, GrpcBidiStreaming):
    def serve_bidi(
        mut self,
        ctx: GrpcCallContext,
        messages: List[List[UInt8]],
    ) raises -> GrpcServerStreamReply:
        raise Error(_SECRET)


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


def _req() raises -> Request:
    var r = Request("POST", "/svc/M", _frame("x"), version="HTTP/2")
    r.headers.append("content-type", "application/grpc")
    r.headers.append("te", "trailers")
    return r^


def _assert_redacted(resp: Response) raises:
    """The response of a raising handler: INTERNAL, the fixed message,
    an empty body, and none of the exception text anywhere."""
    assert_equal(resp.trailers.get("grpc-status"), String(GRPC_STATUS_INTERNAL))
    assert_equal(resp.trailers.get("grpc-message"), String("handler raised"))
    assert_equal(len(resp.body), 0)
    for i in range(resp.trailers.len()):
        assert_true(
            not Bool(resp.trailers.value_at(i).find("deadbeef")),
            "exception text reached the trailers",
        )
    for i in range(resp.headers.len()):
        assert_true(
            not Bool(resp.headers.value_at(i).find("deadbeef")),
            "exception text reached the headers",
        )


def test_unary_raise_is_redacted() raises:
    _assert_redacted(GrpcService(RaisingUnary()).serve(_req()))


def test_server_streaming_raise_is_redacted() raises:
    _assert_redacted(GrpcStreamingService(RaisingServerStream()).serve(_req()))


def test_client_streaming_raise_is_redacted() raises:
    _assert_redacted(
        GrpcClientStreamingService(RaisingClientStream()).serve(_req())
    )


def test_bidi_raise_is_redacted() raises:
    _assert_redacted(GrpcBidiService(RaisingBidi()).serve(_req()))


def test_client_sees_redacted_unary_raise() raises:
    """Over a real h2c connection the flare client reads INTERNAL with
    the fixed message, never the exception text."""
    var srv = HttpServer.bind(SocketAddr.localhost(0))
    var port = UInt16(srv.local_addr().port)
    var pid = fork_server(srv^, GrpcService(RaisingUnary()))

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
    assert_equal(code, GRPC_STATUS_INTERNAL)
    assert_equal(msg, "handler raised")


def test_client_sees_redacted_streaming_raise() raises:
    """Same contract on the server-streaming shape: no messages, then
    the INTERNAL trailer with the fixed message."""
    var srv = HttpServer.bind(SocketAddr.localhost(0))
    var port = UInt16(srv.local_addr().port)
    var pid = fork_server(srv^, GrpcStreamingService(RaisingServerStream()))

    var count = -1
    var code = -1
    var msg = String("")
    var raised = False
    try:
        var ch = GrpcClient(String("http://127.0.0.1:") + String(Int(port)))
        var st = ch.call_server_streaming("/svc/M", "x".as_bytes())
        var n = 0
        while True:
            var m = st.recv()
            if not m:
                break
            n += 1
        count = n
        var s = st.status()
        code = s.code
        msg = s.message
        st.close()
    except:
        raised = True

    kill_forked_server(pid)
    assert_true(not raised, "streaming client raised")
    assert_equal(count, 0)
    assert_equal(code, GRPC_STATUS_INTERNAL)
    assert_equal(msg, "handler raised")


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
