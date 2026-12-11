"""The decompression budget covers the whole call, on the mounted path.

A request body of many small gzip frames, each inflating to just under
the per-call cap, used to stitch into a payload of unbounded total size:
the cap applied to each frame, never to the call's sum. The budget now
spans every frame of the call -- and plain bytes that precede a
compressed frame count toward the same budget on the stitch path.

These checks drive the mounted adapters with the default budget, where
the request body is untrusted input: a body whose total inflation
exceeds the cap ends the call as ``INVALID_ARGUMENT`` with an empty
body, and a body within the cap is served normally.
"""

from std.collections import List
from std.collections.span import Span
from std.testing import assert_equal, assert_true, TestSuite

from flare.grpc import (
    GRPC_STATUS_INVALID_ARGUMENT,
    GRPC_STATUS_OK,
    GrpcCallContext,
    GrpcClientStreaming,
    GrpcClientStreamingService,
    GrpcService,
    GrpcUnary,
    GrpcUnaryReply,
    decode_request_messages,
)
from flare.http import Request
from flare.http.encoding import (
    DEFAULT_MAX_DECOMPRESSED_BYTES,
    compress_gzip,
)


def _zeros(n: Int) -> List[UInt8]:
    var out = List[UInt8](capacity=n)
    for _ in range(n):
        out.append(UInt8(0))
    return out^


def _gz_frame(plain: Int) raises -> List[UInt8]:
    """One compressed LPM frame carrying ``plain`` zero bytes."""
    var z = compress_gzip(Span[UInt8, _](_zeros(plain)))
    var n = len(z)
    var out = List[UInt8]()
    out.append(UInt8(1))  # compressed flag
    out.append(UInt8((n >> 24) & 0xFF))
    out.append(UInt8((n >> 16) & 0xFF))
    out.append(UInt8((n >> 8) & 0xFF))
    out.append(UInt8(n & 0xFF))
    out.extend(Span[UInt8, _](z))
    return out^


def _req(var body: List[UInt8]) raises -> Request:
    var r = Request("POST", "/svc/M", body^, version="HTTP/2")
    r.headers.append("content-type", "application/grpc")
    r.headers.append("te", "trailers")
    r.headers.append("grpc-encoding", "gzip")
    return r^


@fieldwise_init
struct EchoUnary(Copyable, GrpcUnary):
    """Echoes the stitched request bytes; the reply length is what the
    tests compare against."""

    def serve_unary(
        mut self,
        ctx: GrpcCallContext,
        request_bytes: Span[UInt8, _],
    ) raises -> GrpcUnaryReply:
        var out = List[UInt8](capacity=len(request_bytes))
        out.extend(request_bytes)
        return GrpcUnaryReply.ok(out^)


@fieldwise_init
struct CountClientStream(Copyable, GrpcClientStreaming):
    """Replies with the decimal count of request messages."""

    def serve_client_streaming(
        mut self,
        ctx: GrpcCallContext,
        messages: List[List[UInt8]],
    ) raises -> GrpcUnaryReply:
        var body = String(len(messages)).as_bytes()
        var out = List[UInt8]()
        out.extend(body)
        return GrpcUnaryReply.ok(out^)


def _over_budget_body() raises -> List[UInt8]:
    """Two compressed frames whose inflation together passes the
    default cap while each frame alone stays under it."""
    var half = DEFAULT_MAX_DECOMPRESSED_BYTES // 2 + 1
    var body = _gz_frame(half)
    var second = _gz_frame(half)
    for i in range(len(second)):
        body.append(second[i])
    return body^


def test_unary_service_rejects_a_body_over_the_budget() raises:
    """Through the mounted unary adapter the default budget bounds the
    whole call: two frames, each under the cap, together over it, end
    as INVALID_ARGUMENT with an empty body."""
    var svc = GrpcService(EchoUnary())
    var resp = svc.serve(_req(_over_budget_body()))
    assert_equal(
        resp.trailers.get("grpc-status"), String(GRPC_STATUS_INVALID_ARGUMENT)
    )
    assert_equal(len(resp.body), 0)


def test_client_streaming_service_rejects_a_body_over_the_budget() raises:
    """Same contract on the client-streaming path, where every message
    of the call is decoded and held at once."""
    var svc = GrpcClientStreamingService(CountClientStream())
    var resp = svc.serve(_req(_over_budget_body()))
    assert_equal(
        resp.trailers.get("grpc-status"), String(GRPC_STATUS_INVALID_ARGUMENT)
    )
    assert_equal(len(resp.body), 0)


def test_bodies_within_the_budget_are_served() raises:
    """Two frames well inside the cap stitch / decode normally: the
    unary handler sees the full inflation, the client-streaming
    handler sees both messages."""
    var body = _gz_frame(512)
    var second = _gz_frame(512)
    for i in range(len(second)):
        body.append(second[i])

    var unary = GrpcService(EchoUnary()).serve(_req(body.copy()))
    assert_equal(unary.trailers.get("grpc-status"), String(GRPC_STATUS_OK))
    assert_equal(len(unary.body), 5 + 1024)

    var streaming = GrpcClientStreamingService(CountClientStream()).serve(
        _req(body^)
    )
    assert_equal(streaming.trailers.get("grpc-status"), String(GRPC_STATUS_OK))
    var count = String(unsafe_from_utf8=Span[UInt8, _](streaming.body)[5:])
    assert_equal(count, "2")


def test_decode_budget_is_exact_at_the_boundary() raises:
    """The message-decoder budget is exact: a total inflation equal to
    the budget is served, one byte more is refused."""
    var body = _gz_frame(300)
    var second = _gz_frame(300)
    for i in range(len(second)):
        body.append(second[i])

    var msgs = decode_request_messages(
        Span[UInt8, _](body), String("gzip"), max_decompressed_bytes=600
    )
    assert_equal(len(msgs), 2)
    assert_equal(len(msgs[0]), 300)

    var raised = False
    try:
        _ = decode_request_messages(
            Span[UInt8, _](body), String("gzip"), max_decompressed_bytes=599
        )
    except:
        raised = True
    assert_true(raised, "one byte over the budget was accepted")


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
