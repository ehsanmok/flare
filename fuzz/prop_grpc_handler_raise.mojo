"""Property: a raising gRPC handler never leaks its exception text.

The exception can hold anything -- file paths, SQL, tokens. Whatever
the call shape, the client-visible outcome is the fixed ``INTERNAL``
status with the message ``handler raised`` and an empty response body;
the raise text stays on the server. A handler that wants the client
to see a reason returns it in a :class:`GrpcStatus` instead.

Properties, over arbitrary exception texts:

1. The unary driver answers INTERNAL (13) with exactly ``handler
   raised`` and an empty body.
2. The server-streaming driver answers the same.

Run:
    pixi run -e fuzz prop-grpc-handler-raise
"""

from mozz import fuzz, FuzzConfig

from std.collections import List
from std.collections.span import Span

from flare.grpc import (
    GRPC_STATUS_INTERNAL,
    GrpcCallContext,
    GrpcRequestHeaders,
    GrpcServerStreamReply,
    GrpcServerStreaming,
    GrpcUnary,
    GrpcUnaryReply,
    run_server_streaming_call,
    run_unary_call,
)
from flare.grpc.metadata import GrpcMetadata


@fieldwise_init
struct RaisingUnary(Copyable, GrpcUnary):
    """Raises with whatever text the run hands it."""

    var text: String

    def serve_unary(
        mut self,
        ctx: GrpcCallContext,
        request_bytes: Span[UInt8, _],
    ) raises -> GrpcUnaryReply:
        raise Error(self.text)


@fieldwise_init
struct RaisingServerStream(Copyable, GrpcServerStreaming):
    """Raises with whatever text the run hands it."""

    var text: String

    def serve_server_streaming(
        mut self,
        ctx: GrpcCallContext,
        request_bytes: Span[UInt8, _],
    ) raises -> GrpcServerStreamReply:
        raise Error(self.text)


def _headers() -> GrpcRequestHeaders:
    """A minimal well-formed call."""
    return GrpcRequestHeaders(
        method=String("POST"),
        path=String("/svc/M"),
        content_type=String("application/grpc"),
        te=String("trailers"),
        timeout=None,
        accept_encoding=None,
        encoding=None,
        initial_metadata=GrpcMetadata(),
    )


def _frame(payload: String) -> List[UInt8]:
    var b = payload.as_bytes()
    var out = List[UInt8]()
    out.append(UInt8(0))
    out.append(UInt8(0))
    out.append(UInt8(0))
    out.append(UInt8(0))
    out.append(UInt8(len(b)))
    out.extend(b)
    return out^


def _assert_redacted(code: Int, message: String, body_len: Int) raises:
    if code != GRPC_STATUS_INTERNAL:
        raise Error(
            "a raising handler answered " + String(code) + ", not INTERNAL"
        )
    if message != "handler raised":
        raise Error("the grpc-message is not the fixed redacted text")
    if body_len != 0:
        raise Error("a raising handler answered with a body")


def _run(data: List[UInt8]) raises:
    # The exception text is arbitrary bytes plus a distinctive marker,
    # so any leak -- even a truncated one -- is caught.
    var text = String(unsafe_from_utf8=Span[UInt8, _](data)) + " deadbeef"
    var body = _frame("x")
    var headers = _headers()

    var h1 = RaisingUnary(text=text)
    var outcome = run_unary_call(h1, headers, Span[UInt8, _](body))
    _assert_redacted(
        outcome.status.code, outcome.status.message, len(outcome.response_data)
    )
    if outcome.status.message.find("deadbeef") >= 0:
        raise Error("the exception text reached the unary outcome")

    var h2 = RaisingServerStream(text=text)
    var stream = run_server_streaming_call(h2, headers, Span[UInt8, _](body))
    _assert_redacted(
        stream.status.code, stream.status.message, len(stream.response_data)
    )
    if stream.status.message.find("deadbeef") >= 0:
        raise Error("the exception text reached the streaming outcome")


def target(data: List[UInt8]) raises:
    """Every raise here is a broken property: mozz counts it as a crash
    only with this prefix (anything else would be a rejection)."""
    try:
        _run(data)
    except e:
        raise Error("assertion failed: " + String(e))


def main() raises:
    print("=" * 60)
    print("prop_grpc_handler_raise — the raise text stays on the server")
    print("=" * 60)
    print()

    var seeds = List[List[UInt8]]()
    var s1 = List[UInt8]()
    s1.extend(String("token /etc/shadow SELECT secret").as_bytes())
    seeds.append(s1^)
    var s2 = List[UInt8]()
    s2.append(UInt8(0xC3))
    s2.append(UInt8(0xA9))
    s2.append(UInt8(0x0D))
    s2.append(UInt8(0x0A))
    seeds.append(s2^)

    fuzz(
        target,
        FuzzConfig(
            max_runs=50_000,
            seed=0,
            verbose=True,
            crash_dir=".mozz_crashes/grpc_handler_raise",
            corpus_dir="fuzz/corpus/grpc_handler_raise",
            max_input_len=128,
        ),
        seeds,
    )
