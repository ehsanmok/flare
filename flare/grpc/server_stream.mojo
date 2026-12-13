"""``flare.grpc.server_stream`` -- server-streaming gRPC adapter."""

from std.collections import List, Optional
from std.collections.span import Span
from std.time import perf_counter_ns

from flare.http.body import ChunkSource
from flare.http.cancel import Cancel
from flare.http.handler import Handler
from flare.http.request import Request
from flare.http.response import Response
from flare.http.response_stream import ChunkSourceBox

from .metadata import GrpcMetadata
from .server import (
    GrpcCallContext,
    GrpcCallOutcome,
    GrpcRequestHeaders,
    _HANDLER_RAISED,
    _accept_encoding,
    _deadline_exceeded,
    _grpc_headers_from_request,
    _negotiate_response_encoding,
    _req_encoding,
    _timeout_budget_us,
    _write_trailers,
    encode_unary_response,
    parse_request_headers,
    stitch_request_data,
)
from .status import (
    GRPC_STATUS_DEADLINE_EXCEEDED,
    GRPC_STATUS_INTERNAL,
    GRPC_STATUS_INVALID_ARGUMENT,
    GrpcStatus,
)


@fieldwise_init
struct GrpcServerStreamReply(Copyable):
    """Typed return value for a server-streaming gRPC handler."""

    var messages: List[List[UInt8]]
    var status: GrpcStatus
    var trailing_metadata: GrpcMetadata
    var compress: Bool

    @staticmethod
    def ok(
        var messages: List[List[UInt8]],
        var trailing_metadata: GrpcMetadata = GrpcMetadata(),
        compress: Bool = True,
    ) -> Self:
        return Self(
            messages=messages^,
            status=GrpcStatus.ok(),
            trailing_metadata=trailing_metadata^,
            compress=compress,
        )

    @staticmethod
    def err(
        var status: GrpcStatus,
        var trailing_metadata: GrpcMetadata = GrpcMetadata(),
    ) -> Self:
        return Self(
            messages=List[List[UInt8]](),
            status=status^,
            trailing_metadata=trailing_metadata^,
            compress=True,
        )


trait GrpcServerStreaming(Movable):
    """Server-streaming gRPC handler."""

    def serve_server_streaming(
        mut self,
        ctx: GrpcCallContext,
        request_bytes: Span[UInt8, _],
    ) raises -> GrpcServerStreamReply:
        ...


def _outcome_from_stream_reply(
    var reply: GrpcServerStreamReply,
    accept_encoding: String = String(""),
) -> GrpcCallOutcome:
    var response_data = List[UInt8]()
    var status = reply.status.copy()
    var used_encoding = _negotiate_response_encoding(accept_encoding)
    if not reply.compress:
        used_encoding = String("")
    try:
        for i in range(len(reply.messages)):
            encode_unary_response(
                reply.messages[i].copy(), response_data, used_encoding
            )
    except:
        response_data = List[UInt8]()
        used_encoding = String("")
        status = GrpcStatus.err(
            GRPC_STATUS_INTERNAL,
            String("grpc adapter: response stream LPM encode failed"),
        )
    var trailing_copy = reply.trailing_metadata.copy()
    return GrpcCallOutcome(
        response_data=response_data^,
        status=status^,
        trailing_metadata=trailing_copy^,
        encoding=used_encoding^,
    )


def _drive_stream_reply[
    H: GrpcServerStreaming
](
    mut handler: H,
    headers: GrpcRequestHeaders,
    request_data: Span[UInt8, _],
) -> GrpcServerStreamReply:
    var ctx: GrpcCallContext
    try:
        ctx = parse_request_headers(headers)
    except e:
        return GrpcServerStreamReply.err(
            GrpcStatus.err(GRPC_STATUS_INVALID_ARGUMENT, String(e))
        )
    var request_bytes: List[UInt8]
    try:
        request_bytes = stitch_request_data(
            request_data, _req_encoding(headers)
        )
    except e:
        return GrpcServerStreamReply.err(
            GrpcStatus.err(GRPC_STATUS_INVALID_ARGUMENT, String(e))
        )
    try:
        return handler.serve_server_streaming(
            ctx, Span[UInt8, _](request_bytes)
        )
    except:
        return GrpcServerStreamReply.err(
            GrpcStatus.err(GRPC_STATUS_INTERNAL, _HANDLER_RAISED)
        )


def run_server_streaming_call[
    H: GrpcServerStreaming
](
    mut handler: H,
    headers: GrpcRequestHeaders,
    request_data: Span[UInt8, _],
) -> GrpcCallOutcome:
    var reply = _drive_stream_reply[H](handler, headers, request_data)
    return _outcome_from_stream_reply(reply^, _accept_encoding(headers))


struct _GrpcStreamMessageSource(ChunkSource, Movable):
    """``ChunkSource`` emitting one LPM frame per ``next`` call."""

    var messages: List[List[UInt8]]
    var encoding: String
    var idx: Int

    def __init__(
        out self, var messages: List[List[UInt8]], var encoding: String
    ):
        self.messages = messages^
        self.encoding = encoding^
        self.idx = 0

    def next(mut self, cancel: Cancel) raises -> Optional[List[UInt8]]:
        if cancel.cancelled() or self.idx >= len(self.messages):
            return Optional[List[UInt8]]()
        var frame = List[UInt8]()
        encode_unary_response(
            self.messages[self.idx].copy(), frame, self.encoding
        )
        self.idx += 1
        return Optional[List[UInt8]](frame^)


def _streaming_response_from_reply(
    var reply: GrpcServerStreamReply,
    accept_encoding: String = String(""),
) raises -> Response:
    var used_encoding = _negotiate_response_encoding(accept_encoding)
    if not reply.compress:
        used_encoding = String("")
    var resp = Response(200)
    resp.headers.set("content-type", "application/grpc")
    if used_encoding != "":
        resp.headers.set("grpc-encoding", used_encoding)
    _write_trailers(reply.status, reply.trailing_metadata, resp.trailers)
    var src = _GrpcStreamMessageSource(reply.messages.copy(), used_encoding^)
    resp.body_stream = Optional[ChunkSourceBox](
        ChunkSourceBox.create[_GrpcStreamMessageSource](src^)
    )
    return resp^


@fieldwise_init
struct GrpcStreamingService[H: Copyable & GrpcServerStreaming & Deinitable](
    Copyable, Handler
):
    """Adapt a :class:`GrpcServerStreaming` handler into a :trait:`Handler`."""

    var handler: Self.H

    def serve(self, req: Request) raises -> Response:
        var headers = _grpc_headers_from_request(req)
        var budget_us = _timeout_budget_us(headers)
        var start_ns = perf_counter_ns()
        var h = self.handler.copy()
        var reply = _drive_stream_reply[Self.H](
            h, headers, Span[UInt8, _](req.body)
        )
        if _deadline_exceeded(start_ns, budget_us):
            reply = GrpcServerStreamReply.err(
                GrpcStatus.err(
                    GRPC_STATUS_DEADLINE_EXCEEDED,
                    String("deadline exceeded"),
                )
            )
        return _streaming_response_from_reply(reply^, _accept_encoding(headers))
