"""``flare.grpc.client_stream`` -- server-side client-streaming + bidi."""

from std.collections import List
from std.collections.span import Span
from std.time import perf_counter_ns

from flare.http.encoding import DEFAULT_MAX_DECOMPRESSED_BYTES
from flare.http.handler import Handler
from flare.http.request import Request
from flare.http.response import Response

from .framing import decode_grpc_message
from .server import (
    GrpcCallContext,
    GrpcRequestHeaders,
    GrpcUnaryReply,
    _HANDLER_RAISED,
    _accept_encoding,
    _deadline_exceeded,
    _decompress_payload,
    _grpc_headers_from_request,
    _outcome_from_reply,
    _req_encoding,
    _response_from_outcome,
    _timeout_budget_us,
    parse_request_headers,
)
from .server_stream import (
    GrpcServerStreamReply,
    _streaming_response_from_reply,
)
from .status import (
    GRPC_STATUS_DEADLINE_EXCEEDED,
    GRPC_STATUS_INTERNAL,
    GRPC_STATUS_INVALID_ARGUMENT,
    GrpcStatus,
)


def decode_request_messages(
    request_data: Span[UInt8, _],
    encoding: String = String(""),
    max_decompressed_bytes: Int = DEFAULT_MAX_DECOMPRESSED_BYTES,
) raises -> List[List[UInt8]]:
    """Decode back-to-back LPM frames into per-message payload buffers."""
    var msgs = List[List[UInt8]]()
    var pos = 0
    var n = len(request_data)
    var budget = max_decompressed_bytes
    while pos < n:
        var dec = decode_grpc_message(request_data[pos:])
        if dec.needs_more:
            raise Error(
                "grpc adapter: truncated LPM frame at offset " + String(pos)
            )
        if dec.message.flag.is_compressed():
            var plain = _decompress_payload(
                Span[UInt8, _](dec.message.payload), encoding, budget
            )
            budget -= len(plain)
            msgs.append(plain^)
        else:
            msgs.append(dec.message.payload.copy())
        pos += dec.consumed
    return msgs^


# ── Client-streaming (N requests -> 1 response) ────────────────────────────


trait GrpcClientStreaming(Movable):
    """Client-streaming gRPC handler."""

    def serve_client_streaming(
        mut self,
        ctx: GrpcCallContext,
        messages: List[List[UInt8]],
    ) raises -> GrpcUnaryReply:
        ...


def _drive_client_stream_reply[
    H: GrpcClientStreaming
](
    mut handler: H,
    headers: GrpcRequestHeaders,
    request_data: Span[UInt8, _],
) -> GrpcUnaryReply:
    var ctx: GrpcCallContext
    try:
        ctx = parse_request_headers(headers)
    except e:
        return GrpcUnaryReply.err(
            GrpcStatus.err(GRPC_STATUS_INVALID_ARGUMENT, String(e))
        )
    var messages: List[List[UInt8]]
    try:
        messages = decode_request_messages(request_data, _req_encoding(headers))
    except e:
        return GrpcUnaryReply.err(
            GrpcStatus.err(GRPC_STATUS_INVALID_ARGUMENT, String(e))
        )
    try:
        return handler.serve_client_streaming(ctx, messages)
    except:
        return GrpcUnaryReply.err(
            GrpcStatus.err(GRPC_STATUS_INTERNAL, _HANDLER_RAISED)
        )


@fieldwise_init
struct GrpcClientStreamingService[
    H: Copyable & GrpcClientStreaming & Deinitable
](Copyable, Handler):
    """Adapt a :class:`GrpcClientStreaming` handler into a :trait:`Handler`."""

    var handler: Self.H

    def serve(self, req: Request) raises -> Response:
        var headers = _grpc_headers_from_request(req)
        var budget_us = _timeout_budget_us(headers)
        var start_ns = perf_counter_ns()
        var h = self.handler.copy()
        var reply = _drive_client_stream_reply[Self.H](
            h, headers, Span[UInt8, _](req.body)
        )
        if _deadline_exceeded(start_ns, budget_us):
            reply = GrpcUnaryReply.err(
                GrpcStatus.err(
                    GRPC_STATUS_DEADLINE_EXCEEDED,
                    String("deadline exceeded"),
                )
            )
        return _response_from_outcome(
            _outcome_from_reply(reply^, _accept_encoding(headers))
        )


# ── Bidirectional (N requests -> N responses) ──────────────────────────────


trait GrpcBidiStreaming(Movable):
    """Bidirectional-streaming gRPC handler."""

    def serve_bidi(
        mut self,
        ctx: GrpcCallContext,
        messages: List[List[UInt8]],
    ) raises -> GrpcServerStreamReply:
        ...


def _drive_bidi_reply[
    H: GrpcBidiStreaming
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
    var messages: List[List[UInt8]]
    try:
        messages = decode_request_messages(request_data, _req_encoding(headers))
    except e:
        return GrpcServerStreamReply.err(
            GrpcStatus.err(GRPC_STATUS_INVALID_ARGUMENT, String(e))
        )
    try:
        return handler.serve_bidi(ctx, messages)
    except:
        return GrpcServerStreamReply.err(
            GrpcStatus.err(GRPC_STATUS_INTERNAL, _HANDLER_RAISED)
        )


@fieldwise_init
struct GrpcBidiService[H: Copyable & GrpcBidiStreaming & Deinitable](
    Copyable, Handler
):
    """Adapt a :class:`GrpcBidiStreaming` handler into a :trait:`Handler`."""

    var handler: Self.H

    def serve(self, req: Request) raises -> Response:
        var headers = _grpc_headers_from_request(req)
        var budget_us = _timeout_budget_us(headers)
        var start_ns = perf_counter_ns()
        var h = self.handler.copy()
        var reply = _drive_bidi_reply[Self.H](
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
