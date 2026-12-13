"""``flare.grpc`` — gRPC primitives on top of the HTTP/2 reactor."""

from .client import GrpcCallResult, GrpcClient
from .streaming import GrpcBidiStream, GrpcServerStream
from .proto import (
    ProtoReader,
    ProtoWriter,
    WIRE_VARINT,
    WIRE_I64,
    WIRE_LEN,
    WIRE_I32,
)
from .interceptor import GrpcInterceptor, Intercepted
from .reflection import (
    ReflectionBidiHandler,
    ReflectionRequest,
    ReflectionService,
    REFLECT_FILE_BY_FILENAME,
    REFLECT_FILE_CONTAINING_SYMBOL,
    REFLECT_FILE_DESCRIPTOR_RESPONSE,
    REFLECT_LIST_SERVICES,
)
from .health import (
    HealthService,
    HealthWatchHandler,
    HEALTH_UNKNOWN,
    HEALTH_SERVING,
    HEALTH_NOT_SERVING,
    HEALTH_SERVICE_UNKNOWN,
    decode_health_request,
    encode_health_response,
)
from .framing import (
    GRPC_COMPRESSION_NONE,
    GRPC_COMPRESSION_COMPRESSED,
    GrpcCompressionFlag,
    GrpcMessage,
    GrpcDecodeResult,
    decode_grpc_message,
    encode_grpc_message,
)
from .metadata import (
    GrpcMetadata,
    GrpcMetadataEntry,
)
from .server import (
    GrpcCallContext,
    GrpcCallOutcome,
    GrpcRequestHeaders,
    GrpcService,
    GrpcUnary,
    GrpcUnaryReply,
    emit_trailing_headers_status,
    encode_unary_response,
    parse_request_headers,
    run_unary_call,
    stitch_request_data,
)
from .server_stream import (
    GrpcServerStreaming,
    GrpcServerStreamReply,
    GrpcStreamingService,
    run_server_streaming_call,
)
from .client_stream import (
    GrpcBidiService,
    GrpcBidiStreaming,
    GrpcClientStreaming,
    GrpcClientStreamingService,
    decode_request_messages,
)
from .status import (
    GRPC_STATUS_OK,
    GRPC_STATUS_CANCELLED,
    GRPC_STATUS_UNKNOWN,
    GRPC_STATUS_INVALID_ARGUMENT,
    GRPC_STATUS_DEADLINE_EXCEEDED,
    GRPC_STATUS_NOT_FOUND,
    GRPC_STATUS_ALREADY_EXISTS,
    GRPC_STATUS_PERMISSION_DENIED,
    GRPC_STATUS_RESOURCE_EXHAUSTED,
    GRPC_STATUS_FAILED_PRECONDITION,
    GRPC_STATUS_ABORTED,
    GRPC_STATUS_OUT_OF_RANGE,
    GRPC_STATUS_UNIMPLEMENTED,
    GRPC_STATUS_INTERNAL,
    GRPC_STATUS_UNAVAILABLE,
    GRPC_STATUS_DATA_LOSS,
    GRPC_STATUS_UNAUTHENTICATED,
    GrpcStatus,
    grpc_message_decode,
    grpc_message_encode,
)
