"""``flare.grpc.health`` -- the standard ``grpc.health.v1.Health`` service (Check), implemented as a :trait:`GrpcUnary` handler."""

from std.collections import Dict
from std.collections.span import Span

from .proto import ProtoReader, ProtoWriter, WIRE_LEN
from .server import GrpcCallContext, GrpcUnary, GrpcUnaryReply
from .server_stream import GrpcServerStreaming, GrpcServerStreamReply


comptime HEALTH_UNKNOWN: Int = 0
comptime HEALTH_SERVING: Int = 1
comptime HEALTH_NOT_SERVING: Int = 2
comptime HEALTH_SERVICE_UNKNOWN: Int = 3
"""``grpc.health.v1.HealthCheckResponse.ServingStatus`` codepoints."""


def decode_health_request(payload: Span[UInt8, _]) raises -> String:
    """Decode a ``HealthCheckRequest`` -> the requested service name (field 1, string).
    """
    var r = ProtoReader(payload)
    var service = String("")
    while r.has_more():
        var t = r.read_tag()
        if t[0] == 1 and t[1] == WIRE_LEN:
            service = r.read_string()
        else:
            r.skip(t[1])
    return service^


def encode_health_response(status: Int) -> List[UInt8]:
    """Encode a ``HealthCheckResponse`` carrying ``status`` (field 1, enum)."""
    var w = ProtoWriter()
    if status != HEALTH_UNKNOWN:
        w.write_enum(1, status)
    return w.take()


struct HealthService(Copyable, GrpcUnary):
    """In-memory ``grpc.health.v1.Health`` Check handler."""

    var statuses: Dict[String, Int]
    var history: Dict[String, List[Int]]
    """Per-service ordered status-transition log."""

    def __init__(out self):
        self.statuses = Dict[String, Int]()
        self.history = Dict[String, List[Int]]()

    def set_status(mut self, service: String, status: Int) raises:
        """Register / update ``service``'s serving status."""
        self.statuses[service] = status
        if service in self.history:
            self.history[service].append(status)
        else:
            var seq = List[Int]()
            seq.append(status)
            self.history[service] = seq^

    def status_of(self, service: String) raises -> Int:
        """Current serving status for ``service`` (SERVICE_UNKNOWN if never registered).
        """
        if service in self.statuses:
            return self.statuses[service]
        return HEALTH_SERVICE_UNKNOWN

    def serve_unary(
        mut self,
        ctx: GrpcCallContext,
        request_bytes: Span[UInt8, _],
    ) raises -> GrpcUnaryReply:
        var service = decode_health_request(request_bytes)
        return GrpcUnaryReply.ok(
            encode_health_response(self.status_of(service))
        )


struct HealthWatchHandler(Copyable, GrpcServerStreaming):
    """The streaming ``grpc.health.v1.Health/Watch`` RPC."""

    var health: HealthService

    def __init__(out self, var health: HealthService):
        self.health = health^

    def __init__(out self, *, copy: Self):
        self.health = copy.health.copy()

    def copy(self) -> Self:
        return Self(copy=self)

    def serve_server_streaming(
        mut self,
        ctx: GrpcCallContext,
        request_bytes: Span[UInt8, _],
    ) raises -> GrpcServerStreamReply:
        var service = decode_health_request(request_bytes)
        var msgs = List[List[UInt8]]()
        if service in self.health.history:
            var seq = self.health.history[service].copy()
            for i in range(len(seq)):
                msgs.append(encode_health_response(seq[i]))
        else:
            msgs.append(encode_health_response(HEALTH_SERVICE_UNKNOWN))
        return GrpcServerStreamReply.ok(msgs^)
