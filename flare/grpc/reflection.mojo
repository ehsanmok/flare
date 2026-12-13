"""``flare.grpc.reflection`` -- gRPC server reflection (v1alpha)."""

from std.collections import Dict, List
from std.collections.span import Span

from .client_stream import GrpcBidiStreaming
from .proto import ProtoReader, ProtoWriter, WIRE_LEN
from .server import GrpcCallContext
from .server_stream import GrpcServerStreamReply
from .status import GRPC_STATUS_NOT_FOUND, GRPC_STATUS_UNIMPLEMENTED


# Reflection request oneof field numbers (message_request).
comptime REFLECT_FILE_BY_FILENAME: Int = 3
comptime REFLECT_FILE_CONTAINING_SYMBOL: Int = 4
comptime REFLECT_LIST_SERVICES: Int = 7

# Reflection response oneof field numbers (message_response).
comptime REFLECT_FILE_DESCRIPTOR_RESPONSE: Int = 4
comptime REFLECT_LIST_SERVICES_RESPONSE: Int = 6
comptime REFLECT_ERROR_RESPONSE: Int = 7


@fieldwise_init
struct ReflectionRequest(Copyable):
    """Decoded ``ServerReflectionRequest`` -- which oneof arm is set plus its string argument.
    """

    var kind: Int
    var arg: String

    @staticmethod
    def decode(data: Span[UInt8, _]) raises -> Self:
        var kind = 0
        var arg = String("")
        var r = ProtoReader(data)
        while r.has_more():
            var tw = r.read_tag()
            var field = tw[0]
            var wire = tw[1]
            if (
                field == REFLECT_LIST_SERVICES
                or field == REFLECT_FILE_BY_FILENAME
                or field == REFLECT_FILE_CONTAINING_SYMBOL
            ) and wire == WIRE_LEN:
                kind = field
                arg = r.read_string()
            else:
                r.skip(wire)
        return Self(kind=kind, arg=arg^)


struct ReflectionService(Copyable):
    """Answers ``ServerReflectionInfo`` requests."""

    var services: List[String]
    var descriptors: Dict[String, List[UInt8]]
    """Maps each filename to its serialized FileDescriptorProto bytes."""
    var symbol_index: Dict[String, String]
    """Maps each fully-qualified symbol (``pkg.Service`` / ``pkg.Message``) to the filename whose descriptor defines it."""

    def __init__(out self):
        self.services = List[String]()
        self.descriptors = Dict[String, List[UInt8]]()
        self.symbol_index = Dict[String, String]()

    def __init__(out self, *, copy: Self):
        self.services = copy.services.copy()
        self.descriptors = copy.descriptors.copy()
        self.symbol_index = copy.symbol_index.copy()

    def copy(self) -> Self:
        return Self(copy=self)

    def register(mut self, name: String):
        """Add a fully-qualified service name (``package.Service``)."""
        self.services.append(name)

    def register_descriptor(
        mut self,
        filename: String,
        var descriptor: List[UInt8],
        symbols: List[String],
    ):
        """Register a serialized ``FileDescriptorProto`` under ``filename`` and index every ``symbols`` entry (service / message
        """
        for i in range(len(symbols)):
            self.symbol_index[symbols[i]] = filename
        self.descriptors[filename] = descriptor^

    def answer(self, request_bytes: Span[UInt8, _]) raises -> List[UInt8]:
        """Decode one ``ServerReflectionRequest`` and encode the matching ``ServerReflectionResponse`` bytes.
        """
        var req = ReflectionRequest.decode(request_bytes)
        var w = ProtoWriter()
        # Echo the original request (response field 2) so the client can
        # correlate -- it carries the raw request bytes verbatim.
        w.write_message(2, request_bytes)
        if req.kind == REFLECT_LIST_SERVICES:
            w.write_message(
                REFLECT_LIST_SERVICES_RESPONSE,
                Span[UInt8, _](self._list_services_response()),
            )
        elif req.kind == REFLECT_FILE_BY_FILENAME:
            self._write_descriptor(w, req.arg, req.arg in self.descriptors)
        elif req.kind == REFLECT_FILE_CONTAINING_SYMBOL:
            var fname = String("")
            var found = req.arg in self.symbol_index
            if found:
                fname = self.symbol_index[req.arg]
            self._write_descriptor(w, fname, found)
        else:
            w.write_message(
                REFLECT_ERROR_RESPONSE,
                Span[UInt8, _](
                    _error_response(
                        GRPC_STATUS_UNIMPLEMENTED,
                        String("reflection: unrecognised request"),
                    )
                ),
            )
        return w.take()

    def _write_descriptor(
        self, mut w: ProtoWriter, filename: String, found: Bool
    ) raises:
        """Append a FileDescriptorResponse (field 4) for ``filename`` or a NOT_FOUND error when the descriptor is not registered.
        """
        if not found or filename not in self.descriptors:
            w.write_message(
                REFLECT_ERROR_RESPONSE,
                Span[UInt8, _](
                    _error_response(
                        GRPC_STATUS_NOT_FOUND,
                        String("reflection: descriptor not found"),
                    )
                ),
            )
            return
        # FileDescriptorResponse { repeated bytes file_descriptor_proto = 1; }
        var fw = ProtoWriter()
        fw.write_bytes(1, Span[UInt8, _](self.descriptors[filename]))
        w.write_message(
            REFLECT_FILE_DESCRIPTOR_RESPONSE, Span[UInt8, _](fw.take())
        )

    def _list_services_response(self) raises -> List[UInt8]:
        # ListServiceResponse { repeated ServiceResponse service = 1; }
        # ServiceResponse     { string name = 1; }
        var lw = ProtoWriter()
        for i in range(len(self.services)):
            var sw = ProtoWriter()
            sw.write_string(1, self.services[i])
            lw.write_message(1, Span[UInt8, _](sw.take()))
        return lw.take()


@fieldwise_init
struct ReflectionBidiHandler(Copyable, GrpcBidiStreaming):
    """Bidi adapter that runs every inbound ``ServerReflectionRequest`` through :meth:`ReflectionService.answer`, framing each response as
    """

    var service: ReflectionService

    def serve_bidi(
        mut self,
        ctx: GrpcCallContext,
        messages: List[List[UInt8]],
    ) raises -> GrpcServerStreamReply:
        var outs = List[List[UInt8]]()
        for i in range(len(messages)):
            outs.append(self.service.answer(Span[UInt8, _](messages[i])))
        return GrpcServerStreamReply.ok(outs^)


def _error_response(code: Int, message: String) raises -> List[UInt8]:
    # ErrorResponse { int32 error_code = 1; string error_message = 2; }
    var ew = ProtoWriter()
    ew.write_int64(1, Int64(code))
    ew.write_string(2, message)
    return ew.take()
