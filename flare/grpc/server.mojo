"""``flare.grpc.server`` -- gRPC server adapter on the HTTP/2 reactor."""

from std.collections import List, Optional
from std.collections.span import Span
from std.time import perf_counter_ns

from flare.crypto.base64 import base64_decode, base64_encode
from flare.http.encoding import (
    DEFAULT_MAX_DECOMPRESSED_BYTES,
    compress_gzip,
    decompress_deflate,
    decompress_gzip,
)
from flare.http.handler import Handler
from flare.http.headers import HeaderMap
from flare.http.proto.ascii import ascii_eq_ignore_case, ascii_lower
from flare.http.request import Request
from flare.http.response import Response
from flare.http.simd_parsers import simd_memmem

from .framing import (
    GRPC_COMPRESSION_NONE,
    GrpcCompressionFlag,
    GrpcMessage,
    _frame_size,
    encode_grpc_message,
)
from .metadata import GrpcMetadata, GrpcMetadataEntry
from .status import (
    GRPC_STATUS_OK,
    GRPC_STATUS_DEADLINE_EXCEEDED,
    GRPC_STATUS_INTERNAL,
    GRPC_STATUS_INVALID_ARGUMENT,
    GrpcStatus,
    grpc_message_encode,
)


# ── Validation helpers ─────────────────────────────────────────────────────


comptime CONTENT_TYPE_GRPC: String = "application/grpc"
"""Canonical gRPC content-type."""


def _is_grpc_content_type(value: String) -> Bool:
    """Return ``True`` when ``value`` is ``application/grpc`` or ``application/grpc+<flavor>`` (RFC 8259-style suffix syntax).
    """
    var prefix = CONTENT_TYPE_GRPC.as_bytes()
    var bytes = value.as_bytes()
    var n = len(bytes)
    var p = len(prefix)
    if n < p:
        return False
    for i in range(p):
        if bytes[i] != prefix[i]:
            return False
    if n == p:
        return True
    var c = bytes[p]
    return c == UInt8(ord("+")) or c == UInt8(ord(";"))


def _parse_grpc_timeout(value: String) raises -> UInt64:
    """Parse a ``grpc-timeout`` header value (TimeoutValue TimeoutUnit) into microseconds.
    """
    var bytes = value.as_bytes()
    var n = len(bytes)
    if n < 2 or n > 9:
        raise Error("grpc-timeout: malformed length")
    var unit = bytes[n - 1]
    var num = 0
    for i in range(n - 1):
        var c = bytes[i]
        if c < UInt8(ord("0")) or c > UInt8(ord("9")):
            raise Error("grpc-timeout: non-digit in numeric part")
        num = num * 10 + (Int(c) - ord("0"))
    if unit == UInt8(ord("H")):
        return UInt64(num) * UInt64(3600) * UInt64(1_000_000)
    if unit == UInt8(ord("M")):
        return UInt64(num) * UInt64(60) * UInt64(1_000_000)
    if unit == UInt8(ord("S")):
        return UInt64(num) * UInt64(1_000_000)
    if unit == UInt8(ord("m")):
        return UInt64(num) * UInt64(1_000)
    if unit == UInt8(ord("u")):
        return UInt64(num)
    if unit == UInt8(ord("n")):
        return UInt64(num) // UInt64(1_000)
    raise Error("grpc-timeout: unknown unit suffix")


# ── Request-headers carrier ───────────────────────────────────────────────


@fieldwise_init
struct GrpcRequestHeaders(Copyable):
    """Typed carrier for the H2 request-HEADERS field set the gRPC adapter consumes.
    """

    var method: String
    var path: String
    var content_type: String
    var te: String
    var timeout: Optional[String]
    var accept_encoding: Optional[String]
    var encoding: Optional[String]
    var initial_metadata: GrpcMetadata


# ── Per-call context ──────────────────────────────────────────────────────


@fieldwise_init
struct GrpcCallContext(Copyable):
    """View of the per-call HTTP/2 request state visible to the application handler.
    """

    var path: String
    var deadline_us: UInt64
    var initial_metadata: GrpcMetadata
    var accept_encoding: String


# ── Unary handler reply ────────────────────────────────────────────────────


@fieldwise_init
struct GrpcUnaryReply(Copyable):
    """Typed return value for a unary gRPC handler."""

    var body: List[UInt8]
    var status: GrpcStatus
    var trailing_metadata: GrpcMetadata

    @staticmethod
    def ok(
        var body: List[UInt8],
        var trailing_metadata: GrpcMetadata = GrpcMetadata(),
    ) -> Self:
        """Build an OK reply carrying ``body`` and the (optional) trailing metadata.
        """
        return Self(
            body=body^,
            status=GrpcStatus.ok(),
            trailing_metadata=trailing_metadata^,
        )

    @staticmethod
    def err(
        var status: GrpcStatus,
        var trailing_metadata: GrpcMetadata = GrpcMetadata(),
    ) -> Self:
        """Build a non-OK reply carrying ``status`` plus optional trailing metadata.
        """
        return Self(
            body=List[UInt8](),
            status=status^,
            trailing_metadata=trailing_metadata^,
        )


# ── Unary handler trait ────────────────────────────────────────────────────


trait GrpcUnary(Movable):
    """Single-method gRPC handler."""

    def serve_unary(
        mut self,
        ctx: GrpcCallContext,
        request_bytes: Span[UInt8, _],
    ) raises -> GrpcUnaryReply:
        ...


# ── Adapter ────────────────────────────────────────────────────────────────


@fieldwise_init
struct GrpcCallOutcome(Copyable):
    """Output of one full unary call -- the bytes the H2 driver queues onto the response stream.
    """

    var response_data: List[UInt8]
    var status: GrpcStatus
    var trailing_metadata: GrpcMetadata
    var encoding: String


def parse_request_headers(
    headers: GrpcRequestHeaders,
) raises -> GrpcCallContext:
    """Validate the H2 request HEADERS for a gRPC call and build the :class:`GrpcCallContext`.
    """
    var deadline_us = _validate_request_headers(headers)
    var accept_encoding = String("")
    if Bool(headers.accept_encoding):
        accept_encoding = headers.accept_encoding.value()
    return GrpcCallContext(
        path=headers.path,
        deadline_us=deadline_us,
        initial_metadata=headers.initial_metadata.copy(),
        accept_encoding=accept_encoding^,
    )


def _starts_icase(s: String, lowercase_prefix: StringSlice) -> Bool:
    """Return ``True`` when ``s`` starts with ``lowercase_prefix`` ignoring ASCII case.
    """
    var b = s.as_bytes()
    var p = lowercase_prefix.as_bytes()
    if len(b) < len(p):
        return False
    for i in range(len(p)):
        var c = b[i]
        if c >= 65 and c <= 90:
            c += 32
        if c != p[i]:
            return False
    return True


def _te_has_trailers_token(value: String) -> Bool:
    """Return ``True`` when ``value``'s comma-separated list holds the token ``trailers`` (RFC 9110 §10.1.4): tokens compare
    """
    var b = value.as_bytes()
    var tok = String("trailers").as_bytes()
    var start = 0
    var i = 0
    while True:
        if i == len(b) or b[i] == UInt8(ord(",")):
            var lo = start
            var hi = i
            while lo < hi and (b[lo] == 0x20 or b[lo] == 0x09):
                lo += 1
            while hi > lo and (b[hi - 1] == 0x20 or b[hi - 1] == 0x09):
                hi -= 1
            if hi - lo == 8:
                var hit = True
                for k in range(8):
                    var c = b[lo + k]
                    if c >= 65 and c <= 90:
                        c += 32
                    if c != tok[k]:
                        hit = False
                if hit:
                    return True
            if i == len(b):
                return False
            start = i + 1
        i += 1


def _validate_request_headers(headers: GrpcRequestHeaders) raises -> UInt64:
    """Run the :func:`parse_request_headers` checks and return the deadline in microseconds (``0`` when absent or unparseable).
    """
    if headers.method != "POST":
        raise Error("grpc adapter: :method must be POST")
    var path_bytes = headers.path.as_bytes()
    if len(path_bytes) < 3 or path_bytes[0] != UInt8(ord("/")):
        raise Error("grpc adapter: :path must be /<service>/<method>")
    var seen_slash = False
    for i in range(1, len(path_bytes)):
        if path_bytes[i] == UInt8(ord("/")):
            seen_slash = True
            break
    if not seen_slash:
        raise Error("grpc adapter: :path missing method segment")
    if not _is_grpc_content_type(headers.content_type):
        raise Error("grpc adapter: content-type must be application/grpc")
    # RFC 9110 §10.1.4: TE holds a comma-separated list of tokens and
    # tokens compare case-insensitively, so ``Trailers``, ``TRAILERS``
    # and ``gzip, trailers`` all pass -- but a value whose list holds
    # no ``trailers`` token (``notrailers``, ``trailers-x``) is
    # refused.
    if not _te_has_trailers_token(headers.te):
        raise Error("grpc adapter: te header must include 'trailers'")
    var deadline_us = UInt64(0)
    if Bool(headers.timeout):
        ref timeout_str = headers.timeout.value()
        if timeout_str.byte_length() > 0:
            try:
                deadline_us = _parse_grpc_timeout(timeout_str)
            except:
                deadline_us = UInt64(0)
    return deadline_us


comptime GRPC_COMPRESS_MIN_BYTES: Int = 64
"""Response payloads at or above this size are eligible for message-level compression when the client advertises a codec via"""


def _negotiate_response_encoding(accept_encoding: String) -> String:
    """Pick the response message codec from a client ``grpc-accept-encoding`` list.
    """
    if accept_encoding.byte_length() == 0:
        return String("")
    var lowered = ascii_lower(accept_encoding)
    if simd_memmem(lowered.as_bytes(), String("gzip").as_bytes()) >= 0:
        return String("gzip")
    if simd_memmem(lowered.as_bytes(), String("deflate").as_bytes()) >= 0:
        return String("deflate")
    return String("")


comptime _HANDLER_RAISED: String = "handler raised"
"""``grpc-message`` for a handler that raised."""


def _decompress_payload(
    payload: Span[UInt8, _],
    encoding: String,
    max_out: Int = DEFAULT_MAX_DECOMPRESSED_BYTES,
) raises -> List[UInt8]:
    """Decompress a compressed LPM payload per the request's ``grpc-encoding``.
    """
    if max_out <= 0:
        raise Error("grpc adapter: decompressed request exceeds the limit")
    var enc = ascii_lower(encoding)
    if enc == "gzip":
        return decompress_gzip(payload, max_out)
    if enc == "deflate":
        return decompress_deflate(payload, max_out)
    raise Error(
        "grpc adapter: compressed LPM frame with unsupported / missing "
        "grpc-encoding '"
        + encoding
        + "'"
    )


def stitch_request_data(
    request_data: Span[UInt8, _],
    encoding: String = String(""),
    max_decompressed_bytes: Int = DEFAULT_MAX_DECOMPRESSED_BYTES,
) raises -> List[UInt8]:
    """Stitch one or more LPM frames out of the accumulated request DATA bytes into a single contiguous payload.
    """
    var out = List[UInt8]()
    var pos = 0
    var n = len(request_data)
    while pos < n:
        var size = _frame_size(request_data[pos:])
        if size < 0:
            raise Error(
                "grpc adapter: truncated LPM frame at offset " + String(pos)
            )
        var payload = request_data[pos + 5 : pos + size]
        if GrpcCompressionFlag(raw=request_data[pos]).is_compressed():
            var plain = _decompress_payload(
                payload, encoding, max_decompressed_bytes - len(out)
            )
            if len(out) == 0:
                out = plain^
            else:
                out.extend(Span[UInt8, _](plain))
        else:
            # The common unary body, one plain frame, is a single copy.
            out.extend(payload)
        pos += size
    return out^


def encode_unary_response(
    response_bytes: List[UInt8],
    mut out: List[UInt8],
    encoding: String = String(""),
) raises:
    """Append a single LPM frame wrapping ``response_bytes`` to ``out``."""
    var enc = ascii_lower(encoding)
    if len(response_bytes) >= GRPC_COMPRESS_MIN_BYTES and (
        enc == "gzip" or enc == "deflate"
    ):
        var compressed: List[UInt8]
        if enc == "gzip":
            compressed = compress_gzip(Span[UInt8, _](response_bytes))
        else:
            # gRPC "deflate" is zlib-wrapped DEFLATE; compress_gzip
            # emits a gzip container, so for deflate we fall back to
            # an uncompressed frame rather than mislabel the bytes.
            # Deflate egress is not wired (only gzip); supporting it
            # would need a raw-zlib compressor added to
            # flare.http.encoding to emit it here.
            encode_grpc_message(
                Span[UInt8, _](response_bytes), out, compressed=False
            )
            return
        encode_grpc_message(Span[UInt8, _](compressed), out, compressed=True)
    else:
        encode_grpc_message(
            Span[UInt8, _](response_bytes), out, compressed=False
        )


def emit_trailing_headers_status(
    status: GrpcStatus,
) -> List[Tuple[String, String]]:
    """Return the framework-controlled trailer entries for a completed gRPC call.
    """
    var fields = HeaderMap()
    try:
        _write_trailers(status, GrpcMetadata(), fields)
    except:
        # Unreachable: grpc-message is percent-encoded and the other
        # values are digits or base64, so no CR / LF reaches ``set``.
        pass
    var trailers = List[Tuple[String, String]](capacity=fields.len())
    for i in range(fields.len()):
        trailers.append(
            Tuple[String, String](fields._keys[i], fields._values[i])
        )
    return trailers^


def _outcome_from_reply(
    var reply: GrpcUnaryReply,
    accept_encoding: String = String(""),
) -> GrpcCallOutcome:
    """Pack a :class:`GrpcUnaryReply` into the wire-shape :class:`GrpcCallOutcome` the H2 driver actually emits.
    """
    var response_data = List[UInt8]()
    var status = GrpcStatus.ok()
    swap(status, reply.status)
    var trailing = GrpcMetadata()
    swap(trailing, reply.trailing_metadata)
    var used_encoding = String("")
    if status.is_ok():
        response_data.reserve(5 + len(reply.body))
        var chosen = _negotiate_response_encoding(accept_encoding)
        if chosen == "gzip" and len(reply.body) >= GRPC_COMPRESS_MIN_BYTES:
            used_encoding = String("gzip")
        try:
            encode_unary_response(reply.body, response_data, used_encoding)
        except:
            response_data = List[UInt8]()
            used_encoding = String("")
            status = GrpcStatus.err(
                GRPC_STATUS_INTERNAL,
                String("grpc adapter: response LPM encode failed"),
            )
    return GrpcCallOutcome(
        response_data=response_data^,
        status=status^,
        trailing_metadata=trailing^,
        encoding=used_encoding^,
    )


def run_unary_call[
    H: GrpcUnary
](
    mut handler: H,
    headers: GrpcRequestHeaders,
    request_data: Span[UInt8, _],
) -> GrpcCallOutcome:
    """End-to-end driver: validate headers, stitch LPM, invoke the user handler, encode the response.
    """
    return _run_unary_call(handler, headers.copy(), request_data)


def _run_unary_call[
    H: GrpcUnary
](
    mut handler: H,
    var headers: GrpcRequestHeaders,
    request_data: Span[UInt8, _],
) -> GrpcCallOutcome:
    """:func:`run_unary_call` on owned headers: the path, metadata and accept-encoding move into the call context instead of being copied.
    """
    var accept = String("")
    if Bool(headers.accept_encoding):
        accept = headers.accept_encoding.value()
    var req_encoding = String("")
    if Bool(headers.encoding):
        req_encoding = headers.encoding.value()
    var ctx: GrpcCallContext
    try:
        var deadline_us = _validate_request_headers(headers)
        var path = String()
        swap(path, headers.path)
        var metadata = GrpcMetadata()
        swap(metadata, headers.initial_metadata)
        ctx = GrpcCallContext(
            path=path^,
            deadline_us=deadline_us,
            initial_metadata=metadata^,
            accept_encoding=accept,
        )
    except e:
        return _outcome_from_reply(
            GrpcUnaryReply.err(
                GrpcStatus.err(GRPC_STATUS_INVALID_ARGUMENT, String(e))
            ),
            accept,
        )
    var request_bytes: List[UInt8]
    try:
        request_bytes = stitch_request_data(request_data, req_encoding)
    except e:
        return _outcome_from_reply(
            GrpcUnaryReply.err(
                GrpcStatus.err(GRPC_STATUS_INVALID_ARGUMENT, String(e))
            ),
            accept,
        )
    var reply: GrpcUnaryReply
    try:
        reply = handler.serve_unary(ctx, Span[UInt8, _](request_bytes))
    except e:
        return _outcome_from_reply(
            GrpcUnaryReply.err(
                GrpcStatus.err(GRPC_STATUS_INTERNAL, _HANDLER_RAISED)
            ),
            accept,
        )
    return _outcome_from_reply(reply^, accept)


# ── Reactor-mounted unary service (HttpServer H2) ─────────────────────────────


def _grpc_headers_from_request(req: Request) raises -> GrpcRequestHeaders:
    """Lift an HTTP/2 :class:`Request` into the typed :class:`GrpcRequestHeaders` the sans-I/O adapter consumes.
    """
    var content_type = String("")
    var te = String("")
    var timeout = Optional[String]()
    var accept_encoding = Optional[String]()
    var encoding = Optional[String]()
    var seen_ct = False
    var seen_te = False
    var seen_to = False
    var seen_ae = False
    var seen_enc = False
    var meta = GrpcMetadata()
    for i in range(len(req.headers._keys)):
        ref key = req.headers._keys[i]
        ref value = req.headers._values[i]
        if _starts_icase(key, "grpc-"):
            # Reserved keys are framework-managed, never metadata.
            if ascii_eq_ignore_case(key, "grpc-timeout"):
                if not seen_to and value.byte_length() > 0:
                    timeout = Optional[String](value)
                seen_to = True
            elif ascii_eq_ignore_case(key, "grpc-accept-encoding"):
                if not seen_ae and value.byte_length() > 0:
                    accept_encoding = Optional[String](value)
                seen_ae = True
            elif ascii_eq_ignore_case(key, "grpc-encoding"):
                if not seen_enc and value.byte_length() > 0:
                    encoding = Optional[String](value)
                seen_enc = True
            continue
        if ascii_eq_ignore_case(key, "content-type"):
            if not seen_ct:
                content_type = value
                seen_ct = True
            continue
        if ascii_eq_ignore_case(key, "te"):
            if not seen_te:
                te = value
                seen_te = True
            continue
        if (
            _starts_icase(key, ":")
            or ascii_eq_ignore_case(key, "host")
            or ascii_eq_ignore_case(key, "content-length")
        ):
            continue
        var k = ascii_lower(key)
        # ``-bin`` keys carry base64 on the wire; decode to raw bytes and
        # forward as binary metadata. Text keys forward verbatim. Either
        # branch swallows a malformed value (bad base64, reserved key) so
        # a stray header just isn't surfaced to the handler.
        try:
            if k.endswith("-bin"):
                meta.append(k, base64_decode(value))
            else:
                meta.append_text(k, value)
        except:
            pass
    return GrpcRequestHeaders(
        method=req.method,
        path=req.url,
        content_type=content_type^,
        te=te^,
        timeout=timeout^,
        accept_encoding=accept_encoding^,
        encoding=encoding^,
        initial_metadata=meta^,
    )


def _response_from_outcome(var outcome: GrpcCallOutcome) raises -> Response:
    """Pack a :class:`GrpcCallOutcome` into an HTTP/2 :class:`Response`."""
    var body = List[UInt8]()
    swap(body, outcome.response_data)
    var resp = Response(200, "", body^)
    resp.headers.set("content-type", "application/grpc")
    if outcome.encoding != "":
        resp.headers.set("grpc-encoding", outcome.encoding)
    _write_trailers(outcome.status, outcome.trailing_metadata, resp.trailers)
    return resp^


def _write_trailers(
    status: GrpcStatus, metadata: GrpcMetadata, mut trailers: HeaderMap
) raises:
    """Set the :func:`emit_trailing_headers_status` entries, then the text entries of ``metadata`` in order, on ``trailers``.
    """
    trailers.set("grpc-status", String(status.code))
    if status.message.byte_length() > 0:
        trailers.set("grpc-message", grpc_message_encode(status.message))
    if Bool(status.details):
        trailers.set(
            "grpc-status-details-bin",
            base64_encode(Span[UInt8, _](status.details.value())),
        )
    for i in range(metadata.len()):
        ref entry = metadata._entries[i]
        if entry.is_binary:
            continue
        trailers.set(
            entry.key, String(unsafe_from_utf8=Span[UInt8, _](entry.value))
        )


def _accept_encoding(headers: GrpcRequestHeaders) -> String:
    return headers.accept_encoding.value() if Bool(
        headers.accept_encoding
    ) else String("")


def _req_encoding(headers: GrpcRequestHeaders) -> String:
    return headers.encoding.value() if Bool(headers.encoding) else String("")


def _timeout_budget_us(headers: GrpcRequestHeaders) -> UInt64:
    if not Bool(headers.timeout):
        return UInt64(0)
    ref ts = headers.timeout.value()
    if ts.byte_length() == 0:
        return UInt64(0)
    try:
        return _parse_grpc_timeout(ts)
    except:
        return UInt64(0)


@always_inline
def _deadline_exceeded(start_ns: Int, budget_us: UInt64) -> Bool:
    return (
        budget_us > UInt64(0)
        and UInt64((perf_counter_ns() - start_ns) // 1_000) > budget_us
    )


@fieldwise_init
struct GrpcService[H: Copyable & GrpcUnary & Deinitable](Copyable, Handler):
    """Adapt a :class:`GrpcUnary` handler into a :trait:`Handler`."""

    var handler: Self.H

    def serve(self, req: Request) raises -> Response:
        var headers = _grpc_headers_from_request(req)
        var budget_us = _timeout_budget_us(headers)
        var start_ns = perf_counter_ns()
        var h = self.handler.copy()
        var outcome = _run_unary_call[Self.H](
            h, headers^, Span[UInt8, _](req.body)
        )
        if _deadline_exceeded(start_ns, budget_us):
            outcome = _outcome_from_reply(
                GrpcUnaryReply.err(
                    GrpcStatus.err(
                        GRPC_STATUS_DEADLINE_EXCEEDED,
                        String("deadline exceeded"),
                    )
                )
            )
        return _response_from_outcome(outcome^)
