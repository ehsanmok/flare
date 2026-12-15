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


comptime CONTENT_TYPE_GRPC: String = "application/grpc"


def _is_grpc_content_type(value: String) -> Bool:
    """Return ``True`` when ``value`` is ``application/grpc`` or ``application/grpc+<flavor>`` (RFC 8259-style suffix syntax).
    """
    var n = value.byte_length()
    if n == 16 and value == "application/grpc":
        return True
    var prefix = StaticString("application/grpc").as_bytes()
    var bytes = value.as_bytes()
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


@fieldwise_init
struct GrpcCallContext(Copyable):
    """View of the per-call HTTP/2 request state visible to the application handler.
    """

    var path: String
    var deadline_us: UInt64
    var initial_metadata: GrpcMetadata
    var accept_encoding: String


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


trait GrpcUnary(Movable):
    """Single-method gRPC handler."""

    def serve_unary(
        mut self,
        ctx: GrpcCallContext,
        request_bytes: Span[UInt8, _],
    ) raises -> GrpcUnaryReply:
        ...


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
    if value.byte_length() == 8 and value == "trailers":
        return True
    var b = value.as_bytes()
    var tok = StaticString("trailers").as_bytes()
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
                        break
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


def _negotiate_response_encoding(accept_encoding: String) -> String:
    """Pick the response message codec from a client ``grpc-accept-encoding`` list.
    """
    if accept_encoding.byte_length() == 0:
        return String("")
    var lowered = ascii_lower(accept_encoding)
    if simd_memmem(lowered.as_bytes(), StaticString("gzip").as_bytes()) >= 0:
        return String("gzip")
    if simd_memmem(lowered.as_bytes(), StaticString("deflate").as_bytes()) >= 0:
        return String("deflate")
    return String("")


comptime _HANDLER_RAISED: String = "handler raised"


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
    if (
        encoding.byte_length() > 0
        and len(response_bytes) >= GRPC_COMPRESS_MIN_BYTES
    ):
        var enc = ascii_lower(encoding)
        if enc == "gzip":
            var compressed = compress_gzip(Span[UInt8, _](response_bytes))
            encode_grpc_message(
                Span[UInt8, _](compressed), out, compressed=True
            )
            return
    encode_grpc_message(Span[UInt8, _](response_bytes), out, compressed=False)


def emit_trailing_headers_status(
    status: GrpcStatus,
) -> List[Tuple[String, String]]:
    """Return the framework-controlled trailer entries for a completed gRPC call.
    """
    var fields = HeaderMap()
    try:
        _write_trailers(status, GrpcMetadata(), fields)
    except:
        pass
    var trailers = List[Tuple[String, String]](capacity=fields.len())
    for i in range(fields.len()):
        trailers.append(
            Tuple[String, String](fields._key_ref(i), fields._val_ref(i))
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
        if (
            len(reply.body) >= GRPC_COMPRESS_MIN_BYTES
            and accept_encoding.byte_length() > 0
        ):
            var chosen = _negotiate_response_encoding(accept_encoding)
            if chosen == "gzip":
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
    var reply: GrpcUnaryReply
    if (
        len(request_data) >= 5
        and request_data[0] == GRPC_COMPRESSION_NONE
        and _frame_size(request_data) == len(request_data)
    ):
        try:
            reply = handler.serve_unary(ctx, request_data[5:])
        except e:
            return _outcome_from_reply(
                GrpcUnaryReply.err(
                    GrpcStatus.err(GRPC_STATUS_INTERNAL, _HANDLER_RAISED)
                ),
                accept,
            )
    else:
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


@always_inline
def _has_ascii_upper(s: String) -> Bool:
    var p = s.unsafe_ptr()
    var n = s.byte_length()
    for i in range(n):
        var c = p[unsafe_offset=i]
        if c >= 65 and c <= 90:
            return True
    return False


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
    for i in range(req.headers.len()):
        ref key = req.headers._key_ref(i)
        ref value = req.headers._val_ref(i)
        var kn = key.byte_length()
        if kn == 0:
            continue
        var b0 = key.unsafe_ptr()[unsafe_offset=0]
        if b0 == UInt8(58):  # ':'
            continue
        var b0l = b0 | UInt8(0x20)
        if b0l == UInt8(103) and kn >= 5 and _starts_icase(key, "grpc-"):  # 'g'
            # Reserved keys are framework-managed, never metadata.
            if kn == 12 and ascii_eq_ignore_case(key, "grpc-timeout"):
                if not seen_to and value.byte_length() > 0:
                    timeout = Optional[String](value)
                seen_to = True
            elif kn == 20 and ascii_eq_ignore_case(key, "grpc-accept-encoding"):
                if not seen_ae and value.byte_length() > 0:
                    accept_encoding = Optional[String](value)
                seen_ae = True
            elif kn == 13 and ascii_eq_ignore_case(key, "grpc-encoding"):
                if not seen_enc and value.byte_length() > 0:
                    encoding = Optional[String](value)
                seen_enc = True
            continue
        if b0l == UInt8(99):  # 'c'
            if kn == 12 and (
                key == "content-type"
                or ascii_eq_ignore_case(key, "content-type")
            ):
                if not seen_ct:
                    content_type = value
                    seen_ct = True
                continue
            if kn == 14 and (
                key == "content-length"
                or ascii_eq_ignore_case(key, "content-length")
            ):
                continue
        elif b0l == UInt8(116) and kn == 2:  # 't'
            if key == "te" or ascii_eq_ignore_case(key, "te"):
                if not seen_te:
                    te = value
                    seen_te = True
                continue
        elif b0l == UInt8(104) and kn == 4:  # 'h'
            if key == "host" or ascii_eq_ignore_case(key, "host"):
                continue
        var k = ascii_lower(key) if _has_ascii_upper(key) else key
        try:
            if kn >= 4 and k.endswith("-bin"):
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
    var body = List[UInt8]()
    swap(body, outcome.response_data)
    var resp = Response(200, "", body^)
    var has_enc = outcome.encoding.byte_length() > 0
    resp.headers.reserve(2 if has_enc else 1)
    resp.headers._append_validated("content-type", "application/grpc")
    if has_enc:
        resp.headers.set("grpc-encoding", outcome.encoding)
    resp.trailers.reserve(1 + outcome.trailing_metadata.len())
    _write_trailers(outcome.status, outcome.trailing_metadata, resp.trailers)
    return resp^


def _write_trailers(
    status: GrpcStatus, metadata: GrpcMetadata, mut trailers: HeaderMap
) raises:
    """Set the :func:`emit_trailing_headers_status` entries, then the text entries of ``metadata`` in order, on ``trailers``.
    """
    if status.code == GRPC_STATUS_OK:
        trailers._append_validated("grpc-status", "0")
    else:
        trailers.set("grpc-status", String(status.code))
    if status.message.byte_length() > 0:
        trailers.set("grpc-message", grpc_message_encode(status.message))
    if Bool(status.details):
        trailers.set(
            "grpc-status-details-bin",
            base64_encode(Span[UInt8, _](status.details.value())),
        )
    if metadata._has_inline:
        trailers.set(metadata._k0, metadata._v0)
    for i in range(len(metadata._entries)):
        ref entry = metadata._entries[i]
        if entry.is_binary:
            continue
        trailers.set(
            entry.key, String(unsafe_from_utf8=Span[UInt8, _](entry.value))
        )


def _error_response(code: Int, message: String) raises -> Response:
    var resp = Response(200, "")
    resp.headers._append_validated("content-type", "application/grpc")
    resp.trailers.set("grpc-status", String(code))
    if message.byte_length() > 0:
        resp.trailers.set("grpc-message", grpc_message_encode(message))
    return resp^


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
        if req.method != "POST":
            return _error_response(
                GRPC_STATUS_INVALID_ARGUMENT,
                "grpc adapter: :method must be POST",
            )
        var pn = req.url.byte_length()
        var pp = req.url.unsafe_ptr()
        if pn < 3 or pp[unsafe_offset=0] != UInt8(47):
            return _error_response(
                GRPC_STATUS_INVALID_ARGUMENT,
                "grpc adapter: :path must be /<service>/<method>",
            )
        var seen_slash = False
        var pi = 1
        while pi < pn:
            if pp[unsafe_offset=pi] == UInt8(47):
                seen_slash = True
                break
            pi += 1
        if not seen_slash:
            return _error_response(
                GRPC_STATUS_INVALID_ARGUMENT,
                "grpc adapter: :path missing method segment",
            )

        var ct_idx = -1
        var te_idx = -1
        var to_idx = -1
        var ae_idx = -1
        var enc_idx = -1
        var seen_to = False
        var seen_ae = False
        var seen_enc = False
        var meta = GrpcMetadata()
        var nh = req.headers.len()
        for i in range(nh):
            ref key = req.headers._key_ref(i)
            ref value = req.headers._val_ref(i)
            var kn = key.byte_length()
            if kn == 0:
                continue
            var b0 = key.unsafe_ptr()[unsafe_offset=0]
            if b0 == UInt8(58):  # ':'
                continue
            var b0l = b0 | UInt8(0x20)
            if (
                b0l == UInt8(103) and kn >= 5 and _starts_icase(key, "grpc-")
            ):  # 'g'
                if kn == 12 and ascii_eq_ignore_case(key, "grpc-timeout"):
                    if not seen_to and value.byte_length() > 0:
                        to_idx = i
                    seen_to = True
                elif kn == 20 and ascii_eq_ignore_case(
                    key, "grpc-accept-encoding"
                ):
                    if not seen_ae and value.byte_length() > 0:
                        ae_idx = i
                    seen_ae = True
                elif kn == 13 and ascii_eq_ignore_case(key, "grpc-encoding"):
                    if not seen_enc and value.byte_length() > 0:
                        enc_idx = i
                    seen_enc = True
                continue
            if b0l == UInt8(99):  # 'c'
                if kn == 12 and (
                    key == "content-type"
                    or ascii_eq_ignore_case(key, "content-type")
                ):
                    if ct_idx < 0:
                        ct_idx = i
                    continue
                if kn == 14 and (
                    key == "content-length"
                    or ascii_eq_ignore_case(key, "content-length")
                ):
                    continue
            elif b0l == UInt8(116) and kn == 2:  # 't'
                if key == "te" or ascii_eq_ignore_case(key, "te"):
                    if te_idx < 0:
                        te_idx = i
                    continue
            elif b0l == UInt8(104) and kn == 4:  # 'h'
                if key == "host" or ascii_eq_ignore_case(key, "host"):
                    continue
            if _has_ascii_upper(key):
                var k = ascii_lower(key)
                if kn >= 4 and k.endswith("-bin"):
                    try:
                        meta.append(k, base64_decode(value))
                    except:
                        pass
                else:
                    meta._append_text_trusted(k, value)
            elif kn >= 4 and key.endswith("-bin"):
                try:
                    meta.append(key, base64_decode(value))
                except:
                    pass
            else:
                meta._append_text_trusted(key, value)

        if ct_idx < 0 or not _is_grpc_content_type(
            req.headers._val_ref(ct_idx)
        ):
            return _error_response(
                GRPC_STATUS_INVALID_ARGUMENT,
                "grpc adapter: content-type must be application/grpc",
            )
        if te_idx < 0 or not _te_has_trailers_token(
            req.headers._val_ref(te_idx)
        ):
            return _error_response(
                GRPC_STATUS_INVALID_ARGUMENT,
                "grpc adapter: te header must include 'trailers'",
            )

        var budget_us = UInt64(0)
        if to_idx >= 0:
            try:
                budget_us = _parse_grpc_timeout(req.headers._val_ref(to_idx))
            except:
                budget_us = UInt64(0)
        var start_ns = perf_counter_ns() if budget_us > UInt64(0) else 0
        var accept = req.headers._val_ref(ae_idx) if ae_idx >= 0 else String("")
        var ctx = GrpcCallContext(
            path=req.url,
            deadline_us=budget_us,
            initial_metadata=meta^,
            accept_encoding=accept^,
        )
        var h = self.handler.copy()
        var req_span = Span[UInt8, _](req.body)
        var reply: GrpcUnaryReply
        if (
            len(req_span) >= 5
            and req_span[0] == GRPC_COMPRESSION_NONE
            and _frame_size(req_span) == len(req_span)
        ):
            try:
                reply = h.serve_unary(ctx, req_span[5:])
            except:
                return _error_response(GRPC_STATUS_INTERNAL, _HANDLER_RAISED)
        else:
            var req_enc = req.headers._val_ref(
                enc_idx
            ) if enc_idx >= 0 else String("")
            var request_bytes: List[UInt8]
            try:
                request_bytes = stitch_request_data(req_span, req_enc)
            except e:
                return _error_response(GRPC_STATUS_INVALID_ARGUMENT, String(e))
            try:
                reply = h.serve_unary(ctx, Span[UInt8, _](request_bytes))
            except:
                return _error_response(GRPC_STATUS_INTERNAL, _HANDLER_RAISED)

        if budget_us > UInt64(0) and _deadline_exceeded(start_ns, budget_us):
            return _error_response(
                GRPC_STATUS_DEADLINE_EXCEEDED, "deadline exceeded"
            )

        var resp = Response(200, "")
        resp.headers._append_validated("content-type", "application/grpc")
        if reply.status.is_ok():
            var n = len(reply.body)
            var use_gzip = (
                n >= GRPC_COMPRESS_MIN_BYTES
                and ae_idx >= 0
                and _negotiate_response_encoding(ctx.accept_encoding) == "gzip"
            )
            if use_gzip:
                try:
                    var compressed = compress_gzip(Span[UInt8, _](reply.body))
                    resp.body.reserve(5 + len(compressed))
                    encode_grpc_message(
                        Span[UInt8, _](compressed), resp.body, compressed=True
                    )
                    resp.headers._append_validated("grpc-encoding", "gzip")
                except:
                    return _error_response(
                        GRPC_STATUS_INTERNAL,
                        "grpc adapter: response LPM encode failed",
                    )
            elif n <= 256 and reply.body.capacity() >= 5 + n:
                reply.body.resize(unsafe_uninit_length=5 + n)
                var dst = reply.body.unsafe_ptr()
                var k = n - 1
                while k >= 0:
                    dst[unsafe_offset=k + 5] = dst[unsafe_offset=k]
                    k -= 1
                dst[unsafe_offset=0] = UInt8(0)
                dst[unsafe_offset=1] = UInt8(0)
                dst[unsafe_offset=2] = UInt8(0)
                dst[unsafe_offset=3] = UInt8((n >> 8) & 0xFF)
                dst[unsafe_offset=4] = UInt8(n & 0xFF)
                swap(resp.body, reply.body)
            else:
                try:
                    resp.body.reserve(5 + n)
                    encode_grpc_message(
                        Span[UInt8, _](reply.body), resp.body, compressed=False
                    )
                except:
                    return _error_response(
                        GRPC_STATUS_INTERNAL,
                        "grpc adapter: response LPM encode failed",
                    )
            if (
                reply.trailing_metadata.len() == 0
                and reply.status.message.byte_length() == 0
                and not reply.status.details
            ):
                resp.trailers._append_validated("grpc-status", "0")
                return resp^
        _write_trailers(reply.status, reply.trailing_metadata, resp.trailers)
        return resp^
