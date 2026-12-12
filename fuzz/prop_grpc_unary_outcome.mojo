"""Property: the sans-I/O unary driver always answers with a typed
outcome.

``run_unary_call`` is what the HTTP/2 driver calls once per stream,
so it must never raise out from under the reactor. Whatever the
headers, the request bytes or the handler do, the call returns a
well-formed outcome: client mistakes (a wrong method / path /
content-type, a truncated or unsupported-compressed body) fold into
``INVALID_ARGUMENT`` with an empty body; a handler that raises folds
into ``INTERNAL`` with the fixed redacted message; a typed error
keeps its code; an echo answers OK with exactly one complete LPM
frame carrying the stitched request bytes.

Run:
    pixi run -e fuzz prop-grpc-unary-outcome
"""

from mozz import fuzz, FuzzConfig

from std.collections import List
from std.collections.span import Span

from flare.grpc import (
    GRPC_STATUS_INTERNAL,
    GRPC_STATUS_INVALID_ARGUMENT,
    GRPC_STATUS_NOT_FOUND,
    GRPC_STATUS_OK,
    GrpcCallContext,
    GrpcCallOutcome,
    GrpcRequestHeaders,
    GrpcStatus,
    GrpcUnary,
    GrpcUnaryReply,
    decode_grpc_message,
    run_unary_call,
)
from flare.grpc.metadata import GrpcMetadata
from flare.http.encoding import compress_gzip


@fieldwise_init
struct EchoUnary(Copyable, GrpcUnary):
    """Echoes the stitched request bytes back."""

    def serve_unary(
        mut self,
        ctx: GrpcCallContext,
        request_bytes: Span[UInt8, _],
    ) raises -> GrpcUnaryReply:
        var out = List[UInt8](capacity=len(request_bytes))
        out.extend(request_bytes)
        return GrpcUnaryReply.ok(out^)


@fieldwise_init
struct MissingUnary(Copyable, GrpcUnary):
    """Fails with a typed NOT_FOUND."""

    def serve_unary(
        mut self,
        ctx: GrpcCallContext,
        request_bytes: Span[UInt8, _],
    ) raises -> GrpcUnaryReply:
        return GrpcUnaryReply.err(
            GrpcStatus.err(GRPC_STATUS_NOT_FOUND, String("missing"))
        )


@fieldwise_init
struct RaisingUnary(Copyable, GrpcUnary):
    """Raises; the driver must fold the raise, not propagate it."""

    def serve_unary(
        mut self,
        ctx: GrpcCallContext,
        request_bytes: Span[UInt8, _],
    ) raises -> GrpcUnaryReply:
        raise Error("boom /etc/passwd")


def _b(data: List[UInt8], i: Int) -> UInt8:
    return data[i % len(data)]


def _frame(payload: Span[UInt8, _], flag: UInt8 = 0) -> List[UInt8]:
    var n = len(payload)
    var out = List[UInt8](capacity=5 + n)
    out.append(flag)
    out.append(UInt8((n >> 24) & 0xFF))
    out.append(UInt8((n >> 16) & 0xFF))
    out.append(UInt8((n >> 8) & 0xFF))
    out.append(UInt8(n & 0xFF))
    out.extend(payload)
    return out^


def _path_ok(p: String) -> Bool:
    """/<service>/<method>: a leading slash and a second segment."""
    var b = p.as_bytes()
    if len(b) < 3 or b[0] != UInt8(ord("/")):
        return False
    for i in range(1, len(b)):
        if b[i] == UInt8(ord("/")):
            return True
    return False


def _content_type_ok(ct: String) -> Bool:
    """application/grpc, or the prefix with a +flavor / ;params tail."""
    var prefix = String("application/grpc").as_bytes()
    var b = ct.as_bytes()
    if len(b) < len(prefix):
        return False
    for i in range(len(prefix)):
        if b[i] != prefix[i]:
            return False
    if len(b) == len(prefix):
        return True
    return b[len(prefix)] == UInt8(ord("+")) or b[len(prefix)] == UInt8(
        ord(";")
    )


def _reference_stitch(body: Span[UInt8, _], mut out: List[UInt8]) -> Bool:
    """Plain-frame reference decoder: appends the concatenated payloads
    to ``out`` and returns ``True``, or returns ``False`` (leaving
    ``out`` as it was) when the body is truncated, holds a compressed
    frame or is garbage."""
    var pos = 0
    var n = len(body)
    while pos < n:
        if n - pos < 5:
            return False
        var length = (
            (Int(body[pos + 1]) << 24)
            | (Int(body[pos + 2]) << 16)
            | (Int(body[pos + 3]) << 8)
            | Int(body[pos + 4])
        )
        if n - pos - 5 < length:
            return False
        if (Int(body[pos]) & 1) == 1:
            return False
        for i in range(pos + 5, pos + 5 + length):
            out.append(body[i])
        pos += 5 + length
    return True


def _body(data: List[UInt8], kind: Int) raises -> List[UInt8]:
    """The request-body shapes a client can produce: well-formed
    frames, a truncated frame, a compressed frame with no negotiated
    encoding, raw garbage, and a valid body with a partial tail."""
    if kind == 0:
        var out = List[UInt8]()
        var frames = 1 + Int(_b(data, 0)) % 2
        for k in range(frames):
            var n = Int(_b(data, 1 + k)) % 30
            var p = List[UInt8](capacity=n)
            for i in range(n):
                p.append(_b(data, 2 + i))
            out.extend(Span[UInt8, _](_frame(Span[UInt8, _](p))))
        return out^
    if kind == 1:
        var f = _frame(String("hello").as_bytes())
        f.resize(4, UInt8(0))
        return f^
    if kind == 2:
        var z = compress_gzip(String("squeezed").as_bytes())
        return _frame(Span[UInt8, _](z), UInt8(1))
    if kind == 3:
        var n = Int(_b(data, 0)) % 24
        var out = List[UInt8](capacity=n)
        for i in range(n):
            out.append(_b(data, 1 + i))
        return out^
    var out = _body(data, 0)
    out.append(UInt8(0))
    out.append(UInt8(0))
    return out^


def _drive(
    handler_kind: Int,
    headers: GrpcRequestHeaders,
    body: Span[UInt8, _],
) raises -> GrpcCallOutcome:
    """Dispatch to the chosen handler through the driver. Declared
    ``raises`` so a driver that leaks an exception propagates it to the
    property instead of being erased as statically unreachable."""
    if handler_kind == 0:
        var h = EchoUnary()
        return run_unary_call(h, headers, body)
    if handler_kind == 1:
        var h = MissingUnary()
        return run_unary_call(h, headers, body)
    var h = RaisingUnary()
    return run_unary_call(h, headers, body)


def _run(data: List[UInt8]) raises:
    if len(data) < 5:
        return
    var method = String("POST") if Int(data[0]) % 2 == 0 else String("GET")
    var paths = List[String]()
    paths.append("/svc/M")
    paths.append("/svc")
    paths.append("svc/m")
    paths.append("/a/b")
    var path = paths[Int(data[1]) % 4].copy()
    var cts = List[String]()
    cts.append("application/grpc")
    cts.append("application/grpc+proto")
    cts.append("text/plain")
    var ct = cts[Int(data[2]) % 3].copy()
    # te is always the valid token here; its own property covers the
    # token rule.
    var headers = GrpcRequestHeaders(
        method=method,
        path=path,
        content_type=ct,
        te=String("trailers"),
        timeout=None,
        accept_encoding=None,
        encoding=None,
        initial_metadata=GrpcMetadata(),
    )
    var headers_ok = (
        method == "POST" and _path_ok(path) and _content_type_ok(ct)
    )

    var body = _body(data, Int(data[3]) % 5)
    var payload = List[UInt8]()
    var body_ok = _reference_stitch(Span[UInt8, _](body), payload)

    var handler_kind = Int(data[4]) % 3
    # The driver must never raise, whatever it is handed: an escaping
    # exception propagates out of _drive and fails the property.
    var outcome = _drive(handler_kind, headers, Span[UInt8, _](body))

    if outcome.status.code < 0 or outcome.status.code > 16:
        raise Error("the outcome holds no status code")
    if outcome.encoding != "" and outcome.encoding != "gzip":
        raise Error("the outcome advertises an unknown encoding")

    if not headers_ok or not body_ok:
        # A client mistake: typed, empty-bodied, never an exception.
        if outcome.status.code != GRPC_STATUS_INVALID_ARGUMENT:
            raise Error(
                "a client mistake folded into " + String(outcome.status.code)
            )
        if len(outcome.response_data) != 0:
            raise Error("a client mistake answered with a body")
        return

    if handler_kind == 0:
        if outcome.status.code != GRPC_STATUS_OK:
            raise Error("a well-formed echo call did not answer OK")
        var dec = decode_grpc_message(Span[UInt8, _](outcome.response_data))
        if dec.needs_more or dec.consumed != len(outcome.response_data):
            raise Error("the OK body is not exactly one complete frame")
        if len(dec.message.payload) != len(payload):
            raise Error("the echo body lost request bytes")
        for i in range(len(payload)):
            if dec.message.payload[i] != payload[i]:
                raise Error("the echo body altered request bytes")
    elif handler_kind == 1:
        if outcome.status.code != GRPC_STATUS_NOT_FOUND:
            raise Error("a typed error lost its status code")
        if outcome.status.message != "missing":
            raise Error("a typed error lost its message")
        if len(outcome.response_data) != 0:
            raise Error("a typed error answered with a body")
    else:
        if outcome.status.code != GRPC_STATUS_INTERNAL:
            raise Error("a raising handler did not fold into INTERNAL")
        if outcome.status.message != "handler raised":
            raise Error("a raising handler leaked its exception text")
        if len(outcome.response_data) != 0:
            raise Error("a raising handler answered with a body")


def target(data: List[UInt8]) raises:
    """Every raise here is a broken property: mozz counts it as a crash
    only with this prefix (anything else would be a rejection)."""
    try:
        _run(data)
    except e:
        raise Error("assertion failed: " + String(e))


def main() raises:
    print("=" * 60)
    print("prop_grpc_unary_outcome — the driver never raises")
    print("=" * 60)
    print()

    var seeds = List[List[UInt8]]()
    var s1 = List[UInt8]()
    s1.append(UInt8(0))
    s1.append(UInt8(0))
    s1.append(UInt8(0))
    s1.append(UInt8(0))
    s1.append(UInt8(0))
    seeds.append(s1^)
    var s2 = List[UInt8]()
    s2.append(UInt8(1))
    s2.append(UInt8(1))
    s2.append(UInt8(0))
    s2.append(UInt8(1))
    s2.append(UInt8(2))
    seeds.append(s2^)
    var s3 = List[UInt8]()
    s3.append(UInt8(0))
    s3.append(UInt8(3))
    s3.append(UInt8(2))
    s3.append(UInt8(2))
    s3.append(UInt8(1))
    seeds.append(s3^)

    fuzz(
        target,
        FuzzConfig(
            max_runs=50_000,
            seed=0,
            verbose=True,
            crash_dir=".mozz_crashes/grpc_unary_outcome",
            corpus_dir="fuzz/corpus/grpc_unary_outcome",
            max_input_len=64,
        ),
        seeds,
    )
