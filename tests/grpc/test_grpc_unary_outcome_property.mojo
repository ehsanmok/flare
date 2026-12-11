"""The sans-I/O unary driver always answers with a typed outcome.

``run_unary_call`` is what the HTTP/2 driver calls once per stream, so
it must never raise out from under the reactor: whatever the headers,
the request bytes or the handler do, the call returns a well-formed
:class:`GrpcCallOutcome` -- a status code in 0..16, an empty response
body on any non-OK status, and exactly one complete LPM frame on OK.

Client mistakes (malformed headers, a truncated or unsupported-compressed
body) fold into ``INVALID_ARGUMENT`` with an empty body; a handler that
raises folds into ``INTERNAL``. The properties below cross randomised
headers, bodies and handlers, then pin the directed verdicts.
"""

from std.collections import List, Optional
from std.collections.span import Span
from std.testing import assert_equal, assert_true, TestSuite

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


struct Rng(Movable):
    var s: UInt64

    def __init__(out self, seed: UInt64):
        self.s = seed

    def next(mut self) -> UInt64:
        var x = self.s
        x ^= x << 13
        x ^= x >> 7
        x ^= x << 17
        self.s = x
        return x

    def below(mut self, n: Int) -> Int:
        return Int(self.next() % UInt64(n))


@fieldwise_init
struct EchoUnary(Copyable, GrpcUnary):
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
    def serve_unary(
        mut self,
        ctx: GrpcCallContext,
        request_bytes: Span[UInt8, _],
    ) raises -> GrpcUnaryReply:
        raise Error("boom /etc/passwd")


def _pick(mut rng: Rng, choices: List[String]) -> String:
    return choices[rng.below(len(choices))].copy()


def _headers(
    var method: String,
    var path: String,
    var content_type: String,
    var te: String,
    timeout: Optional[String] = None,
    accept_encoding: Optional[String] = None,
    encoding: Optional[String] = None,
) -> GrpcRequestHeaders:
    return GrpcRequestHeaders(
        method=method^,
        path=path^,
        content_type=content_type^,
        te=te^,
        timeout=timeout,
        accept_encoding=accept_encoding,
        encoding=encoding,
        initial_metadata=GrpcMetadata(),
    )


def _valid_headers() -> GrpcRequestHeaders:
    return _headers(
        String("POST"),
        String("/svc/M"),
        String("application/grpc"),
        String("trailers"),
    )


def _frame(payload: Span[UInt8, _], flag: UInt8 = 0) -> List[UInt8]:
    var n = len(payload)
    var out = List[UInt8]()
    out.append(flag)
    out.append(UInt8((n >> 24) & 0xFF))
    out.append(UInt8((n >> 16) & 0xFF))
    out.append(UInt8((n >> 8) & 0xFF))
    out.append(UInt8(n & 0xFF))
    out.extend(payload)
    return out^


def _random_body(mut rng: Rng) raises -> List[UInt8]:
    """A request body from the shapes a client can produce: well-formed
    frames, truncated frames, compressed frames and raw garbage."""
    var pick = rng.below(4)
    if pick == 0:
        var frames = 1 + rng.below(3)
        var out = List[UInt8]()
        for _ in range(frames):
            var n = rng.below(30)
            var p = List[UInt8](capacity=n)
            for _ in range(n):
                p.append(UInt8(rng.below(256)))
            var framed = _frame(Span[UInt8, _](p))
            for i in range(len(framed)):
                out.append(framed[i])
        return out^
    if pick == 1:
        var out = _frame(String("hello").as_bytes())
        var keep = rng.below(len(out))
        out.resize(keep, UInt8(0))
        return out^
    if pick == 2:
        var z = compress_gzip(String("squeezed").as_bytes())
        return _frame(Span[UInt8, _](z), 1)
    var n = rng.below(24)
    var out = List[UInt8](capacity=n)
    for _ in range(n):
        out.append(UInt8(rng.below(256)))
    return out^


def test_outcome_is_always_well_formed() raises:
    """Crossing randomised headers, bodies and handlers, the driver
    returns (never raises) an outcome with a valid status code, an
    empty body on non-OK, and exactly one complete LPM frame on OK."""
    var rng = Rng(0xB5297A4D3B84D6E7)
    var methods = List[String]()
    methods.append("POST")
    methods.append("GET")
    methods.append("PUT")
    var paths = List[String]()
    paths.append("/svc/M")
    paths.append("/svc")
    paths.append("svc/m")
    paths.append("/a/b")
    var content_types = List[String]()
    content_types.append("application/grpc")
    content_types.append("application/grpc+proto")
    content_types.append("text/plain")
    var tes = List[String]()
    tes.append("trailers")
    tes.append("Trailers")
    tes.append("gzip, trailers")
    tes.append("notrailers")
    tes.append("gzip")
    var timeouts = List[String]()
    timeouts.append("1S")
    timeouts.append("abc")
    timeouts.append("9999999H")
    var accepts = List[String]()
    accepts.append("gzip")
    accepts.append("identity")
    accepts.append("deflate, gzip")
    var encodings = List[String]()
    encodings.append("gzip")
    encodings.append("br")
    encodings.append("")

    for _ in range(400):
        var headers = _headers(
            _pick(rng, methods),
            _pick(rng, paths),
            _pick(rng, content_types),
            _pick(rng, tes),
            timeout=(
                Optional[String](_pick(rng, timeouts)) if rng.below(2)
                == 0 else None
            ),
            accept_encoding=(
                Optional[String](_pick(rng, accepts)) if rng.below(2)
                == 0 else None
            ),
            encoding=(
                Optional[String](_pick(rng, encodings)) if rng.below(2)
                == 0 else None
            ),
        )
        var body = _random_body(rng)
        var which = rng.below(3)
        var outcome = GrpcCallOutcome(
            response_data=List[UInt8](),
            status=GrpcStatus.err(GRPC_STATUS_INTERNAL, String("")),
            trailing_metadata=GrpcMetadata(),
            encoding=String(""),
        )
        var raised = False
        try:
            if which == 0:
                var h = EchoUnary()
                outcome = run_unary_call(h, headers, Span[UInt8, _](body))
            elif which == 1:
                var h = MissingUnary()
                outcome = run_unary_call(h, headers, Span[UInt8, _](body))
            else:
                var h = RaisingUnary()
                outcome = run_unary_call(h, headers, Span[UInt8, _](body))
        except:
            raised = True
        assert_true(not raised, "run_unary_call raised")
        assert_true(outcome.status.code >= 0, "negative status code")
        assert_true(outcome.status.code <= 16, "status code out of range")
        if outcome.status.code != GRPC_STATUS_OK:
            assert_equal(
                len(outcome.response_data), 0, "non-OK outcome carries a body"
            )
        else:
            var dec = decode_grpc_message(Span[UInt8, _](outcome.response_data))
            assert_true(not dec.needs_more, "OK body is not one full frame")
            assert_equal(
                dec.consumed,
                len(outcome.response_data),
                "OK body holds more than the frame",
            )
        assert_true(
            outcome.encoding == "" or outcome.encoding == "gzip",
            "unexpected response encoding",
        )


def test_client_input_mistakes_are_invalid_argument() raises:
    """Malformed headers and a truncated or unsupported-compressed body
    are client mistakes: INVALID_ARGUMENT, empty body, no exception."""
    var bodies = List[List[UInt8]]()

    var truncated = _frame(String("hello").as_bytes())
    truncated.resize(4, UInt8(0))
    bodies.append(truncated^)

    var z = compress_gzip(String("z").as_bytes())
    bodies.append(_frame(Span[UInt8, _](z), 1)^)

    var garbage = List[UInt8]()
    garbage.append(UInt8(0))
    garbage.append(UInt8(0))
    garbage.append(UInt8(0))
    bodies.append(garbage^)

    for i in range(len(bodies)):
        var h = EchoUnary()
        var outcome = run_unary_call(
            h, _valid_headers(), Span[UInt8, _](bodies[i])
        )
        assert_equal(outcome.status.code, GRPC_STATUS_INVALID_ARGUMENT)
        assert_equal(len(outcome.response_data), 0)

    var bad_headers = List[GrpcRequestHeaders]()
    bad_headers.append(
        _headers(
            String("GET"),
            String("/svc/M"),
            String("application/grpc"),
            String("trailers"),
        )
    )
    bad_headers.append(
        _headers(
            String("POST"),
            String("/svc"),
            String("application/grpc"),
            String("trailers"),
        )
    )
    bad_headers.append(
        _headers(
            String("POST"),
            String("/svc/M"),
            String("text/plain"),
            String("trailers"),
        )
    )
    bad_headers.append(
        _headers(
            String("POST"),
            String("/svc/M"),
            String("application/grpc"),
            String("gzip"),
        )
    )
    var ok_body = _frame(String("x").as_bytes())
    for i in range(len(bad_headers)):
        var h = EchoUnary()
        var outcome = run_unary_call(h, bad_headers[i], Span[UInt8, _](ok_body))
        assert_equal(outcome.status.code, GRPC_STATUS_INVALID_ARGUMENT)
        assert_equal(len(outcome.response_data), 0)


def test_handler_verdicts_reach_the_outcome() raises:
    """A typed error keeps its code and message; a raise folds into
    INTERNAL with the fixed message; an echo answers OK with the
    request bytes in one frame."""
    var ok_body = _frame(String("round-trip").as_bytes())

    var missing = MissingUnary()
    var err_outcome = run_unary_call(
        missing, _valid_headers(), Span[UInt8, _](ok_body)
    )
    assert_equal(err_outcome.status.code, GRPC_STATUS_NOT_FOUND)
    assert_equal(err_outcome.status.message, "missing")
    assert_equal(len(err_outcome.response_data), 0)

    var raising = RaisingUnary()
    var raise_outcome = run_unary_call(
        raising, _valid_headers(), Span[UInt8, _](ok_body)
    )
    assert_equal(raise_outcome.status.code, GRPC_STATUS_INTERNAL)
    assert_equal(raise_outcome.status.message, "handler raised")
    assert_equal(len(raise_outcome.response_data), 0)

    var echo = EchoUnary()
    var ok_outcome = run_unary_call(
        echo, _valid_headers(), Span[UInt8, _](ok_body)
    )
    assert_equal(ok_outcome.status.code, GRPC_STATUS_OK)
    var dec = decode_grpc_message(Span[UInt8, _](ok_outcome.response_data))
    assert_true(not dec.needs_more)
    assert_equal(
        String(unsafe_from_utf8=Span[UInt8, _](dec.message.payload)),
        "round-trip",
    )


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
