"""The ``te`` request field of a gRPC call, per RFC 9110 §10.1.4.

``te`` holds a comma-separated list of tokens, and tokens compare
case-insensitively. A call is valid exactly when one list element is
the token ``trailers``: without it the client has no way to read
``grpc-status`` off the trailing HEADERS, so the gRPC spec promotes a
missing ``te: trailers`` to a fail-closed rejection.

A value that merely contains the letters of the token inside a longer
one (``notrailers``, ``trailers-x``) is a *different* token and must
be refused just like an empty or ``gzip``-only value. The check runs
in the adapter, so it covers every frontend that mounts
:class:`GrpcService`, not only the HTTP/2 reactor path.
"""

from std.collections import List
from std.collections.span import Span
from std.testing import assert_equal, assert_true, TestSuite

from flare.grpc import (
    GRPC_STATUS_INVALID_ARGUMENT,
    GRPC_STATUS_OK,
    GrpcCallContext,
    GrpcRequestHeaders,
    GrpcService,
    GrpcUnary,
    GrpcUnaryReply,
    parse_request_headers,
    run_unary_call,
)
from flare.grpc.metadata import GrpcMetadata
from flare.http import Request


def _headers(var te: String) -> GrpcRequestHeaders:
    """Minimal valid carrier except for ``te``, which the tests vary."""
    return GrpcRequestHeaders(
        method=String("POST"),
        path=String("/svc/M"),
        content_type=String("application/grpc"),
        te=te^,
        timeout=None,
        accept_encoding=None,
        encoding=None,
        initial_metadata=GrpcMetadata(),
    )


@fieldwise_init
struct EchoUnary(Copyable, GrpcUnary):
    """Echoes the request bytes back."""

    def serve_unary(
        mut self,
        ctx: GrpcCallContext,
        request_bytes: Span[UInt8, _],
    ) raises -> GrpcUnaryReply:
        var out = List[UInt8](capacity=len(request_bytes))
        out.extend(request_bytes)
        return GrpcUnaryReply.ok(out^)


def _frame(s: String) -> List[UInt8]:
    var b = s.as_bytes()
    var out = List[UInt8]()
    out.append(UInt8(0))
    out.append(UInt8(0))
    out.append(UInt8(0))
    out.append(UInt8(0))
    out.append(UInt8(len(b)))
    out.extend(b)
    return out^


def _req(var te: String) raises -> Request:
    var r = Request("POST", "/svc/M", _frame("x"), version="HTTP/2")
    r.headers.append("content-type", "application/grpc")
    r.headers.append("te", te^)
    return r^


def _accepted(var te: String) raises:
    var ctx = parse_request_headers(_headers(te^))
    assert_equal(ctx.path, "/svc/M")


def _refused(te: String) raises:
    var raised = False
    try:
        _ = parse_request_headers(_headers(te))
    except:
        raised = True
    assert_true(raised, "te value '" + te + "' was accepted")


def test_te_token_is_accepted_in_any_case() raises:
    """RFC 9110 §10.1.4: tokens compare case-insensitively, so any
    casing of the ``trailers`` token is a well-formed gRPC call."""
    _accepted(String("trailers"))
    _accepted(String("Trailers"))
    _accepted(String("TRAILERS"))
    _accepted(String("tRaIlErS"))


def test_te_token_is_accepted_anywhere_in_the_list() raises:
    """The token counts wherever it sits in the comma-separated list,
    with the usual optional whitespace around the separators."""
    _accepted(String("trailers, gzip"))
    _accepted(String("gzip, trailers"))
    _accepted(String("gzip,Trailers"))
    _accepted(String("gzip , trailers"))
    _accepted(String("deflate, trailers, gzip"))
    _accepted(String("gzip,   TRAILERS"))


def test_te_values_without_the_token_are_refused() raises:
    """No ``trailers`` token, no call: empty, a single other codec, or
    whitespace-only values are rejected."""
    _refused(String(""))
    _refused(String("gzip"))
    _refused(String("deflate, gzip"))
    _refused(String("identity"))


def test_te_near_miss_tokens_are_refused() raises:
    """A longer token that contains the letters of ``trailers`` is a
    different token: the call must be refused, not substring-matched."""
    _refused(String("notrailers"))
    _refused(String("NOTRAILERS"))
    _refused(String("trailers-x"))
    _refused(String("TRAILERS-X"))
    _refused(String("trailersx"))
    _refused(String("xtrailers"))
    _refused(String("trailer"))
    _refused(String("gzip, notrailers"))
    _refused(String("trailers-x, gzip"))
    _refused(String("gzip, trailer"))
    _refused(String("trailers."))


def test_mounted_service_refuses_non_token_te() raises:
    """Through the mounted adapter a ``te`` value without the token
    ends the call as INVALID_ARGUMENT with an empty body, while a
    case-variant or in-list token is served normally."""
    var svc = GrpcService(EchoUnary())

    var bad = svc.serve(_req(String("notrailers")))
    assert_equal(
        bad.trailers.get("grpc-status"), String(GRPC_STATUS_INVALID_ARGUMENT)
    )
    assert_equal(len(bad.body), 0)

    var near = svc.serve(_req(String("trailers-x")))
    assert_equal(
        near.trailers.get("grpc-status"), String(GRPC_STATUS_INVALID_ARGUMENT)
    )
    assert_equal(len(near.body), 0)

    var upper = svc.serve(_req(String("Trailers")))
    assert_equal(upper.trailers.get("grpc-status"), String(GRPC_STATUS_OK))
    assert_equal(len(upper.body), 6)

    var listed = svc.serve(_req(String("gzip, trailers")))
    assert_equal(listed.trailers.get("grpc-status"), String(GRPC_STATUS_OK))
    assert_equal(len(listed.body), 6)


def test_run_unary_call_folds_non_token_te_into_outcome() raises:
    """The sans-I/O driver returns a typed INVALID_ARGUMENT outcome
    (never an exception) for a ``te`` value without the token."""
    var handler = EchoUnary()
    var outcome = run_unary_call(
        handler, _headers(String("notrailers")), Span[UInt8, _](_frame("x"))
    )
    assert_equal(outcome.status.code, GRPC_STATUS_INVALID_ARGUMENT)
    assert_equal(len(outcome.response_data), 0)

    var near = run_unary_call(
        handler, _headers(String("trailers-x")), Span[UInt8, _](_frame("x"))
    )
    assert_equal(near.status.code, GRPC_STATUS_INVALID_ARGUMENT)
    assert_equal(len(near.response_data), 0)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
