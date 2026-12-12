"""Property: the ``te`` request field must hold the ``trailers`` token.

RFC 9110 §10.1.4: ``te`` is a comma-separated list of tokens and
tokens compare case-insensitively, so ``Trailers``, ``TRAILERS`` and
``gzip, trailers`` are all well-formed. A value that merely contains
the letters of the token inside a longer one -- ``notrailers``,
``trailers-x`` -- is a different token and must be refused: without
the token the client has no way to read ``grpc-status`` off the
trailing HEADERS, so the gRPC spec promotes a missing
``te: trailers`` to a fail-closed rejection.

Property: for any ``te`` field value, ``parse_request_headers``
accepts the call exactly when the value's comma-separated list holds
the token ``trailers`` (case-insensitive, optional whitespace around
the list items), and a refused value folds into a typed
``INVALID_ARGUMENT`` outcome, never an exception.

Run:
    pixi run -e fuzz prop-grpc-te-trailers
"""

from mozz import fuzz, FuzzConfig

from std.collections import List
from std.collections.span import Span

from flare.grpc import (
    GRPC_STATUS_INVALID_ARGUMENT,
    GRPC_STATUS_OK,
    GrpcCallContext,
    GrpcRequestHeaders,
    GrpcUnary,
    GrpcUnaryReply,
    parse_request_headers,
    run_unary_call,
)
from flare.grpc.metadata import GrpcMetadata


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


def _b(data: List[UInt8], i: Int) -> UInt8:
    return data[i % len(data)]


def _te_has_token(value: String) -> Bool:
    """The RFC 9110 §10.1.4 rule: the comma-separated list holds the
    token ``trailers``, case-insensitively, with optional SP / HTAB
    around the list items. Empty items are ignored."""
    var b = value.as_bytes()
    var n = len(b)
    var tok = String("trailers").as_bytes()
    var start = 0
    var i = 0
    while True:
        if i == n or b[i] == UInt8(ord(",")):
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
            if i == n:
                return False
            start = i + 1
        i += 1


def _cased(word: String, data: List[UInt8]) -> String:
    """``word`` with each letter's case flipped by input bytes."""
    var out = List[UInt8]()
    var b = word.as_bytes()
    for i in range(len(b)):
        var c = b[i]
        if (
            c >= UInt8(ord("a"))
            and c <= UInt8(ord("z"))
            and Int(_b(data, i)) % 2 == 0
        ):
            c -= 32
        out.append(c)
    return String(unsafe_from_utf8=Span[UInt8, _](out))


def _te_value(data: List[UInt8]) -> String:
    """A ``te`` field value from the shapes that matter: raw bytes, the
    token in any casing, list placements, near-miss tokens and
    whitespace variants."""
    var out = List[UInt8]()
    var pick = Int(data[0]) % 6
    if pick == 0:
        for i in range(min(len(data), 32)):
            out.append(data[i])
    elif pick == 1:
        out.extend(_cased(String("trailers"), data).as_bytes())
    elif pick == 2:
        out.extend(String("gzip, ").as_bytes())
        out.extend(_cased(String("trailers"), data).as_bytes())
        out.extend(String(", deflate").as_bytes())
    elif pick == 3:
        # The letters of the token inside a longer token.
        for _ in range(Int(data[1]) % 3):
            out.append(UInt8(ord("x")))
        out.extend(_cased(String("trailers"), data).as_bytes())
        for _ in range(Int(data[2]) % 3):
            out.append(UInt8(ord("x")))
    elif pick == 4:
        out.extend(String("  ").as_bytes())
        out.extend(_cased(String("trailers"), data).as_bytes())
        out.extend(String("  ,gzip").as_bytes())
    else:
        for i in range(1, min(len(data), 24)):
            out.append(UInt8(0x20 + Int(data[i]) % 0x5F))
    return String(unsafe_from_utf8=Span[UInt8, _](out))


def _frame(payload: String) -> List[UInt8]:
    var b = payload.as_bytes()
    var out = List[UInt8]()
    out.append(UInt8(0))
    out.append(UInt8(0))
    out.append(UInt8(0))
    out.append(UInt8(0))
    out.append(UInt8(len(b)))
    out.extend(b)
    return out^


def _run(data: List[UInt8]) raises:
    if len(data) < 3:
        return
    var te = _te_value(data)
    var want = _te_has_token(te)
    var headers = GrpcRequestHeaders(
        method=String("POST"),
        path=String("/svc/M"),
        content_type=String("application/grpc"),
        te=te,
        timeout=None,
        accept_encoding=None,
        encoding=None,
        initial_metadata=GrpcMetadata(),
    )

    var accepted = True
    try:
        var ctx = parse_request_headers(headers)
        if ctx.path != "/svc/M":
            raise Error("the context lost the request path")
    except:
        accepted = False
    if accepted != want:
        raise Error("the te value '" + te + "' got the wrong verdict")

    # The verdict folds into a typed outcome, never an exception.
    var h = EchoUnary()
    var outcome = run_unary_call(h, headers, Span[UInt8, _](_frame("x")))
    if want:
        if outcome.status.code != GRPC_STATUS_OK:
            raise Error("a call with the trailers token was refused")
    else:
        if outcome.status.code != GRPC_STATUS_INVALID_ARGUMENT:
            raise Error("a call without the trailers token was served")
        if len(outcome.response_data) != 0:
            raise Error("a refused call answered with a body")


def target(data: List[UInt8]) raises:
    """Every raise here is a broken property: mozz counts it as a crash
    only with this prefix (anything else would be a rejection)."""
    try:
        _run(data)
    except e:
        raise Error("assertion failed: " + String(e))


def main() raises:
    print("=" * 60)
    print("prop_grpc_te_trailers — the token, not the substring")
    print("=" * 60)
    print()

    var seeds = List[List[UInt8]]()
    var s1 = List[UInt8]()
    s1.extend(String("notrailers").as_bytes())
    seeds.append(s1^)
    var s2 = List[UInt8]()
    s2.extend(String("gzip, Trailers").as_bytes())
    seeds.append(s2^)
    var s3 = List[UInt8]()
    s3.extend(String("trailers-x").as_bytes())
    seeds.append(s3^)
    var s4 = List[UInt8]()
    s4.extend(String("TRAILERS").as_bytes())
    seeds.append(s4^)

    fuzz(
        target,
        FuzzConfig(
            max_runs=100_000,
            seed=0,
            verbose=True,
            crash_dir=".mozz_crashes/grpc_te_trailers",
            corpus_dir="fuzz/corpus/grpc_te_trailers",
            max_input_len=64,
        ),
        seeds,
    )
