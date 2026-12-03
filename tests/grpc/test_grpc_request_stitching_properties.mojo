"""Property tests for gRPC request-body stitching.

Randomised (fixed-seed) checks on ``stitch_request_data`` and on the
mounted ``GrpcService`` path that uses it:

- any sequence of plain LPM frames (any flag with bit 0 clear) stitches
  to the concatenation of the payloads;
- every cut of a frame sequence is accepted only at a frame boundary,
  and then yields exactly the frames before the cut;
- arbitrary bytes give the same verdict and output as a small reference
  decoder, and never crash;
- through ``GrpcService.serve`` arbitrary bodies end as OK with the
  reference payload echoed, or as INVALID_ARGUMENT with an empty body;
- the decompressed-size cap covers the whole call, counting plain bytes
  that precede a compressed frame, and is exact at the boundary.
"""

from std.collections import List, Optional
from std.collections.span import Span
from std.testing import assert_equal, assert_true, TestSuite

from flare.grpc import (
    GRPC_STATUS_INVALID_ARGUMENT,
    GrpcCallContext,
    GrpcService,
    GrpcUnary,
    GrpcUnaryReply,
    stitch_request_data,
)
from flare.http import Request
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
        var out = List[UInt8]()
        for i in range(len(request_bytes)):
            out.append(request_bytes[i])
        return GrpcUnaryReply.ok(out^)


def _append_frame(mut out: List[UInt8], payload: Span[UInt8, _], flag: UInt8):
    var n = len(payload)
    out.append(flag)
    out.append(UInt8((n >> 24) & 0xFF))
    out.append(UInt8((n >> 16) & 0xFF))
    out.append(UInt8((n >> 8) & 0xFF))
    out.append(UInt8(n & 0xFF))
    for i in range(n):
        out.append(payload[i])


def _plain_flag(mut rng: Rng) -> UInt8:
    var choices = List[UInt8]()
    choices.append(0x00)
    choices.append(0x00)
    choices.append(0x02)
    choices.append(0x80)
    choices.append(0xFE)
    return choices[rng.below(len(choices))]


def _random_payload(mut rng: Rng, max_len: Int) -> List[UInt8]:
    var n = rng.below(max_len + 1)
    var p = List[UInt8](capacity=n)
    for _ in range(n):
        p.append(UInt8(rng.below(256)))
    return p^


def _reference(body: Span[UInt8, _]) -> Optional[List[UInt8]]:
    """Plain-frame reference decoder: ``None`` when the body is
    truncated or holds a compressed frame (no grpc-encoding)."""
    var out = List[UInt8]()
    var pos = 0
    var n = len(body)
    while pos < n:
        if n - pos < 5:
            return None
        var length = (
            (Int(body[pos + 1]) << 24)
            | (Int(body[pos + 2]) << 16)
            | (Int(body[pos + 3]) << 8)
            | Int(body[pos + 4])
        )
        if n - pos - 5 < length:
            return None
        if (Int(body[pos]) & 1) == 1:
            return None
        for i in range(pos + 5, pos + 5 + length):
            out.append(body[i])
        pos += 5 + length
    return out^


def _assert_bytes_eq(got: List[UInt8], want: List[UInt8]) raises:
    assert_equal(len(got), len(want))
    for i in range(len(want)):
        assert_equal(got[i], want[i])


def test_random_plain_frame_sequences_round_trip() raises:
    var rng = Rng(0x9E3779B97F4A7C15)
    for _ in range(300):
        var body = List[UInt8]()
        var want = List[UInt8]()
        var frames = rng.below(7)
        for _ in range(frames):
            var p = _random_payload(rng, 200)
            _append_frame(body, Span[UInt8, _](p), _plain_flag(rng))
            for i in range(len(p)):
                want.append(p[i])
        var got = stitch_request_data(Span[UInt8, _](body))
        _assert_bytes_eq(got, want)


def test_every_cut_accepted_only_at_frame_boundaries() raises:
    var rng = Rng(0xD1B54A32D192ED03)
    for _ in range(60):
        var body = List[UInt8]()
        var boundaries = List[Int]()
        boundaries.append(0)
        var frames = 1 + rng.below(4)
        for _ in range(frames):
            var p = _random_payload(rng, 12)
            _append_frame(body, Span[UInt8, _](p), _plain_flag(rng))
            boundaries.append(len(body))
        for cut in range(len(body) + 1):
            var prefix = Span[UInt8, _](body)[:cut]
            var at_boundary = False
            for b in range(len(boundaries)):
                if boundaries[b] == cut:
                    at_boundary = True
            var raised = False
            var got = List[UInt8]()
            try:
                got = stitch_request_data(prefix)
            except:
                raised = True
            if at_boundary:
                assert_true(not raised, "cut at a frame boundary rejected")
                var want = _reference(prefix)
                assert_true(Bool(want))
                _assert_bytes_eq(got, want.value())
            else:
                assert_true(raised, "cut inside a frame accepted")


def test_arbitrary_bytes_match_reference_decoder() raises:
    var rng = Rng(0x2545F4914F6CDD1D)
    for _ in range(2000):
        var n = rng.below(48)
        var body = List[UInt8](capacity=n)
        for _ in range(n):
            body.append(UInt8(rng.below(256)))
        # Bias toward short declared lengths so many bodies parse.
        if n >= 5 and rng.below(2) == 0:
            body[1] = 0
            body[2] = 0
            body[3] = 0
            body[4] = UInt8(rng.below(n))
            body[0] = UInt8(rng.below(256)) & 0xFE
        var want = _reference(Span[UInt8, _](body))
        var raised = False
        var got = List[UInt8]()
        try:
            got = stitch_request_data(Span[UInt8, _](body))
        except:
            raised = True
        if want:
            assert_true(not raised, "reference accepts, stitcher rejects")
            _assert_bytes_eq(got, want.value())
        else:
            assert_true(raised, "reference rejects, stitcher accepts")


def test_service_verdict_on_arbitrary_bodies() raises:
    var rng = Rng(0xA0761D6478BD642F)
    var svc = GrpcService(EchoUnary())
    for _ in range(400):
        var body = List[UInt8]()
        if rng.below(2) == 0:
            var frames = 1 + rng.below(3)
            for _ in range(frames):
                var p = _random_payload(rng, 30)
                var flag = _plain_flag(rng)
                if rng.below(8) == 0:
                    flag = flag | 1
                _append_frame(body, Span[UInt8, _](p), flag)
            if rng.below(4) == 0 and len(body) > 0:
                body.resize(rng.below(len(body)), 0)
        else:
            var n = rng.below(40)
            for _ in range(n):
                body.append(UInt8(rng.below(256)))
        var want = _reference(Span[UInt8, _](body))
        var req = Request("POST", "/p.S/M", body.copy(), version="HTTP/2")
        req.headers.append("content-type", "application/grpc")
        req.headers.append("te", "trailers")
        var resp = svc.serve(req)
        assert_equal(resp.status, 200)
        if want:
            assert_equal(resp.trailers.get("grpc-status"), "0")
            var w = want.value().copy()
            var framed = List[UInt8]()
            _append_frame(framed, Span[UInt8, _](w), 0)
            _assert_bytes_eq(resp.body, framed)
        else:
            assert_equal(
                resp.trailers.get("grpc-status"),
                String(GRPC_STATUS_INVALID_ARGUMENT),
            )
            assert_equal(len(resp.body), 0)


def test_decompression_cap_counts_the_whole_call() raises:
    var rng = Rng(0xBF58476D1CE4E5B9)
    for _ in range(25):
        var body = List[UInt8]()
        var want = List[UInt8]()
        var plain = _random_payload(rng, 100)
        _append_frame(body, Span[UInt8, _](plain), 0)
        for i in range(len(plain)):
            want.append(plain[i])
        var zipped = 1 + rng.below(3)
        for _ in range(zipped):
            var n = 1 + rng.below(300)
            var p = List[UInt8](capacity=n)
            for j in range(n):
                p.append(UInt8(ord("a") + (j % 3)))
            var z = compress_gzip(Span[UInt8, _](p))
            _append_frame(body, Span[UInt8, _](z), 1)
            for i in range(len(p)):
                want.append(p[i])
        var total = len(want)
        var got = stitch_request_data(
            Span[UInt8, _](body), String("gzip"), max_decompressed_bytes=total
        )
        _assert_bytes_eq(got, want)
        var raised = False
        try:
            _ = stitch_request_data(
                Span[UInt8, _](body),
                String("gzip"),
                max_decompressed_bytes=total - 1,
            )
        except:
            raised = True
        assert_true(raised, "call one byte over the cap was accepted")


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
