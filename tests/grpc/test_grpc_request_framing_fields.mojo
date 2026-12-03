"""Request framing fields and body stitching in the gRPC unary service.

- ``content-length`` (any case) is a framing field like ``te`` and
  ``content-type``: it never reaches the handler as metadata.
- Bodies of several frames, and bodies whose first frame is compressed,
  stitch in order; the call-wide decompressed-size cap still applies
  when the compressed frame comes first.
"""

from std.collections import List
from std.collections.span import Span
from std.testing import assert_equal, assert_true, TestSuite

from flare.grpc import (
    GrpcCallContext,
    GrpcService,
    GrpcUnary,
    GrpcUnaryReply,
    stitch_request_data,
)
from flare.http import Request
from flare.http.encoding import compress_gzip


@fieldwise_init
struct MetadataKeys(Copyable, GrpcUnary):
    """Replies with the initial metadata keys, one per line."""

    def serve_unary(
        mut self, ctx: GrpcCallContext, request_bytes: Span[UInt8, _]
    ) raises -> GrpcUnaryReply:
        var s = String("")
        var entries = ctx.initial_metadata.entries()
        for i in range(len(entries)):
            s += entries[i].key + "\n"
        var out = List[UInt8]()
        out.extend(s.as_bytes())
        return GrpcUnaryReply.ok(out^)


def _frame(mut out: List[UInt8], payload: Span[UInt8, _], flag: UInt8 = 0):
    var n = len(payload)
    out.append(flag)
    out.append(UInt8((n >> 24) & 0xFF))
    out.append(UInt8((n >> 16) & 0xFF))
    out.append(UInt8((n >> 8) & 0xFF))
    out.append(UInt8(n & 0xFF))
    out.extend(payload)


def _text(b: Span[UInt8, _]) -> String:
    return String(unsafe_from_utf8=b)


def test_content_length_is_not_metadata() raises:
    var body = List[UInt8]()
    _frame(body, String("hi").as_bytes())
    var r = Request("POST", "/pkg.Svc/Do", body^, version="HTTP/2")
    r.headers.append("content-type", "application/grpc")
    r.headers.append("te", "trailers")
    r.headers.append("Content-Length", "7")
    r.headers.append("x-kept", "1")
    r.headers.append("CONTENT-LENGTH", "7")
    r.headers.append("content-length-hint", "kept")
    var resp = GrpcService(MetadataKeys()).serve(r)
    assert_equal(resp.trailers.get("grpc-status"), "0")
    assert_equal(
        _text(Span[UInt8, _](resp.body)[5:]), "x-kept\ncontent-length-hint\n"
    )


def test_compressed_first_frame_then_plain_frames() raises:
    var body = List[UInt8]()
    var z = compress_gzip(String("zipped-").as_bytes())
    _frame(body, Span[UInt8, _](z), 1)
    _frame(body, String("plain").as_bytes())
    _frame(body, String("").as_bytes(), 0x02)
    _frame(body, String("!").as_bytes())
    var got = stitch_request_data(Span[UInt8, _](body), String("gzip"))
    assert_equal(_text(Span[UInt8, _](got)), "zipped-plain!")


def test_several_plain_frames_concatenate() raises:
    var body = List[UInt8]()
    _frame(body, String("one,").as_bytes())
    _frame(body, String("two,").as_bytes(), 0x80)
    _frame(body, String("three").as_bytes())
    var got = stitch_request_data(Span[UInt8, _](body))
    assert_equal(_text(Span[UInt8, _](got)), "one,two,three")


def test_cap_counts_a_leading_compressed_frame() raises:
    var body = List[UInt8]()
    var z = compress_gzip(String("abcdef").as_bytes())
    _frame(body, Span[UInt8, _](z), 1)
    _frame(body, String("gh").as_bytes(), 0)
    _frame(body, Span[UInt8, _](z), 1)
    var got = stitch_request_data(
        Span[UInt8, _](body), String("gzip"), max_decompressed_bytes=14
    )
    assert_equal(_text(Span[UInt8, _](got)), "abcdefghabcdef")
    var raised = False
    try:
        _ = stitch_request_data(
            Span[UInt8, _](body), String("gzip"), max_decompressed_bytes=13
        )
    except:
        raised = True
    assert_true(raised, "decompressed bytes past the call-wide cap")


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
