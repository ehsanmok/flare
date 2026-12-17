"""Behaviour of the mounted gRPC unary service, ``GrpcService.serve``.

Each test builds an HTTP/2-shaped :class:`Request`, runs it through
``GrpcService`` in process and checks the exact :class:`Response`:
status line, headers, LPM body bytes and the trailer fields in order.

Covered:
- header lookup: mixed-case framing keys, first value wins for repeated
  fields, empty optional fields count as absent;
- initial metadata: keys lowercased, values verbatim, order and repeats
  kept, ``-bin`` values base64-decoded (malformed ones dropped), framing
  and reserved keys never surfaced;
- request body stitching: empty body, zero-length frame, large single
  frame, several frames, reserved flag bits, gzip frames, mixed plain
  and gzip frames, trailing garbage and truncated frames;
- every rejection path: HTTP 200, empty body, exact ``grpc-status`` and
  ``grpc-message``;
- reply encoding: LPM bytes, ``grpc-encoding`` only when gzip is used,
  trailer order (status, message, details, text metadata), binary
  trailing metadata skipped, raise text never sent to the peer;
- deadlines, per-call handler isolation, and no bytes from an earlier
  call leaking into a later response.

The ``content-length`` request header is deliberately left out of the
metadata comparisons: it is a framing field and is not part of what
these tests fix.
"""

from std.collections import List, Optional
from std.collections.span import Span
from std.testing import assert_equal, assert_false, assert_true, TestSuite

from flare.crypto.base64 import base64_encode
from flare.grpc import (
    GRPC_STATUS_DEADLINE_EXCEEDED,
    GRPC_STATUS_INTERNAL,
    GRPC_STATUS_INVALID_ARGUMENT,
    GRPC_STATUS_NOT_FOUND,
    GrpcCallContext,
    GrpcMetadata,
    GrpcService,
    GrpcStatus,
    GrpcUnary,
    GrpcUnaryReply,
)
from flare.grpc.status import grpc_message_encode
from flare.http import Request, Response
from flare.http.encoding import compress_gzip, decompress_gzip
from flare.utils import usleep


comptime MODE_REPORT = 0
comptime MODE_ERROR = 1
comptime MODE_RAISE = 2
comptime MODE_SLOW = 3
comptime MODE_OK_TRAILERS = 4
comptime MODE_ECHO = 5
comptime MODE_ERROR_WITH_BODY = 6


def _hex(b: Span[UInt8, _]) -> String:
    var digits = "0123456789abcdef".as_bytes()
    var out = List[UInt8]()
    for i in range(len(b)):
        out.append(digits[Int(b[i]) >> 4])
        out.append(digits[Int(b[i]) & 0xF])
    return String(unsafe_from_utf8=Span[UInt8, _](out))


def _bytes(s: String) -> List[UInt8]:
    var out = List[UInt8]()
    var b = s.as_bytes()
    for i in range(len(b)):
        out.append(b[i])
    return out^


def _str(b: Span[UInt8, _]) -> String:
    return String(unsafe_from_utf8=b)


@fieldwise_init
struct ProbeUnary(Copyable, GrpcUnary):
    """Test handler. In report mode the reply body describes what the
    handler saw: path, deadline, accept-encoding, initial metadata,
    its own call counter and the request bytes."""

    var mode: Int
    var calls: Int

    def serve_unary(
        mut self,
        ctx: GrpcCallContext,
        request_bytes: Span[UInt8, _],
    ) raises -> GrpcUnaryReply:
        self.calls += 1
        if self.mode == MODE_ERROR:
            var st = GrpcStatus.err(
                GRPC_STATUS_NOT_FOUND, String("no such row: 100% gone\n")
            ).with_details(_bytes("\x00\x01detail\xff"))
            var tm = GrpcMetadata()
            tm.append_text("x-reason", "missing")
            tm.append("x-blob-bin", _bytes("\x00\x01"))
            tm.append_text("x-after", "z")
            return GrpcUnaryReply.err(st^, tm^)
        if self.mode == MODE_ERROR_WITH_BODY:
            return GrpcUnaryReply(
                body=_bytes("must-not-be-sent"),
                status=GrpcStatus.err(GRPC_STATUS_NOT_FOUND, String("gone")),
                trailing_metadata=GrpcMetadata(),
            )
        if self.mode == MODE_RAISE:
            raise Error("secret /etc/passwd SELECT * FROM users")
        if self.mode == MODE_SLOW:
            usleep(60_000)
            return GrpcUnaryReply.ok(_bytes("late"))
        if self.mode == MODE_OK_TRAILERS:
            var tm = GrpcMetadata()
            tm.append_text("x-one", "1")
            tm.append("x-skip-bin", _bytes("\xff"))
            tm.append_text("x-two", "two words")
            return GrpcUnaryReply.ok(_bytes("payload"), tm^)
        var out = List[UInt8]()
        if self.mode == MODE_ECHO:
            for i in range(len(request_bytes)):
                out.append(request_bytes[i])
            return GrpcUnaryReply.ok(out^)
        var s = String("path=") + ctx.path + "\n"
        s += "deadline=" + String(ctx.deadline_us) + "\n"
        s += "accept=" + ctx.accept_encoding + "\n"
        s += "calls=" + String(self.calls) + "\n"
        var entries = ctx.initial_metadata.entries()
        for i in range(len(entries)):
            if entries[i].key == "content-length":
                continue
            s += entries[i].key + "="
            if entries[i].is_binary:
                s += "hex:" + _hex(Span[UInt8, _](entries[i].value))
            else:
                s += _str(Span[UInt8, _](entries[i].value))
            s += "\n"
        s += "body="
        out = _bytes(s)
        for i in range(len(request_bytes)):
            out.append(request_bytes[i])
        return GrpcUnaryReply.ok(out^)


def _frame(payload: Span[UInt8, _], flag: UInt8 = 0) -> List[UInt8]:
    var n = len(payload)
    var out = List[UInt8]()
    out.append(flag)
    out.append(UInt8((n >> 24) & 0xFF))
    out.append(UInt8((n >> 16) & 0xFF))
    out.append(UInt8((n >> 8) & 0xFF))
    out.append(UInt8(n & 0xFF))
    for i in range(n):
        out.append(payload[i])
    return out^


def _sframe(s: String, flag: UInt8 = 0) -> List[UInt8]:
    return _frame(s.as_bytes(), flag)


def _gz_frame(s: String, flag: UInt8 = 1) raises -> List[UInt8]:
    var z = compress_gzip(s.as_bytes())
    return _frame(Span[UInt8, _](z), flag)


def _cat(a: List[UInt8], b: List[UInt8]) -> List[UInt8]:
    var out = a.copy()
    for i in range(len(b)):
        out.append(b[i])
    return out^


def _req(var body: List[UInt8], path: String = "/pkg.Svc/Do") raises -> Request:
    """POST with the minimal valid gRPC framing headers."""
    var r = Request("POST", path, body^, version="HTTP/2")
    r.headers.append("content-type", "application/grpc")
    r.headers.append("te", "trailers")
    return r^


def _bare(var body: List[UInt8], method: String = "POST") -> Request:
    return Request(method, "/pkg.Svc/Do", body^, version="HTTP/2")


def _serve(mode: Int, req: Request) raises -> Response:
    var svc = GrpcService(ProbeUnary(mode=mode, calls=0))
    return svc.serve(req)


def _payload(resp: Response) raises -> List[UInt8]:
    """Unwrap the single uncompressed LPM frame in ``resp.body``."""
    assert_true(len(resp.body) >= 5, "response body shorter than LPM header")
    assert_equal(Int(resp.body[0]), 0, "response frame flag")
    var n = (
        (Int(resp.body[1]) << 24)
        | (Int(resp.body[2]) << 16)
        | (Int(resp.body[3]) << 8)
        | Int(resp.body[4])
    )
    assert_equal(len(resp.body), 5 + n, "LPM length covers the whole body")
    var out = List[UInt8]()
    for i in range(5, len(resp.body)):
        out.append(resp.body[i])
    return out^


def _report(resp: Response) raises -> String:
    var p = _payload(resp)
    return _str(Span[UInt8, _](p))


def _expect_ok_report(resp: Response, expected: String) raises:
    assert_equal(resp.status, 200)
    assert_equal(resp.headers.get("content-type"), "application/grpc")
    assert_false(resp.headers.contains("grpc-encoding"))
    assert_equal(resp.trailers.len(), 1, "OK reply carries only grpc-status")
    assert_equal(resp.trailers.name_at(0), "grpc-status")
    assert_equal(resp.trailers.value_at(0), "0")
    assert_equal(_report(resp), expected)


def _expect_rejected(resp: Response, code: Int, message: String) raises:
    assert_equal(resp.status, 200)
    assert_equal(resp.headers.get("content-type"), "application/grpc")
    assert_false(resp.headers.contains("grpc-encoding"))
    assert_equal(len(resp.body), 0, "rejected call has an empty body")
    assert_equal(resp.trailers.len(), 2)
    assert_equal(resp.trailers.name_at(0), "grpc-status")
    assert_equal(resp.trailers.value_at(0), String(code))
    assert_equal(resp.trailers.name_at(1), "grpc-message")
    assert_equal(resp.trailers.value_at(1), grpc_message_encode(message))


def _plain_report(body: String, calls: Int = 1) -> String:
    return (
        String("path=/pkg.Svc/Do\ndeadline=0\naccept=\ncalls=")
        + String(calls)
        + "\nbody="
        + body
    )


# ── Unary echo and response bytes ─────────────────────────────────────────


def test_single_frame_response_bytes_are_exact() raises:
    """One plain frame: the reply is one LPM frame, flag 0, with the
    handler's bytes, and the trailers hold grpc-status 0 only."""
    var resp = _serve(MODE_REPORT, _req(_sframe("hello")))
    _expect_ok_report(resp, _plain_report("hello"))
    var expected = _sframe(_plain_report("hello"))
    assert_equal(len(resp.body), len(expected))
    for i in range(len(expected)):
        assert_equal(resp.body[i], expected[i])


def test_empty_body_and_zero_length_frame() raises:
    """No DATA at all and a single zero-length frame both reach the
    handler as an empty request."""
    _expect_ok_report(
        _serve(MODE_REPORT, _req(List[UInt8]())), _plain_report("")
    )
    _expect_ok_report(_serve(MODE_REPORT, _req(_sframe(""))), _plain_report(""))


def test_large_single_frame_round_trips() raises:
    """A 70000-byte frame is delivered and echoed byte for byte."""
    var big = List[UInt8]()
    for i in range(70_000):
        big.append(UInt8((i * 31 + 7) % 251))
    var resp = _serve(MODE_ECHO, _req(_frame(Span[UInt8, _](big))))
    assert_equal(resp.trailers.get("grpc-status"), "0")
    var got = _payload(resp)
    assert_equal(len(got), len(big))
    for i in range(len(big)):
        assert_equal(got[i], big[i])


def test_multiple_frames_are_concatenated_in_order() raises:
    var body = _cat(_cat(_sframe("ab"), _sframe("")), _sframe("cde"))
    _expect_ok_report(_serve(MODE_REPORT, _req(body^)), _plain_report("abcde"))


def test_reserved_flag_bits_without_compression_bit_are_plain() raises:
    """Flag 0x02 / 0x80 leave bit 0 clear, so the payload is taken as is."""
    _expect_ok_report(
        _serve(MODE_REPORT, _req(_sframe("raw", UInt8(0x02)))),
        _plain_report("raw"),
    )
    var body = _cat(_sframe("x", UInt8(0x80)), _sframe("y", UInt8(0xFE)))
    _expect_ok_report(_serve(MODE_REPORT, _req(body^)), _plain_report("xy"))


def test_gzip_frames_are_decompressed() raises:
    """A compressed single frame, a frame with flag 0x03, and a mix of
    plain and compressed frames all decode under grpc-encoding gzip."""
    var r1 = _req(_gz_frame("squeezed"))
    r1.headers.append("grpc-encoding", "gzip")
    _expect_ok_report(_serve(MODE_REPORT, r1), _plain_report("squeezed"))

    var r2 = _req(_gz_frame("odd-flag", UInt8(0x03)))
    r2.headers.append("Grpc-Encoding", "GZIP")
    _expect_ok_report(_serve(MODE_REPORT, r2), _plain_report("odd-flag"))

    var mixed = _cat(_cat(_sframe("plain-"), _gz_frame("zipped")), _sframe("!"))
    var r3 = _req(mixed^)
    r3.headers.append("grpc-encoding", "gzip")
    _expect_ok_report(_serve(MODE_REPORT, r3), _plain_report("plain-zipped!"))


def test_compressed_frame_without_usable_encoding_is_rejected() raises:
    """Compressed flag with no grpc-encoding, an empty one, or an
    unsupported one fails closed with INVALID_ARGUMENT."""
    _expect_rejected(
        _serve(MODE_REPORT, _req(_gz_frame("z"))),
        GRPC_STATUS_INVALID_ARGUMENT,
        (
            "grpc adapter: compressed LPM frame with unsupported / missing "
            "grpc-encoding ''"
        ),
    )
    var r2 = _req(_gz_frame("z"))
    r2.headers.append("grpc-encoding", "")
    _expect_rejected(
        _serve(MODE_REPORT, r2),
        GRPC_STATUS_INVALID_ARGUMENT,
        (
            "grpc adapter: compressed LPM frame with unsupported / missing "
            "grpc-encoding ''"
        ),
    )
    var r3 = _req(_gz_frame("z"))
    r3.headers.append("grpc-encoding", "br")
    _expect_rejected(
        _serve(MODE_REPORT, r3),
        GRPC_STATUS_INVALID_ARGUMENT,
        (
            "grpc adapter: compressed LPM frame with unsupported / missing "
            "grpc-encoding 'br'"
        ),
    )
    # A plain second frame does not rescue a compressed first one.
    var r4 = _req(_cat(_gz_frame("z"), _sframe("p")))
    var resp4 = _serve(MODE_REPORT, r4)
    assert_equal(len(resp4.body), 0)
    assert_equal(
        resp4.trailers.get("grpc-status"), String(GRPC_STATUS_INVALID_ARGUMENT)
    )


def test_corrupt_gzip_payload_is_rejected() raises:
    var junk = _sframe("this is not gzip at all", UInt8(1))
    var r = _req(junk^)
    r.headers.append("grpc-encoding", "gzip")
    var resp = _serve(MODE_REPORT, r)
    assert_equal(len(resp.body), 0)
    assert_equal(
        resp.trailers.get("grpc-status"), String(GRPC_STATUS_INVALID_ARGUMENT)
    )


def test_truncated_and_trailing_bytes_are_rejected() raises:
    """A single frame followed by 1..4 stray bytes, a header cut short,
    or a declared length past the body end is INVALID_ARGUMENT, and the
    message names the offset of the bad frame."""
    for extra in range(1, 5):
        var body = _sframe("hello")
        for _ in range(extra):
            body.append(UInt8(0))
        _expect_rejected(
            _serve(MODE_REPORT, _req(body^)),
            GRPC_STATUS_INVALID_ARGUMENT,
            "grpc adapter: truncated LPM frame at offset 10",
        )
    var short = _sframe("hello")
    _ = short.pop()
    _expect_rejected(
        _serve(MODE_REPORT, _req(short^)),
        GRPC_STATUS_INVALID_ARGUMENT,
        "grpc adapter: truncated LPM frame at offset 0",
    )
    var header_only = List[UInt8]()
    header_only.append(0)
    header_only.append(0)
    header_only.append(0)
    header_only.append(9)
    _expect_rejected(
        _serve(MODE_REPORT, _req(header_only^)),
        GRPC_STATUS_INVALID_ARGUMENT,
        "grpc adapter: truncated LPM frame at offset 0",
    )
    # A complete first frame followed by a short second one.
    var two = _cat(_sframe("ok"), _sframe("cut"))
    _ = two.pop()
    _expect_rejected(
        _serve(MODE_REPORT, _req(two^)),
        GRPC_STATUS_INVALID_ARGUMENT,
        "grpc adapter: truncated LPM frame at offset 7",
    )


# ── Header validation ─────────────────────────────────────────────────────


def test_header_rejections_are_invalid_argument() raises:
    var get = _bare(_sframe("x"), "GET")
    get.headers.append("content-type", "application/grpc")
    get.headers.append("te", "trailers")
    _expect_rejected(
        _serve(MODE_REPORT, get),
        GRPC_STATUS_INVALID_ARGUMENT,
        "grpc adapter: :method must be POST",
    )

    _expect_rejected(
        _serve(MODE_REPORT, _req(_sframe("x"), "/nomethod")),
        GRPC_STATUS_INVALID_ARGUMENT,
        "grpc adapter: :path missing method segment",
    )
    _expect_rejected(
        _serve(MODE_REPORT, _req(_sframe("x"), "x/y")),
        GRPC_STATUS_INVALID_ARGUMENT,
        "grpc adapter: :path must be /<service>/<method>",
    )

    var ct = _bare(_sframe("x"))
    ct.headers.append("content-type", "application/json")
    ct.headers.append("te", "trailers")
    _expect_rejected(
        _serve(MODE_REPORT, ct),
        GRPC_STATUS_INVALID_ARGUMENT,
        "grpc adapter: content-type must be application/grpc",
    )

    var no_ct = _bare(_sframe("x"))
    no_ct.headers.append("te", "trailers")
    _expect_rejected(
        _serve(MODE_REPORT, no_ct),
        GRPC_STATUS_INVALID_ARGUMENT,
        "grpc adapter: content-type must be application/grpc",
    )

    var no_te = _bare(_sframe("x"))
    no_te.headers.append("content-type", "application/grpc")
    _expect_rejected(
        _serve(MODE_REPORT, no_te),
        GRPC_STATUS_INVALID_ARGUMENT,
        "grpc adapter: te header must include 'trailers'",
    )

    var bad_te = _bare(_sframe("x"))
    bad_te.headers.append("content-type", "application/grpc")
    bad_te.headers.append("te", "gzip")
    _expect_rejected(
        _serve(MODE_REPORT, bad_te),
        GRPC_STATUS_INVALID_ARGUMENT,
        "grpc adapter: te header must include 'trailers'",
    )


def test_framing_header_lookup_is_case_insensitive() raises:
    var r = _bare(_sframe("hi"))
    r.headers.append("CONTENT-TYPE", "application/grpc+proto")
    r.headers.append("Te", "gzip, TRAILERS")
    r.headers.append("Grpc-Timeout", "2S")
    r.headers.append("GRPC-ACCEPT-ENCODING", "identity")
    _expect_ok_report(
        _serve(MODE_REPORT, r),
        String(
            "path=/pkg.Svc/Do\ndeadline=2000000\naccept=identity\n"
            "calls=1\nbody=hi"
        ),
    )


def test_repeated_framing_header_first_value_wins() raises:
    var a = _bare(_sframe("x"))
    a.headers.append("content-type", "application/grpc")
    a.headers.append("content-type", "text/plain")
    a.headers.append("te", "trailers")
    a.headers.append("te", "gzip")
    a.headers.append("grpc-timeout", "3m")
    a.headers.append("grpc-timeout", "9S")
    _expect_ok_report(
        _serve(MODE_REPORT, a),
        String("path=/pkg.Svc/Do\ndeadline=3000\naccept=\ncalls=1\nbody=x"),
    )

    var b = _bare(_sframe("x"))
    b.headers.append("content-type", "text/plain")
    b.headers.append("content-type", "application/grpc")
    b.headers.append("te", "trailers")
    _expect_rejected(
        _serve(MODE_REPORT, b),
        GRPC_STATUS_INVALID_ARGUMENT,
        "grpc adapter: content-type must be application/grpc",
    )

    var c = _bare(_sframe("x"))
    c.headers.append("content-type", "application/grpc")
    c.headers.append("te", "gzip")
    c.headers.append("te", "trailers")
    _expect_rejected(
        _serve(MODE_REPORT, c),
        GRPC_STATUS_INVALID_ARGUMENT,
        "grpc adapter: te header must include 'trailers'",
    )

    # First grpc-encoding is empty: the call has no usable encoding.
    var d = _req(_gz_frame("z"))
    d.headers.append("grpc-encoding", "")
    d.headers.append("grpc-encoding", "gzip")
    var resp = _serve(MODE_REPORT, d)
    assert_equal(
        resp.trailers.get("grpc-status"), String(GRPC_STATUS_INVALID_ARGUMENT)
    )


def test_empty_or_malformed_timeout_means_no_deadline() raises:
    var a = _req(_sframe("x"))
    a.headers.append("grpc-timeout", "")
    _expect_ok_report(_serve(MODE_REPORT, a), _plain_report("x"))
    var b = _req(_sframe("x"))
    b.headers.append("grpc-timeout", "abc")
    _expect_ok_report(_serve(MODE_REPORT, b), _plain_report("x"))
    var c = _req(_sframe("x"))
    c.headers.append("grpc-timeout", "5Q")
    _expect_ok_report(_serve(MODE_REPORT, c), _plain_report("x"))


# ── Initial metadata ──────────────────────────────────────────────────────


def test_initial_metadata_forwarding() raises:
    """Keys are lowercased and values kept verbatim, in order and with
    repeats. Framing and reserved keys are not surfaced. ``-bin`` values
    are base64-decoded; malformed ones are dropped."""
    var r = _bare(_sframe("m"))
    r.headers.append(":authority", "example.test")
    r.headers.append("Content-Type", "application/grpc")
    r.headers.append("TE", "trailers")
    r.headers.append("Host", "example.test")
    r.headers.append("User-Agent", "probe/1.0 (Mixed Case)")
    r.headers.append("X-Request-Id", "AbC-123")
    r.headers.append("grpc-timeout", "1S")
    r.headers.append("Grpc-Custom", "hidden")
    r.headers.append("GRPC-ACCEPT-ENCODING", "Identity")
    var bin = List[UInt8]()
    bin.append(0)
    bin.append(1)
    bin.append(0xFF)
    r.headers.append("X-Trace-Bin", base64_encode(Span[UInt8, _](bin)))
    r.headers.append("bad-bin", "!!!not base64!!!")
    r.headers.append("x-dup", "first")
    r.headers.append("X-Dup", "Second Value")
    r.headers.append("x-empty", "")
    _expect_ok_report(
        _serve(MODE_REPORT, r),
        String(
            "path=/pkg.Svc/Do\ndeadline=1000000\naccept=Identity\ncalls=1\n"
            "user-agent=probe/1.0 (Mixed Case)\n"
            "x-request-id=AbC-123\n"
            "x-trace-bin=hex:0001ff\n"
            "x-dup=first\n"
            "x-dup=Second Value\n"
            "x-empty=\n"
            "body=m"
        ),
    )


def test_no_application_metadata_when_only_framing_headers() raises:
    var r = _req(_sframe("q"))
    r.headers.append("grpc-encoding", "gzip")
    r.headers.append("grpc-accept-encoding", "deflate")
    _expect_ok_report(
        _serve(MODE_REPORT, r),
        String("path=/pkg.Svc/Do\ndeadline=0\naccept=deflate\ncalls=1\nbody=q"),
    )


# ── Reply encoding ────────────────────────────────────────────────────────


def test_error_reply_trailers_in_order() raises:
    """A non-OK reply: empty body; trailers grpc-status, encoded
    grpc-message, base64 details, then text trailing metadata in order
    with binary entries skipped."""
    var resp = _serve(MODE_ERROR, _req(_sframe("x")))
    assert_equal(resp.status, 200)
    assert_equal(resp.headers.get("content-type"), "application/grpc")
    assert_equal(len(resp.body), 0)
    assert_equal(resp.trailers.len(), 5)
    assert_equal(resp.trailers.name_at(0), "grpc-status")
    assert_equal(resp.trailers.value_at(0), String(GRPC_STATUS_NOT_FOUND))
    assert_equal(resp.trailers.name_at(1), "grpc-message")
    assert_equal(
        resp.trailers.value_at(1),
        grpc_message_encode(String("no such row: 100% gone\n")),
    )
    assert_true(
        Bool(resp.trailers.value_at(1).find("%25")), "percent is escaped"
    )
    assert_equal(resp.trailers.name_at(2), "grpc-status-details-bin")
    assert_equal(
        resp.trailers.value_at(2),
        base64_encode(_bytes("\x00\x01detail\xff")),
    )
    assert_equal(resp.trailers.name_at(3), "x-reason")
    assert_equal(resp.trailers.value_at(3), "missing")
    assert_equal(resp.trailers.name_at(4), "x-after")
    assert_equal(resp.trailers.value_at(4), "z")


def test_error_reply_body_is_never_sent() raises:
    """A non-OK reply that still carries body bytes sends an empty body;
    only the trailers carry the outcome."""
    _expect_rejected(
        _serve(MODE_ERROR_WITH_BODY, _req(_sframe("x"))),
        GRPC_STATUS_NOT_FOUND,
        "gone",
    )


def test_ok_reply_with_trailing_metadata() raises:
    var resp = _serve(MODE_OK_TRAILERS, _req(_sframe("x")))
    var got = _payload(resp)
    assert_equal(_str(Span[UInt8, _](got)), "payload")
    assert_equal(resp.trailers.len(), 3)
    assert_equal(resp.trailers.name_at(0), "grpc-status")
    assert_equal(resp.trailers.value_at(0), "0")
    assert_equal(resp.trailers.name_at(1), "x-one")
    assert_equal(resp.trailers.value_at(1), "1")
    assert_equal(resp.trailers.name_at(2), "x-two")
    assert_equal(resp.trailers.value_at(2), "two words")


def test_handler_raise_is_sanitized() raises:
    var resp = _serve(MODE_RAISE, _req(_sframe("x")))
    _expect_rejected(resp, GRPC_STATUS_INTERNAL, "handler raised")
    for i in range(resp.trailers.len()):
        assert_true(not Bool(resp.trailers.value_at(i).find("passwd")))
        assert_true(not Bool(resp.trailers.value_at(i).find("SELECT")))


def test_deadline_exceeded_and_met() raises:
    var slow = _req(_sframe("x"))
    slow.headers.append("grpc-timeout", "1m")
    _expect_rejected(
        _serve(MODE_SLOW, slow),
        GRPC_STATUS_DEADLINE_EXCEEDED,
        "deadline exceeded",
    )
    var roomy = _req(_sframe("x"))
    roomy.headers.append("grpc-timeout", "10S")
    var resp = _serve(MODE_SLOW, roomy)
    assert_equal(resp.trailers.get("grpc-status"), "0")
    assert_equal(_str(Span[UInt8, _](_payload(resp))), "late")


def test_gzip_response_only_when_accepted_and_large() raises:
    var big = String("")
    for _ in range(40):
        big += "abcd"
    var r = _req(_sframe(big))
    r.headers.append("grpc-accept-encoding", "deflate, GZIP")
    var resp = _serve(MODE_ECHO, r)
    assert_equal(resp.headers.get("grpc-encoding"), "gzip")
    assert_equal(Int(resp.body[0]), 1, "compressed frame flag")
    var n = (
        (Int(resp.body[1]) << 24)
        | (Int(resp.body[2]) << 16)
        | (Int(resp.body[3]) << 8)
        | Int(resp.body[4])
    )
    assert_equal(len(resp.body), 5 + n)
    var z = List[UInt8]()
    for i in range(5, len(resp.body)):
        z.append(resp.body[i])
    var plain = decompress_gzip(Span[UInt8, _](z))
    assert_equal(_str(Span[UInt8, _](plain)), big)
    assert_equal(resp.trailers.get("grpc-status"), "0")

    # Below the size threshold: plain frame, no grpc-encoding header.
    var small = _req(_sframe("tiny"))
    small.headers.append("grpc-accept-encoding", "gzip")
    var resp2 = _serve(MODE_ECHO, small)
    assert_false(resp2.headers.contains("grpc-encoding"))
    assert_equal(_str(Span[UInt8, _](_payload(resp2))), "tiny")

    # Only deflate offered: plain frame.
    var df = _req(_sframe(big))
    df.headers.append("grpc-accept-encoding", "deflate")
    var resp3 = _serve(MODE_ECHO, df)
    assert_false(resp3.headers.contains("grpc-encoding"))
    assert_equal(_str(Span[UInt8, _](_payload(resp3))), big)


# ── Reuse across calls ────────────────────────────────────────────────────


def test_calls_on_one_service_do_not_share_state_or_bytes() raises:
    """The same service serves a long call, then a short one, then a
    rejected one. Each response holds only its own bytes, and the
    handler's counter starts fresh on every call."""
    var svc = GrpcService(ProbeUnary(mode=MODE_REPORT, calls=0))
    var long_body = String("")
    for _ in range(500):
        long_body += "LONGPAYLOAD-"
    var m1 = _req(_sframe(long_body))
    m1.headers.append("x-first", "one")
    var r1 = svc.serve(m1)
    _expect_ok_report(
        r1,
        String("path=/pkg.Svc/Do\ndeadline=0\naccept=\ncalls=1\nx-first=one\n")
        + "body="
        + long_body,
    )
    var r2 = svc.serve(_req(_sframe("s")))
    _expect_ok_report(r2, _plain_report("s"))
    var r3 = svc.serve(_bare(_sframe("s"), "PUT"))
    assert_equal(len(r3.body), 0)
    assert_equal(
        r3.trailers.get("grpc-status"), String(GRPC_STATUS_INVALID_ARGUMENT)
    )
    var r4 = svc.serve(_req(_sframe("t")))
    _expect_ok_report(r4, _plain_report("t"))


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
