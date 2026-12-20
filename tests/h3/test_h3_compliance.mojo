"""HTTP/3 and QPACK h3spec compliance tests (RFC 9114 & RFC 9204).

Covers all 24 HTTP/3 + QPACK h3spec failure classes:
- H3_FRAME_UNEXPECTED (0x105) on request & control streams
- H3_MESSAGE_ERROR (0x10E) stream resets (malformed headers, trailers, CL mismatch, FIN without HEADERS)
- H3_FRAME_ERROR (0x106) on truncated frames, malformed SETTINGS, trailing CANCEL_PUSH/MAX_PUSH_ID bytes
- H3_SETTINGS_ERROR (0x109) on duplicate setting IDs & invalid ENABLE_CONNECT_PROTOCOL
- H3_ID_ERROR (0x108) on invalid CANCEL_PUSH, decreasing MAX_PUSH_ID, increasing GOAWAY
- O(1) streaming skip for large unknown/GREASE frames on control & request streams
- H3_CLOSED_CRITICAL_STREAM (0x104) on FIN or RESET_STREAM on control / QPACK uni streams
- 62-bit QPACK Set Dynamic Table Capacity -> QPACK_ENCODER_STREAM_ERROR (0x201)
- QPACK decoder stream Insert Count Increment / Section Ack validation -> QPACK_DECODER_STREAM_ERROR (0x202)
"""

from std.collections import List
from std.collections.span import Span
from std.testing import assert_equal, assert_false, assert_true

from flare.http3.frame import (
    H3_FRAME_TYPE_CANCEL_PUSH,
    H3_FRAME_TYPE_DATA,
    H3_FRAME_TYPE_GOAWAY,
    H3_FRAME_TYPE_HEADERS,
    H3_FRAME_TYPE_MAX_PUSH_ID,
    H3_FRAME_TYPE_PUSH_PROMISE,
    H3_FRAME_TYPE_SETTINGS,
    H3_SETTINGS_ENABLE_CONNECT_PROTOCOL,
    H3_SETTINGS_MAX_FIELD_SECTION_SIZE,
    Http3Setting,
    encode_http3_frame,
    encode_http3_settings,
)
from flare.http3.server import (
    H3_CLOSED_CRITICAL_STREAM,
    H3_FRAME_ERROR,
    H3_FRAME_UNEXPECTED,
    H3_ID_ERROR,
    H3_MESSAGE_ERROR,
    H3_SETTINGS_ERROR,
    Http3Config,
    Http3Connection,
    QPACK_DECODER_STREAM_ERROR,
    QPACK_ENCODER_STREAM_ERROR,
    h3_error_code,
)
from flare.qpack import QpackHeader, encode_field_section
from flare.qpack.dynamic import (
    QpackDynamicTable,
    apply_decoder_instructions_partial,
    apply_encoder_instructions_partial,
)
from flare.quic.varint import encode_varint


def _settings_stream() raises -> List[UInt8]:
    var out = List[UInt8]()
    out.append(UInt8(0x00))  # CONTROL uni stream
    var payload = List[UInt8]()
    encode_http3_frame(H3_FRAME_TYPE_SETTINGS, Span[UInt8, _](payload), out)
    return out^


def _encode_headers_frame(hdrs: List[QpackHeader]) raises -> List[UInt8]:
    var qbytes = List[UInt8]()
    encode_field_section(hdrs, qbytes)
    var out = List[UInt8]()
    encode_http3_frame(H3_FRAME_TYPE_HEADERS, Span[UInt8, _](qbytes), out)
    return out^


def _valid_get_headers() -> List[QpackHeader]:
    var h = List[QpackHeader]()
    h.append(QpackHeader(":method", "GET"))
    h.append(QpackHeader(":scheme", "https"))
    h.append(QpackHeader(":authority", "localhost"))
    h.append(QpackHeader(":path", "/"))
    return h^


def _frame_with_varint(
    ftype: UInt64, val: UInt64, trailing: Bool = False
) raises -> List[UInt8]:
    var payload = encode_varint(val)
    if trailing:
        payload.append(UInt8(0x00))
    var out = List[UInt8]()
    encode_http3_frame(ftype, Span[UInt8, _](payload), out)
    return out^


def test_request_stream_frame_unexpected() raises:
    """DATA before HEADERS, HEADERS after trailers, and control frames on
    request streams must trigger H3_FRAME_UNEXPECTED (0x105)."""
    # 1. DATA before HEADERS
    var c1 = Http3Connection()
    var data_frame = List[UInt8]()
    var body = List[UInt8]()
    body.append(UInt8(0x41))
    encode_http3_frame(H3_FRAME_TYPE_DATA, Span[UInt8, _](body), data_frame)
    c1.feed_stream_frame(0, UInt64(0), Span[UInt8, _](data_frame), True)
    assert_equal(c1.connection_error_code, H3_FRAME_UNEXPECTED)

    # 2. HEADERS after trailers
    var c2 = Http3Connection()
    var stream_bytes = _encode_headers_frame(_valid_get_headers())
    var tr = List[QpackHeader]()
    tr.append(QpackHeader("x-trailer", "1"))
    var tr_frame = _encode_headers_frame(tr)
    stream_bytes.extend(Span[UInt8, _](tr_frame))
    stream_bytes.extend(Span[UInt8, _](tr_frame))
    c2.feed_stream_frame(0, UInt64(0), Span[UInt8, _](stream_bytes), True)
    assert_equal(c2.connection_error_code, H3_FRAME_UNEXPECTED)

    # 3. Control-stream frames on request stream
    var bad_types: List[UInt64] = [
        H3_FRAME_TYPE_CANCEL_PUSH,
        H3_FRAME_TYPE_SETTINGS,
        H3_FRAME_TYPE_PUSH_PROMISE,
        H3_FRAME_TYPE_GOAWAY,
        H3_FRAME_TYPE_MAX_PUSH_ID,
    ]
    for i in range(len(bad_types)):
        var c = Http3Connection()
        var f = List[UInt8]()
        var empty = List[UInt8]()
        encode_http3_frame(bad_types[i], Span[UInt8, _](empty), f)
        c.feed_stream_frame(0, UInt64(0), Span[UInt8, _](f), False)
        assert_equal(c.connection_error_code, H3_FRAME_UNEXPECTED)


def test_malformed_requests_queue_h3_message_error_reset() raises:
    """Malformed headers, duplicate :protocol, CL mismatch, FIN without
    HEADERS, and pseudo-headers in trailers must queue H3_MESSAGE_ERROR (0x10E).
    """
    # 1. Uppercase header name
    var h1 = _valid_get_headers()
    h1.append(QpackHeader("X-Bad", "1"))
    var c1 = Http3Connection()
    var f1 = _encode_headers_frame(h1)
    c1.feed_stream_frame(0, UInt64(0), Span[UInt8, _](f1), True)
    assert_equal(len(c1.pending_stream_resets), 1)
    assert_equal(c1.pending_stream_resets[0][1], Int(H3_MESSAGE_ERROR))

    # 2. Duplicate :protocol on extended CONNECT
    var cfg = Http3Config()
    cfg.enable_connect_protocol = True
    var c2 = Http3Connection.with_config(cfg)
    var h2 = List[QpackHeader]()
    h2.append(QpackHeader(":method", "CONNECT"))
    h2.append(QpackHeader(":scheme", "https"))
    h2.append(QpackHeader(":authority", "localhost"))
    h2.append(QpackHeader(":path", "/ws"))
    h2.append(QpackHeader(":protocol", "websocket"))
    h2.append(QpackHeader(":protocol", "websocket"))
    var f2 = _encode_headers_frame(h2)
    c2.feed_stream_frame(0, UInt64(0), Span[UInt8, _](f2), True)
    assert_equal(len(c2.pending_stream_resets), 1)
    assert_equal(c2.pending_stream_resets[0][1], Int(H3_MESSAGE_ERROR))

    # 3. Content-Length mismatch
    var h3 = _valid_get_headers()
    h3.append(QpackHeader("content-length", "10"))
    var c3 = Http3Connection()
    var f3 = _encode_headers_frame(h3)
    var body3 = List[UInt8]()
    body3.append(UInt8(0x61))
    encode_http3_frame(H3_FRAME_TYPE_DATA, Span[UInt8, _](body3), f3)
    c3.feed_stream_frame(0, UInt64(0), Span[UInt8, _](f3), True)
    assert_equal(len(c3.pending_stream_resets), 1)
    assert_equal(c3.pending_stream_resets[0][1], Int(H3_MESSAGE_ERROR))

    # 4. FIN without HEADERS
    var c4 = Http3Connection()
    var empty = List[UInt8]()
    c4.feed_stream_frame(0, UInt64(0), Span[UInt8, _](empty), True)
    assert_equal(len(c4.pending_stream_resets), 1)
    assert_equal(c4.pending_stream_resets[0][1], Int(H3_MESSAGE_ERROR))

    # 5. Pseudo-header in trailers
    var c5 = Http3Connection()
    var f5 = _encode_headers_frame(_valid_get_headers())
    var bad_tr = List[QpackHeader]()
    bad_tr.append(QpackHeader(":status", "200"))
    var tr5 = _encode_headers_frame(bad_tr)
    f5.extend(Span[UInt8, _](tr5))
    c5.feed_stream_frame(0, UInt64(0), Span[UInt8, _](f5), True)
    assert_equal(len(c5.pending_stream_resets), 1)
    assert_equal(c5.pending_stream_resets[0][1], Int(H3_MESSAGE_ERROR))

    # 6. Truncated frame at FIN -> H3_FRAME_ERROR (0x106)
    var c6 = Http3Connection()
    var trunc = List[UInt8]()
    trunc.append(UInt8(0x01))  # HEADERS
    trunc.append(UInt8(0x10))  # length 16, 0 bytes follow
    c6.feed_stream_frame(0, UInt64(0), Span[UInt8, _](trunc), True)
    assert_equal(c6.connection_error_code, H3_FRAME_ERROR)

    # 7. RFC 9114 sec 4.3.1: http/https request missing both :authority and host
    var h7 = List[QpackHeader]()
    h7.append(QpackHeader(":method", "GET"))
    h7.append(QpackHeader(":scheme", "https"))
    h7.append(QpackHeader(":path", "/"))
    var c7 = Http3Connection()
    var f7 = _encode_headers_frame(h7)
    c7.feed_stream_frame(0, UInt64(0), Span[UInt8, _](f7), True)
    assert_equal(len(c7.pending_stream_resets), 1)
    assert_equal(c7.pending_stream_resets[0][1], Int(H3_MESSAGE_ERROR))

    # 8. RFC 9114 sec 4.3.1: Host header satisfies mandatory authority
    var h8 = List[QpackHeader]()
    h8.append(QpackHeader(":method", "GET"))
    h8.append(QpackHeader(":scheme", "https"))
    h8.append(QpackHeader(":path", "/"))
    h8.append(QpackHeader("host", "localhost"))
    var c8 = Http3Connection()
    var f8 = _encode_headers_frame(h8)
    c8.feed_stream_frame(0, UInt64(0), Span[UInt8, _](f8), True)
    assert_equal(len(c8.pending_stream_resets), 0)


def test_control_stream_settings_push_and_goaway_errors() raises:
    """Duplicate SETTINGS, bad ENABLE_CONNECT_PROTOCOL, invalid CANCEL_PUSH /
    MAX_PUSH_ID, and increasing GOAWAY must map to exact RFC 9114 error codes.
    """
    # Duplicate setting ID -> H3_SETTINGS_ERROR
    var c1 = Http3Connection()
    var dup_s = List[Http3Setting]()
    dup_s.append(Http3Setting(H3_SETTINGS_MAX_FIELD_SECTION_SIZE, UInt64(1024)))
    dup_s.append(Http3Setting(H3_SETTINGS_MAX_FIELD_SECTION_SIZE, UInt64(2048)))
    var sp = List[UInt8]()
    encode_http3_settings(dup_s, sp)
    var ctrl1 = List[UInt8]()
    ctrl1.append(UInt8(0x00))
    encode_http3_frame(H3_FRAME_TYPE_SETTINGS, Span[UInt8, _](sp), ctrl1)
    var code1 = UInt64(0)
    try:
        c1.feed_uni_stream_chunk(2, ctrl1^)
    except e:
        code1 = h3_error_code(String(e))
    assert_equal(code1, H3_SETTINGS_ERROR)

    # ENABLE_CONNECT_PROTOCOL = 2 -> H3_SETTINGS_ERROR
    var c2 = Http3Connection()
    var bad_s = List[Http3Setting]()
    bad_s.append(Http3Setting(H3_SETTINGS_ENABLE_CONNECT_PROTOCOL, UInt64(2)))
    var sp2 = List[UInt8]()
    encode_http3_settings(bad_s, sp2)
    var ctrl2 = List[UInt8]()
    ctrl2.append(UInt8(0x00))
    encode_http3_frame(H3_FRAME_TYPE_SETTINGS, Span[UInt8, _](sp2), ctrl2)
    var code2 = UInt64(0)
    try:
        c2.feed_uni_stream_chunk(2, ctrl2^)
    except e:
        code2 = h3_error_code(String(e))
    assert_equal(code2, H3_SETTINGS_ERROR)

    # CANCEL_PUSH before MAX_PUSH_ID -> H3_ID_ERROR
    var c3 = Http3Connection()
    c3.feed_uni_stream_chunk(2, _settings_stream())
    var code3 = UInt64(0)
    try:
        c3.feed_uni_stream_chunk(
            2, _frame_with_varint(H3_FRAME_TYPE_CANCEL_PUSH, UInt64(0))
        )
    except e:
        code3 = h3_error_code(String(e))
    assert_equal(code3, H3_ID_ERROR)

    # MAX_PUSH_ID with trailing byte -> H3_FRAME_ERROR
    var c4 = Http3Connection()
    c4.feed_uni_stream_chunk(2, _settings_stream())
    var code4 = UInt64(0)
    try:
        c4.feed_uni_stream_chunk(
            2,
            _frame_with_varint(
                H3_FRAME_TYPE_MAX_PUSH_ID, UInt64(4), trailing=True
            ),
        )
    except e:
        code4 = h3_error_code(String(e))
    assert_equal(code4, H3_FRAME_ERROR)

    # Decreasing MAX_PUSH_ID -> H3_ID_ERROR
    var c5 = Http3Connection()
    c5.feed_uni_stream_chunk(2, _settings_stream())
    c5.feed_uni_stream_chunk(
        2, _frame_with_varint(H3_FRAME_TYPE_MAX_PUSH_ID, UInt64(8))
    )
    var code5 = UInt64(0)
    try:
        c5.feed_uni_stream_chunk(
            2, _frame_with_varint(H3_FRAME_TYPE_MAX_PUSH_ID, UInt64(4))
        )
    except e:
        code5 = h3_error_code(String(e))
    assert_equal(code5, H3_ID_ERROR)

    # Increasing GOAWAY ID -> H3_ID_ERROR
    var c6 = Http3Connection()
    c6.feed_uni_stream_chunk(2, _settings_stream())
    c6.feed_uni_stream_chunk(
        2, _frame_with_varint(H3_FRAME_TYPE_GOAWAY, UInt64(4))
    )
    var code6 = UInt64(0)
    try:
        c6.feed_uni_stream_chunk(
            2, _frame_with_varint(H3_FRAME_TYPE_GOAWAY, UInt64(8))
        )
    except e:
        code6 = h3_error_code(String(e))
    assert_equal(code6, H3_ID_ERROR)


def test_large_unknown_frames_stream_skipped_on_control_and_request() raises:
    """64 KiB unknown/GREASE frames on control & request streams must be
    ignored in O(1) memory, followed by normal frames."""
    # Control stream
    var c = Http3Connection()
    c.feed_uni_stream_chunk(2, _settings_stream())
    var grease = List[UInt8]()
    grease.append(UInt8(0x21))
    var lv = encode_varint(UInt64(65536))
    for i in range(len(lv)):
        grease.append(lv[i])
    c.feed_uni_stream_chunk(2, grease^)
    assert_equal(c.peer_control_skip, UInt64(65536))
    # Feed in 4 chunks of 16 KiB + trailing GOAWAY(4)
    for _ in range(4):
        var chunk = List[UInt8](length=16384, fill=UInt8(0x55))
        c.feed_uni_stream_chunk(2, chunk^)
    assert_equal(c.peer_control_skip, UInt64(0))
    c.feed_uni_stream_chunk(
        2, _frame_with_varint(H3_FRAME_TYPE_GOAWAY, UInt64(4))
    )
    assert_equal(c.peer_goaway_max_stream_id, UInt64(4))

    # Request stream: 64 KiB GREASE frame followed by valid GET HEADERS
    var req_bytes = List[UInt8]()
    req_bytes.append(UInt8(0x21))
    for i in range(len(lv)):
        req_bytes.append(lv[i])
    for _ in range(65536):
        req_bytes.append(UInt8(0xAA))
    var hdrs = _encode_headers_frame(_valid_get_headers())
    req_bytes.extend(Span[UInt8, _](hdrs))
    c.feed_stream_frame(0, UInt64(0), Span[UInt8, _](req_bytes), True)
    assert_equal(c.connection_error_code, UInt64(0))
    var req = c.take_request(0)
    assert_equal(req.method, "GET")
    assert_equal(req.url, "/")


def test_critical_uni_stream_fin_and_reset() raises:
    """FIN or RESET_STREAM on peer control, QPACK encoder, or QPACK decoder
    streams must raise H3_CLOSED_CRITICAL_STREAM (0x104)."""
    # FIN on control stream
    var c1 = Http3Connection()
    var s1 = _settings_stream()
    var code1 = UInt64(0)
    try:
        c1.feed_stream_frame(2, UInt64(0), Span[UInt8, _](s1), True)
    except e:
        code1 = h3_error_code(String(e))
    assert_equal(code1, H3_CLOSED_CRITICAL_STREAM)

    # FIN on QPACK encoder stream
    var c2 = Http3Connection()
    var s2 = List[UInt8]()
    s2.append(UInt8(0x02))
    var code2 = UInt64(0)
    try:
        c2.feed_stream_frame(6, UInt64(0), Span[UInt8, _](s2), True)
    except e:
        code2 = h3_error_code(String(e))
    assert_equal(code2, H3_CLOSED_CRITICAL_STREAM)

    # RESET_STREAM on QPACK decoder stream
    var c3 = Http3Connection()
    var s3 = List[UInt8]()
    s3.append(UInt8(0x03))
    c3.feed_stream_frame(10, UInt64(0), Span[UInt8, _](s3), False)
    var code3 = UInt64(0)
    try:
        c3.on_stream_reset(10)
    except e:
        code3 = h3_error_code(String(e))
    assert_equal(code3, H3_CLOSED_CRITICAL_STREAM)


def test_qpack_62bit_capacity_and_decoder_stream_errors() raises:
    """RFC 9204: 62-bit Set Dynamic Table Capacity > max_capacity must raise
    QPACK_ENCODER_STREAM_ERROR (0x201); invalid decoder-stream instructions
    must raise QPACK_DECODER_STREAM_ERROR (0x202)."""
    # Set Dynamic Table Capacity = 2^62 - 1 (5-bit prefix 0x3F + 9 continuation bytes)
    var tbl = QpackDynamicTable(UInt64(4096))
    var cap_instr = List[UInt8]()
    cap_instr.append(UInt8(0x3F))  # 001_11111 (prefix 31)
    # 2^62 - 1 - 31 = 0x3fffffffffffffe0
    var rem = ((UInt64(1) << 62) - UInt64(1)) - UInt64(31)
    while rem >= UInt64(128):
        cap_instr.append(UInt8((rem & UInt64(0x7F)) | UInt64(0x80)))
        rem >>= UInt64(7)
    cap_instr.append(UInt8(rem))
    var enc_code = UInt64(0)
    try:
        _ = apply_encoder_instructions_partial(tbl, Span[UInt8, _](cap_instr))
    except e:
        enc_code = h3_error_code(String(e))
    assert_equal(enc_code, QPACK_ENCODER_STREAM_ERROR)

    # Decoder stream: Insert Count Increment == 0 -> QPACK_DECODER_STREAM_ERROR
    var inc0 = List[UInt8]()
    inc0.append(UInt8(0x00))
    var dec_code0 = UInt64(0)
    try:
        _ = apply_decoder_instructions_partial(Span[UInt8, _](inc0), UInt64(0))
    except e:
        dec_code0 = h3_error_code(String(e))
    assert_equal(dec_code0, QPACK_DECODER_STREAM_ERROR)

    # Decoder stream: Insert Count Increment == 1 with 0 inserts -> QPACK_DECODER_STREAM_ERROR
    var inc1 = List[UInt8]()
    inc1.append(UInt8(0x01))
    var dec_code1 = UInt64(0)
    try:
        _ = apply_decoder_instructions_partial(Span[UInt8, _](inc1), UInt64(0))
    except e:
        dec_code1 = h3_error_code(String(e))
    assert_equal(dec_code1, QPACK_DECODER_STREAM_ERROR)

    # Decoder stream: Section Ack with 0 server inserts -> QPACK_DECODER_STREAM_ERROR
    var sack = List[UInt8]()
    sack.append(UInt8(0x80))
    var dec_code2 = UInt64(0)
    try:
        _ = apply_decoder_instructions_partial(Span[UInt8, _](sack), UInt64(0))
    except e:
        dec_code2 = h3_error_code(String(e))
    assert_equal(dec_code2, QPACK_DECODER_STREAM_ERROR)

    # Decoder stream: Stream Cancellation (01xxxxxx) -> valid
    var cancel = List[UInt8]()
    cancel.append(UInt8(0x40))
    assert_equal(
        apply_decoder_instructions_partial(Span[UInt8, _](cancel), UInt64(0)),
        1,
    )


def main() raises:
    test_request_stream_frame_unexpected()
    test_malformed_requests_queue_h3_message_error_reset()
    test_control_stream_settings_push_and_goaway_errors()
    test_large_unknown_frames_stream_skipped_on_control_and_request()
    test_critical_uni_stream_fin_and_reset()
    test_qpack_62bit_capacity_and_decoder_stream_errors()
    print("test_h3_compliance: 6 passed")
