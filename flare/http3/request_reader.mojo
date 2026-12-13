"""HTTP/3 request-stream reader -- sans-I/O state machine."""

from std.collections import List
from std.memory import ArcPointer
from std.collections.span import Span

from flare.qpack import QpackHeader
from flare.qpack.dynamic import QpackDynamicTable, decode_field_section_dynamic
from flare.quic.varint import decode_varint

from .frame import (
    H3_FRAME_TYPE_CANCEL_PUSH,
    H3_FRAME_TYPE_DATA,
    H3_FRAME_TYPE_GOAWAY,
    H3_FRAME_TYPE_H2_CONTINUATION,
    H3_FRAME_TYPE_H2_PING,
    H3_FRAME_TYPE_H2_PRIORITY,
    H3_FRAME_TYPE_H2_WINDOW_UPDATE,
    H3_FRAME_TYPE_HEADERS,
    H3_FRAME_TYPE_MAX_PUSH_ID,
    H3_FRAME_TYPE_PUSH_PROMISE,
    H3_FRAME_TYPE_SETTINGS,
)


comptime H3_REQUEST_STATE_INIT: Int = 0
comptime H3_REQUEST_STATE_BODY: Int = 1
comptime H3_REQUEST_STATE_TRAILERS: Int = 2
comptime H3_REQUEST_STATE_DONE: Int = 3


trait Http3RequestEventHandler(Deinitable, Movable):
    """Per-event callback contract :func:`feed_into` fires."""

    def on_headers(mut self, headers: List[QpackHeader]) raises:
        """A complete first HEADERS frame has been parsed and QPACK-decoded."""
        ...

    def on_data(mut self, data: List[UInt8]) raises:
        """A complete DATA frame has been parsed. ``data`` carries the payload bytes.
        """
        ...

    def on_trailers(mut self, trailers: List[QpackHeader]) raises:
        """A trailing HEADERS frame closing the request side has been parsed."""
        ...

    def on_unknown_frame(mut self, type_id: UInt64) raises:
        """An unknown / grease frame type fired."""
        ...

    def on_protocol_error(mut self, message: String) raises:
        """The byte stream is malformed (truncated varint, oversize length, QPACK decode failure, out-of-order
        """
        ...


@fieldwise_init
struct Http3RequestReader(Copyable):
    """Per-stream H3 request-side reader."""

    var state: Int
    var max_field_section_bytes: UInt64
    var max_body_bytes: UInt64
    var body_bytes: UInt64
    var qpack_table: ArcPointer[QpackDynamicTable]

    @staticmethod
    def new(
        max_field_section_bytes: UInt64 = UInt64(8192),
        max_body_bytes: UInt64 = UInt64(10 * 1024 * 1024),
    ) -> Self:
        return Self(
            state=H3_REQUEST_STATE_INIT,
            max_field_section_bytes=max_field_section_bytes,
            max_body_bytes=max_body_bytes,
            body_bytes=UInt64(0),
            qpack_table=ArcPointer[QpackDynamicTable](
                QpackDynamicTable(UInt64(0))
            ),
        )

    @staticmethod
    def with_table(
        max_field_section_bytes: UInt64,
        max_body_bytes: UInt64,
        qpack_table: ArcPointer[QpackDynamicTable],
    ) -> Self:
        return Self(
            state=H3_REQUEST_STATE_INIT,
            max_field_section_bytes=max_field_section_bytes,
            max_body_bytes=max_body_bytes,
            body_bytes=UInt64(0),
            qpack_table=qpack_table,
        )


def _parse_frame_header(
    buf: Span[UInt8, _],
) raises -> Tuple[UInt64, UInt64, Int]:
    """Decode the (type-varint, length-varint) header that prefixes every H3 frame and return ``(type, length,
    """
    if len(buf) == 0:
        raise Error("h3 reader: empty buffer at frame header")
    var type_var = decode_varint(buf)
    var rest = buf[type_var.consumed :]
    if len(rest) == 0:
        raise Error("h3 reader: type without length")
    var len_var = decode_varint(rest)
    return Tuple[UInt64, UInt64, Int](
        type_var.value,
        len_var.value,
        type_var.consumed + len_var.consumed,
    )


def feed_into[
    H: Http3RequestEventHandler
](
    mut reader: Http3RequestReader,
    buf: Span[UInt8, _],
    mut handler: H,
) raises -> Int:
    """Try to parse the next H3 frame at the start of ``buf`` and fire the matching :trait:`Http3RequestEventHandler` callback.
    """
    if reader.state == H3_REQUEST_STATE_DONE:
        return 0
    if len(buf) == 0:
        return 0

    # Try to read the frame header without committing to advancing
    var ftype: UInt64
    var flen: UInt64
    var header_size: Int
    try:
        var t = _parse_frame_header(buf)
        ftype = t[0]
        flen = t[1]
        header_size = t[2]
    except:
        return 0
    # Limits are checked from the frame header, before the payload is
    if ftype == H3_FRAME_TYPE_HEADERS and flen > reader.max_field_section_bytes:
        reader.state = H3_REQUEST_STATE_DONE
        handler.on_protocol_error(
            String("h3 reader: HEADERS field section above limit")
        )
        return header_size
    if (
        ftype == H3_FRAME_TYPE_DATA
        and reader.body_bytes + flen > reader.max_body_bytes
    ):
        reader.state = H3_REQUEST_STATE_DONE
        handler.on_protocol_error(String("h3 reader: request body above limit"))
        return header_size
    # most the caller ever holds is bounded (RFC 9114 sec 10.5).
    if (
        ftype != H3_FRAME_TYPE_HEADERS
        and ftype != H3_FRAME_TYPE_DATA
        and flen > reader.max_field_section_bytes
    ):
        reader.state = H3_REQUEST_STATE_DONE
        handler.on_protocol_error(
            String(
                "h3 reader: H3_EXCESSIVE_LOAD: frame of "
                + String(flen)
                + " bytes above the limit"
            )
        )
        return header_size
    var total = header_size + Int(flen)
    if total > len(buf):
        return 0

    # Frame is fully present. Dispatch on type + state.
    if ftype == H3_FRAME_TYPE_HEADERS:
        if reader.state == H3_REQUEST_STATE_TRAILERS:
            reader.state = H3_REQUEST_STATE_DONE
            handler.on_protocol_error(
                String("h3 reader: HEADERS after trailers")
            )
            return total
        if flen > reader.max_field_section_bytes:
            reader.state = H3_REQUEST_STATE_DONE
            handler.on_protocol_error(
                String("h3 reader: HEADERS field section above limit")
            )
            return total
        var payload = buf[header_size:total]
        var headers: List[QpackHeader]
        try:
            # The limit applies to the *decoded* section as well: a HEADERS
            headers = decode_field_section_dynamic(
                payload, reader.qpack_table[], reader.max_field_section_bytes
            )
        except e:
            reader.state = H3_REQUEST_STATE_DONE
            if "field section above limit" in String(e):
                handler.on_protocol_error(
                    String("h3 reader: HEADERS field section above limit")
                )
                return total
            # QPACK_DECOMPRESSION_FAILED (RFC 9204 sec 2.2.3, 4.5.1.1);
            handler.on_protocol_error(
                String(
                    "h3 reader: QPACK decode failed"
                    " (QPACK_DECOMPRESSION_FAILED)"
                )
            )
            return total
        if reader.state == H3_REQUEST_STATE_INIT:
            reader.state = H3_REQUEST_STATE_BODY
            handler.on_headers(headers)
            return total
        # In BODY -- this is the trailers frame.
        reader.state = H3_REQUEST_STATE_TRAILERS
        handler.on_trailers(headers)
        return total

    if ftype == H3_FRAME_TYPE_DATA:
        if reader.state != H3_REQUEST_STATE_BODY:
            reader.state = H3_REQUEST_STATE_DONE
            handler.on_protocol_error(
                String("h3 reader: DATA outside body window")
            )
            return total
        var data = List[UInt8](capacity=Int(flen))
        data.extend(buf[header_size:total])
        reader.body_bytes += flen
        handler.on_data(data)
        return total

    # are all illegal on a request stream (RFC 9114 §6.2). The
    # streams; emitting them here is a hard protocol error.
    if (
        ftype == H3_FRAME_TYPE_SETTINGS
        or ftype == H3_FRAME_TYPE_GOAWAY
        or ftype == H3_FRAME_TYPE_MAX_PUSH_ID
        or ftype == H3_FRAME_TYPE_CANCEL_PUSH
        or ftype == H3_FRAME_TYPE_PUSH_PROMISE
    ):
        reader.state = H3_REQUEST_STATE_DONE
        handler.on_protocol_error(
            String("h3 reader: control-stream frame type on request stream")
        )
        return total

    # WINDOW_UPDATE and CONTINUATION frame types, reserved by RFC 9114
    if (
        ftype == H3_FRAME_TYPE_H2_PRIORITY
        or ftype == H3_FRAME_TYPE_H2_PING
        or ftype == H3_FRAME_TYPE_H2_WINDOW_UPDATE
        or ftype == H3_FRAME_TYPE_H2_CONTINUATION
    ):
        reader.state = H3_REQUEST_STATE_DONE
        handler.on_protocol_error(
            String(
                "h3 reader: H3_FRAME_UNEXPECTED: HTTP/2-reserved frame type "
                + String(ftype)
                + " on request stream"
            )
        )
        return total

    # Unknown / grease -- ignore per RFC 9114 §7.2.8.
    handler.on_unknown_frame(ftype)
    return total


def feed_into_direct(
    mut reader: Http3RequestReader,
    buf: Span[UInt8, _],
    mut headers_out: List[QpackHeader],
    mut headers_fired: Bool,
    mut body_out: List[UInt8],
    mut trailers_out: List[QpackHeader],
    mut trailers_fired: Bool,
    mut unknown_out: List[UInt64],
    mut error_out: String,
    mut error_fired: Bool,
) raises -> Int:
    """Zero-copy fast twin of :func:`feed_into`: moves decoded headers/trailers directly into the stream's lists and extends ``body_out`` from ``buf`` without intermediate copies.
    """
    headers_fired = False
    trailers_fired = False
    error_fired = False
    if reader.state == H3_REQUEST_STATE_DONE or len(buf) == 0:
        return 0
    var ftype: UInt64
    var flen: UInt64
    var header_size: Int
    try:
        var t = _parse_frame_header(buf)
        ftype = t[0]
        flen = t[1]
        header_size = t[2]
    except:
        return 0
    if ftype == H3_FRAME_TYPE_HEADERS and flen > reader.max_field_section_bytes:
        reader.state = H3_REQUEST_STATE_DONE
        error_out = String("h3 reader: HEADERS field section above limit")
        error_fired = True
        return header_size
    if (
        ftype == H3_FRAME_TYPE_DATA
        and reader.body_bytes + flen > reader.max_body_bytes
    ):
        reader.state = H3_REQUEST_STATE_DONE
        error_out = String("h3 reader: request body above limit")
        error_fired = True
        return header_size
    if (
        ftype != H3_FRAME_TYPE_HEADERS
        and ftype != H3_FRAME_TYPE_DATA
        and flen > reader.max_field_section_bytes
    ):
        reader.state = H3_REQUEST_STATE_DONE
        error_out = String(
            "h3 reader: H3_EXCESSIVE_LOAD: frame of "
            + String(flen)
            + " bytes above the limit"
        )
        error_fired = True
        return header_size
    var total = header_size + Int(flen)
    if total > len(buf):
        return 0
    if ftype == H3_FRAME_TYPE_HEADERS:
        if reader.state == H3_REQUEST_STATE_TRAILERS:
            reader.state = H3_REQUEST_STATE_DONE
            error_out = String("h3 reader: HEADERS after trailers")
            error_fired = True
            return total
        var payload = buf[header_size:total]
        var decoded: List[QpackHeader]
        try:
            decoded = decode_field_section_dynamic(
                payload, reader.qpack_table[], reader.max_field_section_bytes
            )
        except e:
            reader.state = H3_REQUEST_STATE_DONE
            if "field section above limit" in String(e):
                error_out = String(
                    "h3 reader: HEADERS field section above limit"
                )
            else:
                error_out = String(
                    "h3 reader: QPACK decode failed"
                    " (QPACK_DECOMPRESSION_FAILED)"
                )
            error_fired = True
            return total
        if reader.state == H3_REQUEST_STATE_INIT:
            reader.state = H3_REQUEST_STATE_BODY
            headers_out = decoded^
            headers_fired = True
            return total
        reader.state = H3_REQUEST_STATE_TRAILERS
        trailers_out = decoded^
        trailers_fired = True
        return total
    if ftype == H3_FRAME_TYPE_DATA:
        if reader.state != H3_REQUEST_STATE_BODY:
            reader.state = H3_REQUEST_STATE_DONE
            error_out = String("h3 reader: DATA outside body window")
            error_fired = True
            return total
        body_out.extend(buf[header_size:total])
        reader.body_bytes += flen
        return total
    if (
        ftype == H3_FRAME_TYPE_SETTINGS
        or ftype == H3_FRAME_TYPE_GOAWAY
        or ftype == H3_FRAME_TYPE_MAX_PUSH_ID
        or ftype == H3_FRAME_TYPE_CANCEL_PUSH
        or ftype == H3_FRAME_TYPE_PUSH_PROMISE
    ):
        reader.state = H3_REQUEST_STATE_DONE
        error_out = String(
            "h3 reader: control-stream frame type on request stream"
        )
        error_fired = True
        return total
    if (
        ftype == H3_FRAME_TYPE_H2_PRIORITY
        or ftype == H3_FRAME_TYPE_H2_PING
        or ftype == H3_FRAME_TYPE_H2_WINDOW_UPDATE
        or ftype == H3_FRAME_TYPE_H2_CONTINUATION
    ):
        reader.state = H3_REQUEST_STATE_DONE
        error_out = String(
            "h3 reader: H3_FRAME_UNEXPECTED: HTTP/2-reserved frame type "
            + String(ftype)
            + " on request stream"
        )
        error_fired = True
        return total
    unknown_out.append(ftype)
    return total
