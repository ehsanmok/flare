"""HTTP/3 request-stream writer -- sans-I/O byte emitter."""

from std.collections import List
from std.collections.span import Span

from flare.http.proto.ascii import ascii_lower
from flare.qpack import QpackHeader, encode_field_section
from flare.quic.varint import encode_varint

from .frame import (
    H3_FRAME_TYPE_DATA,
    H3_FRAME_TYPE_HEADERS,
    H3_FRAME_TYPE_SETTINGS,
    H3_SETTINGS_MAX_FIELD_SECTION_SIZE,
    H3_SETTINGS_QPACK_BLOCKED_STREAMS,
    H3_SETTINGS_QPACK_MAX_TABLE_CAPACITY,
    Http3Setting,
    encode_http3_frame,
    encode_http3_settings,
)


# ── Unidirectional stream type prefixes (RFC 9114 §6.2 + RFC 9204 §4.2) ──

comptime H3_UNI_STREAM_CONTROL: UInt64 = 0x00
comptime H3_UNI_STREAM_QPACK_ENCODER: UInt64 = 0x02
comptime H3_UNI_STREAM_QPACK_DECODER: UInt64 = 0x03


def encode_request_headers(
    method: String,
    scheme: String,
    authority: String,
    path: String,
    headers: List[QpackHeader],
    mut out: List[UInt8],
    protocol: String = "",
) raises:
    """Append the HEADERS-frame bytes for an HTTP/3 request to ``out``."""
    if len(method.as_bytes()) == 0:
        raise Error("h3 request writer: empty :method")
    if len(path.as_bytes()) == 0:
        raise Error("h3 request writer: empty :path")
    var emit = List[QpackHeader]()
    emit.append(QpackHeader(":method", method.copy()))
    if len(protocol.as_bytes()) > 0:
        emit.append(QpackHeader(":protocol", protocol.copy()))
    emit.append(QpackHeader(":scheme", scheme.copy()))
    if len(authority.as_bytes()) > 0:
        emit.append(QpackHeader(":authority", authority.copy()))
    emit.append(QpackHeader(":path", path.copy()))
    for i in range(len(headers)):
        var name = ascii_lower(headers[i].name)
        if len(name.as_bytes()) > 0 and name.as_bytes()[0] == UInt8(ord(":")):
            raise Error(
                "h3 request writer: pseudo-header '"
                + name
                + "' not allowed in application headers"
            )
        emit.append(QpackHeader(name^, String(headers[i].value)))
    var qpack_payload = List[UInt8]()
    encode_field_section(emit, qpack_payload)
    encode_http3_frame(
        H3_FRAME_TYPE_HEADERS, Span[UInt8, _](qpack_payload), out
    )


def encode_request_data(
    payload: Span[UInt8, _],
    mut out: List[UInt8],
) raises:
    """Append an HTTP/3 DATA frame wrapping ``payload`` to ``out``."""
    encode_http3_frame(H3_FRAME_TYPE_DATA, payload, out)


def encode_request_trailers(
    trailers: List[QpackHeader],
    mut out: List[UInt8],
) raises:
    """Append the trailing HEADERS-frame bytes to ``out``."""
    var emit = List[QpackHeader]()
    for i in range(len(trailers)):
        var name = ascii_lower(trailers[i].name)
        if len(name.as_bytes()) > 0 and name.as_bytes()[0] == UInt8(ord(":")):
            raise Error(
                "h3 request writer: pseudo-header '"
                + name
                + "' not allowed in trailers"
            )
        emit.append(QpackHeader(name^, String(trailers[i].value)))
    var qpack_payload = List[UInt8]()
    encode_field_section(emit, qpack_payload)
    encode_http3_frame(
        H3_FRAME_TYPE_HEADERS, Span[UInt8, _](qpack_payload), out
    )


def encode_client_control_stream(
    max_field_section_size: UInt64,
    mut out: List[UInt8],
) raises:
    """Append the client's control unidirectional stream preamble to ``out``: the stream-type varint (0x00) followed by the
    """
    var type_var = encode_varint(H3_UNI_STREAM_CONTROL)
    for i in range(len(type_var)):
        out.append(type_var[i])
    var settings = List[Http3Setting]()
    settings.append(
        Http3Setting(
            identifier=H3_SETTINGS_MAX_FIELD_SECTION_SIZE,
            value=max_field_section_size,
        )
    )
    settings.append(
        Http3Setting(
            identifier=H3_SETTINGS_QPACK_MAX_TABLE_CAPACITY, value=UInt64(0)
        )
    )
    settings.append(
        Http3Setting(
            identifier=H3_SETTINGS_QPACK_BLOCKED_STREAMS, value=UInt64(0)
        )
    )
    var payload = List[UInt8]()
    encode_http3_settings(settings, payload)
    encode_http3_frame(H3_FRAME_TYPE_SETTINGS, Span[UInt8, _](payload), out)


def encode_qpack_encoder_stream(mut out: List[UInt8]) raises:
    """Append the QPACK encoder unidirectional stream type byte (0x02, RFC 9204 §4.2).
    """
    var type_var = encode_varint(H3_UNI_STREAM_QPACK_ENCODER)
    for i in range(len(type_var)):
        out.append(type_var[i])


def encode_qpack_decoder_stream(mut out: List[UInt8]) raises:
    """Append the QPACK decoder unidirectional stream type byte (0x03, RFC 9204 §4.2).
    """
    var type_var = encode_varint(H3_UNI_STREAM_QPACK_DECODER)
    for i in range(len(type_var)):
        out.append(type_var[i])
