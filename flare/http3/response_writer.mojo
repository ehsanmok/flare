"""HTTP/3 response-stream writer -- sans-I/O byte emitter."""

from std.collections import List
from std.collections.span import Span

from flare.http.proto.ascii import ascii_eq_ignore_case, ascii_lower
from flare.http.wire import HeaderMap
from flare.qpack import QpackHeader, encode_field_line, encode_field_section
from flare.quic.varint import encode_varint_into

from .frame import H3_FRAME_TYPE_DATA, H3_FRAME_TYPE_HEADERS, encode_http3_frame


def encode_response_headers(
    status: Int,
    headers: List[QpackHeader],
    mut out: List[UInt8],
) raises:
    """Append the HEADERS-frame bytes for an HTTP/3 response to ``out``."""
    if status < 100 or status > 599:
        raise Error("h3 writer: invalid HTTP status " + String(status))
    var emit = List[QpackHeader]()
    emit.append(QpackHeader(":status", String(status)))
    for i in range(len(headers)):
        var name = ascii_lower(headers[i].name)
        if name == ":status" or (
            len(name.as_bytes()) > 0 and name.as_bytes()[0] == UInt8(ord(":"))
        ):
            raise Error(
                "h3 writer: pseudo-header '"
                + name
                + "' not allowed in application headers"
            )
        emit.append(QpackHeader(name^, String(headers[i].value)))
    var qpack_payload = List[UInt8]()
    encode_field_section(emit, qpack_payload)
    encode_http3_frame(
        H3_FRAME_TYPE_HEADERS, Span[UInt8, _](qpack_payload), out
    )


def _is_connection_specific(name: String) -> Bool:
    """RFC 9114 sec 4.2: fields that are malformed in HTTP/3."""
    return (
        ascii_eq_ignore_case(name, "connection")
        or ascii_eq_ignore_case(name, "keep-alive")
        or ascii_eq_ignore_case(name, "proxy-connection")
        or ascii_eq_ignore_case(name, "transfer-encoding")
        or ascii_eq_ignore_case(name, "upgrade")
    )


def _has_upper(s: String) -> Bool:
    var p = s.unsafe_ptr()
    for i in range(s.byte_length()):
        if p[unsafe_offset=i] >= 65 and p[unsafe_offset=i] <= 90:
            return True
    return False


def encode_response_head(
    status: Int, headers: HeaderMap, mut out: List[UInt8]
) raises:
    """:func:`encode_response_headers` straight from a handler's :class:`HeaderMap`: the field lines go into one buffer with no
    """
    if status < 100 or status > 599:
        raise Error("h3 writer: invalid HTTP status " + String(status))
    var section = List[UInt8](capacity=64)
    section.append(UInt8(0x00))
    section.append(UInt8(0x00))
    encode_field_line(":status", String(status), section)
    for i in range(headers.len()):
        ref name = headers._keys[i]
        if name.byte_length() > 0 and name.as_bytes()[0] == UInt8(ord(":")):
            raise Error(
                "h3 writer: pseudo-header '"
                + name
                + "' not allowed in application headers"
            )
        if _is_connection_specific(name):
            continue
        if _has_upper(name):
            encode_field_line(ascii_lower(name), headers._values[i], section)
        else:
            encode_field_line(name, headers._values[i], section)
    encode_http3_frame(H3_FRAME_TYPE_HEADERS, Span[UInt8, _](section), out)


def encode_response_data(
    payload: Span[UInt8, _],
    mut out: List[UInt8],
) raises:
    """Append an HTTP/3 DATA frame wrapping ``payload`` to ``out``."""
    encode_http3_frame(H3_FRAME_TYPE_DATA, payload, out)


def encode_response_data_header(n: Int, mut out: List[UInt8]) raises:
    """Append only the type and length of a DATA frame carrying ``n`` payload bytes; the caller sends the payload right after it, so a
    """
    encode_varint_into(H3_FRAME_TYPE_DATA, out)
    encode_varint_into(UInt64(n), out)


def encode_response_trailers(
    trailers: List[QpackHeader],
    mut out: List[UInt8],
) raises:
    """Append the trailing HEADERS-frame bytes to ``out``."""
    var emit = List[QpackHeader]()
    for i in range(len(trailers)):
        var name = ascii_lower(trailers[i].name)
        if len(name.as_bytes()) > 0 and name.as_bytes()[0] == UInt8(ord(":")):
            raise Error(
                "h3 writer: pseudo-header '"
                + name
                + "' not allowed in trailers"
            )
        emit.append(QpackHeader(name^, String(trailers[i].value)))
    var qpack_payload = List[UInt8]()
    encode_field_section(emit, qpack_payload)
    encode_http3_frame(
        H3_FRAME_TYPE_HEADERS, Span[UInt8, _](qpack_payload), out
    )
