"""HTTP/3 response-stream writer -- sans-I/O byte emitter."""

from std.collections import List
from std.collections.span import Span

from flare.http.proto.ascii import ascii_eq_ignore_case, ascii_lower
from flare.http.wire import HeaderMap
from flare.qpack import QpackHeader, encode_field_line, encode_field_section
from flare.quic.varint import encode_varint_into, varint_encoded_length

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


@always_inline
def _is_connection_specific(name: String) -> Bool:
    var n = name.byte_length()
    if n == 10:
        var c0 = name.unsafe_ptr()[unsafe_offset=0] | UInt8(0x20)
        if c0 == UInt8(ord("c")):
            return ascii_eq_ignore_case(name, "connection")
        if c0 == UInt8(ord("k")):
            return ascii_eq_ignore_case(name, "keep-alive")
        return False
    if n == 7:
        return (name.unsafe_ptr()[unsafe_offset=0] | UInt8(0x20)) == UInt8(
            ord("u")
        ) and ascii_eq_ignore_case(name, "upgrade")
    if n == 16:
        return (name.unsafe_ptr()[unsafe_offset=0] | UInt8(0x20)) == UInt8(
            ord("p")
        ) and ascii_eq_ignore_case(name, "proxy-connection")
    if n == 17:
        return (name.unsafe_ptr()[unsafe_offset=0] | UInt8(0x20)) == UInt8(
            ord("t")
        ) and ascii_eq_ignore_case(name, "transfer-encoding")
    return False


def _has_upper(s: String) -> Bool:
    var p = s.unsafe_ptr()
    for i in range(s.byte_length()):
        if p[unsafe_offset=i] >= 65 and p[unsafe_offset=i] <= 90:
            return True
    return False


@always_inline
def _encode_qpack_status(status: Int, mut out: List[UInt8]):
    # RFC 9204 Appendix A single-byte indexed static entries (indices 24..28).
    if status == 200:
        out.append(UInt8(0xC0 | 25))
    elif status == 404:
        out.append(UInt8(0xC0 | 27))
    elif status == 304:
        out.append(UInt8(0xC0 | 26))
    elif status == 503:
        out.append(UInt8(0xC0 | 28))
    elif status == 103:
        out.append(UInt8(0xC0 | 24))
    else:
        encode_field_line(":status", String(status), out)


def encode_response_head(
    status: Int, headers: HeaderMap, mut out: List[UInt8]
) raises:
    """:func:`encode_response_headers` straight from a handler's :class:`HeaderMap`, writing directly into ``out`` without an intermediate buffer.
    """
    if status < 100 or status > 599:
        raise Error("h3 writer: invalid HTTP status " + String(status))
    out.reserve(len(out) + 192)
    # Reserve 1-byte H3 frame type (0x01) + 1-byte length placeholder.
    out.append(UInt8(H3_FRAME_TYPE_HEADERS))
    var len_pos = len(out)
    out.append(UInt8(0))
    var payload_start = len(out)
    # QPACK field section prefix: Required Insert Count = 0, Delta Base = 0.
    out.append(UInt8(0x00))
    out.append(UInt8(0x00))
    _encode_qpack_status(status, out)
    for i in range(headers.len()):
        ref name = headers._key_ref(i)
        if name.byte_length() > 0 and name.as_bytes()[0] == UInt8(ord(":")):
            out.shrink(len_pos - 1)
            raise Error(
                "h3 writer: pseudo-header '"
                + name
                + "' not allowed in application headers"
            )
        if _is_connection_specific(name):
            continue
        if _has_upper(name):
            encode_field_line(ascii_lower(name), headers._val_ref(i), out)
        else:
            encode_field_line(name, headers._val_ref(i), out)
    var plen = len(out) - payload_start
    if plen < 64:
        out[len_pos] = UInt8(plen)
    else:
        var vlen = varint_encoded_length(UInt64(plen))
        var shift = vlen - 1
        var old_end = len(out)
        out.resize(unsafe_uninit_length=old_end + shift)
        var k = plen - 1
        while k >= 0:
            out[payload_start + shift + k] = out[payload_start + k]
            k -= 1
        var hdr_tmp = List[UInt8](capacity=8)
        encode_varint_into(UInt64(plen), hdr_tmp)
        for j in range(vlen):
            out[len_pos + j] = hdr_tmp[j]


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
