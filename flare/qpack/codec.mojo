"""QPACK encoder + decoder (RFC 9204) -- static-only."""

from std.collections import List
from std.collections.span import Span

from flare.http.proto.ascii import ascii_unchecked_string
from flare.http2.hpack import (
    HpackHeader as QpackHeader,
    decode_integer,
    encode_integer,
)
from flare.http.hpack_huffman_simd import huffman_decode_simd
from flare.http.hpack_huffman import (
    HuffmanError,
    huffman_decode,
    huffman_encode,
    huffman_encoded_length,
)

from .static_table import (
    QPACK_STATIC_TABLE_SIZE,
    static_name,
    static_table_lookup,
    static_table_match,
    static_value,
)


comptime QPACK_DEFAULT_MAX_FIELD_SECTION_SIZE: UInt64 = 65536

comptime QPACK_FIELD_SECTION_TOO_LARGE = "qpack: field section above limit"


@always_inline
def _charge_field(
    mut used: UInt64, name_len: Int, value_len: Int, limit: UInt64
) raises:
    """Add one decoded field line to ``used`` and raise once the section passes ``limit``.
    """
    used += UInt64(name_len) + UInt64(value_len) + 32
    if used > limit:
        raise Error(QPACK_FIELD_SECTION_TOO_LARGE)


def _encode_string_literal(
    mut out: List[UInt8],
    value: String,
    prefix_byte: UInt8,
    prefix_bits: Int,
    huffman_flag: UInt8,
):
    var raw = value.as_bytes()
    var raw_len = len(raw)
    var huff_len = huffman_encoded_length(raw)
    if huff_len < raw_len:
        # Use Huffman path, encoded straight into ``out``.
        encode_integer(out, huff_len, prefix_bits, prefix_byte | huffman_flag)
        huffman_encode(raw, out)
    else:
        encode_integer(out, raw_len, prefix_bits, prefix_byte)
        out.extend(raw)


def encode_field_section(
    headers: List[QpackHeader],
    mut out: List[UInt8],
) raises:
    """Append the QPACK-encoded field section bytes (RFC 9204 §4.5) to ``out``.
    """
    out.append(UInt8(0x00))
    # Sign + Delta Base; sign=0 + 7-bit prefix integer 0 -> 0x00.
    out.append(UInt8(0x00))
    for i in range(len(headers)):
        encode_field_line(headers[i].name, headers[i].value, out)


def encode_field_line(name: String, value: String, mut out: List[UInt8]):
    """Append one static-only field line (RFC 9204 §4.5) for ``name: value`` to ``out``: indexed when the pair is in the static
    """
    var idx, name_idx = static_table_match(name, value)
    if idx >= 0:
        encode_integer(out, idx, 6, UInt8(0xC0))
        return
    if name_idx >= 0:
        encode_integer(out, name_idx, 4, UInt8(0x50))
        _encode_string_literal(out, value, UInt8(0x00), 7, UInt8(0x80))
        return
    _encode_string_literal(out, name, UInt8(0x20), 3, UInt8(0x08))
    _encode_string_literal(out, value, UInt8(0x00), 7, UInt8(0x80))


def _literal_to_string(bytes: Span[UInt8, _]) raises -> String:
    for i in range(len(bytes)):
        if bytes[i] >= UInt8(0x80):
            try:
                return String(from_utf8=bytes)
            except:
                raise Error("qpack: literal is not valid UTF-8")
    return ascii_unchecked_string(bytes)


def _decode_string_literal(
    buf: Span[UInt8, _],
    offset: Int,
    prefix_bits: Int,
    huffman_mask: UInt8,
) raises -> Tuple[String, Int]:
    if offset >= len(buf):
        raise Error("qpack: literal truncated at flag byte")
    var huffman = (buf[offset] & huffman_mask) != UInt8(0)
    var ip = decode_integer(buf, offset, prefix_bits)
    var n = ip.value
    if ip.offset + n > len(buf):
        raise Error("qpack: literal payload truncated")
    var payload = buf[ip.offset : ip.offset + n]
    if huffman:
        var bytes = List[UInt8](capacity=n + (n // 2) + 8)
        huffman_decode_simd(payload, bytes)
        var s = _literal_to_string(Span[UInt8, _](bytes))
        return Tuple[String, Int](s^, ip.offset + n)
    var s = _literal_to_string(payload)
    return Tuple[String, Int](s^, ip.offset + n)


def decode_field_section(
    buf: Span[UInt8, _],
    max_field_section_size: UInt64 = QPACK_DEFAULT_MAX_FIELD_SECTION_SIZE,
) raises -> List[QpackHeader]:
    """Parse a QPACK field section."""
    var headers = List[QpackHeader]()
    var used = UInt64(0)
    if len(buf) < 2:
        raise Error("qpack: field section prefix truncated")
    # Required Insert Count (8-bit prefix).
    var ric = decode_integer(buf, 0, 8)
    if ric.value != 0:
        raise Error(
            "qpack: required_insert_count "
            + String(ric.value)
            + " > 0; dynamic table not supported"
        )
    var base = decode_integer(buf, ric.offset, 7)
    var pos = base.offset
    while pos < len(buf):
        var b0 = buf[pos]
        if (b0 & UInt8(0x80)) != UInt8(0):
            # Indexed Field Line: 1Txxxxxx
            var t_static = (b0 & UInt8(0x40)) != UInt8(0)
            if not t_static:
                raise Error(
                    "qpack: indexed dynamic field line; dynamic"
                    " table not supported"
                )
            var ip = decode_integer(buf, pos, 6)
            if ip.value < 0 or ip.value >= QPACK_STATIC_TABLE_SIZE:
                raise Error(
                    "qpack: static index " + String(ip.value) + " out of range"
                )
            var sname = String(static_name(ip.value))
            var svalue = String(static_value(ip.value))
            _charge_field(
                used,
                sname.byte_length(),
                svalue.byte_length(),
                max_field_section_size,
            )
            headers.append(QpackHeader(sname^, svalue^))
            pos = ip.offset
            continue
        if (b0 & UInt8(0x40)) != UInt8(0):
            # Literal Field Line With Name Reference: 01NTxxxx
            var t_static = (b0 & UInt8(0x10)) != UInt8(0)
            if not t_static:
                raise Error(
                    "qpack: literal-with-name-ref dynamic; dynamic"
                    " table not supported"
                )
            var ip = decode_integer(buf, pos, 4)
            if ip.value < 0 or ip.value >= QPACK_STATIC_TABLE_SIZE:
                raise Error(
                    "qpack: static name index "
                    + String(ip.value)
                    + " out of range"
                )
            var lit = _decode_string_literal(buf, ip.offset, 7, UInt8(0x80))
            var nm = String(static_name(ip.value))
            _charge_field(
                used,
                nm.byte_length(),
                lit[0].byte_length(),
                max_field_section_size,
            )
            headers.append(QpackHeader(nm^, lit[0]))
            pos = lit[1]
            continue
        if (b0 & UInt8(0x20)) != UInt8(0):
            # Literal Field Line With Literal Name: 001Nhxxx
            var name_lit = _decode_string_literal(buf, pos, 3, UInt8(0x08))
            var value_lit = _decode_string_literal(
                buf, name_lit[1], 7, UInt8(0x80)
            )
            _charge_field(
                used,
                name_lit[0].byte_length(),
                value_lit[0].byte_length(),
                max_field_section_size,
            )
            headers.append(QpackHeader(name_lit[0], value_lit[0]))
            pos = value_lit[1]
            continue
        if (b0 & UInt8(0x10)) != UInt8(0):
            # Indexed Field Line With Post-Base Index (dynamic).
            raise Error(
                "qpack: indexed-post-base dynamic field line;"
                " dynamic table not supported"
            )
        # Literal Field Line With Post-Base Name Reference: 0000Nhxx
        raise Error(
            "qpack: literal-post-base dynamic field line;"
            " dynamic table not supported"
        )
    return headers^
