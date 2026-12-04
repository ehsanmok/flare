"""Exact bytes of the static-only QPACK encoder (RFC 9204 sec 4.5).

A reference encoder in this file scans the whole RFC 9204 Appendix A
table, read once through ``static_table_lookup``, and picks the lowest
matching index, so it does not depend on how ``static_table_find`` and
``static_table_find_name`` search. ``encode_field_line``,
``encode_field_section`` and the HTTP/3 response head must produce the
same bytes as the reference for:

- every static entry, and every static name with each static value, a
  value outside the table and an empty value;
- names and values one byte away from a static entry (each position
  changed, upper-cased, cut short or extended), including names of the
  same length and first byte as a static name;
- a seeded random sweep that mixes static names and values with near
  misses.

The find functions return the reference's lowest index, the encoder
appends after bytes already in ``out`` and never touches them, and every
encoded section decodes back to its fields.
"""

from std.testing import TestSuite, assert_equal, assert_true

from flare.http import HeaderMap
from flare.http.hpack_huffman import huffman_encode, huffman_encoded_length
from flare.http3.response_writer import encode_response_head
from flare.qpack import (
    QPACK_STATIC_TABLE_SIZE,
    QpackHeader,
    decode_field_section,
    encode_field_line,
    encode_field_section,
    static_table_find,
    static_table_find_name,
    static_table_lookup,
)


# ── reference encoder ───────────────────────────────────────────────────


def _table() raises -> List[QpackHeader]:
    var t = List[QpackHeader]()
    for i in range(QPACK_STATIC_TABLE_SIZE):
        t.append(static_table_lookup(i))
    return t^


def _ref_full_index(t: List[QpackHeader], name: String, value: String) -> Int:
    for i in range(len(t)):
        if t[i].name == name and t[i].value == value:
            return i
    return -1


def _ref_name_index(t: List[QpackHeader], name: String) -> Int:
    for i in range(len(t)):
        if t[i].name == name:
            return i
    return -1


def _ref_int(mut out: List[UInt8], value: Int, bits: Int, prefix: UInt8):
    """RFC 9204 sec 4.1.1 prefixed integer."""
    var max_prefix = (1 << bits) - 1
    if value < max_prefix:
        out.append(prefix | UInt8(value))
        return
    out.append(prefix | UInt8(max_prefix))
    var rest = value - max_prefix
    while rest >= 128:
        out.append(UInt8((rest % 128) + 128))
        rest //= 128
    out.append(UInt8(rest))


def _ref_literal(
    mut out: List[UInt8],
    s: String,
    prefix: UInt8,
    bits: Int,
    huffman_flag: UInt8,
):
    """String literal, Huffman-coded only when that is strictly shorter."""
    var raw = s.as_bytes()
    var huff_len = huffman_encoded_length(raw)
    if huff_len < len(raw):
        _ref_int(out, huff_len, bits, prefix | huffman_flag)
        huffman_encode(raw, out)
    else:
        _ref_int(out, len(raw), bits, prefix)
        for b in raw:
            out.append(b)


def _ref_line(
    t: List[QpackHeader], name: String, value: String, mut out: List[UInt8]
):
    var full = _ref_full_index(t, name, value)
    if full >= 0:
        _ref_int(out, full, 6, UInt8(0xC0))
        return
    var named = _ref_name_index(t, name)
    if named >= 0:
        _ref_int(out, named, 4, UInt8(0x50))
        _ref_literal(out, value, UInt8(0x00), 7, UInt8(0x80))
        return
    _ref_literal(out, name, UInt8(0x20), 3, UInt8(0x08))
    _ref_literal(out, value, UInt8(0x00), 7, UInt8(0x80))


# ── helpers ─────────────────────────────────────────────────────────────


def _str(bytes: List[UInt8]) raises -> String:
    return String(from_utf8=Span[UInt8, _](bytes))


def _with_byte(s: String, pos: Int, b: UInt8) raises -> String:
    var bytes = List[UInt8](s.as_bytes())
    bytes[pos] = b
    return _str(bytes)


def _other_byte(b: UInt8) -> UInt8:
    if b == UInt8(ord("a")):
        return UInt8(ord("b"))
    return UInt8(ord("a"))


def _upper(s: String) raises -> String:
    var bytes = List[UInt8](s.as_bytes())
    for i in range(len(bytes)):
        if bytes[i] >= UInt8(ord("a")) and bytes[i] <= UInt8(ord("z")):
            bytes[i] -= 32
    return _str(bytes)


def _near_misses(s: String) raises -> List[String]:
    """``s`` with each byte changed, each letter upper-cased, cut short
    by one and extended by one."""
    var out = List[String]()
    var n = s.byte_length()
    var p = s.as_bytes()
    for i in range(n):
        out.append(_with_byte(s, i, _other_byte(p[i])))
        if p[i] >= UInt8(ord("a")) and p[i] <= UInt8(ord("z")):
            out.append(_with_byte(s, i, p[i] - 32))
    if n > 0:
        out.append(String(s[byte = 0 : n - 1]))
    out.append(s + "x")
    out.append(s + "-")
    out.append(_upper(s))
    return out^


def _same(a: List[UInt8], b: List[UInt8]) -> Bool:
    if len(a) != len(b):
        return False
    for i in range(len(a)):
        if a[i] != b[i]:
            return False
    return True


def _check_line(t: List[QpackHeader], name: String, value: String) raises:
    """``encode_field_line`` appends exactly the reference bytes and
    leaves the bytes already in ``out`` alone; the find functions agree
    with the reference scan."""
    var got = List[UInt8]()
    got.append(UInt8(0xAB))
    got.append(UInt8(0xCD))
    encode_field_line(name, value, got)
    var want = List[UInt8]()
    want.append(UInt8(0xAB))
    want.append(UInt8(0xCD))
    _ref_line(t, name, value, want)
    var full = static_table_find(name, value)
    var named = static_table_find_name(name)
    if (
        _same(got, want)
        and full == _ref_full_index(t, name, value)
        and named == _ref_name_index(t, name)
    ):
        return
    var label = "'" + name + "': '" + value + "'"
    assert_equal(len(got), len(want), "length for " + label)
    for i in range(len(want)):
        assert_equal(got[i], want[i], "byte " + String(i) + " for " + label)
    assert_equal(
        full, _ref_full_index(t, name, value), "static_table_find for " + label
    )
    assert_equal(
        named, _ref_name_index(t, name), "static_table_find_name for " + label
    )


def _check_section(t: List[QpackHeader], fields: List[QpackHeader]) raises:
    """``encode_field_section`` is the two-byte prefix plus each field's
    reference line, and decodes back to the same fields."""
    var got = List[UInt8]()
    encode_field_section(fields, got)
    var want = List[UInt8]()
    want.append(UInt8(0x00))
    want.append(UInt8(0x00))
    for i in range(len(fields)):
        _ref_line(t, fields[i].name, fields[i].value, want)
    assert_true(_same(got, want), "field section bytes differ")
    var back = decode_field_section(Span[UInt8, _](got))
    assert_equal(len(back), len(fields))
    for i in range(len(fields)):
        assert_equal(back[i].name, fields[i].name)
        assert_equal(back[i].value, fields[i].value)


def _static_names(t: List[QpackHeader]) -> List[String]:
    """Distinct static names, in table order."""
    var names = List[String]()
    for i in range(len(t)):
        var seen = False
        for j in range(len(names)):
            if names[j] == t[i].name:
                seen = True
                break
        if not seen:
            names.append(t[i].name)
    return names^


# ── tests ───────────────────────────────────────────────────────────────


def test_every_static_entry_encodes_to_its_lowest_index() raises:
    var t = _table()
    for i in range(len(t)):
        _check_line(t, t[i].name, t[i].value)
        # The indexed form is fully determined: 1T + 6-bit prefix index.
        var out = List[UInt8]()
        encode_field_line(t[i].name, t[i].value, out)
        assert_true(out[0] >= UInt8(0xC0), t[i].name + ": " + t[i].value)


def test_known_wire_shapes() raises:
    """Hand-checked encodings from RFC 9204 Appendix A indices."""
    var out = List[UInt8]()
    encode_field_line(":method", "GET", out)
    assert_equal(len(out), 1)
    assert_equal(out[0], UInt8(0xC0 | 17))
    out.clear()
    encode_field_line(":status", "200", out)
    assert_equal(len(out), 1)
    assert_equal(out[0], UInt8(0xC0 | 25))
    # Index 63 needs a continuation byte after the full 6-bit prefix.
    out.clear()
    encode_field_line(":status", "100", out)
    assert_equal(len(out), 2)
    assert_equal(out[0], UInt8(0xFF))
    assert_equal(out[1], UInt8(0x00))
    # Name reference to the lowest ``:status`` entry (24), which needs a
    # continuation byte after the 4-bit prefix; "{}" is shorter raw.
    out.clear()
    encode_field_line(":status", "{}", out)
    assert_equal(len(out), 5)
    assert_equal(out[0], UInt8(0x5F))
    assert_equal(out[1], UInt8(24 - 15))
    assert_equal(out[2], UInt8(2))
    assert_equal(out[3], UInt8(ord("{")))
    assert_equal(out[4], UInt8(ord("}")))
    # Name reference below 15 fits the prefix: ``cookie`` is index 5.
    out.clear()
    encode_field_line("cookie", "{}", out)
    assert_equal(len(out), 4)
    assert_equal(out[0], UInt8(0x50 | 5))
    # ``content-type`` has several entries; a name reference carries the
    # lowest, 44.
    out.clear()
    encode_field_line("content-type", "{}", out)
    assert_equal(out[0], UInt8(0x5F))
    assert_equal(out[1], UInt8(44 - 15))


def test_every_static_name_with_every_value_shape() raises:
    var t = _table()
    var names = _static_names(t)
    var values = List[String]()
    for i in range(len(t)):
        values.append(t[i].value)
    values.append("")
    values.append("{}")
    values.append("x-not-in-the-table")
    values.append("a fairly long value that Huffman coding shortens")
    for i in range(len(names)):
        for j in range(len(values)):
            _check_line(t, names[i], values[j])


def test_near_miss_names_and_values() raises:
    var t = _table()
    for i in range(len(t)):
        var names = _near_misses(t[i].name)
        for k in range(len(names)):
            _check_line(t, names[k], t[i].value)
            _check_line(t, names[k], "{}")
        var values = _near_misses(t[i].value)
        for k in range(len(values)):
            _check_line(t, t[i].name, values[k])


def test_same_length_and_first_byte_names_take_the_literal_form() raises:
    """Names that share a static name's length and first byte but are
    not in the table."""
    var t = _table()
    var names = List[String]()
    names.append(":methox")
    names.append(":statux")
    names.append(":schemx")
    names.append(":pathx")
    names.append("cookif")
    names.append("contenu-type")
    names.append("accepu")
    names.append("aaaaaa")
    names.append("")
    names.append(":")
    for i in range(len(names)):
        _check_line(t, names[i], "v")
        _check_line(t, names[i], "")
        var out = List[UInt8]()
        encode_field_line(names[i], "v", out)
        assert_equal(out[0] & UInt8(0xE0), UInt8(0x20), names[i])


def test_seeded_random_fields_match_the_reference() raises:
    var t = _table()
    var names = _static_names(t)
    var state: UInt64 = 0x9E3779B97F4A7C15
    var batch = List[QpackHeader]()
    for round in range(4000):
        state ^= state << 13
        state ^= state >> 7
        state ^= state << 17
        var idx = Int(state % UInt64(len(t)))
        var name = t[idx].name
        var value = t[idx].value
        var pick = Int((state >> 8) % 8)
        if pick == 1:
            value = "v" + String(Int((state >> 20) % 1000))
        elif pick == 2 and name.byte_length() > 0:
            var pos = Int((state >> 24) % UInt64(name.byte_length()))
            name = _with_byte(name, pos, _other_byte(name.as_bytes()[pos]))
        elif pick == 3 and value.byte_length() > 0:
            var pos = Int((state >> 24) % UInt64(value.byte_length()))
            value = _with_byte(value, pos, _other_byte(value.as_bytes()[pos]))
        elif pick == 4:
            name = names[Int((state >> 30) % UInt64(len(names)))]
        elif pick == 5:
            name = "x-" + String(Int((state >> 33) % 97))
        elif pick == 6:
            value = ""
        _check_line(t, name, value)
        batch.append(QpackHeader(name, value))
        if len(batch) == 40 or round == 3999:
            _check_section(t, batch)
            batch = List[QpackHeader]()


def test_response_head_bytes_match_the_reference() raises:
    """The HTTP/3 response HEADERS frame: ``:status`` first, names
    lower-cased, connection-specific fields dropped, every line in the
    reference encoding."""
    var t = _table()
    var statuses = List[Int]()
    for s in [100, 103, 200, 204, 206, 302, 304, 400, 404, 421, 425, 500]:
        statuses.append(s)
    for s in [503, 201, 202, 299, 301, 418, 451, 599]:
        statuses.append(s)
    for si in range(len(statuses)):
        var h = HeaderMap()
        h.append("Content-Type", "text/plain")
        h.append("content-length", "5")
        h.append("Connection", "close")
        h.append("Cache-Control", "no-cache")
        h.append("X-Custom", "Value")
        h.append("vary", "accept-encoding")
        h.append("Set-Cookie", "a=1")
        h.append("Set-Cookie", "b=2")
        h.append("transfer-encoding", "chunked")
        h.append("server", "flare")
        var got = List[UInt8]()
        got.append(UInt8(0x77))
        encode_response_head(statuses[si], h, got)
        var section = List[UInt8]()
        section.append(UInt8(0x00))
        section.append(UInt8(0x00))
        _ref_line(t, ":status", String(statuses[si]), section)
        _ref_line(t, "content-type", "text/plain", section)
        _ref_line(t, "content-length", "5", section)
        _ref_line(t, "cache-control", "no-cache", section)
        _ref_line(t, "x-custom", "Value", section)
        _ref_line(t, "vary", "accept-encoding", section)
        _ref_line(t, "set-cookie", "a=1", section)
        _ref_line(t, "set-cookie", "b=2", section)
        _ref_line(t, "server", "flare", section)
        var want = List[UInt8]()
        want.append(UInt8(0x77))
        want.append(UInt8(0x01))  # HEADERS frame type
        # QUIC varint length (RFC 9000 sec 16): one byte below 64.
        if len(section) < 64:
            want.append(UInt8(len(section)))
        else:
            want.append(UInt8(0x40 | ((len(section) >> 8) & 0x3F)))
            want.append(UInt8(len(section) & 0xFF))
        want.extend(Span[UInt8, _](section))
        assert_true(_same(got, want), "status " + String(statuses[si]))


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
