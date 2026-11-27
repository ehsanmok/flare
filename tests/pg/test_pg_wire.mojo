"""Tests for flare.pg.wire: encoder golden bytes and strict backend decoders."""

from std.testing import TestSuite, assert_equal, assert_false, assert_true

from flare.pg import PgErrorKind, PgParams
from flare.pg.wire import (
    decode_command_complete,
    decode_data_row,
    decode_error_fields,
    decode_row_description,
    encode_bind,
    encode_parse,
    encode_sasl_initial,
    encode_startup,
    split_message,
)


def _hex(a: List[UInt8]) -> String:
    var d = "0123456789abcdef"
    var s = String()
    for b in a:
        s += String(d[byte=Int(b >> 4)])
        s += String(d[byte=Int(b & 15)])
    return s^


def _b(s: String) -> List[UInt8]:
    return List[UInt8](s.as_bytes())


def test_startup_golden() raises:
    var o = List[UInt8]()
    encode_startup("u".as_bytes(), "d".as_bytes(), o)
    assert_equal(
        _hex(o),
        "0000003000030000"
        + "7573657200"
        + "7500"
        + "646174616261736500"
        + "6400"
        + "636c69656e745f656e636f64696e6700"
        + "5554463800"
        + "00",
    )


def test_parse_bind_golden() raises:
    var o = List[UInt8]()
    encode_parse("s1".as_bytes(), "SELECT $1".as_bytes(), o)
    assert_equal(
        _hex(o), "5000000013" + "733100" + "53454c45435420243100" + "0000"
    )
    o.clear()
    var p = PgParams()
    p.add(7)
    p.add_null()
    p.add("ab")
    encode_bind("s1".as_bytes(), p, o)
    assert_equal(
        _hex(o),
        "420000001d"
        + "00"
        + "733100"
        + "0000"
        + "0003"
        + "0000000137"
        + "ffffffff"
        + "000000026162"
        + "0000",
    )


def test_bind_refuses_too_many_params() raises:
    var p = PgParams()
    for _ in range(65_536):
        p.add_null()
    var o = List[UInt8]()
    var k = 0
    try:
        encode_bind("s".as_bytes(), p, o)
    except e:
        k = e.kind
    assert_equal(k, PgErrorKind.LIMIT)
    assert_equal(len(o), 0, "nothing written")


def test_sasl_initial_golden() raises:
    var o = List[UInt8]()
    encode_sasl_initial("n,,".as_bytes(), o)
    assert_equal(
        _hex(o),
        "7000000019" + "534352414d2d5348412d32353600" + "00000003" + "6e2c2c",
    )


def test_split_message_frames_a_stream() raises:
    var buf = _b("1")
    buf.extend([0, 0, 0, 4])
    buf.extend(_b("Z"))
    buf.extend([0, 0, 0, 5])
    buf.extend(_b("I"))
    var f = split_message(buf, 0, 1024)
    assert_true(f.complete)
    assert_equal(f.body_end, 5)
    var g = split_message(buf, 5, 1024)
    assert_true(g.complete)
    assert_equal(Int(g.tag), ord("Z"))
    assert_equal(g.body_end, len(buf))
    assert_false(split_message(buf, len(buf), 1024).complete)


def _rd_body(names: List[String], fmt: Int) -> List[UInt8]:
    var b = List[UInt8]()
    b.extend([0, UInt8(len(names))])
    for n in names:
        b.extend(n.as_bytes())
        b.append(0)
        for _ in range(16):
            b.append(0)
        b.extend([0, UInt8(fmt)])
    return b^


def _rd_kind(b: List[UInt8]) -> Int:
    var names = List[Int]()
    try:
        _ = decode_row_description(b, names)
    except e:
        return e.kind
    return 0


def test_row_description() raises:
    var names = List[Int]()
    var b = _rd_body(["id", "name"], 0)
    assert_equal(decode_row_description(b, names), 2)
    assert_equal(len(names), 4)
    assert_equal(names[0], 2)
    assert_equal(names[1], 2)
    assert_equal(_rd_kind(_rd_body(["id"], 1)), PgErrorKind.PROTOCOL, "binary")
    var extra = _rd_body(["id"], 0)
    extra.append(0)
    assert_equal(_rd_kind(extra), PgErrorKind.PROTOCOL, "leftover")
    var short = _rd_body(["id"], 0)
    _ = short.pop()
    assert_equal(_rd_kind(short), PgErrorKind.PROTOCOL, "truncated")
    var bad = _rd_body(["\xff"], 0)
    bad[2] = 0xFF
    assert_equal(_rd_kind(bad), PgErrorKind.PROTOCOL, "non-UTF-8 name")
    var many = List[UInt8]()
    many.extend([0x06, 0x81])  # 1665
    assert_equal(_rd_kind(many), PgErrorKind.LIMIT, "over 1664 columns")


def test_data_row_cells_partition_body() raises:
    var b = List[UInt8]()
    b.extend([0, 2, 0, 0, 0, 2])
    b.extend(_b("ab"))
    b.extend([0xFF, 0xFF, 0xFF, 0xFF])
    var cells = List[Int]()
    decode_data_row(b, 2, cells)
    assert_equal(cells[0], 6)
    assert_equal(cells[1], 2)
    assert_equal(cells[3], -1)
    var neg: List[UInt8] = [0xFF, 0xFF]
    var k = 0
    try:
        decode_data_row(neg, -1, cells)
    except e:
        k = e.kind
    assert_equal(k, PgErrorKind.PROTOCOL, "negative count with ncols -1")


def _ef(b: List[UInt8]) -> Int:
    try:
        _ = decode_error_fields(b)
    except e:
        return e.kind
    return 0


def test_error_fields() raises:
    var b = _b("SERROR\0VFATAL\0C57P01\0Mbye\0Dsecret\0\0")
    var f = decode_error_fields(b)
    assert_true(f.fatal, "V wins over S")
    assert_equal(f.sqlstate, "57P01")
    assert_equal(f.msg_end - f.msg_start, 3)
    assert_equal(_ef(_b("SERROR\0C2!p00\0\0")), PgErrorKind.PROTOCOL)
    assert_equal(_ef(_b("SERROR\0\0")), PgErrorKind.PROTOCOL, "no code")
    assert_equal(_ef(_b("C22000\0\0")), PgErrorKind.PROTOCOL, "no severity")
    assert_equal(_ef(_b("SERROR\0C22000\0")), PgErrorKind.PROTOCOL, "no end")
    assert_equal(_ef(_b("SERROR\0C22000\0\0x")), PgErrorKind.PROTOCOL)
    assert_equal(_ef(_b("SPANIC\0C22000\0\0")), 0)


def test_command_complete_words() raises:
    var b = _b("CREATE TABLE\0")
    assert_equal(decode_command_complete(b), -1)
    var m = _b("MERGE 3\0")
    assert_equal(decode_command_complete(m), 3)
    var k = 0
    try:
        _ = decode_command_complete(_b("create 1\0"))
    except e:
        k = e.kind
    assert_equal(k, PgErrorKind.PROTOCOL)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
