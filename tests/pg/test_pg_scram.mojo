"""Tests for flare.pg.scram: the RFC 7677 vector and fail-closed parsing."""

from std.testing import TestSuite, assert_equal, assert_true

from flare.crypto.base64 import base64_decode, base64_encode
from flare.pg import PgErrorKind
from flare.pg.scram import ScramClient

comptime _SF = "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096"
comptime _V = "v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4="


def _str(a: List[UInt8]) -> String:
    return String(unsafe_from_utf8=Span[UInt8, _](a))


def _client(out c: ScramClient) raises:
    c = ScramClient("user", "pencil", "rOprNGfwEbeRWgbNEkqO")


def test_rfc7677_exchange() raises:
    var c = _client()
    var o = List[UInt8]()
    c.client_first(o)
    assert_equal(_str(o), "n,,n=user,r=rOprNGfwEbeRWgbNEkqO")
    c.on_server_first(_SF.as_bytes())
    o.clear()
    c.client_final(o)
    assert_equal(
        _str(o),
        "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,"
        + "p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=",
    )
    c.verify_server_final(_V.as_bytes())


def _final_kind(msg: String) raises -> Int:
    var c = _client()
    c.on_server_first(_SF.as_bytes())
    try:
        c.verify_server_final(msg.as_bytes())
    except e:
        return e.kind
    return 0


def test_server_final_rejections() raises:
    var sig = base64_decode(String(_V[byte=2:]))
    sig[31] ^= 0x80
    assert_equal(
        _final_kind("v=" + base64_encode(Span[UInt8, _](sig))), PgErrorKind.AUTH
    )
    assert_equal(_final_kind("e=other-error"), PgErrorKind.AUTH)
    assert_equal(_final_kind(String(_V) + ",x=1"), PgErrorKind.AUTH)


def test_final_before_first_rejected() raises:
    var c = _client()
    var k = 0
    try:
        c.verify_server_final(_V.as_bytes())
    except e:
        k = e.kind
    assert_equal(k, PgErrorKind.AUTH)


def test_second_server_first_rejected() raises:
    var c = _client()
    c.on_server_first(_SF.as_bytes())
    var k = 0
    try:
        c.on_server_first(_SF.as_bytes())
    except e:
        k = e.kind
    assert_equal(k, PgErrorKind.AUTH)


def test_user_is_saslname_escaped() raises:
    var c = ScramClient("a=b,c", "p", "N")
    var o = List[UInt8]()
    c.client_first(o)
    assert_equal(_str(o), "n,,n=a=3Db=2Cc,r=N")


def test_non_ascii_server_first_rejected() raises:
    var c = _client()
    var b = List[UInt8](_SF.as_bytes())
    b[len(b) - 1] = 0xC3
    var k = 0
    try:
        c.on_server_first(b)
    except e:
        k = e.kind
    assert_equal(k, PgErrorKind.AUTH)


def test_trailing_extension_rejected() raises:
    var c = _client()
    var k = 0
    try:
        c.on_server_first((String(_SF) + ",x=1").as_bytes())
    except e:
        k = e.kind
    assert_equal(k, PgErrorKind.AUTH)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
