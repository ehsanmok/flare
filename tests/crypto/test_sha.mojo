"""SHA-256 (FIPS 180-2) and PBKDF2-HMAC-SHA256 (RFC 7914 section 11) vectors."""

from std.testing import TestSuite, assert_equal, assert_true

from flare.crypto import pbkdf2_hmac_sha256, sha256


def _hex(d: Array[UInt8, 32]) -> String:
    var digits = "0123456789abcdef"
    var s = String()
    for i in range(32):
        s += String(digits[byte=Int(d[i] >> 4)])
        s += String(digits[byte=Int(d[i] & 15)])
    return s^


def _sha_hex(s: String) raises -> String:
    return _hex(sha256(s.as_bytes()))


def test_sha256_fips_vectors() raises:
    assert_equal(
        _sha_hex(""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    )
    assert_equal(
        _sha_hex("abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    )
    assert_equal(
        _sha_hex("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
    )


def test_pbkdf2_rfc7914() raises:
    var d = pbkdf2_hmac_sha256("passwd".as_bytes(), "salt".as_bytes(), 1)
    # RFC 7914 section 11 gives a 64-byte dkLen; the first 32 bytes are T_1.
    assert_equal(
        _hex(d),
        "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc",
    )


def test_pbkdf2_rejects_bad_iterations() raises:
    var raised = False
    try:
        _ = pbkdf2_hmac_sha256("p".as_bytes(), "s".as_bytes(), 0)
    except:
        raised = True
    assert_true(raised, "iterations 0 must raise")


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
