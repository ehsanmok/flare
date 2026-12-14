"""RFC 3174 SHA-1 and RFC 6455 Sec-WebSocket-Accept / key validation tests."""

from std.collections import Array
from std.testing import TestSuite, assert_equal, assert_false, assert_true

from flare.ws._sha1 import (
    sha1_digest,
    sha1_digest_two,
    write_ws_101_response_into,
    ws_accept_key,
)
from flare.ws.server import _ws_key_is_valid


def _hex(digest: Array[UInt8, 20]) -> String:
    comptime HEX: String = "0123456789abcdef"
    var hp = HEX.unsafe_ptr()
    var out = String(capacity_bytes=40)
    for i in range(20):
        var b = Int(digest[i])
        out += chr(Int(hp[unsafe_offset=(b >> 4) & 0xF]))
        out += chr(Int(hp[unsafe_offset=b & 0xF]))
    return out^


def test_sha1_rfc3174_vectors() raises:
    assert_equal(
        _hex(sha1_digest(String("").as_bytes())),
        "da39a3ee5e6b4b0d3255bfef95601890afd80709",
    )
    assert_equal(
        _hex(sha1_digest(String("abc").as_bytes())),
        "a9993e364706816aba3e25717850c26c9cd0d89d",
    )
    assert_equal(
        _hex(
            sha1_digest(
                String(
                    "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
                ).as_bytes()
            )
        ),
        "84983e441c3bd26ebaae4aa1f95129e5e54670f1",
    )
    assert_equal(
        _hex(
            sha1_digest(
                String(
                    "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno"
                    "ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
                ).as_bytes()
            )
        ),
        "a49b2446a02c645bf419f995b67091253a04a259",
    )


def test_sha1_two_split_invariance() raises:
    var full = String(
        "dGhlIHNhbXBsZSBub25jZQ==258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
    )
    var expected = _hex(sha1_digest(full.as_bytes()))
    var fb = full.as_bytes()
    for split in range(len(fb) + 1):
        var got = _hex(sha1_digest_two(fb[:split], fb[split:]))
        assert_equal(got, expected)


def test_sha1_block_boundaries() raises:
    # Exercise 55/56/63/64/65/128-byte boundary conditions with two-part splits.
    var s = String("")
    for i in range(130):
        s += chr(65 + (i % 26))
    var sb = s.as_bytes()
    for n in [55, 56, 63, 64, 65, 119, 120, 127, 128]:
        var whole = _hex(sha1_digest(sb[:n]))
        assert_equal(_hex(sha1_digest_two(sb[: n // 2], sb[n // 2 : n])), whole)
        assert_equal(_hex(sha1_digest_two(sb[:n], sb[n:n])), whole)
        assert_equal(_hex(sha1_digest_two(sb[:0], sb[:n])), whole)


def test_ws_accept_and_101_response() raises:
    var key = String("dGhlIHNhbXBsZSBub25jZQ==")
    var accept = ws_accept_key(key)
    assert_equal(accept, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")

    var out = List[UInt8]()
    write_ws_101_response_into(out, key)
    var text = String(unsafe_from_utf8=Span[UInt8, _](out))
    assert_equal(
        text,
        (
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"
            "\r\n"
        ),
    )


def test_ws_key_is_valid_cases() raises:
    assert_true(_ws_key_is_valid("dGhlIHNhbXBsZSBub25jZQ=="))
    assert_true(_ws_key_is_valid("dGhlIHNhbXBsZSBub25jZQ"))
    assert_false(_ws_key_is_valid(""))
    assert_false(_ws_key_is_valid("short=="))
    assert_false(
        _ws_key_is_valid("dGhlIHNhbXBsZSBub25jZR==")
    )  # non-zero trailing bits
    assert_false(_ws_key_is_valid("dGhlIHNhbXBsZSBub25jZQ="))  # bad padding
    assert_false(_ws_key_is_valid("dGhlIHNhbXBsZSBub25jZQ==="))
    assert_false(_ws_key_is_valid("dGhlIHNhbXBsZSBub25jZ!=="))  # invalid char
    assert_false(
        _ws_key_is_valid("AAAAAAAAAAAAAAAAAAAAAAAA")
    )  # 18 bytes, not 16


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
