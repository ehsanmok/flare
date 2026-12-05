"""Huffman-coded header literals through the HPACK and QPACK decoders.

The blocks are built by hand with the ``H`` bit set, so strings whose
Huffman form is longer than the raw bytes (long codes: punctuation,
control bytes, bytes >= 0x80) reach the decoder too; flare's own
encoders only pick Huffman when it is shorter. Checks the decoded
names and values, the error for each RFC 7541 section 5.2 failure
(EOS inside the string, padding over 7 bits, padding that is not all
ones), the decode-size limits on Huffman literals, and a full HTTP/2
request whose headers the client Huffman-codes.
"""

from std.testing import assert_equal, assert_true, TestSuite

from flare.http.handler import Handler
from flare.http.headers import HeaderMap
from flare.http.proto import huffman_encode, huffman_encoded_length
from flare.http.request import Request
from flare.http.response import Response
from flare.http.server import ok
from flare.http2 import HpackDecoder, encode_integer
from flare.http2.hpack import HPACK_BUDGET_ERROR
from flare.qpack import (
    QpackDynamicTable,
    decode_field_section,
    decode_field_section_dynamic,
)
from flare.qpack.codec import QPACK_FIELD_SECTION_TOO_LARGE
from flare.testing import H2cTestClient


def _b(s: String) -> List[UInt8]:
    var out = List[UInt8]()
    for c in s.as_bytes():
        out.append(c)
    return out^


def _huff(src: List[UInt8]) -> List[UInt8]:
    var enc = List[UInt8]()
    huffman_encode(Span[UInt8, _](src), enc)
    return enc^


def _hpack_str(mut out: List[UInt8], coded: List[UInt8]):
    """An ``H=1`` HPACK string literal carrying ``coded`` as is."""
    encode_integer(out, len(coded), 7, UInt8(0x80))
    out.extend(Span[UInt8, _](coded))


def _hpack_literal(
    name: List[UInt8], value: List[UInt8], indexed: Bool = False
) -> List[UInt8]:
    """Literal field with a new name, both strings Huffman-coded;
    with incremental indexing when ``indexed``."""
    var out = List[UInt8]()
    out.append(UInt8(0x40) if indexed else UInt8(0x00))
    _hpack_str(out, _huff(name))
    _hpack_str(out, _huff(value))
    return out^


def _hpack_raw_value(
    name: List[UInt8], coded_value: List[UInt8]
) -> List[UInt8]:
    var out = List[UInt8]()
    out.append(0x00)
    _hpack_str(out, _huff(name))
    _hpack_str(out, coded_value)
    return out^


def _qpack_section(name: List[UInt8], coded_value: List[UInt8]) -> List[UInt8]:
    """A static-only QPACK field section with one literal-name line,
    name and value both ``H=1``."""
    var out = List[UInt8]()
    out.append(0x00)  # Required Insert Count
    out.append(0x00)  # Delta Base
    var cname = _huff(name)
    encode_integer(out, len(cname), 3, UInt8(0x28))  # 001 N=0 H=1
    out.extend(Span[UInt8, _](cname))
    encode_integer(out, len(coded_value), 7, UInt8(0x80))
    out.extend(Span[UInt8, _](coded_value))
    return out^


def _same(s: String, b: List[UInt8]) -> Bool:
    var sb = s.as_bytes()
    if len(sb) != len(b):
        return False
    for i in range(len(b)):
        if sb[i] != b[i]:
            return False
    return True


def _long_code_value() -> List[UInt8]:
    """Bytes whose codes are 9 to 30 bits, mixed with short ones."""
    var v = _b("a~^{}<>\\|`$@[]#!?'\"x")
    for c in [0x01, 0x09, 0x7F, 0x80, 0xC3, 0xA9, 0xFE, 0xFF, 0x0B]:
        v.append(UInt8(c))
    v.append(0x61)
    return v^


# The three RFC 7541 section 5.2 failures, as coded string payloads.
def _eos_value() -> List[UInt8]:
    var v = _huff(_b("ok"))
    # "ok" is 5+7 bits plus 4 padding ones; with the 32 one-bits after
    # it, the first 30 of the run are EOS.
    var bad = List[UInt8]()
    bad.append(0xFF)
    bad.append(0xFF)
    bad.append(0xFF)
    bad.append(0xFF)
    v.extend(Span[UInt8, _](bad))
    return v^


def _long_padding_value() -> List[UInt8]:
    var v = _huff(_b("abc"))  # exactly 16 bits, no padding
    v.append(0xFF)
    return v^


def _bad_padding_value() -> List[UInt8]:
    var v = _huff(_b("ab"))  # 11 bits + 5 padding bits
    v[len(v) - 1] = v[len(v) - 1] & 0xFE
    return v^


def _hpack_err(block: List[UInt8], budget: Int = 0) -> String:
    var d = HpackDecoder()
    try:
        _ = d.decode(Span[UInt8, _](block), budget)
    except e:
        return String(e)
    return String("")


def _qpack_err(section: List[UInt8], limit: UInt64 = 0) -> String:
    try:
        if limit > 0:
            _ = decode_field_section(Span[UInt8, _](section), limit)
        else:
            _ = decode_field_section(Span[UInt8, _](section))
    except e:
        return String(e)
    return String("")


def _qpack_dyn_err(section: List[UInt8]) -> String:
    var table = QpackDynamicTable()
    try:
        _ = decode_field_section_dynamic(Span[UInt8, _](section), table)
    except e:
        return String(e)
    return String("")


# ── HPACK ──────────────────────────────────────────────────────────────────


def test_hpack_decodes_long_code_name_and_value() raises:
    """Name and value with 9..30-bit codes decode byte for byte."""
    var name = _b("x-~punct^`|")
    var value = _long_code_value()
    var d = HpackDecoder()
    var hs = d.decode(Span[UInt8, _](_hpack_literal(name, value)))
    assert_equal(len(hs), 1)
    assert_true(_same(hs[0].name, name))
    assert_true(_same(hs[0].value, value))


def test_hpack_every_byte_value_in_a_value() raises:
    """A value holding all 256 byte values once round-trips."""
    var value = List[UInt8]()
    for i in range(256):
        value.append(UInt8(255 - i))
    var d = HpackDecoder()
    var hs = d.decode(Span[UInt8, _](_hpack_literal(_b("x-all"), value)))
    assert_equal(len(hs), 1)
    assert_true(_same(hs[0].value, value))


def test_hpack_empty_huffman_literal() raises:
    """A zero-length ``H=1`` string decodes to the empty value."""
    var block = List[UInt8]()
    block.append(0x00)
    _hpack_str(block, _huff(_b("x-e")))
    block.append(0x80)  # H=1, length 0
    var d = HpackDecoder()
    var hs = d.decode(Span[UInt8, _](block))
    assert_equal(len(hs), 1)
    assert_equal(hs[0].name, "x-e")
    assert_equal(hs[0].value.byte_length(), 0)


def test_hpack_huffman_errors() raises:
    """Each section 5.2 failure fails the block with its variant
    named in the error."""
    var eos = _hpack_err(_hpack_raw_value(_b("x-v"), _eos_value()))
    assert_equal(
        eos, "hpack: Huffman decode failed: HuffmanError(EOS_IN_INPUT)"
    )
    var long_pad = _hpack_err(
        _hpack_raw_value(_b("x-v"), _long_padding_value())
    )
    assert_equal(
        long_pad, "hpack: Huffman decode failed: HuffmanError(PADDING_TOO_LONG)"
    )
    var bad_pad = _hpack_err(_hpack_raw_value(_b("x-v"), _bad_padding_value()))
    assert_equal(
        bad_pad, "hpack: Huffman decode failed: HuffmanError(INVALID_PADDING)"
    )
    # A Huffman-coded name fails the same way.
    var block = List[UInt8]()
    block.append(0x00)
    _hpack_str(block, _eos_value())
    _hpack_str(block, _huff(_b("v")))
    assert_equal(
        _hpack_err(block),
        "hpack: Huffman decode failed: HuffmanError(EOS_IN_INPUT)",
    )


def test_hpack_huffman_refused_when_disabled() raises:
    var d = HpackDecoder()
    d.allow_huffman = False
    var msg = String("")
    try:
        _ = d.decode(Span[UInt8, _](_hpack_literal(_b("x-v"), _b("abc"))))
    except e:
        msg = String(e)
    assert_equal(msg, "hpack: Huffman-coded string not supported")


def test_hpack_budget_counts_decoded_huffman_length() raises:
    """The decode budget charges the decoded size (name + value + 32),
    not the shorter coded size: exactly at the budget passes, one byte
    under fails."""
    var value = List[UInt8]()
    for _ in range(200):
        value.append(0x30)  # '0': 5 bits, so the coded form is smaller
    var block = _hpack_literal(_b("x-v"), value)
    var need = 3 + 200 + 32
    assert_equal(_hpack_err(block, need), "")
    assert_equal(_hpack_err(block, need - 1), HPACK_BUDGET_ERROR)


def test_hpack_indexed_huffman_entry_and_reuse() raises:
    """A Huffman literal stored with incremental indexing is returned
    exactly by a later index reference; a longer value followed by a
    shorter one yields exactly the shorter one."""
    var long_v = _long_code_value()
    long_v.extend(Span[UInt8, _](_long_code_value()))
    var short_v = _b("z")
    var block = _hpack_literal(_b("x-a"), long_v, indexed=True)
    block.extend(Span[UInt8, _](_hpack_literal(_b("x-b"), short_v)))
    block.append(0xBE)  # index 62: the newest dynamic entry
    var d = HpackDecoder()
    var hs = d.decode(Span[UInt8, _](block))
    assert_equal(len(hs), 3)
    assert_true(_same(hs[0].value, long_v))
    assert_equal(hs[1].value, "z")
    assert_equal(hs[2].name, "x-a")
    assert_true(_same(hs[2].value, long_v))


# ── QPACK ──────────────────────────────────────────────────────────────────


def test_qpack_decodes_long_code_literals() raises:
    """Static and dynamic section decoders both return the exact text
    of Huffman literals with long codes, ASCII and UTF-8."""
    var name = _b("x-~punct^`|")
    var values = List[List[UInt8]]()
    values.append(_b("a~^{}<>\\|`$@[]#!?'\"x"))
    values.append(_b("café ✓ 日本 \U0001F600"))
    var ctl = _b("tab")
    ctl.append(0x09)
    ctl.append(0x7F)
    ctl.append(0x01)
    values.append(ctl^)
    for i in range(len(values)):
        var sec = _qpack_section(name, _huff(values[i]))
        var hs = decode_field_section(Span[UInt8, _](sec))
        assert_equal(len(hs), 1)
        assert_true(_same(hs[0].name, name))
        assert_true(_same(hs[0].value, values[i]))
        var table = QpackDynamicTable()
        var hd = decode_field_section_dynamic(Span[UInt8, _](sec), table)
        assert_equal(len(hd), 1)
        assert_true(_same(hd[0].value, values[i]))


def test_qpack_huffman_errors() raises:
    """EOS, over-long padding and bad padding each fail the section on
    both decoders, with the same message as each other."""
    var cases = List[List[UInt8]]()
    cases.append(_eos_value())
    cases.append(_long_padding_value())
    cases.append(_bad_padding_value())
    var want = List[String]()
    want.append("HuffmanError(EOS_IN_INPUT)")
    want.append("HuffmanError(PADDING_TOO_LONG)")
    want.append("HuffmanError(INVALID_PADDING)")
    for i in range(len(cases)):
        var sec = _qpack_section(_b("x-v"), cases[i])
        var s = _qpack_err(sec)
        var d = _qpack_dyn_err(sec)
        assert_equal(s, want[i])
        assert_equal(d, want[i])


def test_qpack_rejects_huffman_literal_that_is_not_utf8() raises:
    var raw = List[UInt8]()
    raw.append(0xFF)
    raw.append(0xFE)
    var sec = _qpack_section(_b("x-v"), _huff(raw))
    assert_equal(_qpack_err(sec), "qpack: literal is not valid UTF-8")
    assert_equal(_qpack_dyn_err(sec), "qpack: literal is not valid UTF-8")


def test_qpack_field_section_limit_counts_decoded_huffman_length() raises:
    var value = List[UInt8]()
    for _ in range(200):
        value.append(0x30)
    var sec = _qpack_section(_b("x-v"), _huff(value))
    var need = UInt64(3 + 200 + 32)
    assert_equal(_qpack_err(sec, need), "")
    assert_equal(_qpack_err(sec, need - 1), QPACK_FIELD_SECTION_TOO_LARGE)


# ── HTTP/2 request ─────────────────────────────────────────────────────────


@fieldwise_init
struct _EchoHeader(Copyable, Handler):
    """Returns the ``x-v`` request header as the body."""

    def serve(self, req: Request) raises -> Response:
        return ok(req.headers.get(String("x-v")))


def test_h2_request_with_huffman_coded_headers() raises:
    """A header the h2 client Huffman-codes (it is shorter that way,
    and it still holds long-code bytes) reaches the handler intact."""
    var v = String("abcdefghijklmnopqrstuvwxyz0123456789-abcdefghij~^{}|`<>")
    assert_true(huffman_encoded_length(v.as_bytes()) < v.byte_length())
    var client = H2cTestClient(_EchoHeader())
    var h = HeaderMap()
    h.set(String("x-v"), v)
    var resp = client.get(String("/echo"), headers=h^)
    assert_equal(resp.status, 200)
    assert_equal(resp.text(), v)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
