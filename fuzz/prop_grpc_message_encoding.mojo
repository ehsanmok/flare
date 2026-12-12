"""Property: the ``grpc-message`` percent-encoding pair.

gRPC's PROTOCOL-HTTP2 carries the status message percent-encoded:
every byte outside ``0x20..0x7E`` and ``%`` itself becomes ``%XX``.
Sent raw, a non-ASCII message reached clients as mojibake and a CR or
LF in the value was a header-injection vector on any transport that
let it through.

Properties:

1. **Wire safety.** For any status message, the ``grpc-message`` the
   server actually emits (through the trailer emitter) holds only
   bytes ``0x20..0x7E`` and every ``%`` starts a full ``%XX`` escape;
   an empty message emits no ``grpc-message`` at all.
2. **Round trip.** ``decode(encode(m)) == m`` for any message.
3. **Decode tolerance.** A received value never fails to decode: a
   ``%`` without two hex digits behind it stays as it is, and the
   result matches a reference decoder byte for byte.

Run:
    pixi run -e fuzz prop-grpc-message-encoding
"""

from mozz import fuzz, FuzzConfig

from std.collections import List
from std.collections.span import Span

from flare.grpc import (
    GRPC_STATUS_NOT_FOUND,
    GrpcStatus,
    emit_trailing_headers_status,
    grpc_message_decode,
    grpc_message_encode,
)
from flare.http.proto.utf8 import utf8_lossy_string


def _hex_digit(b: UInt8) -> Bool:
    return (
        (b >= UInt8(ord("0")) and b <= UInt8(ord("9")))
        or (b >= UInt8(ord("a")) and b <= UInt8(ord("f")))
        or (b >= UInt8(ord("A")) and b <= UInt8(ord("F")))
    )


def _hex_val(b: UInt8) -> Int:
    if b >= UInt8(ord("0")) and b <= UInt8(ord("9")):
        return Int(b) - ord("0")
    if b >= UInt8(ord("a")) and b <= UInt8(ord("f")):
        return Int(b) - ord("a") + 10
    if b >= UInt8(ord("A")) and b <= UInt8(ord("F")):
        return Int(b) - ord("A") + 10
    return -1


def _reference_decode(value: String) -> String:
    """The receiver rule: a ``%`` followed by two hex digits is one
    byte, anything else is copied as it is; the result is always
    valid UTF-8 (lossy)."""
    var src = value.as_bytes()
    var out = List[UInt8](capacity=len(src))
    var i = 0
    while i < len(src):
        if src[i] == UInt8(ord("%")) and i + 2 < len(src):
            var hi = _hex_val(src[i + 1])
            var lo = _hex_val(src[i + 2])
            if hi >= 0 and lo >= 0:
                out.append(UInt8(hi * 16 + lo))
                i += 3
                continue
        out.append(src[i])
        i += 1
    return utf8_lossy_string(Span[UInt8, _](out))


def _wire_safe(value: String, what: String) raises:
    var b = value.as_bytes()
    var i = 0
    while i < len(b):
        if b[i] < 0x20 or b[i] > 0x7E:
            raise Error(
                "a raw byte 0x" + String(Int(b[i])) + " reached " + what
            )
        if b[i] == UInt8(ord("%")):
            if i + 2 >= len(b):
                raise Error("a truncated escape reached " + what)
            if not _hex_digit(b[i + 1]) or not _hex_digit(b[i + 2]):
                raise Error("a bare % reached " + what)
            i += 3
        else:
            i += 1


def _utf8_message(data: List[UInt8]) -> String:
    """A valid-UTF-8 message built from the input bytes: printable
    ASCII, controls (CR / LF among them), ``%`` and multi-byte
    sequences."""
    var out = List[UInt8]()
    var i = 0
    while i < len(data) and len(out) < 64:
        var b = Int(data[i])
        var pick = b % 8
        if pick < 4:
            # Any byte below 0x80 is a valid single-byte sequence.
            if b < 0x80:
                out.append(UInt8(b))
            else:
                out.append(UInt8(0x20 + b % 0x5F))
        elif pick < 6:
            # Two-byte UTF-8 (e.g. é, ö).
            out.append(UInt8(0xC2 + (b & 1)))
            out.append(UInt8(0x80 + (b & 0x3F)))
        else:
            # Three-byte UTF-8 (e.g. €, 中).
            out.append(UInt8(0xE1 + b % 12))
            out.append(UInt8(0x80 + (b & 0x3F)))
            out.append(UInt8(0x80 + ((b >> 1) & 0x3F)))
        i += 1
    return String(unsafe_from_utf8=Span[UInt8, _](out))


def _received_value(data: List[UInt8]) -> String:
    """A received ``grpc-message`` candidate: printable noise with
    stray and truncated percent escapes."""
    var out = List[UInt8]()
    var i = 0
    while i < len(data) and len(out) < 64:
        var b = Int(data[i])
        var pick = b % 4
        if pick == 0:
            out.append(UInt8(ord("%")))
        elif pick == 1:
            out.append(UInt8(0x20 + b % 0x5F))
        elif pick == 2:
            out.append(UInt8(ord("0") + b % 10))
        else:
            out.append(UInt8(ord("a") + b % 6))
        i += 1
    return String(unsafe_from_utf8=Span[UInt8, _](out))


def _check_trailers(message: String, encoded: String) raises:
    """The trailer set the server emits for a failed call carries the
    percent-encoded message, wire-safe, plus the status code."""
    var pairs = emit_trailing_headers_status(
        GrpcStatus.err(GRPC_STATUS_NOT_FOUND, message)
    )
    var found = False
    for i in range(len(pairs)):
        if pairs[i][0] == "grpc-message":
            found = True
            if pairs[i][1] != encoded:
                raise Error("the emitted grpc-message is not the encoded text")
            _wire_safe(pairs[i][1], "the emitted grpc-message")
        if pairs[i][0] == "grpc-status" and pairs[i][1] != "5":
            raise Error("grpc-status lost the status code")
    if not found:
        raise Error("the trailers carry no grpc-message")


def _run(data: List[UInt8]) raises:
    if len(data) == 0:
        return

    # 1. Wire safety for any raw-bytes message, through the codec and
    #    through the trailer emitter alike.
    var raw = String(unsafe_from_utf8=Span[UInt8, _](data))
    var enc = grpc_message_encode(raw)
    _wire_safe(enc, "the encoded grpc-message")
    _check_trailers(raw, enc)

    # 2. Round trip for a valid-UTF-8 message, and the emitted trailer
    #    decodes back to the handler's original text.
    var m = _utf8_message(data)
    var m_enc = grpc_message_encode(m)
    _wire_safe(m_enc, "the encoded grpc-message")
    if grpc_message_decode(m_enc) != m:
        raise Error("decode(encode(m)) != m")
    _check_trailers(m, m_enc)
    var pairs = emit_trailing_headers_status(
        GrpcStatus.err(GRPC_STATUS_NOT_FOUND, m)
    )
    for i in range(len(pairs)):
        if pairs[i][0] == "grpc-message":
            if grpc_message_decode(pairs[i][1]) != m:
                raise Error("the emitted grpc-message did not decode back")

    # 3. An empty message emits no grpc-message at all.
    var empty = emit_trailing_headers_status(
        GrpcStatus.err(GRPC_STATUS_NOT_FOUND, String(""))
    )
    for i in range(len(empty)):
        if empty[i][0] == "grpc-message":
            raise Error("an empty message still emitted a grpc-message")

    # 4. A received value decodes without failing and matches the
    #    reference receiver rule byte for byte.
    var v = _received_value(data)
    if grpc_message_decode(v) != _reference_decode(v):
        raise Error("decode did not follow the receiver rule")


def target(data: List[UInt8]) raises:
    """Every raise here is a broken property: mozz counts it as a crash
    only with this prefix (anything else would be a rejection)."""
    try:
        _run(data)
    except e:
        raise Error("assertion failed: " + String(e))


def main() raises:
    print("=" * 60)
    print("prop_grpc_message_encoding — wire-safe grpc-message")
    print("=" * 60)
    print()

    var seeds = List[List[UInt8]]()
    var s1 = List[UInt8]()
    s1.append(UInt8(ord("1")))
    s1.append(UInt8(ord("0")))
    s1.append(UInt8(ord("0")))
    s1.append(UInt8(ord("%")))
    seeds.append(s1^)
    var s2 = List[UInt8]()
    s2.append(UInt8(0x0D))
    s2.append(UInt8(0x0A))
    s2.append(UInt8(0xC3))
    s2.append(UInt8(0xA9))
    seeds.append(s2^)
    var s3 = List[UInt8]()
    s3.append(UInt8(ord("%")))
    s3.append(UInt8(ord("2")))
    s3.append(UInt8(ord("5")))
    seeds.append(s3^)

    fuzz(
        target,
        FuzzConfig(
            max_runs=50_000,
            seed=0,
            verbose=True,
            crash_dir=".mozz_crashes/grpc_message_encoding",
            corpus_dir="fuzz/corpus/grpc_message_encoding",
            max_input_len=128,
        ),
        seeds,
    )
