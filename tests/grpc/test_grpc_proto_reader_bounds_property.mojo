"""``ProtoReader`` bounds, as a property.

A length-delimited field declares its length as a varint. A declared
length near ``Int.max`` used to wrap the bounds check negative, move
the cursor out of the buffer and attempt a ~2^63-element read, so a
malformed message aborted the process instead of being rejected.

Properties checked here, over randomised (fixed-seed) buffers biased
toward hostile declared lengths:

- walking any buffer with the canonical read_tag / read_* / skip loop
  either raises a regular ``Error`` or leaves the cursor inside
  ``[0, len]`` -- it never crashes or runs past the buffer;
- a declared length equal to the remaining bytes is accepted and
  returns exactly those bytes;
- a length one byte larger is rejected, and so is every length near
  ``Int.max``.
"""


from std.collections import List
from std.collections.span import Span
from std.testing import assert_equal, assert_true, TestSuite

from flare.grpc import ProtoReader, WIRE_I32, WIRE_LEN, WIRE_VARINT


struct Rng(Movable):
    var s: UInt64

    def __init__(out self, seed: UInt64):
        self.s = seed

    def next(mut self) -> UInt64:
        var x = self.s
        x ^= x << 13
        x ^= x >> 7
        x ^= x << 17
        self.s = x
        return x

    def below(mut self, n: Int) -> Int:
        return Int(self.next() % UInt64(n))


def _varint(mut out: List[UInt8], v: UInt64):
    var x = v
    while True:
        var byte = UInt8(Int(x & UInt64(0x7F)))
        x = x >> UInt64(7)
        if x != UInt64(0):
            out.append(byte | UInt8(0x80))
        else:
            out.append(byte)
            break


def _len_field(length: UInt64, tail: Int) -> List[UInt8]:
    """A buffer holding one LEN field (field 1) whose declared length
    is ``length``, followed by ``tail`` payload bytes."""
    var out = List[UInt8]()
    out.append(UInt8(0x0A))  # tag: field 1, wire type LEN
    _varint(out, length)
    for _ in range(tail):
        out.append(UInt8(0x5A))
    return out^


def _walk(buf: List[UInt8]) raises:
    """The canonical decode loop over ``buf``; every operation must
    either raise or keep the cursor inside the buffer."""
    var r = ProtoReader(Span[UInt8, _](buf))
    while True:
        var pos_before = r.pos
        assert_true(
            pos_before >= 0 and pos_before <= len(buf), "cursor left the buffer"
        )
        if not r.has_more():
            return
        var wire = -1
        try:
            var tw = r.read_tag()
            wire = tw[1]
        except:
            return  # rejected: fine, cursor stays where it was
        assert_true(r.pos >= 0 and r.pos <= len(buf), "cursor left the buffer")
        try:
            if wire == WIRE_LEN:
                _ = r.read_bytes()
            elif wire == WIRE_VARINT:
                _ = r.read_uint64()
            elif wire == WIRE_I32:
                _ = r.read_fixed32()
            else:
                r.skip(wire)
        except:
            return
        assert_true(r.pos >= 0 and r.pos <= len(buf), "cursor left the buffer")
        if r.pos == pos_before:
            return  # no progress: stop instead of spinning


def test_random_buffers_never_escape_the_cursor() raises:
    """Arbitrary bytes, and LEN fields with hostile declared lengths
    (near Int.max, past the end, exactly the remainder), all walk to a
    rejection or a clean end without the cursor leaving the buffer."""
    var rng = Rng(0x9E3779B97F4A7C15)
    for _ in range(600):
        var pick = rng.below(3)
        var buf = List[UInt8]()
        if pick == 0:
            var n = rng.below(24)
            for _ in range(n):
                buf.append(UInt8(rng.below(256)))
        elif pick == 1:
            # A LEN field with a length drawn from the hostile set.
            var tail = rng.below(6)
            var which = rng.below(5)
            var length = UInt64(0)
            if which == 0:
                length = UInt64(0x7FFFFFFFFFFFFFFF)
            elif which == 1:
                length = UInt64(0x4000000000000000)
            elif which == 2:
                length = UInt64(tail + 1)
            elif which == 3:
                length = UInt64(tail)
            else:
                length = UInt64(rng.below(100))
            buf = _len_field(length, tail)
        else:
            # A valid field followed by random trailing bytes.
            buf = _len_field(UInt64(2), 2)
            var extra = rng.below(8)
            for _ in range(extra):
                buf.append(UInt8(rng.below(256)))
        _walk(buf)


def test_length_equal_to_remaining_is_accepted() raises:
    """The exact boundary: a length equal to the bytes left is a valid
    field, and read_bytes returns exactly those bytes."""
    var buf = _len_field(UInt64(3), 3)
    var r = ProtoReader(Span[UInt8, _](buf))
    _ = r.read_tag()
    var got = r.read_bytes()
    assert_equal(len(got), 3)
    assert_equal(Int(got[0]), 0x5A)
    assert_equal(r.pos, len(buf))
    assert_true(not r.has_more())

    # skip accepts the same boundary.
    var r2 = ProtoReader(Span[UInt8, _](buf))
    var tw = r2.read_tag()
    r2.skip(tw[1])
    assert_equal(r2.pos, len(buf))


def test_length_past_the_end_is_rejected() raises:
    """One byte more than the remainder is rejected by both read_bytes
    and skip, and the cursor does not move past the buffer."""
    var buf = _len_field(UInt64(4), 3)
    var r = ProtoReader(Span[UInt8, _](buf))
    _ = r.read_tag()
    var raised = False
    try:
        _ = r.read_bytes()
    except:
        raised = True
    assert_true(raised, "read_bytes accepted a length past the end")
    assert_equal(r.pos, 2)

    var r2 = ProtoReader(Span[UInt8, _](buf))
    var tw = r2.read_tag()
    raised = False
    try:
        r2.skip(tw[1])
    except:
        raised = True
    assert_true(raised, "skip accepted a length past the end")
    assert_equal(r2.pos, 2)


def test_huge_lengths_are_rejected_without_allocating() raises:
    """A declared length near Int.max is rejected by read_bytes and
    skip alike: the bounds check must not wrap, and the cursor stays
    where the varint ended."""
    for length in List[UInt64](
        [
            UInt64(0x7FFFFFFFFFFFFFFF),
            UInt64(0x7FFFFFFFFFFFFFFE),
            UInt64(0x4000000000000000),
        ]
    ):
        var buf = _len_field(length, 0)
        var r = ProtoReader(Span[UInt8, _](buf))
        _ = r.read_tag()
        var raised = False
        try:
            _ = r.read_bytes()
        except:
            raised = True
        assert_true(raised, "read_bytes accepted a huge length")
        assert_equal(r.pos, 10)

        var r2 = ProtoReader(Span[UInt8, _](buf))
        var tw = r2.read_tag()
        raised = False
        try:
            r2.skip(tw[1])
        except:
            raised = True
        assert_true(raised, "skip accepted a huge length")
        assert_equal(r2.pos, 10)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
