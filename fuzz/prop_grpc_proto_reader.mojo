"""Property: ``ProtoReader`` bounds never wrap on hostile lengths.

A length-delimited proto3 field declares its length as a varint. The
bounds check must compare against the *remaining* bytes: a declared
length near ``Int.max`` used to wrap ``pos + n`` negative in the old
check, slip past it, move the cursor out of the buffer and attempt a
~2^63-element read -- a malformed message aborted the process
instead of being rejected.

Properties:

1. **Cursor containment.** Walking any buffer with the canonical
   read_tag / read_* / skip loop, every operation either raises a
   regular ``Error`` or leaves ``pos`` inside ``[0, len]`` -- both the
   ``read_bytes`` and the ``skip`` way of consuming a LEN field.
2. **Allocation honesty.** ``read_bytes`` never returns more bytes
   than the buffer had left.
3. **Exact boundary.** A declared length equal to the remaining bytes
   is accepted and returns exactly those bytes; one byte larger, and
   every length near ``Int.max``, are rejected by both consumers
   without moving the cursor.

Run:
    pixi run -e fuzz prop-grpc-proto-reader
"""

from mozz import fuzz, FuzzConfig

from std.collections import List
from std.collections.span import Span

from flare.grpc.proto import (
    ProtoReader,
    WIRE_I32,
    WIRE_I64,
    WIRE_LEN,
    WIRE_VARINT,
)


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
    """One LEN field (field 1) declaring ``length`` with ``tail``
    payload bytes behind the varint."""
    var out = List[UInt8]()
    out.append(UInt8(0x0A))
    _varint(out, length)
    for _ in range(tail):
        out.append(UInt8(0x5A))
    return out^


def _cursor_inside(r: ProtoReader, buf: List[UInt8], site: String) raises:
    if r.pos < 0 or r.pos > len(buf):
        raise Error(
            "the cursor left the buffer at " + site + ": pos=" + String(r.pos)
        )


def _walk(buf: List[UInt8], len_read: Bool) raises:
    """The canonical decode loop over ``buf``. ``len_read`` picks how
    LEN fields are consumed so both ``read_bytes`` and ``skip`` get
    exercised. Every operation must either raise or keep the cursor
    inside the buffer."""
    var r = ProtoReader(Span[UInt8, _](buf))
    while True:
        var before = r.pos
        _cursor_inside(r, buf, "the loop head")
        if not r.has_more():
            return
        try:
            var tw = r.read_tag()
            var wire = tw[1]
            if wire == WIRE_LEN:
                if len_read:
                    _ = r.read_bytes()
                else:
                    r.skip(wire)
            elif wire == WIRE_VARINT:
                _ = r.read_uint64()
            elif wire == WIRE_I32:
                _ = r.read_fixed32()
            else:
                r.skip(wire)
        except:
            return
        _cursor_inside(r, buf, "the field body")
        if r.pos == before:
            return  # no progress: stop instead of spinning


def _boundary(length: UInt64, tail: Int, accept: Bool) raises:
    """One LEN field with ``tail`` payload bytes: ``read_bytes`` and
    ``skip`` must both accept it exactly when the declared length fits
    the remaining bytes. A rejection may have consumed the length
    varint but must leave the cursor inside the buffer; an accepted
    read consumes the field whole."""
    var buf = _len_field(length, tail)

    var r = ProtoReader(Span[UInt8, _](buf))
    _ = r.read_tag()
    var ok = True
    try:
        var got = r.read_bytes()
        if len(got) != Int(length):
            raise Error("an accepted field returned the wrong bytes")
    except:
        ok = False
    if ok != accept:
        raise Error("read_bytes gave the wrong verdict for a declared length")
    _cursor_inside(r, buf, "the read_bytes boundary")
    if ok and r.pos != len(buf) - tail + Int(length):
        raise Error("an accepted read_bytes stopped inside the field")

    var r2 = ProtoReader(Span[UInt8, _](buf))
    var tw = r2.read_tag()
    ok = True
    try:
        r2.skip(tw[1])
    except:
        ok = False
    if ok != accept:
        raise Error("skip gave the wrong verdict for a declared length")
    _cursor_inside(r2, buf, "the skip boundary")
    if ok and r2.pos != len(buf) - tail + Int(length):
        raise Error("an accepted skip stopped inside the field")


def _run(data: List[UInt8]) raises:
    if len(data) == 0:
        return
    # 1. Arbitrary bytes through the canonical walk, both LEN paths.
    _walk(data, len_read=(Int(data[0]) & 1) == 0)

    # 2. Hostile declared lengths at the exact boundary.
    var tail = Int(data[0]) % 6
    _boundary(UInt64(tail), tail, accept=True)
    _boundary(UInt64(tail + 1), tail, accept=False)
    _boundary(UInt64(0x7FFFFFFFFFFFFFFF), tail, accept=False)
    _boundary(UInt64(0x7FFFFFFFFFFFFFFE), tail, accept=False)
    _boundary(UInt64(0x4000000000000000), tail, accept=False)
    # A length drawn from the input: anything past the tail is refused.
    var n = UInt64(data[len(data) - 1])
    _boundary(n, tail, accept=(n <= UInt64(tail)))


def target(data: List[UInt8]) raises:
    """Every raise here is a broken property: mozz counts it as a crash
    only with this prefix (anything else would be a rejection)."""
    try:
        _run(data)
    except e:
        raise Error("assertion failed: " + String(e))


def main() raises:
    print("=" * 60)
    print("prop_grpc_proto_reader — bounds never wrap on hostile lengths")
    print("=" * 60)
    print()

    var seeds = List[List[UInt8]]()
    seeds.append(_len_field(UInt64(2), 2))
    seeds.append(_len_field(UInt64(0x7FFFFFFFFFFFFFFF), 0))
    seeds.append(_len_field(UInt64(3), 3))
    seeds.append(_len_field(UInt64(4), 3))

    fuzz(
        target,
        FuzzConfig(
            max_runs=200_000,
            seed=0,
            verbose=True,
            crash_dir=".mozz_crashes/grpc_proto_reader",
            corpus_dir="fuzz/corpus/grpc_proto_reader",
            max_input_len=256,
        ),
        seeds,
    )
