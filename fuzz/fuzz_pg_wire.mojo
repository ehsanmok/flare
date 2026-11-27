"""Fuzz harness: the ``flare.pg.wire`` backend frame splitter and decoders.

Arbitrary bytes are framed with ``split_message`` and every frame body
goes through every decoder. Properties:

1. No panic or out-of-bounds read; failures are ``PgError`` only.
2. An accepted frame lies inside the buffer with ``4 <= L <= max_len``.
3. Accepted DataRow cells partition the body exactly; accepted
   RowDescription names lie inside the body.

Run:
    pixi run -e fuzz fuzz-pg-wire
"""

from mozz import fuzz, FuzzConfig

from flare.pg.wire import (
    decode_command_complete,
    decode_data_row,
    decode_error_fields,
    decode_row_description,
    get_i16,
    split_message,
)

comptime _MAX = 256


def _check_frames(data: List[UInt8]) raises:
    var span = Span[UInt8, _](data)
    var pos = 0
    while pos < len(data):
        var ok = False
        var tag = UInt8(0)
        var bs = 0
        var be = 0
        try:
            var f = split_message(span, pos, _MAX)
            ok = f.complete
            tag = f.tag
            bs = f.body_start
            be = f.body_end
        except:
            return
        if not ok:
            return
        if bs != pos + 5 or be > len(data) or be - bs + 4 > _MAX:
            raise Error("frame outside the buffer or over max_len")
        _check_body(span[bs:be])
        pos = be


def _check_body(body: Span[UInt8, _]) raises:
    var names = List[Int]()
    var n = -1
    try:
        n = decode_row_description(body, names)
    except:
        pass
    if n >= 0:
        if len(names) != 2 * n:
            raise Error("RowDescription name count")
        for i in range(n):
            if names[2 * i] + names[2 * i + 1] >= len(body):
                raise Error("column name outside the body")
    if len(body) >= 2:
        var ncols = get_i16(body, 0)
        var cells = List[Int]()
        var accepted = True
        try:
            decode_data_row(body, ncols, cells)
        except:
            accepted = False
        if accepted:
            var end = 2
            for i in range(ncols):
                var off = cells[2 * i]
                var l = cells[2 * i + 1]
                if off != end + 4:
                    raise Error("DataRow cells do not partition the body")
                end = off + max(l, 0)
            if end != len(body):
                raise Error("DataRow cells do not fill the body")
    var ms = 0
    var me = 0
    var ef = True
    try:
        var f = decode_error_fields(body)
        ms = f.msg_start
        me = f.msg_end
    except:
        ef = False
    if ef and (ms > me or me > len(body)):
        raise Error("error message outside the body")
    var cc = 0
    var cc_ok = True
    try:
        cc = decode_command_complete(body)
    except:
        cc_ok = False
    if cc_ok and cc < -1:
        raise Error("command count below -1")


def target(data: List[UInt8]) raises:
    _check_frames(data)
    # the raw input is also a body for every decoder
    _check_body(Span[UInt8, _](data))


def _seed(tag: String, body: List[UInt8]) -> List[UInt8]:
    var o = List[UInt8]()
    o.append(tag.as_bytes()[0])
    var l = len(body) + 4
    o.extend(
        [
            UInt8(l >> 24),
            UInt8((l >> 16) & 255),
            UInt8((l >> 8) & 255),
            UInt8(l & 255),
        ]
    )
    o.extend(Span[UInt8, _](body))
    return o^


def main() raises:
    print("[mozz] fuzzing flare.pg.wire...")
    var seeds = List[List[UInt8]]()
    seeds.append(List[UInt8]())
    seeds.append(_seed("C", List[UInt8]("UPDATE 1\0".as_bytes())))
    seeds.append(_seed("C", List[UInt8]("INSERT 0 5\0".as_bytes())))
    var dr: List[UInt8] = [0, 2, 0, 0, 0, 2, 97, 98, 255, 255, 255, 255]
    seeds.append(_seed("D", dr))
    var rd: List[UInt8] = [0, 1, 105, 100, 0]
    for _ in range(18):
        rd.append(0)
    seeds.append(_seed("T", rd))
    seeds.append(_seed("E", List[UInt8]("SERROR\0C22000\0Mx\0\0".as_bytes())))
    seeds.append(_seed("Z", List[UInt8]("I".as_bytes())))
    fuzz(
        target,
        FuzzConfig(
            max_runs=200_000,
            seed=0,
            verbose=True,
            crash_dir=".mozz_crashes/pg_wire",
            corpus_dir="fuzz/corpus/pg_wire",
            max_input_len=512,
        ),
        seeds,
    )
