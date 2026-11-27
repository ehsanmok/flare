"""Property test: a result set survives the wire, however it is split.

The input bytes shape a result (column count, rows, cell bytes, NULLs)
and the chunk sizes it is delivered in. The test-side backend encodes it;
``PgSession`` decodes it. Properties:

1. The decoded ``PgResult`` has exactly the generated rows, columns,
   names, NULLs and cell bytes.
2. Splitting the stream at arbitrary points changes nothing, and the
   session reports a result only once the whole exchange has arrived.

Run:
    pixi run -e fuzz prop-pg-wire-roundtrip
"""

from mozz import fuzz, FuzzConfig

from flare.pg.session import ST_BUSY, ST_IDLE
from flare.testing.pg_backend import (
    be_command,
    be_data_row,
    be_empty,
    be_ready,
    be_row_description,
    busy_session,
    feed_all,
)


def target(data: List[UInt8]) raises:
    if len(data) < 3:
        return
    var ncols = 1 + Int(data[0]) % 6
    var nrows = Int(data[1]) % 8
    var chunk = 1 + Int(data[2]) % 61
    var i = 3
    var names = List[String]()
    for c in range(ncols):
        names.append("c" + String(c))
    var cells = List[List[List[UInt8]]]()
    var nulls = List[List[Bool]]()
    var wire = List[UInt8]()
    be_empty("1", wire)
    be_empty("2", wire)
    be_row_description(names, wire)
    for _ in range(nrows):
        var rc = List[List[UInt8]]()
        var rn = List[Bool]()
        for _ in range(ncols):
            var n = 0
            var is_null = False
            if i < len(data):
                n = Int(data[i]) % 24
                is_null = data[i] >= 240
                i += 1
            var cell = List[UInt8]()
            if not is_null:
                var end = min(i + n, len(data))
                cell.extend(Span[UInt8, _](data)[i:end])
                i = end
            rc.append(cell^)
            rn.append(is_null)
        be_data_row(rc, rn, wire)
        cells.append(rc^)
        nulls.append(rn^)
    be_command("SELECT " + String(nrows), wire)
    be_ready("I", wire)

    var s = busy_session()
    var out = List[UInt8]()
    var pend = List[UInt8]()
    var at = 0
    while at < len(wire):
        if s.state() != ST_BUSY:
            raise Error("a result was reported before the exchange ended")
        var end = min(at + chunk, len(wire))
        pend.extend(Span[UInt8, _](wire)[at:end])
        at = end
        var used = feed_all(s, pend, out)
        var rest = List[UInt8]()
        rest.extend(Span[UInt8, _](pend)[used:])
        pend = rest^
    if s.state() != ST_IDLE or len(pend) != 0 or len(out) != 0:
        raise Error("a valid exchange did not end idle and fully consumed")
    var res = s.take_result()
    if res.rows() != nrows or res.columns() != ncols:
        raise Error("row or column count differs")
    if res.rows_affected() != nrows:
        raise Error("rows_affected differs")
    for c in range(ncols):
        if String(res.column_name(c)) != names[c]:
            raise Error("column name differs")
    for r in range(nrows):
        for c in range(ncols):
            if res.is_null(r, c) != nulls[r][c]:
                raise Error("NULL differs")
            if nulls[r][c]:
                continue
            var got = res.bytes(r, c)
            if len(got) != len(cells[r][c]):
                raise Error("cell length differs")
            for k in range(len(got)):
                if got[k] != cells[r][c][k]:
                    raise Error("cell bytes differ")


def main() raises:
    print("[mozz] property: flare.pg result round trip...")
    var seeds = List[List[UInt8]]()
    seeds.append(List[UInt8]("abc".as_bytes()))
    var mixed: List[UInt8] = [2, 3, 5, 3, 111, 110, 101, 255, 0, 5, 104, 105]
    seeds.append(mixed^)
    var big = List[UInt8]()
    for k in range(200):
        big.append(UInt8((k * 37) % 251))
    seeds.append(big^)
    fuzz(
        target,
        FuzzConfig(
            max_runs=5_000,
            seed=0,
            verbose=True,
            crash_dir=".mozz_crashes/pg_wire_roundtrip",
            corpus_dir="fuzz/corpus/pg_wire_roundtrip",
            max_input_len=512,
        ),
        seeds,
    )
