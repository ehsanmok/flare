"""Difftest driver: flare.pg kernels.

Targets (input layouts as in formal/Oracle/Pg.lean):
  pg_pool.trace     byte 0 -> ``cap = b % 3 + 1``; byte 1 -> ``max_waiters =
                    b % 4``, ``max_wait_ms = b // 4 % 3 * 40``; byte 2 ->
                    ``set_retire(b % 4 * 20, b // 4 % 4 * 30)``. Each later
                    byte is one event, ``op = b % 10``, ``arg = b // 10``,
                    on call ``c = ids[arg % len(ids)]`` (-1 before the first
                    take): 0, 1 take a new call at the current time; 2
                    ``give_back(granted(c), c, clean, OK, now)``; 3
                    ``give_back(granted(c), c, not clean, FAILED, now)``; 4
                    ``leave(c)``; 5 advance the clock by ``arg * 5`` and
                    expire; 6 ``mark_broken(granted(c), c)``; 7
                    ``connect_failed`` when ``arg`` is odd, else
                    ``connect_ok``; 8 ``reap(now)``; 9 advance the clock by
                    ``arg * 5``.
  pg_session.trace  byte 0 -> starting node ``b % 17`` and ``allow_trust =
                    b // 17 % 2 == 1``; then pairs of bytes:
                    a tag (index ``b % 16`` into ``S N E R K Z 1 2 T n D C I
                    X t A``) and its argument (``R``: one of 0, 10, 11, 12,
                    3, 5; ``Z``: one of ``I T E X``; ``E``: ``b % 4``; ``K``:
                    8 or 12; otherwise ``b % 2``).
  pg_frame.decode   byte 0 -> ``max_len = b % 64``; byte 1 -> ``ncols =
                    b % 4``; the rest is the buffer, framed at offset 0 and
                    its body decoded as a DataRow.

Run: pixi run mojo -I . formal/difftest/drivers/dt_pg.mojo IN OUT
"""

from std.sys import argv

from flare.pg import PgErrorKind
from flare.pg._pool_ledger import (
    ACQ_QUEUED,
    ACQ_REFUSED,
    OUT_FAILED,
    OUT_OK,
    PgPoolLedger,
)
from flare.pg.session import exchange_room, session_accept
from flare.pg.wire import decode_data_row, split_message

from _dtio import read_cases, write_lines


def _pool(data: List[UInt8]) -> String:
    if len(data) < 3:
        return "ERR"
    var a = Int(data[0])
    var b = Int(data[1])
    var l = PgPoolLedger(a % 3 + 1, b % 4, (b // 4) % 3 * 40)
    l.set_retire(Int(data[2]) % 4 * 20, Int(data[2]) // 4 % 4 * 30)
    var ids = List[Int]()
    var retired = List[Int]()
    var next = 1
    var now = 0
    var out = String("OK:")
    for i in range(3, len(data)):
        var op = Int(data[i]) % 10
        var arg = Int(data[i]) // 10
        var c = -1
        if len(ids) > 0:
            c = ids[arg % len(ids)]
        if op <= 1:
            retired.clear()
            var r = l.take(next, now, retired)
            ids.append(next)
            next += 1
            if r == ACQ_QUEUED:
                out += "AQ"
            elif r == ACQ_REFUSED:
                out += "AR"
            else:
                out += "A" + String(r)
            out += "r" + String(len(retired))
        elif op == 2:
            out += "F" + String(
                l.give_back(l.granted(c), c, True, OUT_OK, now)
            )
        elif op == 3:
            out += "f" + String(
                l.give_back(l.granted(c), c, False, OUT_FAILED, now)
            )
        elif op == 4:
            out += "L1" if l.leave(c) else "L0"
        elif op == 5:
            now += arg * 5
            var gone = List[Int]()
            l.expire(now, gone)
            out += "E" + String(len(gone))
        elif op == 6:
            l.mark_broken(l.granted(c), c)
            out += "B"
        elif op == 7:
            if arg % 2 == 1:
                l.connect_failed(now)
                out += "X"
            else:
                l.connect_ok()
                out += "O"
        elif op == 8:
            retired.clear()
            l.reap(now, retired)
            out += "P" + String(len(retired))
        else:
            now += arg * 5
            out += "T"
    out += ";" + String(l.open) + "," + String(l.idle) + "," + String(l.leased)
    out += "," + String(l.waiting()) + "," + String(l.broken)
    out += "," + String(l.peak_open) + "," + String(l.opened)
    out += "," + String(l.closed) + "," + String(l.calls_ok)
    out += "," + String(l.calls_failed) + "," + String(l.retry_at)
    out += "," + String(l.closed_idle) + "," + String(l.closed_lifetime)
    return out


def _session(data: List[UInt8]) -> String:
    if len(data) == 0:
        return "ERR"
    var tags = [83, 78, 69, 82, 75, 90, 49, 50, 84, 110, 68, 67, 73, 88, 116, 65]
    var auth = [0, 10, 11, 12, 3, 5]
    var status = [73, 84, 69, 88]
    var node = Int(data[0]) % 17
    var trust = (Int(data[0]) // 17) % 2 == 1
    var out = String("OK:")
    var i = 1
    while i + 1 < len(data):
        var tag = tags[Int(data[i]) % 16]
        var a = Int(data[i + 1])
        var arg = a % 2
        if tag == 82:
            arg = auth[a % 6]
        elif tag == 90:
            arg = status[a % 4]
        elif tag == 69:
            arg = a % 4
        elif tag == 75:
            arg = 8 if a % 2 == 0 else 12
        var next = session_accept(node, tag, arg, trust)
        if next < 0:
            out += "!" + String(-next)
            node = 9
        else:
            out += "," + String(next)
            node = next
        i += 2
    return out + ";" + String(exchange_room(len(data), 100))


def _frame(data: List[UInt8]) -> String:
    if len(data) < 2:
        return "ERR"
    var max_len = Int(data[0]) % 64
    var ncols = Int(data[1]) % 4
    var buf = Span[UInt8, _](data)[2:]
    var tag = 0
    var bs = 0
    var be = 0
    try:
        var f = split_message(buf, 0, max_len)
        if not f.complete:
            return "OK:need"
        tag = Int(f.tag)
        bs = f.body_start
        be = f.body_end
    except e:
        return "ERR:L" if e.kind == PgErrorKind.LIMIT else "ERR:P"
    var out = "OK:" + String(tag) + "," + String(bs) + "," + String(be) + ";"
    var cells = List[Int]()
    try:
        decode_data_row(buf[bs:be], ncols, cells)
    except:
        return out + "x"
    for k in range(0, len(cells), 2):
        out += String(cells[k]) + ":" + String(cells[k + 1]) + " "
    return out


def main() raises:
    var args = argv()
    var lines = List[String]()
    for c in read_cases(String(args[1])):
        if c.target == "pg_pool.trace":
            lines.append(_pool(c.data))
        elif c.target == "pg_session.trace":
            lines.append(_session(c.data))
        elif c.target == "pg_frame.decode":
            lines.append(_frame(c.data))
        else:
            lines.append("BAD:unknown target " + c.target)
    write_lines(String(args[2]), lines)
