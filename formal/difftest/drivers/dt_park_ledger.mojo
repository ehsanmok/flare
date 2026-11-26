"""Difftest driver: flare.http._park_ledger.

Targets (input layout as in formal/Oracle/Registry.lean, ``parkTrace``):
  park_ledger.trace  byte 0 -> limits: per worker ``byte0 % 4 + 1``, per
                     connection ``byte0 // 4 % 3 + 1``. Each later byte is
                     one event, ``op = b % 8``, ``arg = b // 8``:
                     0, 1 admit on connection ``arg % 3``; 2 finish handle
                     ``arg`` with reason ``arg // 4 % 5``; 3 wake handle
                     ``arg``; 4 take the ready queue and begin each poll;
                     5 close connection ``arg % 3``; 6 drain when
                     ``arg % 8 == 0``, else mark handle ``arg`` ready;
                     7 wake the raw handle ``(arg % 5 - 1, arg // 5 % 3)``.
                     Handles are the ``(slot, generation)`` pairs the
                     admits returned so far, taken modulo their count
                     (``(-1, 0)`` before the first).

Run: pixi run mojo -I . formal/difftest/drivers/dt_park_ledger.mojo IN OUT
"""

from std.sys import argv

from flare.http._park_ledger import ParkLedger

from _dtio import read_cases, write_lines


def _trace(data: List[UInt8]) -> String:
    if len(data) == 0:
        return "ERR"
    var n = Int(data[0])
    var l = ParkLedger(n % 4 + 1, (n // 4) % 3 + 1)
    var hs = List[Int]()
    var hg = List[Int]()
    var out = String("OK:")
    for i in range(1, len(data)):
        var b = Int(data[i])
        var op = b % 8
        var arg = b // 8
        var s = -1
        var g = 0
        if len(hs) > 0:
            s = hs[arg % len(hs)]
            g = hg[arg % len(hs)]
        if op <= 1:
            var slot = l.admit(arg % 3)
            if slot < 0:
                out += "R"
            else:
                hs.append(slot)
                hg.append(l.gen[slot])
                out += "A" + String(slot)
        elif op == 2:
            out += "F1" if l.finish(s, g, (arg // 4) % 5) else "F0"
        elif op == 3:
            out += "W1" if l.wake(s, g) else "W0"
        elif op == 4:
            var slots = List[Int]()
            var gens = List[Int]()
            l.take_ready(slots, gens)
            var due = 0
            for k in range(len(slots)):
                if l.begin_poll(slots[k], gens[k]):
                    due += 1
            out += "P" + String(due)
        elif op == 5:
            out += "C" + String(len(l.close_conn(arg % 3)))
        elif op == 6:
            if arg % 8 == 0:
                out += "D" + String(len(l.drain_deadline()))
            else:
                out += "M1" if l.mark_ready(s, g) else "M0"
        else:
            out += "w1" if l.wake(arg % 5 - 1, (arg // 5) % 3) else "w0"
    out += ";" + String(l.parked) + "," + String(l.admitted)
    out += "," + String(l.completed) + "," + String(l.released_peer)
    out += "," + String(l.released_timeout) + "," + String(l.released_shutdown)
    out += "," + String(l.released_error) + "," + String(l.rejected)
    out += "," + String(l.stale_wakes)
    return out


def main() raises:
    var args = argv()
    var lines = List[String]()
    for c in read_cases(String(args[1])):
        if c.target == "park_ledger.trace":
            lines.append(_trace(c.data))
        else:
            lines.append("BAD:unknown target " + c.target)
    write_lines(String(args[2]), lines)
