"""Difftest driver: the idle deadline of a keep-alive connection.

Targets (input layout as in formal/Oracle/Registry.lean, ``idleTrace``):
  idle_deadline.trace  each byte ``b`` is one event on one ``IdleDeadline``
                       after the clock (from 1000 ms) advances
                       ``b // 4 % 8 * 50`` ms: ``b % 4`` picks ``extend``
                       (0, timeout ``(b // 32 + 1) * 100`` ms), ``on_fire``
                       (1), ``clear`` (2) or ``settle`` (3). Output per
                       event: ``E0``/``E1``, ``F<remainder>``, ``C`` or
                       ``S<remainder>``, then ``:<deadline>,<armed>;``.
"""

from std.sys import argv

from flare.http._reactor.idle_deadline import IdleDeadline

from _dtio import read_cases, write_lines


def _trace(data: List[UInt8]) -> String:
    var d = IdleDeadline()
    var now = UInt64(1000)
    var out = String("OK:")
    for i in range(len(data)):
        var b = Int(data[i])
        now += UInt64((b // 4) % 8 * 50)
        var op = b % 4
        if op == 0:
            out += "E1" if d.extend(now, (b // 32 + 1) * 100) else "E0"
        elif op == 1:
            out += String("F", d.on_fire(now))
        elif op == 2:
            d.clear()
            out += "C"
        else:
            out += String("S", d.settle(now))
        out += String(":", d.deadline_ms, ",", d.armed_ms, ";")
    return out


def main() raises:
    var args = argv()
    var lines = List[String]()
    for c in read_cases(String(args[1])):
        if c.target == "idle_deadline.trace":
            lines.append(_trace(c.data))
        else:
            lines.append("BAD:unknown target " + c.target)
    write_lines(String(args[2]), lines)
