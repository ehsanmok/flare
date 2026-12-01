"""Difftest driver: the PerClientRateLimit bucket table.

Targets (input layout as in formal/Oracle/Registry.lean, ``rateTrace``):
  rate_table.trace  byte 0 -> ``max_keys = byte0 % 4 + 1``,
                    ``burst = byte0 // 4 % 3 + 1``; byte 1 ->
                    ``rate = byte1 % 50 + 1``. Each later byte ``b`` is one
                    request for key ``b % 6`` after the clock (from 10^12
                    ns) advances ``b // 6 * 5 ms``. Output: per request
                    ``A`` (admit), ``D`` (429) or ``R`` (503), then the
                    bucket count.

Run: pixi run mojo -I . formal/difftest/drivers/dt_rate_table.mojo IN OUT
"""

from std.sys import argv

from flare.http.per_client_rate_limit import _BucketTable
from flare.runtime.shared_cache import _hash

from _dtio import read_cases, write_lines


def _trace(data: List[UInt8]) -> String:
    if len(data) < 2:
        return "ERR"
    var max_keys = Int(data[0]) % 4 + 1
    var burst = (Int(data[0]) // 4) % 3 + 1
    var rate = Int(data[1]) % 50 + 1
    try:
        var t = _BucketTable(max_keys)
        var now = 1_000_000_000_000
        var out = String("OK:")
        for i in range(2, len(data)):
            var b = Int(data[i])
            now += (b // 6) * 5_000_000
            var key = String("k", b % 6)
            var kb = key.as_bytes()
            var d = t.step_at(rate, burst, kb, _hash(0, kb), now)
            out += "A" if d == 0 else ("R" if d < 0 else "D")
            out += String(t.count())
        return out
    except:
        return "ERR"


def main() raises:
    var args = argv()
    var lines = List[String]()
    for c in read_cases(String(args[1])):
        if c.target == "rate_table.trace":
            lines.append(_trace(c.data))
        else:
            lines.append("BAD:unknown target " + c.target)
    write_lines(String(args[2]), lines)
