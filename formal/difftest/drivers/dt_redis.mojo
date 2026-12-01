"""Difftest driver: flare.redis kernels.

Targets (input layouts as in formal/Oracle/Redis.lean):
  redis_session.accept  five bytes. byte 0 -> the command, ``b % 7`` (1 AUTH,
                        2 GET, 3 SET, 4 DEL; 0, 5 and 6 are not commands).
                        byte 1 -> the reply kind, ``b % 7``. byte 2 ->
                        ``is_ok = b % 2 == 1``, ``auth_code = b // 2 % 2 ==
                        1``. byte 3 -> the integer value, index ``b % 8``
                        into ``-2 -1 0 1 2 7 2^63-1 -(2^63-1)``. byte 4 ->
                        the remainder, index ``b % 3`` into ``0 1 5``, and
                        ``written = b // 3 % 2 == 1``.
  redis_resp.decode     byte 0 -> ``resp3 = b % 2 == 1`` and the offset
                        ``pos = b // 2 % 4``; byte 1 -> ``max_payload =
                        b % 32``; the rest is the buffer.

Run: pixi run mojo -I . formal/difftest/drivers/dt_redis.mojo IN OUT
"""

from std.sys import argv

from flare.redis import RedisErrorKind
from flare.redis.resp import R_NEED_MORE, decode_reply
from flare.redis.session import conn_end_clean, reply_accept

from _dtio import read_cases, write_lines


def _session(data: List[UInt8]) -> String:
    if len(data) < 5:
        return "ERR"
    var ivs = [-2, -1, 0, 1, 2, 7, 9223372036854775807, -9223372036854775807]
    var rems = [0, 1, 5]
    var flags = Int(data[2])
    var acc = reply_accept(
        Int(data[0]) % 7,
        Int(data[1]) % 7,
        flags % 2 == 1,
        ivs[Int(data[3]) % 8],
        (flags // 2) % 2 == 1,
    )
    var e = Int(data[4])
    var clean = conn_end_clean(acc, rems[e % 3], (e // 3) % 2 == 1)
    return "OK:" + String(acc) + "," + ("1" if clean else "0")


def _decode(data: List[UInt8]) -> String:
    if len(data) < 2:
        return "ERR"
    var resp3 = Int(data[0]) % 2 == 1
    var pos = (Int(data[0]) // 2) % 4
    var buf = Span[UInt8, _](data)[2:]
    try:
        var r = decode_reply(buf, pos, Int(data[1]) % 32, resp3)
        if r.kind == R_NEED_MORE:
            return "OK:need"
        return (
            "OK:"
            + String(r.kind)
            + ","
            + String(r.consumed)
            + ","
            + String(r.payload_start)
            + ","
            + String(r.payload_end)
            + ","
            + String(r.int_value)
        )
    except e:
        return "ERR:L" if e.kind == RedisErrorKind.LIMIT else "ERR:P"


def main() raises:
    var args = argv()
    var lines = List[String]()
    for c in read_cases(String(args[1])):
        if c.target == "redis_session.accept":
            lines.append(_session(c.data))
        elif c.target == "redis_resp.decode":
            lines.append(_decode(c.data))
        else:
            lines.append("BAD:unknown target " + c.target)
    write_lines(String(args[2]), lines)
