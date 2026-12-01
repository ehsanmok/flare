"""Fuzz harness: the ``flare.redis.resp`` reply decoder.

The first two bytes pick the mode (RESP2 or RESP3) and ``max_payload``;
the rest is the server's byte stream, decoded reply by reply the way the
driver does. Properties:

1. No panic or out-of-bounds read; failures are ``RedisError`` of kind
   ``PROTOCOL`` or ``LIMIT`` only.
2. An accepted reply lies inside the buffer, its payload inside the
   reply, and a bulk payload within ``max_payload``.
3. RESP2 never accepts a RESP3-only type.
4. Decoding is stable: the same reply comes back from a buffer cut right
   after it, and every strict prefix of it asks for more, never errors
   and never yields another reply.

Run:
    pixi run -e fuzz fuzz-redis-resp
"""

from mozz import fuzz, FuzzConfig

from flare.redis.error import RedisErrorKind
from flare.redis.resp import (
    MAX_LINE,
    R_BULK,
    R_ERROR,
    R_NEED_MORE,
    R_NIL,
    RespReply,
    decode_reply,
)


def _decode(
    buf: Span[UInt8, _], pos: Int, maxp: Int, resp3: Bool
) raises -> RespReply:
    """The reply; kind -1 for a refused one."""
    try:
        return decode_reply(buf, pos, maxp, resp3)
    except e:
        if e.kind != RedisErrorKind.PROTOCOL and e.kind != RedisErrorKind.LIMIT:
            raise Error("decoder raised kind " + String(e.kind))
        return RespReply(-1)


def target(data: List[UInt8]) raises:
    if len(data) < 2:
        return
    var resp3 = (data[0] & 1) == 1
    var maxp = Int(data[1]) if (data[0] & 2) == 0 else Int(data[1]) << 8
    var buf = Span[UInt8, _](data)[2:]
    var n = len(buf)
    var pos = 0
    while pos < n:
        var r = _decode(buf, pos, maxp, resp3)
        if r.kind == -1 or r.kind == R_NEED_MORE:
            if r.kind == R_NEED_MORE and r.consumed != 0:
                raise Error("NEED_MORE consumed bytes")
            return
        if r.consumed <= 0 or pos + r.consumed > n:
            raise Error("reply outside the buffer")
        if not (
            pos <= r.payload_start
            and r.payload_start <= r.payload_end
            and r.payload_end <= pos + r.consumed
        ):
            raise Error("payload outside the reply")
        var size = r.payload_end - r.payload_start
        if r.kind == R_BULK and size > maxp:
            raise Error("bulk payload over max_payload")
        if r.kind == R_ERROR and size > max(maxp, MAX_LINE):
            raise Error("error payload over the cap")
        if r.kind == R_NIL and size != 0:
            raise Error("nil with a payload")
        var t = buf[pos]
        if not resp3 and (t == UInt8(ord("_")) or t == UInt8(ord("!"))):
            raise Error("RESP3 type accepted in RESP2")
        var end = pos + r.consumed
        var again = _decode(buf[0:end], pos, maxp, resp3)
        if (
            again.kind != r.kind
            or again.consumed != r.consumed
            or again.payload_start != r.payload_start
            or again.payload_end != r.payload_end
            or again.int_value != r.int_value
        ):
            raise Error("a reply depends on the bytes after it")
        for cut in range(pos, end):
            if _decode(buf[0:cut], pos, maxp, resp3).kind != R_NEED_MORE:
                raise Error("a strict prefix did not ask for more")
        pos = end


def _seed(mode: Int, maxp: Int, s: String) -> List[UInt8]:
    var o = List[UInt8]()
    o.append(UInt8(mode))
    o.append(UInt8(maxp))
    o.extend(s.as_bytes())
    return o^


def main() raises:
    print("[mozz] fuzzing flare.redis.resp...")
    var seeds = List[List[UInt8]]()
    seeds.append(List[UInt8]())
    seeds.append(_seed(0, 64, "+OK\r\n$5\r\nhello\r\n:1\r\n$-1\r\n-ERR x\r\n"))
    seeds.append(_seed(1, 64, "_\r\n!3\r\nERR\r\n$0\r\n\r\n:-42\r\n"))
    seeds.append(_seed(0, 4, "$5\r\nhello\r\n"))
    seeds.append(_seed(0, 64, "$3\r\nab"))
    seeds.append(_seed(0, 64, "*1\r\n$1\r\nx\r\n"))
    seeds.append(_seed(2, 9, ":9223372036854775807\r\n$2304\r\n"))
    seeds.append(_seed(0, 64, "+O\rK\r\n"))
    fuzz(
        target,
        FuzzConfig(
            max_runs=200_000,
            seed=0,
            verbose=True,
            crash_dir=".mozz_crashes/redis_resp",
            corpus_dir="fuzz/corpus/redis_resp",
            max_input_len=512,
        ),
        seeds,
    )
