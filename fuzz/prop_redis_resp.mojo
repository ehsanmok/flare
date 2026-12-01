"""Property test: RESP replies and commands round trip.

The input is a script. It builds a stream of legal replies (simple
string, error, integer, bulk string, nil, and in RESP3 mode null and blob
error), then delivers the stream in input-chosen chunks, decoding after
every chunk the way the driver does. Properties:

1. The decoder yields exactly the encoded replies, in order, with their
   payloads and integer values, and asks for more in between; it never
   fails on a legal stream.
2. Every byte is consumed exactly once.
3. ``encode_get``, ``encode_set``, ``encode_del`` and ``encode_auth``
   produce one RESP array of bulk strings that parses back to exactly the
   arguments given, whatever bytes the key and value hold.

Run:
    pixi run -e fuzz prop-redis-resp
"""

from mozz import fuzz, FuzzConfig

from flare.redis.resp import (
    R_BULK,
    R_ERROR,
    R_INT,
    R_NEED_MORE,
    R_NIL,
    R_SIMPLE,
    decode_reply,
    encode_auth,
    encode_del,
    encode_get,
    encode_set,
)

comptime _MAXP = 1 << 16


def _put(mut out: List[UInt8], s: String):
    out.extend(s.as_bytes())


def _line_bytes(src: Span[UInt8, _]) -> List[UInt8]:
    """``src`` made legal inside a line: no CR or LF."""
    var o = List[UInt8](capacity=len(src))
    for c in src:
        o.append(UInt8(ord(".")) if (c == 13 or c == 10) else c)
    return o^


def _replies(data: Span[UInt8, _], resp3: Bool) raises:
    var stream = List[UInt8]()
    var kinds = List[Int]()
    var payloads = List[List[UInt8]]()
    var ints = List[Int]()
    var i = 0
    while i + 1 < len(data) and len(kinds) < 8:
        var pick = Int(data[i]) % (7 if resp3 else 5)
        var n = min(Int(data[i + 1]) % 48, len(data) - i - 2)
        var body = data[i + 2 : i + 2 + n]
        i += 2 + n
        var payload = List[UInt8]()
        var iv = 0
        if pick == 0 or pick == 1:
            payload = _line_bytes(body)
            stream.append(UInt8(ord("+")) if pick == 0 else UInt8(ord("-")))
            stream.extend(Span[UInt8, _](payload))
            kinds.append(R_SIMPLE if pick == 0 else R_ERROR)
        elif pick == 2:
            for c in body:
                iv = (iv * 131 + Int(c)) % 1_000_000_000_000
            if n % 2 == 1:
                iv = -iv
            _put(stream, ":" + String(iv))
            kinds.append(R_INT)
        elif pick == 3 or pick == 6:
            payload.extend(body)
            _put(stream, ("$" if pick == 3 else "!") + String(n) + "\r\n")
            stream.extend(body)
            kinds.append(R_BULK if pick == 3 else R_ERROR)
        else:
            _put(stream, "$-1" if pick == 4 else "_")
            kinds.append(R_NIL)
        _put(stream, "\r\n")
        payloads.append(payload^)
        ints.append(iv)
    # deliver in chunks sized by the rest of the script
    var buf = List[UInt8]()
    var pos = 0
    var idx = 0
    var fed = 0
    while fed < len(stream):
        var step = 1
        if i < len(data):
            step = 1 + Int(data[i]) % 23
            i += 1
        var upto = min(fed + step, len(stream))
        buf.extend(Span[UInt8, _](stream)[fed:upto])
        fed = upto
        while True:
            var r = decode_reply(Span[UInt8, _](buf), pos, _MAXP, resp3)
            if r.kind == R_NEED_MORE:
                break
            if idx >= len(kinds):
                raise Error("more replies than encoded")
            if r.kind != kinds[idx]:
                raise Error("wrong reply kind")
            if r.kind == R_INT and r.int_value != ints[idx]:
                raise Error("wrong integer value")
            if r.kind != R_INT and r.kind != R_NIL:
                var got = Span[UInt8, _](buf)[r.payload_start : r.payload_end]
                if len(got) != len(payloads[idx]):
                    raise Error("wrong payload length")
                for k in range(len(got)):
                    if got[k] != payloads[idx][k]:
                        raise Error("wrong payload")
            pos += r.consumed
            idx += 1
    if idx != len(kinds) or pos != len(stream):
        raise Error("a reply or a byte was lost")


def _number(b: Span[UInt8, _], mut i: Int) raises -> Int:
    """Digits up to CRLF at ``i``; moves ``i`` past the CRLF."""
    var v = 0
    var digits = 0
    while i < len(b) and b[i] >= 48 and b[i] <= 57:
        v = v * 10 + Int(b[i]) - 48
        i += 1
        digits += 1
    if digits == 0 or i + 1 >= len(b) or b[i] != 13 or b[i + 1] != 10:
        raise Error("command: bad header line")
    i += 2
    return v


def _expect(
    cmd: List[UInt8], args: List[List[UInt8]], name: StaticString
) raises:
    """``cmd`` is one RESP array: ``name`` then exactly ``args``."""
    var b = Span[UInt8, _](cmd)
    var i = 0
    if len(b) == 0 or b[0] != UInt8(ord("*")):
        raise Error("command is not a RESP array")
    i = 1
    if _number(b, i) != len(args) + 1:
        raise Error("command: wrong argument count")
    for a in range(len(args) + 1):
        if i >= len(b) or b[i] != UInt8(ord("$")):
            raise Error("command: argument is not a bulk string")
        i += 1
        var l = _number(b, i)
        if i + l + 2 > len(b) or b[i + l] != 13 or b[i + l + 1] != 10:
            raise Error("command: bulk string not CRLF-ended")
        var want = List[UInt8]()
        if a == 0:
            want.extend(name.as_bytes())
        else:
            want.extend(Span[UInt8, _](args[a - 1]))
        if l != len(want):
            raise Error("command: wrong argument length")
        for k in range(l):
            if b[i + k] != want[k]:
                raise Error("command: wrong argument bytes")
        i += l + 2
    if i != len(b):
        raise Error("command: bytes after the array")


def _commands(data: Span[UInt8, _]) raises:
    if len(data) < 3:
        return
    var klen = 1 + Int(data[0]) % min(64, len(data) - 1)
    var key = List[UInt8]()
    key.extend(data[1 : 1 + klen])
    var val = List[UInt8]()
    val.extend(data[1 + klen :])
    var ttl = 1 + (Int(data[1]) << 8 | Int(data[2])) * 4801
    var out = List[UInt8]()
    var one = List[List[UInt8]]()
    one.append(key.copy())
    encode_get(Span[UInt8, _](key), out)
    _expect(out, one, "GET")
    out.clear()
    encode_del(Span[UInt8, _](key), out)
    _expect(out, one, "DEL")
    var px = (data[0] & 128) != 0
    var set = List[List[UInt8]]()
    set.append(key.copy())
    set.append(val.copy())
    set.append(List[UInt8](String("PX" if px else "EX").as_bytes()))
    set.append(List[UInt8](String(ttl).as_bytes()))
    out.clear()
    encode_set(
        Span[UInt8, _](key),
        Span[UInt8, _](val),
        ttl if px else 0,
        0 if px else ttl,
        out,
    )
    _expect(out, set, "SET")
    var auth = List[List[UInt8]]()
    if len(val) > 0:
        auth.append(val.copy())
    auth.append(key.copy())
    out.clear()
    encode_auth(Span[UInt8, _](val), Span[UInt8, _](key), out)
    _expect(out, auth, "AUTH")


def target(data: List[UInt8]) raises:
    if len(data) < 1:
        return
    var rest = Span[UInt8, _](data)[1:]
    _replies(rest, (data[0] & 1) == 1)
    _commands(rest)


def main() raises:
    print("[mozz] property: RESP reply and command round trip...")
    var seeds = List[List[UInt8]]()
    var a: List[UInt8] = [0, 3, 5, 104, 101, 108, 108, 111, 0, 2, 79, 75, 4, 0]
    seeds.append(a^)
    var b: List[UInt8] = [1, 6, 3, 69, 82, 82, 5, 0, 2, 4, 1, 2, 3, 4, 1, 1, 9]
    seeds.append(b^)
    var mixed = List[UInt8]()
    for k in range(200):
        mixed.append(UInt8((k * 37 + 11) % 256))
    seeds.append(mixed^)
    fuzz(
        target,
        FuzzConfig(
            max_runs=20_000,
            seed=0,
            verbose=True,
            crash_dir=".mozz_crashes/redis_resp_roundtrip",
            corpus_dir="fuzz/corpus/redis_resp_roundtrip",
            max_input_len=512,
        ),
        seeds,
    )
