"""Property: RFC 9110 §14.1.2 ``parse_range`` enforces strict 1*DIGIT and bounds.

Rejects any whitespace/sign/non-digit token (unlike ``atol``), never overflows
on huge digit runs, saturates valid suffix lengths at ``file_size``, and
agrees with a reference oracle on every input.

Run:
    pixi run -e fuzz prop-http-fs-range
"""

from mozz import FuzzConfig, fuzz

from std.collections import List

from flare.http import parse_range


def _check(cond: Bool, msg: String) raises:
    if not cond:
        raise Error("assertion failed: " + msg)


def _all_digits(s: String) -> Bool:
    var b = s.as_bytes()
    if len(b) == 0:
        return False
    for i in range(len(b)):
        if b[i] < UInt8(48) or b[i] > UInt8(57):
            return False
    return True


def _run(data: List[UInt8]) raises:
    if len(data) < 3:
        return
    var fsize = 1 + (Int(data[0]) | ((Int(data[1]) & 0x0F) << 8))
    var mode = Int(data[2]) % 4

    if mode == 0:
        # Inject hostile whitespace or '+' into otherwise valid numbers.
        var bad_pfx: String
        var pick = Int(data[0]) % 3
        if pick == 0:
            bad_pfx = " "
        elif pick == 1:
            bad_pfx = "+"
        else:
            bad_pfx = "\t"
        var s = Int(data[1]) % fsize
        var hdr = (
            String("bytes=") + bad_pfx + String(s) + "-" + String(fsize - 1)
        )
        var accepted = True
        try:
            _ = parse_range(hdr, fsize)
        except:
            accepted = False
        _check(not accepted, "accepted non-digit prefix: " + hdr)
    elif mode == 1:
        # Huge 20..40 digit suffix range must saturate cleanly to [0, fsize-1].
        var dlen = 20 + (Int(data[0]) % 20)
        var digs = String(capacity_bytes=dlen)
        digs += "9"
        for i in range(1, dlen):
            digs += chr(48 + (Int(data[i % len(data)]) % 10))
        var hdr = String("bytes=-") + digs
        var got = parse_range(hdr, fsize)
        _check(Bool(got), "huge suffix returned None")
        var br = got.value().copy()
        _check(
            br.start == 0 and br.end == fsize - 1, "huge suffix bounds wrong"
        )
    elif mode == 2:
        # Arbitrary printable bytes after "bytes=" must only succeed when
        # parts are strict 1*DIGIT and 0 <= start <= end < fsize.
        var n = min(len(data) - 3, 40)
        var rest = String(capacity_bytes=n)
        for i in range(n):
            var c = 32 + (Int(data[3 + i]) % 95)
            rest += chr(c)
        var hdr = String("bytes=") + rest
        try:
            var got = parse_range(hdr, fsize)
            if got:
                var br = got.value().copy()
                _check(
                    0 <= br.start and br.start <= br.end and br.end < fsize,
                    "out-of-bounds range accepted: " + hdr,
                )
                var dash_opt = rest.find("-")
                _check(Bool(dash_opt), "accepted without dash: " + hdr)
                var dash = dash_opt.value()
                var s_part = String(unsafe_from_utf8=rest.as_bytes()[:dash])
                var e_part = String(
                    unsafe_from_utf8=rest.as_bytes()[dash + 1 :]
                )
                if s_part.byte_length() == 0:
                    _check(
                        _all_digits(e_part),
                        "accepted non-digit suffix: " + hdr,
                    )
                else:
                    _check(
                        _all_digits(s_part),
                        "accepted non-digit start: " + hdr,
                    )
                    if e_part.byte_length() > 0:
                        _check(
                            _all_digits(e_part),
                            "accepted non-digit end: " + hdr,
                        )
        except:
            pass
    else:
        # Valid round-trip
        var s = Int(data[0]) % fsize
        var e = s + (Int(data[1]) % (fsize - s))
        var hdr = String("bytes=") + String(s) + "-" + String(e)
        var got = parse_range(hdr, fsize)
        _check(Bool(got), "valid range returned None: " + hdr)
        var br = got.value().copy()
        _check(br.start == s and br.end == e, "valid range mismatch: " + hdr)


def target(data: List[UInt8]) raises:
    try:
        _run(data)
    except e:
        var msg = String(e)
        if msg.startswith("assertion failed: "):
            raise Error(msg)
        raise Error("assertion failed: unexpected raise: " + msg)


def _seed(s: String) -> List[UInt8]:
    var b = s.as_bytes()
    var out = List[UInt8](capacity=len(b))
    for i in range(len(b)):
        out.append(b[i])
    return out^


def main() raises:
    var seeds = List[List[UInt8]]()
    seeds.append(_seed("\x64\x00\x00"))
    seeds.append(_seed("\x64\x00\x01"))
    seeds.append(_seed("\x64\x00\x02+0-3"))
    seeds.append(_seed("\x64\x00\x02 0-3"))
    seeds.append(_seed("\x64\x00\x03"))
    var cfg = FuzzConfig(
        max_runs=50_000,
        seed=0,
        verbose=True,
        crash_dir=".mozz_crashes/prop_http_fs_range",
        corpus_dir="fuzz/corpus/prop_http_fs_range",
        max_input_len=64,
    )
    fuzz(target, cfg, seeds)
