"""Property: QUIC 0-RTT ``EarlyDataReplayGuard`` never wraps UInt64 budget or admits replays.

Drives ``EarlyDataReplayGuard`` with both normal budgets and near-``UInt64.MAX``
budgets and asserts exact agreement with a reference set model plus non-wrapping
``accepted_bytes <= max_bytes``.

Run:
    pixi run -e fuzz prop-quic-0rtt-replay-guard
"""

from mozz import FuzzConfig, fuzz

from std.collections import Dict, List

from flare.quic._server_0rtt import EarlyDataReplayGuard, EarlyDataStrikeSet


def _check(cond: Bool, msg: String) raises:
    if not cond:
        raise Error("assertion failed: " + msg)


def _run(data: List[UInt8]) raises:
    if len(data) < 4:
        return
    var mode = Int(data[0]) % 3
    if mode == 0:
        # Near-UInt64.MAX budget stress: remaining budget is small.
        var rem = UInt64(Int(data[1]))
        var max_b = UInt64.MAX - UInt64(Int(data[2]) % 16)
        if rem > max_b:
            rem = max_b
        var g = EarlyDataReplayGuard(max_bytes=max_b)
        g.accepted_bytes = max_b - rem
        var add = Int(data[3]) + 1
        var got = g.admit(UInt64(Int(data[1])), add)
        var want = UInt64(add) <= rem
        _check(got == want, "near-UInt64.MAX budget mismatch")
        _check(g.accepted_bytes <= max_b, "accepted_bytes exceeded max_bytes")
    elif mode == 1:
        # Near-UInt64.MAX strike expiry saturation.
        var win = UInt64(1 + (Int(data[1]) << 4))
        var offset = UInt64(Int(data[2]))
        var now_ms = UInt64.MAX - offset
        var s = EarlyDataStrikeSet(window_ms=win)
        _check(s.strike(String("k"), now_ms), "first strike should succeed")
        if now_ms < UInt64.MAX:
            _check(
                not s.strike(String("k"), now_ms),
                "immediate replay accepted near UInt64.MAX",
            )
    else:
        # Multi-step sequence vs reference model.
        var budget = UInt64(1 + (Int(data[1]) * 16))
        var g = EarlyDataReplayGuard(max_bytes=budget)
        var seen = Dict[UInt64, Bool]()
        var ref_acc = UInt64(0)
        var ref_hi = UInt64(0)
        var ref_any = False
        var i = 2
        while i + 1 < len(data):
            var pn = UInt64(Int(data[i]))
            var plen = Int(data[i + 1])
            var got = g.admit(pn, plen)
            var want = False
            if UInt64(plen) <= budget - ref_acc:
                if not ref_any or pn > ref_hi:
                    want = True
                elif ref_hi - pn < UInt64(64) and not (pn in seen):
                    want = True
            _check(got == want, "replay guard diverged from reference")
            if want:
                ref_acc += UInt64(plen)
                seen[pn] = True
                if not ref_any or pn > ref_hi:
                    ref_hi = pn
                ref_any = True
            _check(g.accepted_bytes == ref_acc, "accepted_bytes drift")
            i += 2


def target(data: List[UInt8]) raises:
    try:
        _run(data)
    except e:
        var msg = String(e)
        if msg.startswith("assertion failed: "):
            raise Error(msg)
        raise Error("assertion failed: unexpected raise: " + msg)


def _seed(a: Int, b: Int, c: Int, d: Int) -> List[UInt8]:
    var out = List[UInt8]()
    out.append(UInt8(a))
    out.append(UInt8(b))
    out.append(UInt8(c))
    out.append(UInt8(d))
    return out^


def main() raises:
    var seeds = List[List[UInt8]]()
    seeds.append(_seed(0, 50, 10, 100))
    seeds.append(_seed(1, 200, 5, 0))
    seeds.append(_seed(2, 10, 5, 50))
    var cfg = FuzzConfig(
        max_runs=50_000,
        seed=0,
        verbose=True,
        crash_dir=".mozz_crashes/prop_quic_0rtt_replay_guard",
        corpus_dir="fuzz/corpus/prop_quic_0rtt_replay_guard",
        max_input_len=64,
    )
    fuzz(target, cfg, seeds)
