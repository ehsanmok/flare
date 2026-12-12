"""Property: the decompression budget spans the whole call.

A request body of many small gzip frames, each inflating to just
under the per-call cap, used to stitch into a payload of unbounded
total size: the cap applied to each frame, never to the call's sum.
The budget now bounds every frame of the call -- and on the stitch
path the plain bytes that precede a compressed frame count toward
the same budget.

Properties, over generated frame sequences (at the default 16 MiB
budget the adapters apply):

1. A sequence inside the budget stitches to the exact concatenation
   and decodes to the exact message list.
2. Plain frames alone are never budget-checked, however large the
   body.
3. On the stitch path a compressed frame that arrives after plain
   bytes already past the budget is refused; the decode path does
   not count plain messages, so the same body decodes.
4. Compressed frames whose inflation together passes the budget are
   refused by both paths -- pinned at the exact boundary: a call
   inflating to exactly the budget is served, one byte more is
   refused.

Run:
    pixi run -e fuzz prop-grpc-decompression-budget
"""

from mozz import fuzz, FuzzConfig

from std.collections import List
from std.collections.span import Span

from flare.grpc import decode_request_messages, stitch_request_data
from flare.http.encoding import DEFAULT_MAX_DECOMPRESSED_BYTES, compress_gzip


def _b(data: List[UInt8], i: Int) -> UInt8:
    return data[i % len(data)]


def _frame(payload: Span[UInt8, _], flag: UInt8) -> List[UInt8]:
    var n = len(payload)
    var out = List[UInt8](capacity=5 + n)
    out.append(flag)
    out.append(UInt8((n >> 24) & 0xFF))
    out.append(UInt8((n >> 16) & 0xFF))
    out.append(UInt8((n >> 8) & 0xFF))
    out.append(UInt8(n & 0xFF))
    out.extend(payload)
    return out^


def _repeated(n: Int, b: UInt8) -> List[UInt8]:
    """``n`` copies of byte ``b``, filled in 64 KiB blocks."""
    var block = List[UInt8](capacity=65536)
    for _ in range(65536):
        block.append(b)
    var out = List[UInt8](capacity=n)
    var filled = 0
    while filled + 65536 <= n:
        out.extend(Span[UInt8, _](block))
        filled += 65536
    for _ in range(n - filled):
        out.append(b)
    return out^


def _gz_frame(plain: Int, b: UInt8) raises -> List[UInt8]:
    """One compressed LPM frame carrying ``plain`` copies of ``b``."""
    var z = compress_gzip(Span[UInt8, _](_repeated(plain, b)))
    return _frame(Span[UInt8, _](z), UInt8(1))


def _assert_bytes_eq(got: List[UInt8], want: List[UInt8], what: String) raises:
    if len(got) != len(want):
        raise Error(what + ": wrong length " + String(len(got)))
    for i in range(len(want)):
        if got[i] != want[i]:
            raise Error(what + ": wrong bytes")


def _run(data: List[UInt8]) raises:
    if len(data) < 4:
        return
    var mode = Int(data[0]) % 3

    if mode == 0:
        # Inside the budget: exact stitch and exact message list.
        var body = List[UInt8]()
        var want = List[UInt8]()
        var msgs = List[List[UInt8]]()
        var n_plain = 1 + Int(data[1]) % 3
        for k in range(n_plain):
            var p = _repeated(1 + Int(_b(data, 2 + k)) % 25, _b(data, 5 + k))
            body.extend(Span[UInt8, _](_frame(Span[UInt8, _](p), UInt8(0))))
            want.extend(Span[UInt8, _](p))
            msgs.append(p^)
        var n_gz = 1 + Int(data[2]) % 2
        for k in range(n_gz):
            var plain = 1 + Int(_b(data, 3 + k)) % 512
            var f = _gz_frame(plain, _b(data, 1))
            body.extend(Span[UInt8, _](f))
            var inflated = _repeated(plain, _b(data, 1))
            want.extend(Span[UInt8, _](inflated))
            msgs.append(inflated^)
        var got = stitch_request_data(Span[UInt8, _](body), String("gzip"))
        _assert_bytes_eq(got, want, "the stitcher")
        var decoded = decode_request_messages(
            Span[UInt8, _](body), String("gzip")
        )
        if len(decoded) != len(msgs):
            raise Error("decode returned the wrong message count")
        for i in range(len(msgs)):
            _assert_bytes_eq(decoded[i], msgs[i], "a decoded message")

    elif mode == 1:
        # Plain bytes past the budget, then one compressed frame: the
        # stitch path counts the plain bytes toward the same budget,
        # the decode path does not count plain messages.
        var over = DEFAULT_MAX_DECOMPRESSED_BYTES + 1 + Int(data[1]) % 4096
        var p = _repeated(over, data[2])
        var body = _frame(Span[UInt8, _](p), UInt8(0))
        body.extend(Span[UInt8, _](_gz_frame(64, data[3])))
        var stitch_refused = False
        try:
            _ = stitch_request_data(Span[UInt8, _](body), String("gzip"))
        except:
            stitch_refused = True
        if not stitch_refused:
            raise Error("the stitcher served a call past the budget")
        var decoded = decode_request_messages(
            Span[UInt8, _](body), String("gzip")
        )
        if len(decoded) != 2:
            raise Error("decode refused a body inside its budget")
        if len(decoded[0]) != over or len(decoded[1]) != 64:
            raise Error("decode returned the wrong messages")

    else:
        # Plain frames alone, however large, are never budget-checked.
        var total = DEFAULT_MAX_DECOMPRESSED_BYTES + 1 + Int(data[1]) % 1024
        var p = _repeated(total, data[2])
        var body = _frame(Span[UInt8, _](p), UInt8(0))
        var got = stitch_request_data(Span[UInt8, _](body), String(""))
        if len(got) != total:
            raise Error("plain frames were budget-checked on the stitch path")
        var decoded = decode_request_messages(Span[UInt8, _](body), String(""))
        if len(decoded) != 1 or len(decoded[0]) != total:
            raise Error("plain messages were budget-checked on the decode path")


def _boundary_checks() raises:
    """The compressed-frame boundary, too heavy to re-run per trial:
    two frames each just under half the cap, and the exact cap."""
    var half = DEFAULT_MAX_DECOMPRESSED_BYTES // 2 + 1
    var body = _gz_frame(half, UInt8(0))
    body.extend(Span[UInt8, _](_gz_frame(half, UInt8(0))))

    var stitch_refused = False
    try:
        _ = stitch_request_data(Span[UInt8, _](body), String("gzip"))
    except:
        stitch_refused = True
    if not stitch_refused:
        raise Error("two half-budget frames stitched past the cap")
    var decode_refused = False
    try:
        _ = decode_request_messages(Span[UInt8, _](body), String("gzip"))
    except:
        decode_refused = True
    if not decode_refused:
        raise Error("two half-budget frames decoded past the cap")

    # A call inflating to exactly the budget is served whole; one
    # byte more is refused.
    var exact = _gz_frame(DEFAULT_MAX_DECOMPRESSED_BYTES, UInt8(0))
    var got = stitch_request_data(Span[UInt8, _](exact), String("gzip"))
    if len(got) != DEFAULT_MAX_DECOMPRESSED_BYTES:
        raise Error("a call at exactly the budget was not served whole")
    var decoded = decode_request_messages(Span[UInt8, _](exact), String("gzip"))
    if len(decoded) != 1 or len(decoded[0]) != DEFAULT_MAX_DECOMPRESSED_BYTES:
        raise Error("a call at exactly the budget did not decode whole")
    var past = _gz_frame(DEFAULT_MAX_DECOMPRESSED_BYTES + 1, UInt8(0))
    stitch_refused = False
    try:
        _ = stitch_request_data(Span[UInt8, _](past), String("gzip"))
    except:
        stitch_refused = True
    if not stitch_refused:
        raise Error("a call one byte past the budget was served")
    decode_refused = False
    try:
        _ = decode_request_messages(Span[UInt8, _](past), String("gzip"))
    except:
        decode_refused = True
    if not decode_refused:
        raise Error("a call one byte past the budget was decoded")


def target(data: List[UInt8]) raises:
    """Every raise here is a broken property: mozz counts it as a crash
    only with this prefix (anything else would be a rejection)."""
    try:
        _run(data)
    except e:
        raise Error("assertion failed: " + String(e))


def main() raises:
    print("=" * 60)
    print("prop_grpc_decompression_budget — the cap spans the whole call")
    print("=" * 60)
    print()

    _boundary_checks()
    print("boundary checks passed")
    print()

    var seeds = List[List[UInt8]]()
    var s1 = List[UInt8]()
    s1.append(UInt8(0))
    s1.append(UInt8(3))
    s1.append(UInt8(7))
    s1.append(UInt8(9))
    seeds.append(s1^)
    var s2 = List[UInt8]()
    s2.append(UInt8(1))
    s2.append(UInt8(0))
    s2.append(UInt8(0x5A))
    s2.append(UInt8(0x5A))
    seeds.append(s2^)
    var s3 = List[UInt8]()
    s3.append(UInt8(2))
    s3.append(UInt8(0))
    s3.append(UInt8(0))
    s3.append(UInt8(0))
    seeds.append(s3^)

    fuzz(
        target,
        FuzzConfig(
            max_runs=1_000,
            seed=0,
            verbose=True,
            crash_dir=".mozz_crashes/grpc_decompression_budget",
            corpus_dir="fuzz/corpus/grpc_decompression_budget",
            max_input_len=64,
        ),
        seeds,
    )
