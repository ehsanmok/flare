"""Benchmark: HPACK Huffman decode -- scalar vs fast table.

RFC 7541 Appendix B canonical Huffman is the wire compression
format for HPACK and QPACK string literals. The scalar decoder
tries code lengths 5..30 one at a time, each an O(1) canonical
lookup; the fast decoder resolves codes of length <= 8 in a single
256-entry table lookup (covering most ASCII) and handles the rarer
codes of 9..30 bits separately.

This bench measures the two paths side by side at four
representative input sizes, plus two header-shaped cases:

* 16  B -- short header value; even with the table-build cost
  the fast path should beat scalar by ~3x.
* 256 B -- typical h2 header value; fast path scales linearly.
* 4 KB -- large header bag (concatenated cookie / set-cookie).
* 64 KB -- pathological header (long opaque token).
* 64 short strings of 8..40 B -- one request's worth of header
  names and values, each decoded by its own call, as HPACK and
  QPACK do.
* 1 KB of punctuation and high bytes -- every symbol has a code of
  11 bits or more, so every symbol takes the long-code path.

Usage:
    pixi run bench-huffman
"""

from std.benchmark import (
    Bench,
    BenchConfig,
    BenchId,
    Bencher,
    BenchMetric,
    ThroughputMeasure,
    keep,
)

from flare.http.hpack_huffman import huffman_decode, huffman_encode
from flare.http.hpack_huffman_simd import huffman_decode_simd


def _alloc_pattern(n: Int) -> List[UInt8]:
    var out = List[UInt8](capacity=n)
    for i in range(n):
        out.append(UInt8(0x20 + (i % 0x5E)))
    return out^


def _encode(input: List[UInt8]) -> List[UInt8]:
    var out = List[UInt8]()
    huffman_encode(Span[UInt8, _](input), out)
    return out^


def _bench_scalar_16(mut b: Bencher):
    var raw = _alloc_pattern(16)
    var enc = _encode(raw)

    def call_fn() {imm enc}:
        var out = List[UInt8]()
        try:
            huffman_decode(Span[UInt8, _](enc), out)
        except:
            pass
        keep(len(out))

    b.iter(call_fn)


def _bench_simd_16(mut b: Bencher):
    var raw = _alloc_pattern(16)
    var enc = _encode(raw)

    def call_fn() {imm enc}:
        var out = List[UInt8]()
        try:
            huffman_decode_simd(Span[UInt8, _](enc), out)
        except:
            pass
        keep(len(out))

    b.iter(call_fn)


def _bench_scalar_256(mut b: Bencher):
    var raw = _alloc_pattern(256)
    var enc = _encode(raw)

    def call_fn() {imm enc}:
        var out = List[UInt8]()
        try:
            huffman_decode(Span[UInt8, _](enc), out)
        except:
            pass
        keep(len(out))

    b.iter(call_fn)


def _bench_simd_256(mut b: Bencher):
    var raw = _alloc_pattern(256)
    var enc = _encode(raw)

    def call_fn() {imm enc}:
        var out = List[UInt8]()
        try:
            huffman_decode_simd(Span[UInt8, _](enc), out)
        except:
            pass
        keep(len(out))

    b.iter(call_fn)


def _bench_scalar_4k(mut b: Bencher):
    var raw = _alloc_pattern(4096)
    var enc = _encode(raw)

    def call_fn() {imm enc}:
        var out = List[UInt8]()
        try:
            huffman_decode(Span[UInt8, _](enc), out)
        except:
            pass
        keep(len(out))

    b.iter(call_fn)


def _bench_simd_4k(mut b: Bencher):
    var raw = _alloc_pattern(4096)
    var enc = _encode(raw)

    def call_fn() {imm enc}:
        var out = List[UInt8]()
        try:
            huffman_decode_simd(Span[UInt8, _](enc), out)
        except:
            pass
        keep(len(out))

    b.iter(call_fn)


def _bench_scalar_64k(mut b: Bencher):
    var raw = _alloc_pattern(65536)
    var enc = _encode(raw)

    def call_fn() {imm enc}:
        var out = List[UInt8]()
        try:
            huffman_decode(Span[UInt8, _](enc), out)
        except:
            pass
        keep(len(out))

    b.iter(call_fn)


def _bench_simd_64k(mut b: Bencher):
    var raw = _alloc_pattern(65536)
    var enc = _encode(raw)

    def call_fn() {imm enc}:
        var out = List[UInt8]()
        try:
            huffman_decode_simd(Span[UInt8, _](enc), out)
        except:
            pass
        keep(len(out))

    b.iter(call_fn)


def _short_len(k: Int) -> Int:
    return 8 + (k * 7) % 33


def _short_strings() -> List[List[UInt8]]:
    var out = List[List[UInt8]]()
    for k in range(64):
        out.append(_encode(_alloc_pattern(_short_len(k))))
    return out^


def _bench_short_strings[simd: Bool](mut b: Bencher):
    var encs = _short_strings()

    def call_fn() {imm encs}:
        var out = List[UInt8](capacity=64)
        var total = 0
        for k in range(len(encs)):
            out.clear()
            try:
                comptime if simd:
                    huffman_decode_simd(Span[UInt8, _](encs[k]), out)
                else:
                    huffman_decode(Span[UInt8, _](encs[k]), out)
            except:
                pass
            total += len(out)
        keep(total)

    b.iter(call_fn)


def _long_code_pattern(n: Int) -> List[UInt8]:
    """Alternates punctuation (11..19-bit codes) with bytes >= 0x80
    (19..26-bit codes)."""
    var p = String("#$<>@[\\]^`{|}~").as_bytes()
    var out = List[UInt8](capacity=n)
    for i in range(n):
        if i % 2 == 0:
            out.append(p[(i // 2) % len(p)])
        else:
            out.append(UInt8(0x80 + (i % 0x80)))
    return out^


def _bench_long_codes[simd: Bool](mut b: Bencher):
    var enc = _encode(_long_code_pattern(1024))

    def call_fn() {imm enc}:
        var out = List[UInt8]()
        try:
            comptime if simd:
                huffman_decode_simd(Span[UInt8, _](enc), out)
            else:
                huffman_decode(Span[UInt8, _](enc), out)
        except:
            pass
        keep(len(out))

    b.iter(call_fn)


def main() raises:
    var m16 = List[ThroughputMeasure]()
    m16.append(ThroughputMeasure(BenchMetric.bytes, 16))
    var m256 = List[ThroughputMeasure]()
    m256.append(ThroughputMeasure(BenchMetric.bytes, 256))
    var m4k = List[ThroughputMeasure]()
    m4k.append(ThroughputMeasure(BenchMetric.bytes, 4096))
    var m64k = List[ThroughputMeasure]()
    m64k.append(ThroughputMeasure(BenchMetric.bytes, 65536))

    var bench = Bench(BenchConfig(max_iters=500))
    bench.bench_function(
        _bench_scalar_16, BenchId("huffman scalar", "  16 B"), m16
    )
    bench.bench_function(
        _bench_simd_16, BenchId("huffman simd  ", "  16 B"), m16
    )
    bench.bench_function(
        _bench_scalar_256, BenchId("huffman scalar", " 256 B"), m256
    )
    bench.bench_function(
        _bench_simd_256, BenchId("huffman simd  ", " 256 B"), m256
    )
    bench.bench_function(
        _bench_scalar_4k, BenchId("huffman scalar", "  4 KB"), m4k
    )
    bench.bench_function(
        _bench_simd_4k, BenchId("huffman simd  ", "  4 KB"), m4k
    )
    bench.bench_function(
        _bench_scalar_64k, BenchId("huffman scalar", " 64 KB"), m64k
    )
    bench.bench_function(
        _bench_simd_64k, BenchId("huffman simd  ", " 64 KB"), m64k
    )
    var short_bytes = 0
    for k in range(64):
        short_bytes += _short_len(k)
    var mshort = List[ThroughputMeasure]()
    mshort.append(ThroughputMeasure(BenchMetric.bytes, short_bytes))
    var mlong = List[ThroughputMeasure]()
    mlong.append(ThroughputMeasure(BenchMetric.bytes, 1024))
    bench.bench_function(
        _bench_short_strings[False],
        BenchId("huffman scalar", " 64 x short"),
        mshort,
    )
    bench.bench_function(
        _bench_short_strings[True],
        BenchId("huffman simd  ", " 64 x short"),
        mshort,
    )
    bench.bench_function(
        _bench_long_codes[False],
        BenchId("huffman scalar", "  1 KB long"),
        mlong,
    )
    bench.bench_function(
        _bench_long_codes[True], BenchId("huffman simd  ", "  1 KB long"), mlong
    )
    print(bench)
