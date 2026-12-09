"""Fuzz harness: ``Accept-Encoding`` negotiation.

Feeds arbitrary bytes (each mapped to a code point, as a decoded field
value can carry; non-ASCII ones become two-byte sequences) to
``negotiate_encoding`` for both brotli settings and checks:

- the coding is ``br``, ``gzip`` or ``identity``, and the weight is in
  0..1000;
- ``br`` is never picked with brotli off;
- a weight of 0 always comes with ``identity``;
- the single-pass weights ``FileServer`` reuses give the same pick as
  ``negotiate_encoding``.

Run:
    pixi run --environment fuzz fuzz-accept-encoding
"""

from mozz import fuzz, FuzzConfig
from flare.http.middleware import (
    _accept_encoding_weights,
    _pick_encoding,
    negotiate_encoding,
)


def target_accept_encoding(data: List[UInt8]) raises:
    """Fuzz target: negotiate over arbitrary header bytes."""
    var s = String(capacity_bytes=len(data) * 2)
    for b in data:
        s += chr(Int(b))
    var w = _accept_encoding_weights(s)
    for brotli in [True, False]:
        var p = negotiate_encoding(s, brotli)
        if (
            p.encoding != "br"
            and p.encoding != "gzip"
            and p.encoding != "identity"
        ):
            raise Error("unknown coding")
        if p.quality < 0 or p.quality > 1000:
            raise Error("weight out of range")
        if not brotli and p.encoding == "br":
            raise Error("br picked with brotli off")
        if p.quality == 0 and p.encoding != "identity":
            raise Error("refused coding picked")
        if len(data) > 0:
            var q = _pick_encoding(w, brotli)
            if q.encoding != p.encoding or q.quality != p.quality:
                raise Error("weights disagree with negotiate_encoding")


def main() raises:
    print("[mozz] fuzzing Accept-Encoding negotiation\n")

    def _b(s: StringLiteral) -> List[UInt8]:
        var b = s.as_bytes()
        var out = List[UInt8](capacity=len(b))
        for i in range(len(b)):
            out.append(b[i])
        return out^

    var seeds = List[List[UInt8]]()
    seeds.append(_b("br;q=1, gzip;q=0.8"))
    seeds.append(_b("gzip, deflate, br, zstd"))
    seeds.append(_b("*;q=0.1, identity;q=0"))
    seeds.append(_b("GZIP;Q=0.001, br;q=0"))
    seeds.append(_b("gzip;q=0.5;q=0.9, br;q=abc"))
    seeds.append(_b(" \t\x0b,\x0c;q=,;=q, \x1cbr\x1e"))
    seeds.append(_b(",,,"))
    seeds.append(_b(""))
    seeds.append(_b("\x00\x80\xff;q=0."))

    fuzz(
        target_accept_encoding,
        FuzzConfig(
            max_runs=200_000,
            seed=0,
            verbose=True,
            crash_dir=".mozz_crashes/accept_encoding",
            max_input_len=512,
        ),
        seeds,
    )
