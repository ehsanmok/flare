"""Property: RFC 7692 §7.1.2 ``negotiate_permessage_deflate`` window-bits rules.

For any ``server_max_window_bits`` and ``client_max_window_bits`` offer:
- ``server_max_window_bits != 15`` (or missing/malformed) MUST decline.
- ``client_max_window_bits`` in 8..15 MUST be honoured (never silently raised
  to 15); values outside 8..15 or malformed MUST decline.

Run:
    pixi run -e fuzz prop-ws-pmd-negotiation
"""

from mozz import FuzzConfig, fuzz

from std.collections import List

from flare.ws.extensions import negotiate_permessage_deflate, parse_extensions
from flare.ws.permessage_deflate import PermessageDeflateConfig


def _check(cond: Bool, msg: String) raises:
    if not cond:
        raise Error("assertion failed: " + msg)


def _run(data: List[UInt8]) raises:
    if len(data) < 3:
        return
    var cfg = PermessageDeflateConfig()
    cfg.enabled = True
    var mode = Int(data[0]) % 3

    if mode == 0:
        var smw = Int(data[1]) % 25
        var cmw = Int(data[2]) % 25
        var hdr = (
            String("permessage-deflate; server_max_window_bits=")
            + String(smw)
            + String("; client_max_window_bits=")
            + String(cmw)
        )
        var got = negotiate_permessage_deflate(parse_extensions(hdr), cfg)
        var want = (smw == 15) and (cmw >= 8 and cmw <= 15)
        _check(Bool(got) == want, "mismatch on " + hdr)
        if want:
            var neg = got.value()[1].copy()
            _check(neg.server_max_window_bits == 15, "smw != 15 on " + hdr)
            _check(
                neg.client_max_window_bits == cmw, "cmw not honoured on " + hdr
            )
    elif mode == 1:
        # Offer with only server_max_window_bits=bits (<15 must always decline).
        var smw = 8 + (Int(data[1]) % 7)  # 8..14
        var hdr = String(
            "permessage-deflate; server_max_window_bits="
        ) + String(smw)
        var got = negotiate_permessage_deflate(parse_extensions(hdr), cfg)
        _check(not Bool(got), "accepted unsupported smw: " + hdr)
    else:
        # Offer with only client_max_window_bits=bits (8..15 must be honoured).
        var cmw = 8 + (Int(data[1]) % 8)  # 8..15
        var hdr = String(
            "permessage-deflate; client_max_window_bits="
        ) + String(cmw)
        var got = negotiate_permessage_deflate(parse_extensions(hdr), cfg)
        _check(Bool(got), "rejected valid cmw: " + hdr)
        var neg = got.value()[1].copy()
        _check(neg.client_max_window_bits == cmw, "cmw overwritten on " + hdr)


def target(data: List[UInt8]) raises:
    try:
        _run(data)
    except e:
        var msg = String(e)
        if msg.startswith("assertion failed: "):
            raise Error(msg)
        raise Error("assertion failed: unexpected raise: " + msg)


def _seed(a: Int, b: Int, c: Int) -> List[UInt8]:
    var out = List[UInt8]()
    out.append(UInt8(a))
    out.append(UInt8(b))
    out.append(UInt8(c))
    return out^


def main() raises:
    var seeds = List[List[UInt8]]()
    seeds.append(_seed(0, 9, 12))
    seeds.append(_seed(0, 15, 10))
    seeds.append(_seed(1, 1, 0))
    seeds.append(_seed(2, 2, 0))
    var cfg = FuzzConfig(
        max_runs=50_000,
        seed=0,
        verbose=True,
        crash_dir=".mozz_crashes/prop_ws_pmd_negotiation",
        corpus_dir="fuzz/corpus/prop_ws_pmd_negotiation",
        max_input_len=16,
    )
    fuzz(target, cfg, seeds)
