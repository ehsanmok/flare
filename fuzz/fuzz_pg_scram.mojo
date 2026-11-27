"""Fuzz harness: ``flare.pg.scram`` server-first and server-final parsing.

Properties: no panic on arbitrary bytes (failures are ``PgError`` with
kind AUTH only); an accepted server-first always extends the client
nonce and yields a ``c=biws,r=<nonce>,p=`` client-final; a random
server-final (arbitrary bytes after a fixed valid server-first) is
always rejected with AUTH.

Run:
    pixi run -e fuzz fuzz-pg-scram
"""

from mozz import fuzz, FuzzConfig

from flare.pg import PgErrorKind
from flare.pg.scram import ScramClient

comptime _NONCE = "fyko+d2lbbFgONRv9qkxdawL"
comptime _SF = (
    "r=fyko+d2lbbFgONRv9qkxdawL3rfcNHYJY1ZVvWVs7j,s=QSXCR+Q6sek8bf92,i=4096"
)


def target_first(data: List[UInt8]) raises:
    var c = ScramClient("", "pencil", _NONCE)
    var accepted = True
    var kind = 0
    try:
        c.on_server_first(Span[UInt8, _](data))
    except e:
        accepted = False
        kind = e.kind
    if not accepted:
        if kind != PgErrorKind.AUTH:
            raise Error("server-first rejected with a non-AUTH kind")
        return
    var prefix = String("r=") + _NONCE
    var pb = prefix.as_bytes()
    for i in range(len(pb)):
        if data[i] != pb[i]:
            raise Error("accepted a nonce that does not extend the client's")
    var fin = List[UInt8]()
    c.client_final(fin)
    var s = String(unsafe_from_utf8=Span[UInt8, _](fin))
    if not s.startswith("c=biws,r=" + _NONCE) or s.find(",p=") < 0:
        raise Error("client-final shape")


def target_final(data: List[UInt8]) raises:
    var c = ScramClient("", "pencil", _NONCE)
    c.on_server_first(_SF.as_bytes())
    var kind = 0
    try:
        c.verify_server_final(Span[UInt8, _](data))
    except e:
        kind = e.kind
    if kind != PgErrorKind.AUTH:
        raise Error("a fuzzed server-final was not rejected with AUTH")


def target(data: List[UInt8]) raises:
    target_first(data)
    target_final(data)


def main() raises:
    print("[mozz] fuzzing flare.pg.scram...")
    var seeds = List[List[UInt8]]()
    seeds.append(List[UInt8]())
    seeds.append(
        List[UInt8](
            (
                "r=fyko+d2lbbFgONRv9qkxdawL3rfcNHYJY1ZVvWVs7j,"
                "s=QSXCR+Q6sek8bf92,i=4096"
            ).as_bytes()
        )
    )
    seeds.append(
        List[UInt8]("v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=".as_bytes())
    )
    seeds.append(List[UInt8]("e=invalid-proof".as_bytes()))
    fuzz(
        target,
        FuzzConfig(
            max_runs=20_000,
            seed=0,
            verbose=True,
            crash_dir=".mozz_crashes/pg_scram",
            corpus_dir="fuzz/corpus/pg_scram",
            max_input_len=256,
        ),
        seeds,
    )
