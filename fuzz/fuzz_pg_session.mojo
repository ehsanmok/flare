"""Fuzz harness: arbitrary server bytes into ``flare.pg.session.PgSession``.

The first input byte picks the state the session starts from (the SSL
reply, startup, mid-SCRAM, idle, or a statement with and without Parse);
the nonce is fixed, so every run is deterministic. The rest is fed as the
server's bytes, in chunks whose sizes also come from the input.
Properties:

1. ``feed`` consumes between 0 and ``len(data)`` bytes and fails only
   with ``PgError``; no panic, no out-of-bounds read.
2. Any error but a statement's ``SERVER`` leaves the session FAILED, and
   FAILED is absorbing: later bytes change nothing and produce no output.
3. A result is only ever returned within ``max_result_bytes``.
4. Output is produced only by the SASL steps.
5. A session started at STARTUP reaches IDLE only with ``allow_trust``
   (selectors 6 and 7), an empty AuthenticationOk as the first message,
   and no output.

Run:
    pixi run -e fuzz fuzz-pg-session
"""

from mozz import fuzz, FuzzConfig

from flare.pg import PgErrorKind, PgParams
from flare.pg.session import (
    PgSession,
    ST_BUSY,
    ST_FAILED,
    ST_IDLE,
    ST_SASL_CONT,
    ST_STARTUP,
)
from flare.testing.pg_backend import (
    TEST_NONCE,
    TEST_PASSWORD,
    be_command,
    be_empty,
    be_error,
    be_ready,
    be_ready_tail,
    be_row_description,
    be_sasl_mechanisms,
    be_text_row,
    busy_session,
    feed_all,
    idle_session,
)

comptime _MAX = 8192


def _start(which: Int, out s: PgSession) raises:
    """The session in one of six states (the cheap ones more often: the
    states after SCRAM cost one PBKDF2 each)."""
    var out = List[UInt8]()
    if which < 3:
        s = PgSession("app", TEST_PASSWORD, "db", which == 0, _MAX, TEST_NONCE)
        s.start(out)
        if which == 2:
            var m = List[UInt8]()
            be_sasl_mechanisms(m)
            out.clear()
            _ = feed_all(s, m, out)
    elif which == 3:
        s = idle_session(_MAX)
    elif which == 4:
        s = busy_session(0, _MAX)
    else:
        # a second statement on the connection: no Parse, so
        # BindComplete comes first
        s = busy_session(0, _MAX)
        var m = List[UInt8]()
        be_empty("1", m)
        be_empty("2", m)
        be_empty("n", m)
        be_command("UPDATE 1", m)
        be_ready("I", m)
        _ = feed_all(s, m, out)
        var p = PgParams()
        p.add(1)
        s.begin(0, "SELECT $1", p, out)


def target(data: List[UInt8]) raises:
    if len(data) < 2:
        return
    var which = Int(data[0]) % 8
    var trust = which > 5
    var s: PgSession
    if trust:
        s = PgSession(
            "app",
            TEST_PASSWORD,
            "db",
            False,
            _MAX,
            TEST_NONCE,
            allow_trust=True,
        )
        var o = List[UInt8]()
        s.start(o)
    else:
        s = _start(which)
    var from_startup = s.state() == ST_STARTUP
    var from_sasl = from_startup or s.state() == ST_SASL_CONT
    var out = List[UInt8]()
    var pend = List[UInt8]()
    var fed = List[UInt8]()
    var failed = False
    var out_at_failure = 0
    var i = 1
    while i < len(data):
        var n = 1 + Int(data[i]) % 48
        i += 1
        var end = min(i + n, len(data))
        pend.extend(Span[UInt8, _](data)[i:end])
        fed.extend(Span[UInt8, _](data)[i:end])
        i = end
        var was_busy = s.state() == ST_BUSY
        var kind = 0
        var used = 0
        try:
            used = feed_all(s, pend, out)
        except e:
            kind = e.kind
        if used < 0 or used > len(pend):
            raise Error("feed consumed outside the buffer")
        if used > 0:
            var rest = List[UInt8]()
            rest.extend(Span[UInt8, _](pend)[used:])
            pend = rest^
        if failed:
            if s.state() != ST_FAILED or kind == 0:
                raise Error("FAILED is not absorbing")
            if len(out) != out_at_failure:
                raise Error("output after a failure")
        elif kind != 0 and kind != PgErrorKind.SERVER:
            if s.state() != ST_FAILED:
                raise Error("an error did not leave the session FAILED")
            failed = True
            out_at_failure = len(out)
        if len(out) > 0 and not from_sasl:
            raise Error("output outside the SASL exchange")
        if from_startup and s.state() == ST_IDLE:
            # SCRAM cannot complete without the password, so idle from
            # STARTUP is the trust path: opt-in, an empty
            # AuthenticationOk first, nothing written.
            if not trust or len(out) != 0 or not _empty_ok_first(fed):
                raise Error("idle from STARTUP without the trust path")
            return
        if was_busy and s.state() == ST_IDLE and kind == 0:
            var res = s.take_result()
            var total = 0
            for r in range(res.rows()):
                for c in range(res.columns()):
                    if not res.is_null(r, c):
                        total += len(res.bytes(r, c))
            if total > _MAX:
                raise Error("result over max_result_bytes")
            return  # the exchange is over


def _empty_ok_first(m: List[UInt8]) -> Bool:
    """``m`` starts with ``R``, length 8, auth code 0."""
    if len(m) < 9 or m[0] != UInt8(ord("R")) or m[4] != 8:
        return False
    for i in [1, 2, 3, 5, 6, 7, 8]:
        if m[i] != 0:
            return False
    return True


def _seed(which: Int, msgs: List[UInt8]) -> List[UInt8]:
    """``msgs`` as one input, fed in 48-byte chunks."""
    var o = List[UInt8]()
    o.append(UInt8(which))
    var i = 0
    while i < len(msgs):
        o.append(47)
        var end = min(i + 48, len(msgs))
        o.extend(Span[UInt8, _](msgs)[i:end])
        i = end
    return o^


def main() raises:
    print("[mozz] fuzzing flare.pg.session...")
    var seeds = List[List[UInt8]]()
    var sel = List[UInt8]()
    be_empty("1", sel)
    be_empty("2", sel)
    be_row_description(["id", "name"], sel)
    be_text_row(["1", "widget"], sel)
    be_command("SELECT 1", sel)
    be_ready("I", sel)
    seeds.append(_seed(4, sel))
    var upd = List[UInt8]()
    be_empty("2", upd)
    be_empty("n", upd)
    be_command("UPDATE 1", upd)
    be_ready("I", upd)
    seeds.append(_seed(5, upd))
    var err = List[UInt8]()
    be_empty("1", err)
    be_error("E", "ERROR", "22P02", "bad", err)
    be_error("N", "NOTICE", "00000", "note", err)
    be_ready("I", err)
    seeds.append(_seed(4, err))
    var sasl = List[UInt8]()
    be_sasl_mechanisms(sasl)
    seeds.append(_seed(1, sasl))
    seeds.append(_seed(0, List[UInt8]("S".as_bytes())))
    seeds.append(_seed(0, List[UInt8]("N".as_bytes())))
    seeds.append(_seed(3, sel))
    var trust = List[UInt8]()
    be_ready_tail(trust)
    seeds.append(_seed(6, trust))
    seeds.append(_seed(1, trust))
    fuzz(
        target,
        FuzzConfig(
            max_runs=30_000,
            seed=0,
            verbose=True,
            crash_dir=".mozz_crashes/pg_session",
            corpus_dir="fuzz/corpus/pg_session",
            max_input_len=512,
        ),
        seeds,
    )
