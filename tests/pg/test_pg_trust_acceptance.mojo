"""G2b acceptance: opt-in acceptance of passwordless (``trust``) servers.

Locked acceptance tests, written before the fix. There is no API sketch,
so these tests fix the API (owner decision 2026-11-29, in the spirit of
libpq's ``require_auth``):

- ``PgConfig(..., allow_trust: Bool = False)``: a keyword argument and a
  field of the same name.
- ``PgSession(user, password, database, tls, max_result_bytes,
  client_nonce, allow_trust: Bool = False)``: a trailing, defaulted
  keyword, so every existing six-argument call keeps compiling.

Everything is driven through ``start`` / ``on_tls_ready`` / ``feed`` /
``state`` / ``reusable`` / ``begin`` with scripted server bytes and the real
SCRAM server of ``flare.testing.pg_backend``. ``session_step`` and the
``ST_*`` node numbers are deliberately not used: how the fix routes the
trust path through the table is the builder's choice.

What is checked:

- default: AuthenticationOk at startup is ``AUTH`` (a downgrade);
- opt-in: AuthenticationOk at startup reaches idle with nothing written
  after the StartupMessage (no password bytes), and SELECT / UPDATE work;
- opt-in: cleartext (3), MD5 (5) and the other non-SASL methods are still
  ``AUTH``, with nothing written;
- opt-in: SCRAM still runs end to end when the server asks for it, and
  AuthenticationOk after SASL started (after R10, after R11) is still
  ``AUTH``; a wrong server signature is still ``AUTH``;
- opt-in edges: a malformed AuthenticationOk and a second one are refused;
  with TLS, trust is accepted only after ``on_tls_ready``;
- ``PgConfig``: off by default, settable, and ``PgPool`` accepts it;
- properties (seeded): every auth code at every pre-OK stage, both
  settings, against the expected table; random backend message streams
  never crash, never reach idle with the setting off, reach idle with it
  on only when the first message was an empty AuthenticationOk, and
  FAILED is absorbing.
"""

from std.testing import TestSuite, assert_equal, assert_false, assert_true

from flare.net import SocketAddr
from flare.pg import PgConfig, PgErrorKind, PgParams, PgPool
from flare.pg.session import PgSession
from flare.testing.pg_backend import (
    TEST_NONCE,
    TEST_PASSWORD,
    ScramServer,
    be_auth,
    be_command,
    be_empty,
    be_error,
    be_key_data,
    be_msg,
    be_param,
    be_ready,
    be_row_description,
    be_sasl_mechanisms,
    be_text_row,
    idle_session,
)


# ── Helpers ─────────────────────────────────────────────────────────────────


def _sess(
    trust: Bool,
    tls: Bool = False,
    password: String = TEST_PASSWORD,
    out s: PgSession,
):
    s = PgSession(
        "app", password, "appdb", tls, 1 << 20, TEST_NONCE, allow_trust=trust
    )


def _push(
    mut s: PgSession,
    mut pend: List[UInt8],
    chunk: List[UInt8],
    mut out: List[UInt8],
) -> Int:
    """Append ``chunk`` to the driver's pending bytes and feed until the
    session needs more. Returns 0 or the raised ``PgErrorKind``."""
    pend.extend(Span[UInt8, _](chunk))
    try:
        while len(pend) > 0:
            var n = s.feed(Span[UInt8, _](pend), out)
            if n == 0:
                break
            var rest = List[UInt8](capacity=len(pend) - n)
            for i in range(n, len(pend)):
                rest.append(pend[i])
            pend = rest^
    except e:
        return e.kind
    return 0


def _feed(mut s: PgSession, data: List[UInt8], mut out: List[UInt8]) -> Int:
    var pend = List[UInt8]()
    return _push(s, pend, data, out)


def _tail() -> List[UInt8]:
    """What follows AuthenticationOk on a real server."""
    var m = List[UInt8]()
    be_param("client_encoding", "UTF8", m)
    be_param("server_version", "18.0", m)
    be_param("is_superuser", "off", m)
    be_key_data(m)
    be_ready("I", m)
    return m^


def _ok_tail() -> List[UInt8]:
    var m = List[UInt8]()
    be_auth(0, "", m)
    m.extend(Span[UInt8, _](_tail()))
    return m^


def _idle_value() raises -> Int:
    var s = idle_session()
    assert_true(s.reusable(), "reference idle session")
    return s.state()


def _failed_value() -> Int:
    var s = _sess(False)
    var out = List[UInt8]()
    s.start(out)
    var m = List[UInt8]()
    be_empty("X", m)
    _ = _feed(s, m, out)
    return s.state()


def _started(trust: Bool, out s: PgSession):
    s = _sess(trust)
    var out = List[UInt8]()
    s.start(out)


def _trusted_idle(out s: PgSession) raises:
    s = _started(True)
    var out = List[UInt8]()
    assert_equal(_feed(s, _ok_tail(), out), 0, "trust refused with opt-in")
    assert_equal(len(out), 0, "nothing is sent for trust")
    assert_true(s.reusable(), "idle after trust")


# Pre-OK stages, by what the server has sent so far.
comptime _AT_STARTUP = 0  # nothing
comptime _AT_SASL_CONT = 1  # R(10): client-first sent, waiting for R(11)
comptime _AT_SASL_FINAL = 2  # R(11): client-final sent, waiting for R(12)
comptime _AT_AWAIT_OK = 3  # R(12) verified: waiting for R(0)


def _at(
    trust: Bool,
    stage: Int,
    mut srv: ScramServer,
    mut sent: List[UInt8],
    out s: PgSession,
) raises:
    """A fresh session driven through a real SCRAM exchange to ``stage``;
    ``sent`` is the last message the session wrote."""
    s = _started(trust)
    sent.clear()
    if stage == _AT_STARTUP:
        return
    var m = List[UInt8]()
    be_sasl_mechanisms(m)
    assert_equal(_feed(s, m, sent), 0, "R(10) refused")
    assert_true(len(sent) > 0, "SASLInitialResponse sent")
    if stage == _AT_SASL_CONT:
        return
    m.clear()
    srv.on_initial(Span[UInt8, _](sent), m)
    sent.clear()
    assert_equal(_feed(s, m, sent), 0, "R(11) refused")
    assert_true(len(sent) > 0, "SASLResponse sent")
    if stage == _AT_SASL_FINAL:
        return
    m.clear()
    srv.on_final(Span[UInt8, _](sent), m)
    sent.clear()
    assert_equal(_feed(s, m, sent), 0, "R(12) refused")
    assert_equal(len(sent), 0, "nothing sent after the server signature")


def _at(trust: Bool, stage: Int, out s: PgSession) raises:
    var srv = ScramServer(TEST_PASSWORD)
    var sent = List[UInt8]()
    s = _at(trust, stage, srv, sent)


def _refused(
    mut s: PgSession, data: List[UInt8], want: Int, what: String
) raises:
    var out = List[UInt8]()
    var k = _feed(s, data, out)
    assert_equal(k, want, what)
    assert_equal(s.state(), _failed_value(), what + ": session FAILED")
    assert_equal(len(out), 0, what + ": nothing sent")
    assert_false(s.reusable(), what)


def _select_reply(parse: Bool) -> List[UInt8]:
    var m = List[UInt8]()
    if parse:
        be_empty("1", m)
    be_empty("2", m)
    be_row_description(["id", "name", "price"], m)
    be_text_row(["1", "widget", "250"], m)
    be_command("SELECT 1", m)
    be_ready("I", m)
    return m^


def _update_reply() -> List[UInt8]:
    var m = List[UInt8]()
    be_empty("1", m)
    be_empty("2", m)
    be_empty("n", m)
    be_command("UPDATE 1", m)
    be_ready("I", m)
    return m^


# ── Default: trust is a downgrade ───────────────────────────────────────────


def test_default_refuses_trust() raises:
    var s = _started(False)
    _refused(s, _ok_tail(), PgErrorKind.AUTH, "default: R(0) at startup")
    # the same with an explicit False
    var e = _sess(False)
    var out = List[UInt8]()
    e.start(out)
    _refused(e, _ok_tail(), PgErrorKind.AUTH, "allow_trust=False: R(0)")
    # and the six-argument constructor is unchanged
    var six = PgSession("app", TEST_PASSWORD, "appdb", False, 8192, TEST_NONCE)
    six.start(out)
    _refused(six, _ok_tail(), PgErrorKind.AUTH, "six-argument: R(0)")


# ── Opt-in: trust reaches idle, statements work ─────────────────────────────


def test_opt_in_trust_select_and_update() raises:
    var s = _trusted_idle()
    var out = List[UInt8]()
    var p = PgParams()
    p.add(1)
    s.begin(0, "SELECT id, name, price FROM items WHERE id = $1", p, out)
    assert_true(len(out) > 0, "statement sent")
    assert_equal(_feed(s, _select_reply(True), out), 0, "SELECT reply")
    var r = s.take_result()
    assert_equal(r.rows(), 1)
    assert_equal(r.int(0, 0), 1)
    assert_equal(String(r.text(0, 1)), "widget")
    assert_equal(r.int(0, 2), 250)
    assert_true(s.reusable(), "reusable after SELECT")
    out.clear()
    var u = PgParams()
    u.add(777)
    u.add(2)
    s.begin(1, "UPDATE items SET price = $1 WHERE id = $2", u, out)
    assert_equal(_feed(s, _update_reply(), out), 0, "UPDATE reply")
    assert_equal(s.take_result().rows_affected(), 1)
    assert_true(s.reusable(), "reusable after UPDATE")
    # statement 0 is prepared on this connection: no second Parse
    out.clear()
    var p2 = PgParams()
    p2.add(1)
    s.begin(0, "SELECT id, name, price FROM items WHERE id = $1", p2, out)
    assert_equal(_feed(s, _select_reply(False), out), 0, "reused statement")
    assert_equal(s.take_result().int(0, 2), 250)


def test_opt_in_trust_with_empty_password() raises:
    var s = _sess(True, password="")
    var out = List[UInt8]()
    s.start(out)
    out.clear()
    assert_equal(_feed(s, _ok_tail(), out), 0)
    assert_equal(len(out), 0)
    assert_true(s.reusable())


def test_opt_in_trust_split_at_every_byte() raises:
    """AuthenticationOk and the startup tail arriving one byte at a time."""
    var whole = _ok_tail()
    var s = _started(True)
    var pend = List[UInt8]()
    var out = List[UInt8]()
    for i in range(len(whole)):
        var one = List[UInt8]()
        one.append(whole[i])
        assert_equal(_push(s, pend, one, out), 0, "byte " + String(i))
        if i + 1 < len(whole):
            assert_false(s.reusable(), "idle before ReadyForQuery")
    assert_true(s.reusable())
    assert_equal(len(pend), 0)
    assert_equal(len(out), 0)


# ── Opt-in: refused methods stay refused ────────────────────────────────────


def test_opt_in_still_refuses_cleartext_and_md5() raises:
    var s = _started(True)
    var m = List[UInt8]()
    be_auth(3, "", m)
    _refused(s, m, PgErrorKind.AUTH, "opt-in: cleartext R(3)")
    var s5 = _started(True)
    m.clear()
    be_auth(5, "salt", m)
    _refused(s5, m, PgErrorKind.AUTH, "opt-in: MD5 R(5)")
    # the password request followed by a would-be OK is still refused at
    # the first message: the OK is never reached
    var s3 = _started(True)
    m.clear()
    be_auth(3, "", m)
    m.extend(Span[UInt8, _](_ok_tail()))
    _refused(s3, m, PgErrorKind.AUTH, "opt-in: cleartext then OK")


def test_opt_in_still_refuses_other_methods() raises:
    # 2 Kerberos V5, 6 SCM credential, 7 GSS, 8 GSS continue, 9 SSPI
    for code in [2, 6, 7, 8, 9]:
        var s = _started(True)
        var m = List[UInt8]()
        be_auth(code, "", m)
        _refused(s, m, PgErrorKind.AUTH, "opt-in: R(" + String(code) + ")")


def test_opt_in_refuses_sasl_without_scram() raises:
    var s = _started(True)
    var b = List[UInt8]()
    for v in [0, 0, 0, 10]:
        b.append(UInt8(v))
    b.extend("SCRAM-SHA-256-PLUS".as_bytes())
    b.append(0)
    b.append(0)
    var m = List[UInt8]()
    be_msg("R", b, m)
    _refused(s, m, PgErrorKind.AUTH, "opt-in: only SCRAM-SHA-256-PLUS")


# ── Opt-in: SCRAM is unchanged when the server asks for it ──────────────────


def test_opt_in_scram_still_works() raises:
    var s = _at(True, _AT_AWAIT_OK)
    var out = List[UInt8]()
    assert_equal(_feed(s, _ok_tail(), out), 0, "R(0) after a verified R(12)")
    assert_true(s.reusable())


def test_opt_in_ok_mid_scram_is_refused() raises:
    """AuthenticationOk before the server signature was verified."""
    var a = _at(True, _AT_SASL_CONT)
    _refused(a, _ok_tail(), PgErrorKind.AUTH, "opt-in: R(0) after R(10)")
    var b = _at(True, _AT_SASL_FINAL)
    _refused(b, _ok_tail(), PgErrorKind.AUTH, "opt-in: R(0) after R(11)")
    # the same with the setting off (unchanged)
    var c = _at(False, _AT_SASL_FINAL)
    _refused(c, _ok_tail(), PgErrorKind.AUTH, "default: R(0) after R(11)")


def test_opt_in_bad_server_signature_is_refused() raises:
    var s = _at(True, _AT_SASL_FINAL)
    # a structurally valid server-final whose signature is all zero bytes
    var m = List[UInt8]()
    be_auth(12, "v=" + String("A") * 43 + "=", m)
    _refused(s, m, PgErrorKind.AUTH, "opt-in: wrong server signature")


def test_opt_in_wrong_password_scram_fails() raises:
    """The setting never turns a password the server rejects into a
    success: the server's FATAL 28P01 is AUTH."""
    var s = _at(True, _AT_SASL_FINAL)
    var m = List[UInt8]()
    be_error("E", "FATAL", "28P01", "password authentication failed", m)
    _refused(s, m, PgErrorKind.AUTH, "opt-in: FATAL 28P01")


# ── Opt-in edges ────────────────────────────────────────────────────────────


def test_opt_in_malformed_or_repeated_ok_is_refused() raises:
    var s = _started(True)
    var m = List[UInt8]()
    be_auth(0, "x", m)
    var out = List[UInt8]()
    var k = _feed(s, m, out)
    assert_true(k != 0, "R(0) with a body is refused")
    assert_equal(s.state(), _failed_value())
    assert_false(s.reusable())
    # a second AuthenticationOk after an accepted one
    var t = _started(True)
    m.clear()
    be_auth(0, "", m)
    be_auth(0, "", m)
    k = _feed(t, m, out)
    assert_true(k != 0, "second R(0) is refused")
    assert_equal(t.state(), _failed_value())
    # an auth request after an accepted trust
    var u = _started(True)
    m.clear()
    be_auth(0, "", m)
    be_sasl_mechanisms(m)
    k = _feed(u, m, out)
    assert_true(k != 0, "R(10) after trust is refused")
    assert_equal(u.state(), _failed_value())
    assert_equal(len(out), 0, "no SASL reply after trust")


def test_opt_in_trust_over_tls_only_after_handshake() raises:
    var s = _sess(True, tls=True)
    var out = List[UInt8]()
    s.start(out)
    assert_equal(len(out), 8, "SSLRequest only")
    var b = List[UInt8]()
    b.append(UInt8(ord("S")))
    assert_equal(_feed(s, b, out), 0)
    # before on_tls_ready the plaintext OK is refused
    var early = _sess(True, tls=True)
    var o2 = List[UInt8]()
    early.start(o2)
    _ = _feed(early, b, o2)
    o2.clear()
    var k = _feed(early, _ok_tail(), o2)
    assert_true(k != 0, "trust before the TLS handshake")
    assert_false(early.reusable())
    assert_equal(len(o2), 0)
    # after the handshake it is accepted
    out.clear()
    s.on_tls_ready(out)
    assert_true(len(out) > 0, "StartupMessage after the handshake")
    out.clear()
    assert_equal(_feed(s, _ok_tail(), out), 0)
    assert_equal(len(out), 0)
    assert_true(s.reusable())


# ── PgConfig ────────────────────────────────────────────────────────────────


def _cfg(trust: Bool) raises -> PgConfig:
    return PgConfig(
        addr=SocketAddr.parse("127.0.0.1:5432"),
        user="app",
        password="",
        database="app",
        allow_trust=trust,
    )


def test_pgconfig_allow_trust() raises:
    var d = PgConfig(
        addr=SocketAddr.parse("127.0.0.1:5432"),
        user="app",
        password="secret",
        database="app",
    )
    assert_false(d.allow_trust, "off by default")
    d.check()
    var t = _cfg(True)
    assert_true(t.allow_trust)
    t.check()
    var c = t.copy()
    assert_true(c.allow_trust, "copied")
    assert_false(_cfg(False).allow_trust)
    # a pool takes the setting (no I/O at construction)
    var pool = PgPool(_cfg(True))
    var stmt = pool.prepare("SELECT 1")
    var call = pool.call(stmt, PgParams())
    _ = call^
    assert_equal(pool.stats().opened, 0, "no connection before a poll")


# ── Properties ──────────────────────────────────────────────────────────────


struct _Rng(Movable):
    var x: UInt64

    def __init__(out self, seed: UInt64):
        self.x = seed | 1

    def next(mut self) -> Int:
        self.x ^= self.x << 13
        self.x ^= self.x >> 7
        self.x ^= self.x << 17
        return Int(self.x >> 1)

    def below(mut self, n: Int) -> Int:
        return self.next() % n


def _auth_msg(
    code: Int, stage: Int, mut srv: ScramServer, sent: List[UInt8]
) raises -> List[UInt8]:
    """R(code) with the body a real server would send for that code."""
    var m = List[UInt8]()
    if code == 10:
        be_sasl_mechanisms(m)
    elif code == 11 and stage == _AT_SASL_CONT:
        srv.on_initial(Span[UInt8, _](sent), m)
    elif code == 12 and stage == _AT_SASL_FINAL:
        srv.on_final(Span[UInt8, _](sent), m)
    elif code == 5:
        be_auth(5, "salt", m)
    elif code == 11 or code == 12:
        be_auth(code, "r=x,s=QQ==,i=4096", m)
    else:
        be_auth(code, "", m)
    return m^


def _expect(trust: Bool, stage: Int, code: Int) -> Int:
    """0: accepted; else the stage refuses it (AUTH for a downgrade)."""
    if stage == _AT_STARTUP:
        if code == 10:
            return 0
        if code == 0:
            return 0 if trust else PgErrorKind.AUTH
    elif stage == _AT_SASL_CONT:
        if code == 11:
            return 0
    elif stage == _AT_SASL_FINAL:
        if code == 12:
            return 0
    elif code == 0:
        return 0
    if code == 0 or code == 2 or code == 3 or code == 5:
        return PgErrorKind.AUTH
    if code >= 6 and code <= 9:
        return PgErrorKind.AUTH
    return -1  # refused, kind AUTH or PROTOCOL


def test_prop_auth_code_table() raises:
    # Every startup case is cheap; a SCRAM stage costs two PBKDF2 runs, so
    # those stages sweep the meaningful codes plus the extremes.
    var codes = List[Int]()
    for c in [-1, 1 << 16, 80877103, 0x7FFFFFFF, -2147483648]:
        codes.append(c)
    for c in range(13):
        codes.append(c)
    var rng = _Rng(0x6B2B)
    for _ in range(40):
        codes.append((rng.next() & 0xFFFFFFFF) - (1 << 31))
    for c in range(13, 21):
        codes.append(c)
    var failed = _failed_value()
    for trust in [False, True]:
        for stage in range(4):
            var n = len(codes) if stage == _AT_STARTUP else 18
            for i in range(n):
                var code = codes[i]
                var srv = ScramServer(TEST_PASSWORD)
                var sent = List[UInt8]()
                var s = _at(trust, stage, srv, sent)
                var msg = _auth_msg(code, stage, srv, sent)
                if code == 0:
                    msg.extend(Span[UInt8, _](_tail()))
                var out = List[UInt8]()
                var k = _feed(s, msg, out)
                var want = _expect(trust, stage, code)
                var what = (
                    "trust="
                    + String(trust)
                    + " stage="
                    + String(stage)
                    + " code="
                    + String(code)
                )
                if want == 0:
                    assert_equal(k, 0, what + ": accepted")
                    assert_true(s.state() != failed, what)
                    if code == 0:
                        assert_true(s.reusable(), what + ": idle")
                elif want > 0:
                    assert_equal(k, want, what)
                    assert_equal(s.state(), failed, what)
                else:
                    assert_true(
                        k == PgErrorKind.AUTH or k == PgErrorKind.PROTOCOL,
                        what + ": refused",
                    )
                    assert_equal(s.state(), failed, what)
                if want != 0:
                    assert_false(s.reusable(), what)
                    assert_equal(len(out), 0, what + ": nothing sent")


def _random_msg(mut rng: _Rng, mut m: List[UInt8]):
    var pick = rng.below(12)
    if pick == 0:
        be_auth(0, "", m)
    elif pick == 1:
        be_auth(rng.below(14), "", m)
    elif pick == 2:
        be_auth(0, "z", m)
    elif pick == 3:
        be_param("client_encoding", "UTF8" if rng.below(4) else "LATIN1", m)
    elif pick == 4:
        be_key_data(m)
    elif pick == 5:
        be_ready("I" if rng.below(4) else "T", m)
    elif pick == 6:
        be_error("N", "NOTICE", "00000", "hi", m)
    elif pick == 7:
        be_error("E", "FATAL", "28P01" if rng.below(2) else "57P01", "no", m)
    elif pick == 8:
        be_sasl_mechanisms(m)
    elif pick == 9:
        be_auth(11 + rng.below(2), "r=" + TEST_NONCE + "x,s=QQ==,i=4096", m)
    elif pick == 10:
        var b = List[UInt8]()
        for _ in range(rng.below(9)):
            b.append(UInt8(rng.below(256)))
        be_msg(chr(rng.below(128)), b, m)
    else:
        for _ in range(1 + rng.below(8)):
            m.append(UInt8(rng.below(256)))


def _is_empty_ok_first(m: List[UInt8]) -> Bool:
    if len(m) < 9 or m[0] != UInt8(ord("R")) or m[4] != 8:
        return False
    for i in [1, 2, 3, 5, 6, 7, 8]:
        if m[i] != 0:
            return False
    return True


def test_prop_random_streams_fail_closed() raises:
    var rng = _Rng(0xF1A2E)
    var idle = _idle_value()
    var failed = _failed_value()
    var reached = 0
    for it in range(3000):
        var trust = (it & 1) == 1
        var s = _started(trust)
        var stream = List[UInt8]()
        var extra = 1 + rng.below(6)
        if rng.below(3) == 0:
            stream.extend(Span[UInt8, _](_ok_tail()))
            extra = rng.below(3)
        for _ in range(extra):
            _random_msg(rng, stream)
        var pend = List[UInt8]()
        var out = List[UInt8]()
        var pos = 0
        var k = 0
        var what = "iteration " + String(it) + " trust=" + String(trust)
        var seen_idle = False
        while pos < len(stream) and k == 0:
            var n = min(len(stream) - pos, 1 + rng.below(16))
            var chunk = List[UInt8](capacity=n)
            for i in range(pos, pos + n):
                chunk.append(stream[i])
            pos += n
            k = _push(s, pend, chunk, out)
            if s.state() == idle:
                seen_idle = True
        if seen_idle:
            assert_true(trust, what + ": idle without SCRAM and without opt-in")
            assert_true(
                _is_empty_ok_first(stream),
                what + ": idle without an empty AuthenticationOk first",
            )
            assert_equal(len(out), 0, what + ": nothing sent on the trust path")
            reached += 1
        if k != 0:
            assert_equal(s.state(), failed, what + ": a raise leaves FAILED")
            assert_true(_feed(s, _ok_tail(), out) != 0, what)
            assert_equal(s.state(), failed, what + ": FAILED is absorbing")
            assert_false(s.reusable(), what)
    assert_true(reached > 0, "the opt-in path was exercised")


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
