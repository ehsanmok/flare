"""``flare.pg.session``: what the locked acceptance test leaves open.

The SSLRequest reply byte sweep (S008), the contract of ``feed`` around a
statement error, statement and transaction state across reuse, the
exchange byte cap, and the accepted-message table at its absorbing nodes.
"""

from std.testing import TestSuite, assert_equal, assert_false, assert_true

from flare.pg import PgErrorKind, PgParams
from flare.pg.session import (
    PgSession,
    ST_AWAIT_OK,
    ST_AWAIT_READY,
    ST_BUSY,
    ST_FAILED,
    ST_IDLE,
    ST_NEW,
    ST_SASL_FINAL,
    ST_SSL_WAIT,
    ST_STARTUP,
    ST_TLS_HS,
    STEP_AUTH,
    STEP_PROTOCOL,
    STEP_UNAVAILABLE,
    session_accept,
    session_step,
)
from flare.testing.pg_backend import (
    TEST_NONCE,
    TEST_PASSWORD,
    be_auth,
    be_command,
    be_empty,
    be_error,
    be_ready,
    be_row_description,
    be_text_row,
    busy_session,
    feed_all,
    idle_session,
)


def _kind(mut s: PgSession, data: List[UInt8]) -> Int:
    var out = List[UInt8]()
    try:
        _ = feed_all(s, data, out)
    except e:
        return e.kind
    return 0


def _begin(mut s: PgSession, stmt: Int, mut out: List[UInt8]) -> Int:
    var p = PgParams()
    p.add(1)
    try:
        s.begin(stmt, "SELECT $1", p, out)
    except e:
        return e.kind
    return 0


def _tags(msgs: List[UInt8]) -> String:
    """The tags of the frontend messages in ``msgs``."""
    var s = String()
    var i = 0
    while i + 5 <= len(msgs):
        s += chr(Int(msgs[i]))
        i += 1 + (
            (Int(msgs[i + 1]) << 24)
            | (Int(msgs[i + 2]) << 16)
            | (Int(msgs[i + 3]) << 8)
            | Int(msgs[i + 4])
        )
    return s^


def _ok_reply(parse: Bool) -> List[UInt8]:
    var m = List[UInt8]()
    if parse:
        be_empty("1", m)
    be_empty("2", m)
    be_row_description(["v"], m)
    be_text_row(["7"], m)
    be_command("SELECT 1", m)
    be_ready("I", m)
    return m^


def test_ssl_reply_byte_sweep_fails_closed() raises:
    """Only 'S' continues; every other first byte fails the session and
    no StartupMessage is ever produced without ``on_tls_ready``."""
    for b in range(256):
        var s = PgSession("app", TEST_PASSWORD, "db", True, 8192, TEST_NONCE)
        var out = List[UInt8]()
        s.start(out)
        assert_equal(len(out), 8, "SSLRequest only")
        assert_equal(s.state(), ST_SSL_WAIT)
        var one = List[UInt8]()
        one.append(UInt8(b))
        var k = _kind(s, one)
        if b == ord("S"):
            assert_equal(k, 0)
            assert_equal(s.state(), ST_TLS_HS)
            # plaintext is still refused until the handshake is done
            assert_equal(_kind(s, _ok_reply(False)), PgErrorKind.PROTOCOL)
            continue
        var want = PgErrorKind.PROTOCOL
        if b == ord("N") or b == ord("E"):
            want = PgErrorKind.UNAVAILABLE
        assert_equal(k, want, "reply byte " + String(b))
        assert_equal(s.state(), ST_FAILED)
        s.on_tls_ready(out)
        assert_equal(len(out), 8, "no startup after a refused TLS reply")


def test_startup_needs_tls_ready_when_tls_is_set() raises:
    var s = PgSession("app", TEST_PASSWORD, "db", True, 8192, TEST_NONCE)
    var out = List[UInt8]()
    s.on_tls_ready(out)  # before start
    assert_equal(len(out), 0)
    assert_equal(s.state(), ST_FAILED)
    var plain = PgSession("app", TEST_PASSWORD, "db", False, 8192, TEST_NONCE)
    plain.start(out)
    var n = len(out)
    plain.on_tls_ready(out)  # no TLS was negotiated
    assert_equal(len(out), n)
    assert_equal(plain.state(), ST_FAILED)


def test_server_error_reports_its_consumed_bytes_on_the_next_feed() raises:
    var s = busy_session()
    var m = List[UInt8]()
    be_empty("1", m)
    be_error("E", "ERROR", "22P02", "bad input", m)
    be_ready("I", m)
    var out = List[UInt8]()
    var kind = 0
    var state = String()
    try:
        _ = s.feed(Span[UInt8, _](m), out)
    except e:
        kind = e.kind
        state = e.sqlstate
    assert_equal(kind, PgErrorKind.SERVER)
    assert_equal(state, "22P02")
    assert_true(s.reusable())
    assert_equal(s.feed(Span[UInt8, _](m), out), len(m), "consumed count")
    assert_equal(s.feed(Span[UInt8, _](List[UInt8]()), out), 0)
    # statement 0 got its ParseComplete before the error: no second Parse
    out.clear()
    assert_equal(_begin(s, 0, out), 0)
    assert_equal(_tags(out), "BDES")
    assert_equal(_kind(s, _ok_reply(False)), 0)
    assert_equal(s.take_result().int(0, 0), 7)


def test_failed_parse_is_sent_again() raises:
    var s = busy_session()
    var m = List[UInt8]()
    be_error("E", "ERROR", "42601", "syntax error", m)
    be_ready("I", m)
    assert_equal(_kind(s, m), PgErrorKind.SERVER)
    var out = List[UInt8]()
    assert_equal(s.feed(Span[UInt8, _](m), out), len(m))
    assert_equal(_begin(s, 0, out), 0)
    assert_equal(_tags(out), "PBDES", "no ParseComplete was seen")


def test_error_after_command_complete_is_a_server_error() raises:
    """A commit that fails at Sync arrives after CommandComplete."""
    var s = busy_session()
    var m = List[UInt8]()
    be_empty("1", m)
    be_empty("2", m)
    be_empty("n", m)
    be_command("UPDATE 1", m)
    be_error("E", "ERROR", "23503", "deferred constraint", m)
    be_ready("I", m)
    assert_equal(_kind(s, m), PgErrorKind.SERVER)
    assert_true(s.reusable())


def test_open_transaction_gives_a_result_but_no_reuse() raises:
    var s = busy_session()
    var m = List[UInt8]()
    be_empty("1", m)
    be_empty("2", m)
    be_empty("n", m)
    be_command("BEGIN", m)
    be_ready("T", m)
    assert_equal(_kind(s, m), 0)
    assert_equal(s.state(), ST_IDLE)
    assert_false(s.reusable(), "inside a transaction block")
    assert_equal(s.take_result().rows_affected(), -1)
    var out = List[UInt8]()
    assert_equal(_begin(s, 0, out), PgErrorKind.PROTOCOL)
    assert_equal(len(out), 0)


def test_bytes_after_ready_are_left_unconsumed() raises:
    var s = busy_session()
    var m = _ok_reply(True)
    var n = len(m)
    be_error("E", "FATAL", "57P01", "terminating", m)
    var out = List[UInt8]()
    assert_equal(s.feed(Span[UInt8, _](m), out), n, "stops at ReadyForQuery")
    assert_equal(s.take_result().rows(), 1)
    # fed again, the leftover is refused
    assert_equal(_kind(s, List[UInt8]("x".as_bytes())), PgErrorKind.PROTOCOL)
    assert_equal(s.state(), ST_FAILED)


def test_notices_count_against_the_exchange_cap() raises:
    var s = busy_session(0, 8192)
    var m = List[UInt8]()
    be_error("N", "NOTICE", "00000", String("n") * 900, m)
    var k = 0
    for _ in range(12):
        k = _kind(s, m)
        if k != 0:
            break
    assert_equal(k, PgErrorKind.LIMIT, "a notice flood must hit the cap")
    assert_equal(s.state(), ST_FAILED)
    # the count restarts with each statement
    var s2 = idle_session(8192)
    for _ in range(40):
        var out = List[UInt8]()
        assert_equal(_begin(s2, 0, out), 0)
        var r = List[UInt8]()
        be_error("N", "NOTICE", "00000", String("n") * 900, r)
        var body = _ok_reply(_tags(out) == "PBDES")
        r.extend(Span[UInt8, _](body))
        assert_equal(_kind(s2, r), 0)
        _ = s2.take_result()


def test_statement_index_bounds() raises:
    var s = idle_session()
    var out = List[UInt8]()
    assert_equal(_begin(s, -1, out), PgErrorKind.LIMIT)
    assert_equal(_begin(s, 256, out), PgErrorKind.LIMIT)
    assert_equal(len(out), 0)
    assert_equal(_begin(s, 255, out), 0)
    assert_equal(s.state(), ST_BUSY)


def test_table_absorbing_nodes_and_auth_gate() raises:
    for tag in range(256):
        for arg in [0, 8, 10, 11, 12, 73]:
            for node in [ST_NEW, ST_TLS_HS, ST_IDLE, ST_FAILED]:
                assert_equal(session_step(node, tag, arg), STEP_PROTOCOL)
    # AWAIT_READY is entered only by AuthenticationOk from AWAIT_OK,
    # which is entered only by SASLFinal from SASL_FINAL
    for node in range(17):
        for tag in range(256):
            for arg in [0, 10, 11, 12]:
                var next = session_step(node, tag, arg)
                if next == ST_AWAIT_READY and node != ST_AWAIT_READY:
                    assert_true(
                        node == ST_AWAIT_OK and tag == ord("R") and arg == 0
                    )
                if next == ST_AWAIT_OK:
                    assert_true(
                        node == ST_SASL_FINAL and tag == ord("R") and arg == 12
                    )
    assert_equal(session_step(ST_STARTUP, ord("R"), 0), STEP_AUTH, "trust")
    assert_equal(session_step(ST_STARTUP, ord("R"), 3), STEP_AUTH, "cleartext")
    assert_equal(session_step(ST_STARTUP, ord("E"), 0), STEP_UNAVAILABLE)


def test_ok_before_the_server_signature_is_auth() raises:
    var s = PgSession("app", TEST_PASSWORD, "db", False, 8192, TEST_NONCE)
    var out = List[UInt8]()
    s.start(out)
    assert_equal(s.state(), ST_STARTUP)
    var m = List[UInt8]()
    be_auth(0, "", m)
    assert_equal(_kind(s, m), PgErrorKind.AUTH)
    assert_equal(s.state(), ST_FAILED)


def test_trust_gate_differs_from_the_table_at_one_triple() raises:
    for node in range(17):
        for tag in range(256):
            for arg in [0, 3, 5, 8, 10, 11, 12, 73]:
                var step = session_step(node, tag, arg)
                assert_equal(session_accept(node, tag, arg, False), step)
                var on = session_accept(node, tag, arg, True)
                if node == ST_STARTUP and tag == ord("R") and arg == 0:
                    assert_equal(on, ST_AWAIT_READY)
                else:
                    assert_equal(on, step)


def test_trust_wipes_the_unused_password() raises:
    var s = PgSession(
        "app", TEST_PASSWORD, "db", False, 8192, TEST_NONCE, allow_trust=True
    )
    var out = List[UInt8]()
    s.start(out)
    assert_true(len(s._scram._password) > 0)
    var m = List[UInt8]()
    be_auth(0, "", m)
    out.clear()
    assert_equal(_kind(s, m), 0)
    assert_equal(len(out), 0)
    assert_equal(s.state(), ST_AWAIT_READY)
    assert_equal(len(s._scram._password), 0, "password outlives trust")


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
