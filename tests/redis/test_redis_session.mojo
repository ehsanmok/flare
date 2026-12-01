"""The line helpers between the RESP decoder and the reply table.

``is_ok_line`` decides ``is_ok``, ``is_auth_code`` decides ``auth_code``
and ``error_code_len`` bounds the one server-derived field of a
``RedisError``. ``reply_accept`` and ``conn_end_clean`` themselves are
covered cell by cell in ``test_redis_client.mojo``.
"""

from std.testing import TestSuite, assert_equal, assert_false, assert_true

from flare.redis.session import (
    MAX_CODE,
    error_code_len,
    is_auth_code,
    is_ok_line,
)


def _rep(c: String, n: Int) -> String:
    var s = String()
    for _ in range(n):
        s += c
    return s^


def _ok(s: String) -> Bool:
    return is_ok_line(s.as_bytes())


def _code(s: String) -> Int:
    return error_code_len(s.as_bytes())


def _auth(s: String) -> Bool:
    return is_auth_code(s.as_bytes())


def test_is_ok_line_is_exact() raises:
    assert_true(_ok("OK"))
    for s in ["", "O", "ok", "Ok", "OKAY", "OK ", " OK", "KO", "QUEUED"]:
        assert_false(_ok(String(s)), "not OK: '" + String(s) + "'")


def test_error_code_is_the_first_upper_case_word() raises:
    assert_equal(_code("ERR unknown command"), 3)
    assert_equal(_code("WRONGTYPE Operation against a key"), 9)
    assert_equal(_code("OOM"), 3, "a code that ends the line")
    assert_equal(_code(""), 0)
    assert_equal(_code(" ERR leading space"), 0)
    assert_equal(_code("Err mixed case"), 0)
    assert_equal(_code("err lower case"), 0)
    assert_equal(_code("ERR1 a digit"), 0)
    assert_equal(_code("ERR-X punctuation"), 0)
    assert_equal(_code("ERR\tx a tab is not a separator"), 0)
    var bytes = List[UInt8]("ERR".as_bytes())
    bytes.append(0xC3)
    assert_equal(error_code_len(Span[UInt8, _](bytes)), 0, "a non-ASCII byte")


def test_error_code_is_capped() raises:
    assert_equal(MAX_CODE, 32)
    assert_equal(_code(_rep("A", 32)), 32)
    assert_equal(_code(_rep("A", 32) + " text"), 32)
    assert_equal(_code(_rep("A", 33)), 0, "33 letters is not a code")
    assert_equal(_code(_rep("A", 33) + " text"), 0)
    assert_equal(_code(_rep("A", 2000)), 0)


def test_auth_codes_are_exact() raises:
    assert_true(_auth("NOAUTH Authentication required."))
    assert_true(_auth("NOAUTH"))
    assert_true(_auth("WRONGPASS invalid username-password pair"))
    for s in [
        "",
        "ERR NOAUTH is not the code here",
        "NOAUTHX Authentication required.",
        "NOAUT",
        "noauth Authentication required.",
        " NOAUTH leading space",
        "WRONGPASSWORD",
        "NOPERM this user has no permissions",
        "OOM command not allowed",
    ]:
        assert_false(_auth(String(s)), "not an auth code: '" + String(s) + "'")


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
