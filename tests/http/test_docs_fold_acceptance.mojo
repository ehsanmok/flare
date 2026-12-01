"""G12 acceptance: the deferred-response and PostgreSQL pages live in the existing docs.

Locked, hermetic structure checks. The two pages added this release are
folded into the existing pages under ``docs/`` and deleted, and nothing in
the docs or the code that pointed at them names them any more. Their
content (limits, configuration, failure tables, the pg example) is found in
the remaining ``docs/*.md`` pages, read without the removed two.

The removed page names are built by concatenation so this file does not
itself reference them. Link and anchor resolution, the full no-content-lost
diff, the commit-message heading list, the snippet build and docs-build are
checked by the G12 e2e script.

Paths are relative to the repository root, which is where the test runner
and the e2e script run the binary from.
"""

from std.os import listdir
from std.os.path import exists
from std.testing import TestSuite, assert_false, assert_true


def _gone() -> List[String]:
    var out = List[String]()
    out.append(String("deferred") + ".md")
    out.append(String("pg") + ".md")
    return out^


def _read(path: String) raises -> String:
    assert_true(exists(path), String("missing file: ", path))
    with open(path, "r") as f:
        return f.read()


def _docs() raises -> String:
    """Every docs/*.md page except the two removed ones, concatenated."""
    var gone = _gone()
    var text = String()
    var n = 0
    for name in listdir("docs"):
        if not name.endswith(".md"):
            continue
        var skip = False
        for g in gone:
            if name == g:
                skip = True
        if skip:
            continue
        text += _read(String("docs/", name))
        text += "\n"
        n += 1
    assert_true(n >= 10, "expected the existing docs pages under docs/")
    return text^


def _require(text: String, needle: String) raises:
    assert_true(
        text.find(needle) >= 0,
        String("no existing docs page mentions `", needle, "`"),
    )


def test_removed_pages_are_gone() raises:
    for g in _gone():
        assert_false(
            exists(String("docs/", g)), String("docs/", g, " still exists")
        )


def test_no_page_or_source_names_the_removed_pages() raises:
    var files = List[String]()
    for name in listdir("docs"):
        if name.endswith(".md"):
            files.append(String("docs/", name))
    files.append("flare/http/deferred.mojo")
    files.append("flare/http/response.mojo")
    files.append("flare/pg/__init__.mojo")
    files.append("examples/advanced/db_gateway.mojo")
    files.append("tests/http/test_deferred_middleware.mojo")
    for f in files:
        if not exists(f):
            continue
        var text = _read(f)
        for g in _gone():
            assert_true(text.find(g) < 0, String(f, " still names ", g))


def test_deferred_limits_and_rules_are_kept() raises:
    var d = _docs()
    for needle in [
        "max_parked_per_conn",
        "max_parked_per_worker",
        "handler_timeout_ms",
        "16_384",
        "Retry-After: 1",
        "PEER_CLOSED",
        "REJECTED",
        "SHUTDOWN",
        "park_stats()",
        "stale_wakes",
        "Poll.woken()",
        "park.waker()",
        "is_deferred()",
        "PostHocDeadline",
        "max_header_size",
        "serve_cancellable",
        "H2cTestClient",
    ]:
        _require(d, needle)


def test_pg_configuration_and_limits_are_kept() raises:
    var d = _docs()
    for needle in [
        "max_result_bytes",
        "max_wait_ms",
        "max_waiters",
        "allow_trust",
        "sslmode=disable",
        "verify-full",
        "TlsConfig.insecure()",
        "PgErrorKind",
        "UNAVAILABLE",
        "PgPoolStats",
        "statement_timeout",
        "client_connection_check_interval",
        "idle_in_transaction_session_timeout",
        "SCRAM iterations accepted",
        "4096..100 000",
        "Columns per result",
        "1664",
        "65 535",
        "Kernels/PgPool.lean",
        "Kernels/PgSession.lean",
        "fuzz_pg_wire",
        "prop_pg_pool_ledger",
    ]:
        _require(d, needle)


def test_pg_example_program_is_kept() raises:
    var d = _docs()
    _require(d, "struct ItemQuery(Pending):")
    _require(d, 'pool.prepare("SELECT id, name FROM items WHERE id = $1")')
    _require(d, "srv.serve(GetItem(pool^, stmt), num_workers=8)")


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
