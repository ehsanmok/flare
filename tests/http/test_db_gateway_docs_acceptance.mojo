"""G6 acceptance: docs and example for deferred responses, Postgres and the cache.

Locked, hermetic structure checks (no database needed, so this runs in the
CI aggregate). The behaviour of the example against a real postgres:18 and
the AOT build of every ``def main`` doc snippet are checked by the G6 e2e
script; this file pins what must exist for that run to mean anything:

- ``examples/advanced/db_gateway.mojo`` exists, is a runnable example with a
  ``main``, defers its handler (``defer(``), caches through ``SharedCache``,
  imports flare's Postgres client, and takes its database from the
  ``DATABASE_URL`` environment variable and its port from ``PORT``;
- it has an ``example-db-gateway`` pixi task naming that file;
- ``docs/features.md`` covers all three features (deferred responses with
  ``Pending``/``defer``, ``SharedCache``, Postgres);
- ``docs/cookbook.md`` covers all three and points at the new example.

Paths are relative to the repository root, which is where the test
runner and the e2e script run the binary from.
"""

from std.os.path import exists
from std.testing import TestSuite, assert_true

comptime EXAMPLE = "examples/advanced/db_gateway.mojo"


def _read(path: String) raises -> String:
    assert_true(exists(path), String("missing file: ", path))
    with open(path, "r") as f:
        return f.read()


def _has(text: String, needle: String) -> Bool:
    return text.find(needle) >= 0


def _require(text: String, needle: String, where: String) raises:
    assert_true(
        _has(text, needle), String(where, " must mention `", needle, "`")
    )


def _imports_postgres(src: String) -> Bool:
    """True when some ``from flare...``/``import flare...`` line names postgres.
    """
    for line in src.split("\n"):
        var l = String(line.strip()).lower()
        if (l.startswith("from flare") or l.startswith("import flare")) and (
            _has(l, "postgres") or _has(l, ".pg")
        ):
            return True
    return False


def test_example_exists_and_is_runnable() raises:
    var src = _read(EXAMPLE)
    _require(src, "def main(", EXAMPLE)


def test_example_defers_the_handler() raises:
    var src = _read(EXAMPLE)
    _require(src, "defer(", EXAMPLE)
    _require(src, "flare.http.deferred", EXAMPLE)


def test_example_uses_the_shared_cache() raises:
    var src = _read(EXAMPLE)
    _require(src, "SharedCache", EXAMPLE)


def test_example_queries_postgres() raises:
    var src = _read(EXAMPLE)
    assert_true(
        _imports_postgres(src),
        "db_gateway.mojo must import flare's Postgres client",
    )
    _require(src, "DATABASE_URL", EXAMPLE)
    _require(src, "PORT", EXAMPLE)


def test_example_has_a_pixi_task() raises:
    var toml = _read("pixi.toml")
    _require(toml, "example-db-gateway", "pixi.toml")
    _require(toml, EXAMPLE, "pixi.toml")


def test_features_doc_covers_the_three_features() raises:
    var doc = _read("docs/features.md")
    var low = doc.lower()
    _require(low, "deferred", "docs/features.md")
    _require(doc, "Pending", "docs/features.md")
    _require(doc, "defer(", "docs/features.md")
    _require(doc, "SharedCache", "docs/features.md")
    _require(doc, "Postgres", "docs/features.md")


def test_cookbook_covers_the_three_features_and_the_example() raises:
    var doc = _read("docs/cookbook.md")
    _require(doc, "defer(", "docs/cookbook.md")
    _require(doc, "SharedCache", "docs/cookbook.md")
    _require(doc, "Postgres", "docs/cookbook.md")
    _require(doc, "db_gateway", "docs/cookbook.md")


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
