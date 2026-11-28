"""G6 acceptance: docs and example for deferred responses, Postgres and the cache.

Locked, hermetic structure checks (no database needed, so this runs in the
CI aggregate). The behaviour of the example against a real postgres:18
(cache-aside with invalidate-on-write, story S013) and the AOT build of
every ``def main`` doc snippet are checked by the G6 e2e script; this file
pins what must exist for that run to mean anything:

- ``examples/advanced/db_gateway.mojo`` exists, is a runnable example with a
  ``main``, defers its handlers (``defer(``), caches through ``SharedCache``
  and invalidates on write, reports ``X-Cache``, serves ``price``, takes its
  database from ``DATABASE_URL``, its port from ``PORT`` and its worker
  count from ``WORKERS`` (``num_workers``);
- it has an ``example-db-gateway`` pixi task naming that file;
- ``docs/features.md`` covers all three features (deferred responses with
  ``Pending``/``defer``, ``SharedCache``, Postgres);
- ``docs/cookbook.md`` covers all three, points at the new example, and
  gives the one-line ``docker run ... postgres:18`` command and the seed
  SQL (``CREATE TABLE items``).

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


def _require(text: String, needle: String, place: String) raises:
    assert_true(
        text.find(needle) >= 0, String(place, " must mention `", needle, "`")
    )


def test_example_exists_and_is_runnable() raises:
    var src = _read(EXAMPLE)
    _require(src, "def main(", EXAMPLE)


def test_example_defers_the_handler() raises:
    var src = _read(EXAMPLE)
    _require(src, "defer(", EXAMPLE)
    _require(src, "Pending", EXAMPLE)


def test_example_is_cache_aside_with_invalidation() raises:
    var src = _read(EXAMPLE)
    _require(src, "SharedCache", EXAMPLE)
    _require(src, ".invalidate(", EXAMPLE)
    _require(src, "X-Cache", EXAMPLE)
    _require(src, "HIT", EXAMPLE)
    _require(src, "MISS", EXAMPLE)
    _require(src, "price", EXAMPLE)


def test_example_queries_postgres_from_the_environment() raises:
    var src = _read(EXAMPLE)
    _require(src, "flare.pg", EXAMPLE)
    _require(src, "UPDATE items", EXAMPLE)
    _require(src, "DATABASE_URL", EXAMPLE)
    _require(src, "PORT", EXAMPLE)
    _require(src, "WORKERS", EXAMPLE)
    _require(src, "num_workers", EXAMPLE)


def test_example_has_a_pixi_task() raises:
    var toml = _read("pixi.toml")
    _require(toml, "example-db-gateway", "pixi.toml")
    _require(toml, EXAMPLE, "pixi.toml")


def test_features_doc_covers_the_three_features() raises:
    var doc = _read("docs/features.md")
    _require(doc.lower(), "deferred", "docs/features.md")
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
    _require(doc, "X-Cache", "docs/cookbook.md")


def test_cookbook_gives_the_postgres_command_and_seed_sql() raises:
    var doc = _read("docs/cookbook.md")
    var found = False
    for line in doc.splitlines():
        if line.find("docker run") >= 0 and line.find("postgres:18") >= 0:
            found = True
            break
    assert_true(
        found,
        "docs/cookbook.md must give a one-line `docker run ... postgres:18`",
    )
    _require(doc, "CREATE TABLE items", "docs/cookbook.md")
    _require(doc, "DATABASE_URL", "docs/cookbook.md")


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
