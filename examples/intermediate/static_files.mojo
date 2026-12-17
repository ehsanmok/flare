"""Example 33: Static file server with HEAD + Range support.

Wires ``FileServer`` to a temporary directory and demonstrates:

- ``GET /index.html`` and ``HEAD /index.html``.
- ``Range: bytes=0-9`` returning 206 + ``Content-Range``.
- Path traversal (``..``) rejection.
- Symlink confinement: a link that resolves under the root is served,
  one that escapes it is a 404.
- 404 for missing files; 405 for non-GET/HEAD methods.
- Opt-in ``precompressed=True`` serving ``index.html.gz``.

Pure construction — no live network. Run:
    pixi run example-static-files
"""

from std.ffi import c_int, external_call
from std.os import mkdir, path as os_path, remove

from flare.http import (
    FileServer,
    Method,
    Request,
)


def _ensure(p: String) raises:
    if not os_path.exists(p):
        mkdir(p)


def _write(p: String, body: String) raises:
    var f = open(p, "w")
    f.write(body)
    f^.close()


def _symlink(target: String, link: String) raises:
    if os_path.exists(link) or os_path.islink(link):
        remove(link)
    var t = target.copy()
    var l = link.copy()
    var rc = external_call["symlink", c_int](
        t.as_c_string_span(), l.as_c_string_span()
    )
    if Int(rc) != 0:
        raise Error("symlink " + link + " -> " + target)


def main() raises:
    print("=== flare Example 33: Static file server ===")
    print()

    var root = String("/tmp/flare_static_demo")
    _ensure(root)
    _write(root + "/index.html", "<!doctype html><h1>flare static</h1>")
    _write(
        root + "/big.txt",
        "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    )

    var fs = FileServer.new(root)

    print("── 1. GET /index.html ──")
    var req = Request.test_get("/index.html")
    var resp = fs.serve(req)
    print(" status :", resp.status)
    print(" Content-Type:", resp.headers.get("content-type"))
    print(" Accept-Ranges:", resp.headers.get("accept-ranges"))
    print(" body length :", len(resp.body))
    print()

    print("── 2. HEAD /index.html ──")
    var head = Request(method=Method.HEAD, url="/index.html")
    var hresp = fs.serve(head)
    print(" status :", hresp.status)
    print(" body length :", len(hresp.body), " (HEAD)")
    print(
        " Content-Length:",
        hresp.headers.get("content-length"),
    )
    print()

    print("── 3. GET /big.txt with Range: bytes=10-19 ──")
    var ranged = Request.test_get("/big.txt")
    ranged.headers.set("Range", "bytes=10-19")
    var rresp = fs.serve(ranged)
    print(" status :", rresp.status)
    print(" Content-Range :", rresp.headers.get("content-range"))
    print(" body :", rresp.text())
    print()

    print("── 4. GET /missing.png ──")
    var miss = Request.test_get("/missing.png")
    print(" status :", fs.serve(miss).status)
    print()

    print("── 5. Traversal attempt ──")
    var trv = Request.test_get("/../etc/passwd")
    print(" status :", fs.serve(trv).status)
    print()

    print("── 6. Symlink confinement ──")
    # A link whose target stays under the root is served.
    _symlink(root + "/big.txt", root + "/inside_link.txt")
    var inside = Request.test_get("/inside_link.txt")
    print(" link inside root :", fs.serve(inside).status)
    # A link that resolves outside the root is refused.
    var secret = String("/tmp/flare_static_secret.txt")
    _write(secret, "not under the root")
    _symlink(secret, root + "/escape.txt")
    var escape = Request.test_get("/escape.txt")
    print(" link out of root :", fs.serve(escape).status)
    print()

    print("── 7. PUT /index.html ──")
    var put = Request(method=Method.PUT, url="/index.html")
    var presp = fs.serve(put)
    print(" status :", presp.status)
    print(" Allow :", presp.headers.get("allow"))
    print()

    print("── 8. Precompressed sibling (opt-in) ──")
    _write(root + "/index.html.gz", "<gzip bytes>")
    var pfs = FileServer.new(root, precompressed=True)
    var gz = Request.test_get("/index.html")
    gz.headers.set("Accept-Encoding", "br;q=1, gzip;q=0.8")
    var gresp = pfs.serve(gz)
    print(" status :", gresp.status)
    print(" Content-Encoding:", gresp.headers.get("content-encoding"))
    print(" Content-Type :", gresp.headers.get("content-type"))
    print(" Vary :", gresp.headers.get("vary"))
    print()

    print("=== Example 33 complete ===")
