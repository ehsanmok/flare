"""``FileServer`` — serve files from a directory with HEAD + Range support.

Reads files synchronously via libc ``open(2)`` / ``read(2)``;
suitable for sub-100 MB static directories. For larger trees (or
concurrent reactor pressure) the reactor's ``Pool[T]`` blocking
escape hatch is the follow-up.

Features:

- ``GET`` and ``HEAD``.
- Single-range ``Range: bytes=<start>-<end>`` support, RFC 9110
  paragraph 14.2 / 14.4. Multi-range responses are out of scope —
  servers may reject them per spec.
- Path safety: rejects any URL whose normalised path escapes the
  base directory (``..`` components, absolute paths, NUL bytes), and
  serves only regular files that resolve under the root (on Linux, a
  link-free path is opened with ``openat2(RESOLVE_NO_SYMLINKS)``).
- ``Content-Type`` from a small built-in extension table (covers
  the common web shapes: HTML/CSS/JS/JSON/PNG/JPG/SVG/WOFF/TXT).
- Sets ``Last-Modified`` from the file's mtime so caches /
  conditional GET (``If-Modified-Since``) work correctly.
- Opt-in precompressed siblings (``precompressed=True``): a GET or
  HEAD without ``Range`` is answered from ``<file>.br`` or
  ``<file>.gz`` when the client accepts that coding, as nginx
  ``gzip_static`` does.

The handler is a plain ``Handler`` so it composes with the rest of
flare's middleware. Configure via ``FileServer.new(root)``.
"""

from std.collections import Optional
from std.ffi import OwnedDLHandle, _get_global, c_int
from std.memory import (
    Layout,
    OptionalPointer,
    Pointer,
    alloc,
    unsafe_memcpy,
)
from std.os import getenv

from .handler import Handler
from .middleware import _accept_encoding_weights, _pick_encoding
from .request import Request
from .response import Response
from ..net.cstr import EMPTY_REJECT, c_str_addr
from ..utils.dylib import dl_sym, pinned_flare_lib


# ── libflare_fs.so bindings ────────────────────────────────────────────
# Mojo's stdlib already registers external_call signatures for libc
# ``open`` / ``close`` / ``read`` / ``lseek`` for its own I/O. Calling
# them again from user code with a slightly different signature causes
# LLVM lowering errors. We therefore route through a tiny C wrapper
# (``flare/http/ffi/fs_wrapper.c``) compiled to ``libflare_fs.so``.


comptime _OpenFn = def(Int, Int, Int, Int, Int) thin abi("C") -> c_int
comptime _PreadFn = def(c_int, Int, Int, Int64) thin abi("C") -> Int64
comptime _CloseFn = def(c_int) thin abi("C") -> c_int
comptime _RealpathFn = def(Int, Int, Int) thin abi("C") -> Int64


struct _FsFns(Movable):
    """The ``libflare_fs.so`` entry points, looked up once per process."""

    var open_under: _OpenFn
    var pread: _PreadFn
    var close: _CloseFn
    var realpath: _RealpathFn

    def __init__(out self, lib: OwnedDLHandle) raises:
        self.open_under = dl_sym[_OpenFn](lib, "flare_fs_open_under")
        self.pread = dl_sym[_PreadFn](lib, "flare_fs_pread")
        self.close = dl_sym[_CloseFn](lib, "flare_fs_close")
        self.realpath = dl_sym[_RealpathFn](lib, "flare_fs_realpath")


def _fs_fns_init() -> OptionalPointer[NoneType, UntrackedOrigin[mut=True]]:
    try:
        var fns = _FsFns(pinned_flare_lib["fs"]()[])
        var cell = alloc(Layout[_FsFns](count=1)).unsafe_leak()
        cell.unsafe_write(fns^)
        return Pointer[NoneType, UntrackedOrigin[mut=True]](
            unsafe_from_address=Int(cell)
        )
    except:
        return OptionalPointer[NoneType, UntrackedOrigin[mut=True]]()


def _fs_fns_keep(p: OptionalPointer[NoneType, UntrackedOrigin[mut=True]]):
    pass


def _fs_fns() raises -> Pointer[_FsFns, MutUntrackedOrigin]:
    var p = _get_global["flare_fs_fns", _fs_fns_init, _fs_fns_keep]()
    if not p:
        raise Error("flare: cannot load libflare_fs.so")
    return Pointer[_FsFns, MutUntrackedOrigin](
        unsafe_from_address=Int(p.value())
    )


def _fs_close(fns: _FsFns, fd: Int):
    _ = fns.close(c_int(fd))


def _fs_pread(fns: _FsFns, fd: Int, buf_addr: Int, n: Int, offset: Int) -> Int:
    return Int(fns.pread(c_int(fd), buf_addr, n, Int64(offset)))


def _fs_realpath(root: String) -> List[UInt8]:
    """``root`` resolved by realpath(3), NUL-terminated; empty when it
    does not resolve (or the library is missing)."""
    try:
        ref fns = _fs_fns()[]
        var cr = root
        var cr_addr = c_str_addr(cr, EMPTY_REJECT, String("FileServer root"))
        var out = List[UInt8](length=4096, fill=UInt8(0))
        var n = Int(fns.realpath(cr_addr, Int(out.unsafe_ptr()), len(out)))
        _ = cr^
        if n <= 0:
            return List[UInt8]()
        out.resize(n + 1, UInt8(0))
        return out^
    except:
        return List[UInt8]()


def _fs_open_regular(
    fns: _FsFns, path: String, real_root: List[UInt8], root: String
) -> Tuple[Int, Int, Int]:
    """``(fd, size, mtime)`` for a regular file under ``root``; fd -1
    otherwise (missing, a directory, or a symlink that leaves root).
    ``real_root`` is ``root`` already resolved (NUL-terminated), or empty.
    """
    var cp = path
    var cr = root
    var cp_addr: Int
    var cr_addr: Int
    try:
        cp_addr = c_str_addr(cp, EMPTY_REJECT, String("FileServer path"))
        cr_addr = c_str_addr(cr, EMPTY_REJECT, String("FileServer root"))
    except:
        return (-1, 0, 0)
    # An empty C string: the C side then resolves ``root`` itself.
    var rr = Int(StaticString("\0").unsafe_ptr())
    if len(real_root) > 0:
        rr = Int(real_root.unsafe_ptr())
    var out = List[Int64](length=2, fill=Int64(0))
    var fd = Int(
        fns.open_under(
            cp_addr,
            rr,
            cr_addr,
            Int(out.unsafe_ptr()),
            Int(out.unsafe_ptr()) + 8,
        )
    )
    _ = cp^
    _ = cr^
    return (fd, Int(out[0]), Int(out[1]))


def _http_date(unix_secs: Int) -> String:
    from flare.runtime.date_cache import _format_imf_fixdate

    var buf = List[UInt8](length=29, fill=UInt8(0))
    _format_imf_fixdate(unix_secs, buf.unsafe_ptr())
    return String(unsafe_from_utf8=Span[UInt8, _](buf))


# ── Path safety + MIME ──────────────────────────────────────────────────


def _safe_join(root: String, url_path: String) -> String:
    """Combine ``root`` with the request URL path, rejecting traversal.

    Returns ``""`` when the request path is unsafe. Acceptable inputs:

    - URL paths starting with ``/``.
    - Components free of ``..`` and NUL bytes.

    The returned path is ``root`` + the (possibly empty) URL path
    with a leading ``/`` ensured.
    """
    if url_path.byte_length() == 0:
        return ""
    var src = url_path.unsafe_ptr()
    if src[unsafe_offset=0] != 47:  # '/'
        return ""
    # Reject NULs.
    for i in range(url_path.byte_length()):
        if src[unsafe_offset=i] == 0:
            return ""
    # Reject ``..`` components.
    var n = url_path.byte_length()
    var i = 0
    while i < n:
        var end = n
        for j in range(i, n):
            if src[unsafe_offset=j] == 47:
                end = j
                break
        if (
            end - i == 2
            and src[unsafe_offset=i] == 46
            and src[unsafe_offset=i + 1] == 46
        ):
            return ""
        i = end + 1
    var out = String("")
    out += root
    out += url_path
    return out^


def _ext(path: String) -> String:
    """Return the lowercase extension (without the dot), or ``""``."""
    var n = path.byte_length()
    var src = path.unsafe_ptr()
    var i = n - 1
    while i >= 0:
        var c = src[unsafe_offset=i]
        if c == 47:  # '/'
            return ""
        if c == 46:  # '.'
            var out = String(capacity_bytes=n - i)
            for j in range(i + 1, n):
                var ec = src[unsafe_offset=j]
                if ec >= 65 and ec <= 90:
                    out += chr(Int(ec) + 32)
                else:
                    out += chr(Int(ec))
            return out^
        i -= 1
    return ""


def _content_type_from_ext(ext: String) -> String:
    """Return the ``Content-Type`` for ``ext`` (lowercase, no dot)."""
    if ext == "html" or ext == "htm":
        return "text/html; charset=utf-8"
    if ext == "css":
        return "text/css; charset=utf-8"
    if ext == "js" or ext == "mjs":
        return "application/javascript"
    if ext == "json":
        return "application/json"
    if ext == "txt" or ext == "md":
        return "text/plain; charset=utf-8"
    if ext == "png":
        return "image/png"
    if ext == "jpg" or ext == "jpeg":
        return "image/jpeg"
    if ext == "gif":
        return "image/gif"
    if ext == "svg":
        return "image/svg+xml"
    if ext == "ico":
        return "image/x-icon"
    if ext == "woff":
        return "font/woff"
    if ext == "woff2":
        return "font/woff2"
    if ext == "wasm":
        return "application/wasm"
    if ext == "pdf":
        return "application/pdf"
    return "application/octet-stream"


# ── Range parsing ──────────────────────────────────────────────────────


struct ByteRange(Copyable, Defaultable):
    """One ``Range: bytes=start-end`` request.

    Fields are 0-indexed inclusive, matching RFC 9110 paragraph
    14.1.2's wire format. Negative ``start`` (suffix range) is
    resolved into an absolute ``[start, end]`` against the file
    size by ``parse_range``.
    """

    var start: Int
    var end: Int

    def __init__(out self):
        self.start = 0
        self.end = 0


def _parse_range_digits(s: String, saturate_at: Int = -1) raises -> Int:
    """Parse strict RFC 9110 §14.1.2 ``1*DIGIT`` without whitespace or signs.

    When ``saturate_at >= 0``, values exceeding ``saturate_at`` saturate
    there while still validating every remaining byte is an ASCII digit.
    Otherwise overflow past ``Int.MAX`` raises.
    """
    var b = s.as_bytes()
    var n = len(b)
    if n == 0:
        raise Error("parse_range: empty number")
    var acc = 0
    var cap = saturate_at if saturate_at >= 0 else Int.MAX
    for i in range(n):
        var c = b[i]
        if c < UInt8(48) or c > UInt8(57):
            raise Error("parse_range: non-digit byte")
        var d = Int(c) - 48
        if acc > (cap - d) // 10:
            if saturate_at >= 0:
                acc = saturate_at
            else:
                raise Error("parse_range: integer overflow")
        else:
            acc = acc * 10 + d
    return acc


def parse_range(value: String, file_size: Int) raises -> Optional[ByteRange]:
    """Parse a single-range ``Range`` header value.

    Returns ``None`` if the header is missing/blank. Returns
    ``Some(ByteRange{start, end})`` on success. Raises ``Error`` on:

    - Multi-range requests (``,``-separated).
    - Non-digit bytes (whitespace, ``+``, ``-``) or integer overflow.
    - Out-of-range / negative-end / inverted ranges.
    - Non-``bytes=`` units.
    """
    if value.byte_length() == 0:
        return Optional[ByteRange]()
    if file_size <= 0:
        raise Error("parse_range: out of bounds")
    var src = value.unsafe_ptr()
    var n = value.byte_length()
    var prefix = "bytes="
    if n < 6:
        raise Error("parse_range: invalid header")
    for i in range(6):
        if src[unsafe_offset=i] != prefix.unsafe_ptr()[unsafe_offset=i]:
            raise Error("parse_range: not bytes-unit")
    var rest = String(unsafe_from_utf8=value.as_bytes()[6:])
    for i in range(rest.byte_length()):
        if rest.unsafe_ptr()[unsafe_offset=i] == 44:
            raise Error("parse_range: multi-range unsupported")
    var dash = -1
    for i in range(rest.byte_length()):
        if rest.unsafe_ptr()[unsafe_offset=i] == 45:  # '-'
            dash = i
            break
    if dash < 0:
        raise Error("parse_range: missing '-'")
    var start_s = String(unsafe_from_utf8=rest.as_bytes()[:dash])
    var end_s = String(unsafe_from_utf8=rest.as_bytes()[dash + 1 :])
    var start: Int
    var end: Int
    if start_s.byte_length() == 0:
        # Suffix range: -N -> last N bytes (RFC 9110 §14.1.2).
        var n_suffix = _parse_range_digits(end_s, saturate_at=file_size)
        if n_suffix <= 0:
            raise Error("parse_range: invalid suffix length")
        start = file_size - n_suffix
        end = file_size - 1
    else:
        start = _parse_range_digits(start_s)
        if end_s.byte_length() == 0:
            end = file_size - 1
        else:
            end = _parse_range_digits(end_s)
    if start < 0 or end < start or end >= file_size:
        raise Error("parse_range: out of bounds")
    var br = ByteRange()
    br.start = start
    br.end = end
    return Optional[ByteRange](br^)


# ── FileServer handler ─────────────────────────────────────────────────


struct FileServer(Copyable, Defaultable, Handler):
    """Serve files from ``root`` under the request URL path.

    Construction:
        ```mojo
        var fs = FileServer.new("./public")
        var srv = HttpServer.bind(addr)
        srv.serve(fs^, num_workers=4)
        ```

    Returns 404 for any path that escapes ``root``, doesn't exist,
    or is not a regular file. ``HEAD`` returns the response with an
    empty body. ``Range: bytes=...`` returns 206 with the requested
    slice; other methods return 405.

    With ``precompressed=True`` a GET or HEAD without ``Range`` whose
    ``Accept-Encoding`` prefers ``br`` (or ``gzip``) is served from
    ``<file>.br`` (or ``<file>.gz``) when that sibling is a regular file
    under ``root``, with ``Content-Encoding`` set and ``Content-Type``
    taken from ``<file>``. The identity file must exist; a sibling never
    stands in for it. Every response then carries
    ``Vary: Accept-Encoding``. Off by default, so stale ``.gz`` files in
    an existing tree are never served by surprise.

    A path is served only when it ends at a regular file under ``root``.
    On Linux a path with no ``..`` after the root is opened with one
    ``openat2(RESOLVE_NO_SYMLINKS)``, which refuses every symlink; a path
    through one is served only when ``realpath`` places the target under
    ``root``.

    ``new`` also resolves the libc file-function table once, so serving
    a request does not repeat that lookup.

    Example:
        ```mojo
        var fs = FileServer.new("./public", precompressed=True)
        ```
    """

    var root: String
    var index_file: String
    var precompressed: Bool
    # ``root`` as realpath(3) resolved it in ``new`` (NUL-terminated,
    # empty if it did not resolve), and the ``root`` value it belongs to.
    var _real_root: List[UInt8]
    var _real_root_of: String
    # Address of the process-wide fs function table (it lives for the
    # process), resolved in ``new``; 0 means look it up per request.
    var _fns_addr: Int

    def __init__(out self):
        self.root = "."
        self.index_file = "index.html"
        self.precompressed = False
        self._real_root = List[UInt8]()
        self._real_root_of = String()
        self._fns_addr = 0

    @staticmethod
    def new(
        root: String,
        index_file: String = "index.html",
        precompressed: Bool = False,
    ) -> FileServer:
        """Build a file server rooted at ``root``.

        Args:
            root: Directory to serve from. It is resolved once here; a
                request whose path escapes it is answered 404.
            index_file: File served for a URL whose path ends in ``/``.
            precompressed: Serve an accepted ``.br`` / ``.gz`` sibling of
                ``<file>`` when one is a regular file under ``root``, with
                ``Content-Encoding`` set.

        Returns:
            A ``FileServer`` ready for ``HttpServer.serve``.

        Example:
            ```mojo
            var fs = FileServer.new("./public", precompressed=True)
            ```
        """
        var fs = FileServer()
        fs.root = root
        fs.index_file = index_file
        fs.precompressed = precompressed
        fs._real_root = _fs_realpath(root)
        fs._real_root_of = root
        try:
            fs._fns_addr = Int(_fs_fns())
        except:
            pass  # unloadable: serve() raises per request, as before
        return fs^

    def _open(self, fns: _FsFns, path: String) -> Tuple[Int, Int, Int]:
        """Open ``path`` if it is a regular file under ``root``.

        On Linux, when the path after ``root`` has no ``..`` component, the
        file is opened with ``openat2(RESOLVE_NO_SYMLINKS)``; a path through
        any symlink (``root``'s own included) falls back to the realpath
        check below, which alone decides whether it is served.

        In the fallback the request path is resolved. The root resolved in
        ``new`` stands in for realpath(``root``) only while it is still the
        directory ``root`` names (same device and inode); otherwise (root
        created, moved or re-pointed since, or ``root`` reassigned) the
        path is checked against ``root`` resolved anew.
        """
        if self.root == self._real_root_of:
            return _fs_open_regular(fns, path, self._real_root, self.root)
        return _fs_open_regular(fns, path, List[UInt8](), self.root)

    def _resolve(self, url: String) -> String:
        """Resolve the URL path under ``root``, applying ``index_file``.

        The query and fragment are not part of the path: ``/app.js?v=3``
        used to look for a file literally named ``app.js?v=3``. An empty
        ``root`` would make every URL an absolute path, so it serves
        nothing.
        """
        if self.root.byte_length() == 0:
            return ""
        var cut = url.byte_length()
        var up = url.unsafe_ptr()
        for i in range(url.byte_length()):
            if up[unsafe_offset=i] == 63 or up[unsafe_offset=i] == 35:
                cut = i
                break
        var path = _safe_join(
            self.root, String(unsafe_from_utf8=url.as_bytes()[:cut])
        )
        if path.byte_length() == 0:
            return ""
        # Trailing slash -> append index file.
        if path.unsafe_ptr()[unsafe_offset=path.byte_length() - 1] == 47:
            return path + self.index_file
        return path^

    def _open_sibling(
        self, fns: _FsFns, path: String, accept: String
    ) raises -> Tuple[Int, Int, Int, String]:
        """Open the best accepted ``.br``/``.gz`` sibling of ``path``.

        ``(fd, size, mtime, coding)``; fd -1 when no accepted sibling is
        a regular file under root. The suffix is fixed, never taken from
        the request, and the open goes through ``_open`` like the
        identity file.
        """
        # The bytes are already encoded, so brotli need not be linkable.
        var w = _accept_encoding_weights(accept)
        var pick = _pick_encoding(w, True)
        if pick.quality > 0 and pick.encoding == "br":
            var o = self._open(fns, path + ".br")
            if o[0] >= 0:
                return (o[0], o[1], o[2], String("br"))
            # No .br: the best of gzip and identity.
            pick = _pick_encoding(w, False)
        if pick.quality > 0 and pick.encoding == "gzip":
            var o = self._open(fns, path + ".gz")
            if o[0] >= 0:
                return (o[0], o[1], o[2], String("gzip"))
        # shortcut: when gzip wins but only a .br sibling exists, identity
        # is served even if br is acceptable; try the runner-up coding
        # when trees with .br-only siblings matter.
        return (-1, 0, 0, String(""))

    def serve(self, req: Request) raises -> Response:
        var resp = self._serve(req)
        if self.precompressed:
            resp.headers.append("Vary", "Accept-Encoding")
        return resp^

    def _serve(self, req: Request) raises -> Response:
        if req.method != "GET" and req.method != "HEAD":
            var resp = Response(status=405)
            resp.headers.set("Allow", "GET, HEAD")
            return resp^

        var path = self._resolve(req.url)
        if path.byte_length() == 0:
            return Response(status=404)

        var fns_ptr = (
            Pointer[_FsFns, MutUntrackedOrigin](
                unsafe_from_address=self._fns_addr
            ) if self._fns_addr
            != 0 else _fs_fns()
        )
        ref fns = fns_ptr[]
        # One open that also checks the file is regular and, after
        # resolving every symlink, still under root.
        var opened = self._open(fns, path)
        var fd = opened[0]
        if fd < 0:
            return Response(status=404)
        var size = opened[1]
        var mtime = opened[2]

        # Range handling. A range always refers to the identity file.
        var range_value = req.headers.get("range")
        var coding = String("")
        if self.precompressed and range_value.byte_length() == 0:
            var sib = self._open_sibling(
                fns, path, req.headers.get("accept-encoding")
            )
            if sib[0] >= 0:
                _fs_close(fns, fd)
                fd = sib[0]
                size = sib[1]
                mtime = sib[2]
                coding = sib[3]
        var maybe_range: Optional[ByteRange]
        try:
            maybe_range = parse_range(range_value, size)
        except:
            _fs_close(fns, fd)
            var resp = Response(status=416)
            resp.headers.set("Content-Range", String("bytes */") + String(size))
            return resp^

        var start: Int = 0
        var end: Int = size - 1
        var status: Int = 200
        var partial = False
        if maybe_range:
            var br = maybe_range.value().copy()
            start = br.start
            end = br.end
            status = 206
            partial = True

        var slice_len = end - start + 1
        # HEAD needs the length, not the bytes: allocating (and zeroing)
        # the whole slice first made ``HEAD /big.iso`` cost its size in
        # memory.
        var body = List[UInt8]()
        var body_len = slice_len
        if req.method == "GET" and slice_len > 0:
            # Uninitialised, then cut to what pread returned: no byte the
            # read did not write is ever part of the body.
            body = List[UInt8](capacity=slice_len)
            body.resize(unsafe_uninit_length=slice_len)
            var got = _fs_pread(
                fns, fd, Int(body.unsafe_ptr()), slice_len, start
            )
            if got < 0:
                _fs_close(fns, fd)
                return Response(status=500)
            if got < slice_len:
                body.resize(unsafe_uninit_length=got)
            body_len = len(body)
        _fs_close(fns, fd)

        var resp = Response(status=status)
        var ext = _ext(path)
        resp.headers.set("Content-Type", _content_type_from_ext(ext))
        # A range always slices the identity file, so an encoded response
        # must not invite a client to resume it with one.
        if coding.byte_length() == 0:
            resp.headers.set("Accept-Ranges", "bytes")
        resp.headers.set("Content-Length", String(body_len))
        resp.headers.set("Last-Modified", _http_date(mtime))
        if coding.byte_length() > 0:
            resp.headers.set("Content-Encoding", coding)
        if partial:
            var hdr = String("bytes ")
            hdr += String(start)
            hdr += "-"
            hdr += String(end)
            hdr += "/"
            hdr += String(size)
            resp.headers.set("Content-Range", hdr)
        resp.body = body^
        return resp^
