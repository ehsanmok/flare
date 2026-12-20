"""``FileServer`` — serve files from a directory with HEAD + Range support."""

from std.atomic import Atomic
from std.collections import Optional
from std.ffi import OwnedDLHandle, _get_global, c_int
from std.memory import (
    Layout,
    Pointer,
    alloc,
    unsafe_memcpy,
)
from std.os import getenv

from .handler import Handler
from .middleware import (
    _accept_encoding_weights,
    _fast_ae_pref_bytes,
    _pick_encoding,
)
from .request import Request
from .response import Response
from ..net.cstr import EMPTY_REJECT, c_str_addr
from ..runtime.date_cache import _format_imf_fixdate
from ..utils.dylib import dl_sym, pinned_flare_lib


comptime _OpenFn = def(Int, Int, Int, Int, Int) thin abi("C") -> c_int
comptime _PreadFn = def(c_int, Int, Int, Int64) thin abi("C") -> Int64
comptime _CloseFn = def(c_int) thin abi("C") -> c_int
comptime _RealpathFn = def(Int, Int, Int) thin abi("C") -> Int64
comptime _CacheResolveFn = def(
    Int, Int, Int, Int, Int, Int, Int, Int, c_int, Pointer[Int64, MutAnyOrigin]
) thin abi("C") -> c_int
comptime _InotifyFdFn = def() thin abi("C") -> c_int
comptime _DrainInotifyFn = def() thin abi("C") -> None
comptime _SetReactorManagedFn = def(c_int) thin abi("C") -> None
comptime _BlobReleaseFn = def(Int) thin abi("C") -> None
comptime _StatFingerprintFn = def(Int, Int, Int, Int) thin abi("C") -> c_int


struct _FsFns(Movable):
    """The ``libflare_fs.so`` entry points, looked up once per process."""

    var open_under: _OpenFn
    var pread: _PreadFn
    var close: _CloseFn
    var realpath: _RealpathFn
    var cache_resolve: _CacheResolveFn
    var inotify_fd: _InotifyFdFn
    var drain_inotify: _DrainInotifyFn
    var set_reactor_managed: _SetReactorManagedFn
    var blob_release: _BlobReleaseFn
    var stat_fingerprint: _StatFingerprintFn

    def __init__(out self, lib: OwnedDLHandle) raises:
        self.open_under = dl_sym[_OpenFn](lib, "flare_fs_open_under")
        self.pread = dl_sym[_PreadFn](lib, "flare_fs_pread")
        self.close = dl_sym[_CloseFn](lib, "flare_fs_close")
        self.realpath = dl_sym[_RealpathFn](lib, "flare_fs_realpath")
        self.cache_resolve = dl_sym[_CacheResolveFn](
            lib, "flare_fs_cache_resolve"
        )
        self.inotify_fd = dl_sym[_InotifyFdFn](lib, "flare_fs_inotify_fd")
        self.drain_inotify = dl_sym[_DrainInotifyFn](
            lib, "flare_fs_cache_drain_inotify"
        )
        self.set_reactor_managed = dl_sym[_SetReactorManagedFn](
            lib, "flare_fs_set_reactor_managed"
        )
        self.blob_release = dl_sym[_BlobReleaseFn](lib, "flare_fs_blob_release")
        self.stat_fingerprint = dl_sym[_StatFingerprintFn](
            lib, "flare_fs_stat_fingerprint"
        )


def _fs_fns_init() -> Optional[Pointer[NoneType, UntrackedOrigin[mut=True]]]:
    try:
        var fns = _FsFns(pinned_flare_lib["fs"]()[])
        var cell = alloc(Layout[_FsFns](length=1)).unsafe_leak()
        cell.unsafe_write(fns^)
        return Pointer[NoneType, UntrackedOrigin[mut=True]](
            unsafe_from_address=Int(cell)
        )
    except:
        return None


def _fs_fns_keep(p: Optional[Pointer[NoneType, UntrackedOrigin[mut=True]]]):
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


def _fs_inotify_fd() -> Int:
    """Thread-local Linux inotify fd for ``FileServer`` cache, or -1."""
    try:
        return Int(_fs_fns()[].inotify_fd())
    except:
        return -1


def _fs_drain_inotify():
    """Drain pending inotify events and invalidate thread-local cache if dirty.
    """
    try:
        _fs_fns()[].drain_inotify()
    except:
        pass


def _fs_stat_fingerprint(path: String) -> String:
    """Return a ``mtime_ns:size:ino`` fingerprint string for ``path``, or ``""`` on stat error.
    """
    try:
        var fns = _fs_fns()
        var pbuf = List[UInt8](capacity=path.byte_length() + 1)
        var pb = path.as_bytes()
        for i in range(len(pb)):
            pbuf.append(pb[i])
        pbuf.append(UInt8(0))
        var mtime: Int64 = 0
        var sz: Int64 = 0
        var ino: Int64 = 0
        var rc = Int(
            fns[].stat_fingerprint(
                Int(pbuf.unsafe_ptr()),
                Int(Pointer(to=mtime)),
                Int(Pointer(to=sz)),
                Int(Pointer(to=ino)),
            )
        )
        _ = pbuf^
        if rc != 0:
            return String("")
        return String(mtime) + ":" + String(sz) + ":" + String(ino)
    except:
        return String("")


def _fs_set_reactor_managed(managed: Bool):
    """Toggle reactor-driven inotify invalidation on the current worker thread.
    """
    try:
        _fs_fns()[].set_reactor_managed(c_int(1 if managed else 0))
    except:
        pass


def _fs_pread(fns: _FsFns, fd: Int, buf_addr: Int, n: Int, offset: Int) -> Int:
    return Int(fns.pread(c_int(fd), buf_addr, n, Int64(offset)))


def _fs_realpath(root: String) -> List[UInt8]:
    """``root`` resolved by realpath(3), NUL-terminated; empty when it does not resolve (or the library is missing).
    """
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
    """``(fd, size, mtime)`` for a regular file under ``root``; fd -1 otherwise (missing, a directory, or a symlink that leaves root).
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
    var sz_cell = Atomic[Int64](Int64(0))
    var mt_cell = Atomic[Int64](Int64(0))
    var fd = Int(
        fns.open_under(
            cp_addr,
            rr,
            cr_addr,
            Int(Pointer(to=sz_cell)),
            Int(Pointer(to=mt_cell)),
        )
    )
    _ = cp^
    _ = cr^
    return (fd, Int(sz_cell.load()), Int(mt_cell.load()))


def _http_date(unix_secs: Int) -> String:
    var out = String(unsafe_uninit_length=29)
    _format_imf_fixdate(unix_secs, out.unsafe_ptr_mut())
    return out^


def _safe_join(root: String, url_path: String) -> String:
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
    var rlen = root.byte_length()
    var ulen = url_path.byte_length()
    var out = String(unsafe_uninit_length=rlen + ulen)
    var dst = out.unsafe_ptr_mut()
    if rlen > 0:
        unsafe_memcpy(dest=dst, src=root.unsafe_ptr(), count=rlen)
    if ulen > 0:
        unsafe_memcpy(
            dest=dst.unsafe_offset(rlen), src=url_path.unsafe_ptr(), count=ulen
        )
    return out^


def _ext(path: String) -> String:
    var n = path.byte_length()
    var src = path.unsafe_ptr()
    var i = n - 1
    while i >= 0:
        var c = src[unsafe_offset=i]
        if c == 47:  # '/'
            return ""
        if c == 46:  # '.'
            var elen = n - i - 1
            if elen <= 0:
                return ""
            var out = String(unsafe_uninit_length=elen)
            var dst = out.unsafe_ptr_mut()
            for j in range(elen):
                var ec = src[unsafe_offset=i + 1 + j]
                dst[unsafe_offset=j] = (
                    ec + 32 if (ec >= 65 and ec <= 90) else ec
                )
            return out^
        i -= 1
    return ""


@always_inline
def _lower_ascii(b: UInt8) -> UInt8:
    return b + 32 if (b >= 65 and b <= 90) else b


def _content_type_from_bytes(
    ptr: Pointer[UInt8, ImmAnyOrigin], n: Int
) -> StaticString:
    """Zero-alloc extension-to-MIME lookup directly from path bytes."""
    var i = n - 1
    while i >= 0:
        var c = ptr[unsafe_offset=i]
        if c == 47:  # '/'
            return "application/octet-stream"
        if c == 46:  # '.'
            var elen = n - i - 1
            if elen == 2:
                var b0 = _lower_ascii(ptr[unsafe_offset=i + 1])
                var b1 = _lower_ascii(ptr[unsafe_offset=i + 2])
                if b0 == 106 and b1 == 115:  # js
                    return "application/javascript"
                if b0 == 109 and b1 == 100:  # md
                    return "text/plain; charset=utf-8"
                return "application/octet-stream"
            if elen == 3:
                var w = (
                    (Int(_lower_ascii(ptr[unsafe_offset=i + 1])) << 16)
                    | (Int(_lower_ascii(ptr[unsafe_offset=i + 2])) << 8)
                    | Int(_lower_ascii(ptr[unsafe_offset=i + 3]))
                )
                if w == 0x637373:  # css
                    return "text/css; charset=utf-8"
                if w == 0x68746D:  # htm
                    return "text/html; charset=utf-8"
                if w == 0x6D6A73:  # mjs
                    return "application/javascript"
                if w == 0x747874:  # txt
                    return "text/plain; charset=utf-8"
                if w == 0x706E67:  # png
                    return "image/png"
                if w == 0x6A7067:  # jpg
                    return "image/jpeg"
                if w == 0x676966:  # gif
                    return "image/gif"
                if w == 0x737667:  # svg
                    return "image/svg+xml"
                if w == 0x69636F:  # ico
                    return "image/x-icon"
                if w == 0x706466:  # pdf
                    return "application/pdf"
                return "application/octet-stream"
            if elen == 4:
                var w = (
                    (Int(_lower_ascii(ptr[unsafe_offset=i + 1])) << 24)
                    | (Int(_lower_ascii(ptr[unsafe_offset=i + 2])) << 16)
                    | (Int(_lower_ascii(ptr[unsafe_offset=i + 3])) << 8)
                    | Int(_lower_ascii(ptr[unsafe_offset=i + 4]))
                )
                if w == 0x68746D6C:  # html
                    return "text/html; charset=utf-8"
                if w == 0x6A736F6E:  # json
                    return "application/json"
                if w == 0x6A706567:  # jpeg
                    return "image/jpeg"
                if w == 0x776F6666:  # woff
                    return "font/woff"
                if w == 0x7761736D:  # wasm
                    return "application/wasm"
                return "application/octet-stream"
            if elen == 5:
                if (
                    _lower_ascii(ptr[unsafe_offset=i + 1]) == 119  # w
                    and _lower_ascii(ptr[unsafe_offset=i + 2]) == 111  # o
                    and _lower_ascii(ptr[unsafe_offset=i + 3]) == 102  # f
                    and _lower_ascii(ptr[unsafe_offset=i + 4]) == 102  # f
                    and ptr[unsafe_offset=i + 5] == 50  # 2
                ):
                    return "font/woff2"
            return "application/octet-stream"
        i -= 1
    return "application/octet-stream"


def _url_path_valid_cut(url: String) -> Int:
    """Return length up to '?'/'#' if ``url`` is a safe '/'-rooted path without NUL or '..', else -1.
    """
    var ulen = url.byte_length()
    if ulen == 0:
        return -1
    var up = url.unsafe_ptr()
    if up[unsafe_offset=0] != 47:  # '/'
        return -1
    var cut = ulen
    for i in range(ulen):
        var c = up[unsafe_offset=i]
        if c == 0:
            return -1
        if c == 63 or c == 35:  # '?' or '#'
            cut = i
            break
    var i = 0
    while i < cut:
        var end = cut
        for j in range(i, cut):
            if up[unsafe_offset=j] == 47:
                end = j
                break
        if (
            end - i == 2
            and up[unsafe_offset=i] == 46
            and up[unsafe_offset=i + 1] == 46
        ):
            return -1
        i = end + 1
    return cut


def _string_from_addr(addr: Int, length: Int) -> String:
    var out = String(unsafe_uninit_length=length)
    if length > 0:
        unsafe_memcpy(
            dest=out.unsafe_ptr_mut(),
            src=Pointer[UInt8, ImmAnyOrigin](unsafe_from_address=addr),
            count=length,
        )
    return out^


def _content_type_from_ext(ext: String) -> String:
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


struct ByteRange(Copyable, Defaultable):
    """One ``Range: bytes=start-end`` request."""

    var start: Int
    var end: Int

    def __init__(out self):
        self.start = 0
        self.end = 0


def _parse_range_digits(s: String, saturate_at: Int = -1) raises -> Int:
    var b = s.as_bytes()
    var n = len(b)
    if n == 0:
        raise Error("parse_range: empty number")
    var acc = 0
    var cap = saturate_at if saturate_at >= 0 else Int.max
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
    """Parse a single-range ``Range`` header value."""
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


struct FileServer(Copyable, Defaultable, Handler):
    """Serve files from ``root`` under the request URL path."""

    var root: String
    var index_file: String
    var precompressed: Bool
    var _real_root: List[UInt8]
    var _real_root_of: String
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
        """Build a file server rooted at ``root``."""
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
        if self.root == self._real_root_of:
            return _fs_open_regular(fns, path, self._real_root, self.root)
        return _fs_open_regular(fns, path, List[UInt8](), self.root)

    def _resolve(self, url: String) -> String:
        if self.root.byte_length() == 0:
            return ""
        var cut = url.byte_length()
        var up = url.unsafe_ptr()
        for i in range(url.byte_length()):
            if up[unsafe_offset=i] == 63 or up[unsafe_offset=i] == 35:
                cut = i
                break
        var path = _safe_join(
            self.root, url
        ) if cut == url.byte_length() else _safe_join(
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

        var cut = _url_path_valid_cut(req.url)
        if cut < 0 or self.root.byte_length() == 0:
            return Response(status=404)

        var fns_ptr = (
            Pointer[_FsFns, MutUntrackedOrigin](
                unsafe_from_address=self._fns_addr
            ) if self._fns_addr
            != 0 else _fs_fns()
        )
        ref fns = fns_ptr[]

        var range_idx = -1
        var ae_idx = -1
        var nh = req.headers.len()
        for hi in range(nh):
            ref hk = req.headers._key_ref(hi)
            var hlen = hk.byte_length()
            if range_idx < 0 and hlen == 5:
                var hp = hk.unsafe_ptr()
                if (
                    (hp[unsafe_offset=0] | 32) == 114  # r
                    and (hp[unsafe_offset=1] | 32) == 97  # a
                    and (hp[unsafe_offset=2] | 32) == 110  # n
                    and (hp[unsafe_offset=3] | 32) == 103  # g
                    and (hp[unsafe_offset=4] | 32) == 101  # e
                ):
                    range_idx = hi
            elif ae_idx < 0 and hlen == 15 and self.precompressed:
                var hp = hk.unsafe_ptr()
                if (
                    (hp[unsafe_offset=0] | 32) == 97  # a
                    and hp[unsafe_offset=6] == 45  # '-'
                    and (hp[unsafe_offset=7] | 32) == 101  # e
                    and (hp[unsafe_offset=1] | 32) == 99  # c
                    and (hp[unsafe_offset=2] | 32) == 99  # c
                    and (hp[unsafe_offset=3] | 32) == 101  # e
                    and (hp[unsafe_offset=4] | 32) == 112  # p
                    and (hp[unsafe_offset=5] | 32) == 116  # t
                    and (hp[unsafe_offset=8] | 32) == 110  # n
                    and (hp[unsafe_offset=9] | 32) == 99  # c
                    and (hp[unsafe_offset=10] | 32) == 111  # o
                    and (hp[unsafe_offset=11] | 32) == 100  # d
                    and (hp[unsafe_offset=12] | 32) == 105  # i
                    and (hp[unsafe_offset=13] | 32) == 110  # n
                    and (hp[unsafe_offset=14] | 32) == 103  # g
                ):
                    ae_idx = hi
        var has_range = (
            range_idx >= 0 and req.headers._val_ref(range_idx).byte_length() > 0
        )
        if self.root == self._real_root_of and len(self._real_root) > 1:
            var ae_pref = 0
            if self.precompressed and not has_range and ae_idx >= 0:
                ae_pref = _fast_ae_pref_bytes(
                    req.headers._val_ref(ae_idx).as_bytes()
                )
            var out = Array[Int64, 7](fill=Int64(0))
            var rc = Int(
                fns.cache_resolve(
                    Int(self.root.unsafe_ptr()),
                    self.root.byte_length(),
                    Int(self._real_root.unsafe_ptr()),
                    len(self._real_root) - 1,
                    Int(req.url.unsafe_ptr()),
                    cut,
                    Int(self.index_file.unsafe_ptr()),
                    self.index_file.byte_length(),
                    c_int(ae_pref),
                    out.unsafe_ptr().unsafe_origin_cast[MutAnyOrigin](),
                )
            )
            if rc == 0:
                return Response(status=404)
            if rc == 1:
                var op = out.unsafe_ptr()
                var data_addr = Int(op[unsafe_offset=0])
                var size = Int(op[unsafe_offset=1])
                var lm_addr = Int(op[unsafe_offset=2])
                var cl_addr = Int(op[unsafe_offset=3])
                var cl_len = Int(op[unsafe_offset=4])
                var coding_id = Int(op[unsafe_offset=5])
                var blob_addr = Int(op[unsafe_offset=6])

                var maybe_range = Optional[ByteRange]()
                if has_range:
                    try:
                        maybe_range = parse_range(
                            req.headers._val_ref(range_idx), size
                        )
                    except:
                        if blob_addr != 0:
                            fns.blob_release(blob_addr)
                        var resp = Response(status=416)
                        resp.headers.set(
                            "Content-Range", String("bytes */") + String(size)
                        )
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
                var resp = Response(status=status)
                if req.method == "GET" and slice_len > 0:
                    if blob_addr != 0:
                        resp._set_shared_body(
                            data_addr + start,
                            slice_len,
                            blob_addr,
                            fns.blob_release,
                        )
                    else:
                        var body = List[UInt8](capacity=slice_len)
                        body.resize(unsafe_uninit_length=slice_len)
                        unsafe_memcpy(
                            dest=body.unsafe_ptr(),
                            src=Pointer[UInt8, ImmAnyOrigin](
                                unsafe_from_address=data_addr + start
                            ),
                            count=slice_len,
                        )
                        resp.body = body^
                elif blob_addr != 0:
                    fns.blob_release(blob_addr)
                resp.headers.reserve(
                    7 if (partial and self.precompressed) else (
                        6 if (partial or self.precompressed) else 5
                    )
                )
                var url_ptr = Pointer[UInt8, ImmAnyOrigin](
                    unsafe_from_address=Int(req.url.unsafe_ptr())
                )
                var ct: StaticString
                if url_ptr[unsafe_offset=cut - 1] == 47:
                    ct = _content_type_from_bytes(
                        Pointer[UInt8, ImmAnyOrigin](
                            unsafe_from_address=Int(
                                self.index_file.unsafe_ptr()
                            )
                        ),
                        self.index_file.byte_length(),
                    )
                else:
                    ct = _content_type_from_bytes(url_ptr, cut)
                resp.headers._append_validated("Content-Type", String(ct))
                if coding_id == 0:
                    resp.headers._append_validated("Accept-Ranges", "bytes")
                if not partial:
                    resp.headers._append_validated(
                        "Content-Length", _string_from_addr(cl_addr, cl_len)
                    )
                else:
                    resp.headers._append_validated(
                        "Content-Length", String(slice_len)
                    )
                resp.headers._append_validated(
                    "Last-Modified", _string_from_addr(lm_addr, 29)
                )
                if coding_id == 2:
                    resp.headers._append_validated("Content-Encoding", "br")
                elif coding_id == 1:
                    resp.headers._append_validated("Content-Encoding", "gzip")
                if partial:
                    var hdr = String("bytes ")
                    hdr += String(start)
                    hdr += "-"
                    hdr += String(end)
                    hdr += "/"
                    hdr += String(size)
                    resp.headers._append_validated("Content-Range", hdr)
                return resp^

        var path = self._resolve(req.url)
        if path.byte_length() == 0:
            return Response(status=404)

        var opened = self._open(fns, path)
        var fd = opened[0]
        if fd < 0:
            return Response(status=404)
        var size = opened[1]
        var mtime = opened[2]

        # Range handling. A range always refers to the identity file.
        var range_value = req.headers._val_ref(
            range_idx
        ) if has_range else String("")
        var coding = String("")
        if self.precompressed and not has_range and ae_idx >= 0:
            var sib = self._open_sibling(
                fns, path, req.headers._val_ref(ae_idx)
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
        var body = List[UInt8]()
        var body_len = slice_len
        if req.method == "GET" and slice_len > 0:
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
        resp.headers.reserve(6 if partial else 5)
        var ext = _ext(path)
        resp.headers._append_validated(
            "Content-Type", _content_type_from_ext(ext)
        )
        if coding.byte_length() == 0:
            resp.headers._append_validated("Accept-Ranges", "bytes")
        resp.headers._append_validated("Content-Length", String(body_len))
        resp.headers._append_validated("Last-Modified", _http_date(mtime))
        if coding.byte_length() > 0:
            resp.headers._append_validated("Content-Encoding", coding)
        if partial:
            var hdr = String("bytes ")
            hdr += String(start)
            hdr += "-"
            hdr += String(end)
            hdr += "/"
            hdr += String(size)
            resp.headers._append_validated("Content-Range", hdr)
        resp.body = body^
        return resp^
