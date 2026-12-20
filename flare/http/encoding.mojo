"""HTTP content-encoding helpers: gzip, deflate, and brotli via cached FFI."""

from std.atomic import Atomic
from std.ffi import c_int
from std.memory import Pointer, unsafe_memcpy

from ..utils.dylib import find_flare_lib, pinned_dl_sym


comptime DEFAULT_MAX_DECOMPRESSED_BYTES: Int = 16 * 1024 * 1024


def _find_flare_zlib_lib() -> String:
    return find_flare_lib("zlib")


def _find_flare_brotli_lib() -> String:
    return find_flare_lib("brotli")


struct Encoding:
    """HTTP ``Content-Encoding`` / ``Accept-Encoding`` token constants."""

    comptime IDENTITY: String = "identity"
    comptime GZIP: String = "gzip"
    comptime DEFLATE: String = "deflate"
    comptime BR: String = "br"


def _take_inflated(n: Int64, addr: Int, max_out: Int) raises -> List[UInt8]:
    if n < 0:
        if n == -100:
            raise Error("compressed body is truncated")
        if n == -101:
            raise Error(
                "decompressed output exceeded max_decompressed_bytes ("
                + String(max_out)
                + " bytes)"
            )
        if n == -103:
            raise Error("compressed body needs a preset dictionary")
        raise Error("decompression failed: " + String(n))
    var count = Int(n)
    var out = List[UInt8](capacity=count)
    if count > 0:
        out.resize(unsafe_uninit_length=count)
        unsafe_memcpy(
            dest=out.unsafe_ptr(),
            src=Pointer[UInt8, MutUntrackedOrigin](unsafe_from_address=addr),
            count=count,
        )
    var fn_free = pinned_dl_sym[
        "zlib", "flare_zlib_free", def(Int) thin abi("C") -> None
    ]()
    fn_free(addr)
    return out^


def _decompress_impl(
    data: Span[UInt8, _], window_bits: c_int, max_out: Int
) raises -> List[UInt8]:
    if len(data) == 0:
        return List[UInt8]()
    var fn_inflate = pinned_dl_sym[
        "zlib",
        "flare_inflate_all",
        def(Int, Int, Int, Int, c_int) thin abi("C") -> Int64,
    ]()
    var out_cell = Atomic[Int](0)
    var n = fn_inflate(
        Int(data.unsafe_ptr()),
        len(data),
        Int(Pointer(to=out_cell)),
        max_out,
        window_bits,
    )
    return _take_inflated(n, out_cell.load(), max_out)


def _decompress_deflate_impl(
    data: Span[UInt8, _], max_out: Int
) raises -> List[UInt8]:
    if len(data) == 0:
        return List[UInt8]()
    var fn_inflate = pinned_dl_sym[
        "zlib",
        "flare_inflate_all_deflate",
        def(Int, Int, Int, Int) thin abi("C") -> Int64,
    ]()
    var out_cell = Atomic[Int](0)
    var n = fn_inflate(
        Int(data.unsafe_ptr()), len(data), Int(Pointer(to=out_cell)), max_out
    )
    return _take_inflated(n, out_cell.load(), max_out)


def decompress_gzip(
    data: Span[UInt8, _],
    max_out: Int = DEFAULT_MAX_DECOMPRESSED_BYTES,
) raises -> List[UInt8]:
    """Decompress a gzip-encoded buffer using zlib."""
    return _decompress_impl(data, c_int(47), max_out)


def decompress_deflate(
    data: Span[UInt8, _],
    max_out: Int = DEFAULT_MAX_DECOMPRESSED_BYTES,
) raises -> List[UInt8]:
    """Decompress a deflate-encoded buffer using zlib."""
    return _decompress_deflate_impl(data, max_out)


def compress_gzip(data: Span[UInt8, _], level: Int = 6) raises -> List[UInt8]:
    """Compress bytes using gzip via thread-local libdeflate scratch buffer."""
    var n = len(data)
    if n == 0:
        return List[UInt8]()
    var fn_comp = pinned_dl_sym[
        "zlib",
        "flare_compress_gzip_tls",
        def(Int, c_int, c_int, Int) thin abi("C") -> c_int,
    ]()
    var out_addr: Int = 0
    var written = Int(
        fn_comp(
            Int(data.unsafe_ptr()),
            c_int(n),
            c_int(level),
            Int(Pointer(to=out_addr)),
        )
    )
    if written < 0:
        raise Error("flare_compress_gzip_tls failed: " + String(written))
    var out = List[UInt8](capacity=written)
    out.resize(unsafe_uninit_length=written)
    if written > 0:
        unsafe_memcpy(
            dest=out.unsafe_ptr(),
            src=Pointer[UInt8, ImmAnyOrigin](unsafe_from_address=out_addr),
            count=written,
        )
    return out^


def compress_gzip_in_place(mut buf: List[UInt8], level: Int = 1) raises:
    """Compress ``buf`` in-place via the thread-local libdeflate scratch buffer.

    Avoids allocating a new ``List[UInt8]`` when the compressed output fits in
    ``buf``'s existing capacity (the common case for compressible payloads).
    """
    var n = len(buf)
    if n == 0:
        return
    var fn_comp = pinned_dl_sym[
        "zlib",
        "flare_compress_gzip_tls",
        def(Int, c_int, c_int, Int) thin abi("C") -> c_int,
    ]()
    var out_addr: Int = 0
    var written = Int(
        fn_comp(
            Int(buf.unsafe_ptr()),
            c_int(n),
            c_int(level),
            Int(Pointer(to=out_addr)),
        )
    )
    if written < 0:
        raise Error("flare_compress_gzip_tls failed: " + String(written))
    if written <= n:
        buf.shrink(written)
    else:
        buf.resize(unsafe_uninit_length=written)
    if written > 0:
        unsafe_memcpy(
            dest=buf.unsafe_ptr(),
            src=Pointer[UInt8, ImmAnyOrigin](unsafe_from_address=out_addr),
            count=written,
        )


def decode_content(
    data: Span[UInt8, _],
    encoding: String,
    max_out: Int = DEFAULT_MAX_DECOMPRESSED_BYTES,
) raises -> List[UInt8]:
    """Decode ``data`` according to the ``Content-Encoding`` header value."""
    if encoding == Encoding.GZIP:
        return decompress_gzip(data, max_out)
    elif encoding == Encoding.DEFLATE:
        return decompress_deflate(data, max_out)
    elif encoding == Encoding.BR:
        return decompress_brotli(data, max_out)
    elif encoding == Encoding.IDENTITY or encoding == "":
        var n = len(data)
        var out = List[UInt8](capacity=n)
        if n > 0:
            out.resize(unsafe_uninit_length=n)
            unsafe_memcpy(dest=out.unsafe_ptr(), src=data.unsafe_ptr(), count=n)
        return out^
    else:
        raise Error("decode_content: unsupported encoding '" + encoding + "'")


def compress_brotli(
    data: Span[UInt8, _], quality: Int = 5
) raises -> List[UInt8]:
    """Compress bytes using brotli via ``libflare_brotli``."""
    if len(data) == 0:
        return List[UInt8]()
    var fn_comp = pinned_dl_sym[
        "brotli",
        "flare_brotli_compress",
        def(Int, Int, Int, Int, c_int) thin abi("C") -> c_int,
    ]()
    var cap = max(len(data) + (len(data) >> 3) + 64, 1024)
    while True:
        var out = List[UInt8](capacity=cap)
        out.resize(unsafe_uninit_length=cap)
        var written = fn_comp(
            Int(data.unsafe_ptr()),
            len(data),
            Int(out.unsafe_ptr()),
            cap,
            c_int(quality),
        )
        var w = Int(written)
        if w == -2:
            cap *= 2
            continue
        if w < 0:
            raise Error("flare_brotli_compress failed: " + String(written))
        out.shrink(w)
        return out^


def decompress_brotli(
    data: Span[UInt8, _],
    max_out: Int = DEFAULT_MAX_DECOMPRESSED_BYTES,
) raises -> List[UInt8]:
    """Decompress brotli-encoded bytes."""
    if len(data) == 0:
        return List[UInt8]()
    var fn_dec = pinned_dl_sym[
        "brotli",
        "flare_brotli_decompress",
        def(Int, Int, Int, Int) thin abi("C") -> c_int,
    ]()
    var cap = max(len(data) * 8, 4096)
    if cap > max_out:
        cap = max_out
    while True:
        var out = List[UInt8](capacity=cap)
        out.resize(unsafe_uninit_length=cap)
        var written = fn_dec(
            Int(data.unsafe_ptr()),
            len(data),
            Int(out.unsafe_ptr()),
            cap,
        )
        var w = Int(written)
        if w == -2:
            if cap >= max_out:
                raise Error(
                    "decompressed output exceeded max_decompressed_bytes ("
                    + String(max_out)
                    + " bytes)"
                )
            cap *= 2
            if cap > max_out:
                cap = max_out
            continue
        if w < 0:
            raise Error("flare_brotli_decompress failed: " + String(written))
        out.shrink(w)
        return out^
