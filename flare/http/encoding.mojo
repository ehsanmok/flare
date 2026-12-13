"""HTTP content-encoding helpers: gzip and deflate via zlib FFI."""

from std.os import getenv
from std.ffi import OwnedDLHandle, c_int
from std.memory import Pointer, unsafe_memcpy

from ..utils.dylib import find_flare_lib, dl_sym, pinned_flare_lib


comptime DEFAULT_MAX_DECOMPRESSED_BYTES: Int = 16 * 1024 * 1024
"""Default decompressed-size ceiling for a single body (16 MiB)."""


def _find_flare_zlib_lib() -> String:
    """Return the path to ``libflare_zlib.so``."""
    return find_flare_lib("zlib")


def _find_flare_brotli_lib() -> String:
    """Return the path to ``libflare_brotli.so``."""
    return find_flare_lib("brotli")


struct Encoding:
    """HTTP ``Content-Encoding`` / ``Accept-Encoding`` token constants."""

    comptime IDENTITY: String = "identity"
    """No encoding applied; pass-through."""

    comptime GZIP: String = "gzip"
    """IETF gzip format (zlib + gzip wrapper, windowBits = 15 | 16)."""

    comptime DEFLATE: String = "deflate"
    """Raw deflate or zlib-wrapped deflate (windowBits = 15 or -15)."""

    comptime BR: String = "br"
    """Brotli encoding (libbrotlidec / libbrotlienc via libflare_brotli)."""


def _take_inflated(
    imm lib: OwnedDLHandle, n: Int64, addr: Int, max_out: Int
) raises -> List[UInt8]:
    """Copy ``n`` bytes out of a buffer ``flare_inflate_all`` malloc'ed at ``addr`` and free it, or raise for a negative ``n``.
    """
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
    var out = List[UInt8](length=Int(n), fill=0)
    if n > 0:
        unsafe_memcpy(
            dest=out.unsafe_ptr(),
            src=Pointer[UInt8, MutUntrackedOrigin](unsafe_from_address=addr),
            count=Int(n),
        )
    var fn_free = dl_sym[def(Int) thin abi("C") -> None](lib, "flare_zlib_free")
    fn_free(addr)
    return out^


def _do_decompress(
    imm lib: OwnedDLHandle,
    data: Span[UInt8, _],
    window_bits: c_int,
    max_out: Int,
) raises -> List[UInt8]:
    """Decompress using ``flare_decompress``, growing the output buffer on overflow.
    """
    var fn_inflate = dl_sym[
        def(Int, Int, Int, Int, c_int) thin abi("C") -> Int64
    ](lib, "flare_inflate_all")
    var out_ptr = List[Int](length=1, fill=0)
    var n = fn_inflate(
        Int(data.unsafe_ptr()),
        len(data),
        Int(out_ptr.unsafe_ptr()),
        max_out,
        window_bits,
    )
    return _take_inflated(lib, n, out_ptr[0], max_out)


def _decompress_impl(
    data: Span[UInt8, _], window_bits: c_int, max_out: Int
) raises -> List[UInt8]:
    """Entry point for gzip/zlib decompression."""
    if len(data) == 0:
        return List[UInt8]()
    ref lib = pinned_flare_lib["zlib"]()[]
    return _do_decompress(lib, data, window_bits, max_out)


def _do_decompress_deflate(
    imm lib: OwnedDLHandle,
    data: Span[UInt8, _],
    max_out: Int,
) raises -> List[UInt8]:
    """Decompress using ``flare_decompress_deflate``, growing on overflow."""
    var fn_inflate = dl_sym[def(Int, Int, Int, Int) thin abi("C") -> Int64](
        lib, "flare_inflate_all_deflate"
    )
    var out_ptr = List[Int](length=1, fill=0)
    var n = fn_inflate(
        Int(data.unsafe_ptr()), len(data), Int(out_ptr.unsafe_ptr()), max_out
    )
    return _take_inflated(lib, n, out_ptr[0], max_out)


def _decompress_deflate_impl(
    data: Span[UInt8, _], max_out: Int
) raises -> List[UInt8]:
    """Entry point for deflate decompression (zlib-wrapped with raw fallback).
    """
    if len(data) == 0:
        return List[UInt8]()
    ref lib = pinned_flare_lib["zlib"]()[]
    return _do_decompress_deflate(lib, data, max_out)


def _do_compress(
    imm lib: OwnedDLHandle,
    data: Span[UInt8, _],
    level: c_int,
) raises -> List[UInt8]:
    """Compress using ``flare_compress_gzip``."""
    var fn_comp = dl_sym[
        def(Int, c_int, Int, c_int, c_int) thin abi("C") -> c_int
    ](lib, "flare_compress_gzip")

    # Worst-case gzip overhead: ~18 bytes header/trailer + 0.1% + 12 bytes.
    var cap = len(data) + (len(data) >> 10) + 32
    var out = List[UInt8](capacity=cap)
    out.resize(cap, 0)

    var written = fn_comp(
        Int(data.unsafe_ptr()),
        c_int(len(data)),
        Int(out.unsafe_ptr()),
        c_int(cap),
        level,
    )

    if Int(written) < 0:
        raise Error("flare_compress_gzip failed: " + String(written))

    out.resize(Int(written), 0)
    return out^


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
    """Compress bytes using gzip via zlib."""
    if len(data) == 0:
        return List[UInt8]()
    ref lib = pinned_flare_lib["zlib"]()[]
    return _do_compress(lib, data, c_int(level))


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
        var out = List[UInt8](capacity=len(data))
        for b in data:
            out.append(b)
        return out^
    else:
        raise Error("decode_content: unsupported encoding '" + encoding + "'")


# ── Brotli ────────────────────────────────────────────────────


def _do_compress_brotli(
    imm lib: OwnedDLHandle, data: Span[UInt8, _], quality: c_int
) raises -> List[UInt8]:
    """Compress using ``flare_brotli_compress``, growing on overflow."""
    var fn_comp = dl_sym[def(Int, Int, Int, Int, c_int) thin abi("C") -> c_int](
        lib, "flare_brotli_compress"
    )
    var cap = max(len(data) * 2 + 64, 1024)
    while True:
        var out = List[UInt8](capacity=cap)
        out.resize(cap, 0)
        var written = fn_comp(
            Int(data.unsafe_ptr()),
            len(data),
            Int(out.unsafe_ptr()),
            cap,
            quality,
        )
        var w = Int(written)
        if w == -2:
            cap *= 2
            continue
        if w < 0:
            raise Error("flare_brotli_compress failed: " + String(written))
        out.resize(w, 0)
        return out^


def compress_brotli(
    data: Span[UInt8, _], quality: Int = 5
) raises -> List[UInt8]:
    """Compress bytes using brotli via ``libflare_brotli``."""
    if len(data) == 0:
        return List[UInt8]()
    ref lib = pinned_flare_lib["brotli"]()[]
    return _do_compress_brotli(lib, data, c_int(quality))


def _do_decompress_brotli(
    imm lib: OwnedDLHandle, data: Span[UInt8, _], max_out: Int
) raises -> List[UInt8]:
    """Decompress using ``flare_brotli_decompress``, growing on overflow."""
    var fn_dec = dl_sym[def(Int, Int, Int, Int) thin abi("C") -> c_int](
        lib, "flare_brotli_decompress"
    )
    var cap = max(len(data) * 8, 4096)
    if cap > max_out:
        cap = max_out
    while True:
        var out = List[UInt8](capacity=cap)
        out.resize(cap, 0)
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
        out.resize(w, 0)
        return out^


def decompress_brotli(
    data: Span[UInt8, _],
    max_out: Int = DEFAULT_MAX_DECOMPRESSED_BYTES,
) raises -> List[UInt8]:
    """Decompress brotli-encoded bytes."""
    if len(data) == 0:
        return List[UInt8]()
    ref lib = pinned_flare_lib["brotli"]()[]
    return _do_decompress_brotli(lib, data, max_out)
