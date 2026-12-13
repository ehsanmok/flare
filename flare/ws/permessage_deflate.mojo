"""WebSocket permessage-deflate extension (RFC 7692)."""

from std.atomic import Atomic
from std.ffi import c_int
from std.memory import Pointer, unsafe_memcpy

from ..utils.dylib import find_flare_lib, pinned_dl_sym


def _find_flare_zlib_lib() -> String:
    return find_flare_lib("zlib")


comptime DEFAULT_DEFLATE_LEVEL: Int = 6
comptime DEFAULT_MAX_DECOMPRESSED_BYTES: Int = 16 * 1024 * 1024
comptime _SYNC_FLUSH_TRAILER: List[UInt8] = [
    UInt8(0x00),
    UInt8(0x00),
    UInt8(0xFF),
    UInt8(0xFF),
]


struct PermessageDeflateConfig(Copyable, Defaultable):
    """Per-side knobs for the permessage-deflate extension."""

    var enabled: Bool
    var server_no_context_takeover: Bool
    var client_no_context_takeover: Bool
    var server_max_window_bits: Int
    var client_max_window_bits: Int
    var compression_level: Int
    var max_decompressed_bytes: Int

    def __init__(out self):
        self.enabled = False
        self.server_no_context_takeover = True
        self.client_no_context_takeover = True
        self.server_max_window_bits = 15
        self.client_max_window_bits = 15
        self.compression_level = DEFAULT_DEFLATE_LEVEL
        self.max_decompressed_bytes = DEFAULT_MAX_DECOMPRESSED_BYTES


@always_inline
def _strip_sync_trailer(mut buf: List[UInt8]):
    var n = len(buf)
    if (
        n >= 4
        and buf[n - 4] == UInt8(0x00)
        and buf[n - 3] == UInt8(0x00)
        and buf[n - 2] == UInt8(0xFF)
        and buf[n - 1] == UInt8(0xFF)
    ):
        buf.shrink(n - 4)


@always_inline
def _with_sync_trailer(data: Span[UInt8, _]) -> List[UInt8]:
    var n = len(data)
    var buf = List[UInt8](capacity=n + 4)
    buf.resize(unsafe_uninit_length=n + 4)
    var dst = buf.unsafe_ptr()
    if n > 0:
        unsafe_memcpy(dest=dst, src=data.unsafe_ptr(), count=n)
    dst[unsafe_offset=n] = UInt8(0x00)
    dst[unsafe_offset=n + 1] = UInt8(0x00)
    dst[unsafe_offset=n + 2] = UInt8(0xFF)
    dst[unsafe_offset=n + 3] = UInt8(0xFF)
    return buf^


def compress_message(
    data: Span[UInt8, _], level: Int = DEFAULT_DEFLATE_LEVEL
) raises -> List[UInt8]:
    """Compress one WebSocket message per RFC 7692 §7.2.1."""
    if len(data) == 0:
        var out = List[UInt8]()
        out.append(UInt8(0x00))
        return out^
    var fn_compress = pinned_dl_sym[
        "zlib",
        "flare_compress_raw_deflate",
        def(Int, c_int, Int, c_int, c_int) thin abi("C") -> c_int,
    ]()
    var n = len(data)
    var cap = n + (n >> 11) + 16 + 64
    while True:
        var out = List[UInt8](capacity=cap)
        out.resize(unsafe_uninit_length=cap)
        var written = Int(
            fn_compress(
                Int(data.unsafe_ptr()),
                c_int(n),
                Int(out.unsafe_ptr()),
                c_int(cap),
                c_int(level),
            )
        )
        if written < 0:
            raise Error("flare_compress_raw_deflate failed: " + String(written))
        if written < cap:
            out.shrink(written)
            _strip_sync_trailer(out)
            return out^
        cap *= 2


def decompress_message(
    data: Span[UInt8, _],
    max_decompressed_bytes: Int = DEFAULT_MAX_DECOMPRESSED_BYTES,
) raises -> List[UInt8]:
    """Decompress one WebSocket message per RFC 7692 §7.2.2."""
    if len(data) == 0:
        raise Error(
            "permessage-deflate: empty payload (RFC 7692 §7.2.2 forbids"
            " a zero-length compressed message)"
        )
    var with_trailer = _with_sync_trailer(data)
    var fn_decomp = pinned_dl_sym[
        "zlib",
        "flare_decompress",
        def(Int, c_int, Int, c_int, c_int) thin abi("C") -> c_int,
    ]()
    var cap = max(len(with_trailer) * 4, 4096)
    if cap > max_decompressed_bytes:
        cap = max_decompressed_bytes
    while True:
        var out = List[UInt8](capacity=cap)
        out.resize(unsafe_uninit_length=cap)
        var written = Int(
            fn_decomp(
                Int(with_trailer.unsafe_ptr()),
                c_int(len(with_trailer)),
                Int(out.unsafe_ptr()),
                c_int(cap),
                c_int(-15),
            )
        )
        if written < 0:
            raise Error("flare_decompress failed: " + String(written))
        if written < cap:
            out.shrink(written)
            _ = with_trailer^
            return out^
        if cap >= max_decompressed_bytes:
            raise Error(
                "permessage-deflate: decompressed output exceeded"
                " max_decompressed_bytes ("
                + String(max_decompressed_bytes)
                + " bytes)"
            )
        cap = min(cap * 2, max_decompressed_bytes)


def _pmd_run_all(
    handle: Int,
    data: Span[UInt8, _],
    inflating: Bool,
    max_out: Int,
) raises -> List[UInt8]:
    var out_cell = Atomic[Int](0)
    var n: Int64
    if inflating:
        var fn_i = pinned_dl_sym[
            "zlib",
            "flare_pmd_inflate_all",
            def(Int, Int, Int, Int, Int) thin abi("C") -> Int64,
        ]()
        n = fn_i(
            handle,
            Int(data.unsafe_ptr()),
            len(data),
            Int(Pointer(to=out_cell)),
            max_out,
        )
    else:
        var fn_d = pinned_dl_sym[
            "zlib",
            "flare_pmd_deflate_all",
            def(Int, Int, Int, Int) thin abi("C") -> Int64,
        ]()
        n = fn_d(
            handle,
            Int(data.unsafe_ptr()),
            len(data),
            Int(Pointer(to=out_cell)),
        )
    if n < 0:
        if n == -101:
            raise Error(
                "permessage-deflate: decompressed output exceeded"
                " max_decompressed_bytes ("
                + String(max_out)
                + " bytes)"
            )
        raise Error("permessage-deflate: zlib error " + String(n))
    var count = Int(n)
    var addr = out_cell.load()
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


struct PermessageDeflateContext(Movable):
    """Persistent compressor + decompressor for permessage-deflate with context-takeover (RFC 7692 §7.1).
    """

    var _comp_handle: Int
    var _decomp_handle: Int
    var max_decompressed_bytes: Int
    var _level: Int
    var _window_bits: Int

    def __init__(
        out self,
        level: Int = DEFAULT_DEFLATE_LEVEL,
        window_bits: Int = -15,
        max_decompressed_bytes: Int = DEFAULT_MAX_DECOMPRESSED_BYTES,
    ) raises:
        """Allocate a persistent compressor + decompressor pair."""
        var fn_cnew = pinned_dl_sym[
            "zlib",
            "flare_pmd_compressor_new",
            def(c_int, c_int) thin abi("C") -> Int,
        ]()
        var fn_cfree = pinned_dl_sym[
            "zlib",
            "flare_pmd_compressor_free",
            def(Int) thin abi("C") -> None,
        ]()
        var fn_dnew = pinned_dl_sym[
            "zlib",
            "flare_pmd_decompressor_new",
            def(c_int) thin abi("C") -> Int,
        ]()
        var c = fn_cnew(c_int(level), c_int(window_bits))
        if c == 0:
            raise Error(
                "permessage-deflate: flare_pmd_compressor_new"
                " returned 0 (heap allocation failed)"
            )
        if c < 0:
            raise Error(
                "permessage-deflate: deflateInit2 returned zlib error "
                + String(c)
            )
        var d = fn_dnew(c_int(window_bits))
        if d == 0:
            fn_cfree(c)
            raise Error(
                "permessage-deflate: flare_pmd_decompressor_new"
                " returned 0 (heap allocation failed)"
            )
        if d < 0:
            fn_cfree(c)
            raise Error(
                "permessage-deflate: inflateInit2 returned zlib error "
                + String(d)
            )
        self._comp_handle = c
        self._decomp_handle = d
        self.max_decompressed_bytes = max_decompressed_bytes
        self._level = level
        self._window_bits = window_bits

    def __init__(out self, *, deinit move: Self):
        """Transfer ownership; the source is consumed via ``deinit``."""
        self._comp_handle = move._comp_handle
        self._decomp_handle = move._decomp_handle
        self.max_decompressed_bytes = move.max_decompressed_bytes
        self._level = move._level
        self._window_bits = move._window_bits

    def __deinit__(deinit self):
        """Release both z_streams through the FFI; safe on moved-from instances.
        """
        if self._comp_handle == 0 and self._decomp_handle == 0:
            return
        try:
            if self._comp_handle != 0:
                var fn_cfree = pinned_dl_sym[
                    "zlib",
                    "flare_pmd_compressor_free",
                    def(Int) thin abi("C") -> None,
                ]()
                fn_cfree(self._comp_handle)
            if self._decomp_handle != 0:
                var fn_dfree = pinned_dl_sym[
                    "zlib",
                    "flare_pmd_decompressor_free",
                    def(Int) thin abi("C") -> None,
                ]()
                fn_dfree(self._decomp_handle)
        except:
            pass

    def compress(mut self, data: Span[UInt8, _]) raises -> List[UInt8]:
        """Compress one message fragment with context-takeover."""
        if self._comp_handle == 0:
            raise Error("permessage-deflate: compress on a released context")
        if len(data) == 0:
            var out = List[UInt8]()
            out.append(UInt8(0x00))
            return out^
        var out = _pmd_run_all(self._comp_handle, data, False, 0)
        _strip_sync_trailer(out)
        return out^

    def decompress(mut self, data: Span[UInt8, _]) raises -> List[UInt8]:
        """Decompress one message fragment with context-takeover."""
        if self._decomp_handle == 0:
            raise Error("permessage-deflate: decompress on a released context")
        if len(data) == 0:
            raise Error(
                "permessage-deflate: empty payload (RFC 7692"
                " §7.2.2 forbids a zero-length compressed"
                " message)"
            )
        var with_trailer = _with_sync_trailer(data)
        var out = _pmd_run_all(
            self._decomp_handle,
            Span[UInt8, _](with_trailer),
            True,
            self.max_decompressed_bytes,
        )
        _ = with_trailer^
        return out^
