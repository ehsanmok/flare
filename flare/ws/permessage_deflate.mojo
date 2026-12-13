"""WebSocket permessage-deflate extension (RFC 7692)."""

from std.ffi import OwnedDLHandle, c_int
from std.memory import Pointer, unsafe_memcpy

from ..utils.dylib import find_flare_lib, dl_sym


def _find_flare_zlib_lib() -> String:
    """Return the path to ``libflare_zlib.so``."""
    return find_flare_lib("zlib")


comptime DEFAULT_DEFLATE_LEVEL: Int = 6
"""``zlib``'s default compression level (1..9, where 9 is slowest / densest)."""

comptime DEFAULT_MAX_DECOMPRESSED_BYTES: Int = 16 * 1024 * 1024
"""Per-message decompressed-size cap (16 MiB)."""

comptime _SYNC_FLUSH_TRAILER: List[UInt8] = [
    UInt8(0x00),
    UInt8(0x00),
    UInt8(0xFF),
    UInt8(0xFF),
]
"""RFC 7692 §7.2.1: the empty-deflate-block trailer the encoder removes and the decoder appends back."""


struct PermessageDeflateConfig(Copyable, Defaultable):
    """Per-side knobs for the permessage-deflate extension."""

    var enabled: Bool
    """Master switch."""

    var server_no_context_takeover: Bool
    """Whether the server MUST reset its LZ77 context at the end of each message."""

    var client_no_context_takeover: Bool
    """Whether the client MUST reset its LZ77 context at the end of each message."""

    var server_max_window_bits: Int
    """Max bits in the LZ77 sliding window the server is willing to use."""

    var client_max_window_bits: Int
    """Same as :attr:`server_max_window_bits` for the client side."""

    var compression_level: Int
    """``zlib`` compression level for outgoing messages (1..9, 0 = no compression, -1 = zlib default)."""

    var max_decompressed_bytes: Int
    """Per-message decompressed-size cap (bytes)."""

    def __init__(out self):
        self.enabled = False
        self.server_no_context_takeover = True
        self.client_no_context_takeover = True
        self.server_max_window_bits = 15
        self.client_max_window_bits = 15
        self.compression_level = DEFAULT_DEFLATE_LEVEL
        self.max_decompressed_bytes = DEFAULT_MAX_DECOMPRESSED_BYTES


# ── Compression (raw DEFLATE + strip sync trailer) ───────────────


def _do_compress_raw_deflate(
    imm lib: OwnedDLHandle,
    data: Span[UInt8, _],
    level: c_int,
) raises -> List[UInt8]:
    """Compress ``data`` as a raw DEFLATE stream via ``flare_compress_raw_deflate``.
    """
    var fn_compress = dl_sym[
        def(Int, c_int, Int, c_int, c_int) thin abi("C") -> c_int
    ](lib, "flare_compress_raw_deflate")

    # zlib's worst-case bound: srclen + (srclen >> 12) + (srclen >> 14)
    # + (srclen >> 25) + 13. We add a constant slack for the empty
    # block trailer and short inputs.
    var n = len(data)
    var cap = n + (n >> 11) + 16 + 64
    while True:
        var out = List[UInt8](capacity=cap)
        out.resize(cap, 0)
        var written = fn_compress(
            Int(data.unsafe_ptr()),
            c_int(n),
            Int(out.unsafe_ptr()),
            c_int(cap),
            level,
        )
        if Int(written) < 0:
            raise Error("flare_compress_raw_deflate failed: " + String(written))
        if Int(written) < cap:
            out.resize(Int(written), 0)
            return out^
        cap *= 2


def compress_message(
    data: Span[UInt8, _], level: Int = DEFAULT_DEFLATE_LEVEL
) raises -> List[UInt8]:
    """Compress one WebSocket message per RFC 7692 §7.2.1."""
    if len(data) == 0:
        # RFC 7692 §7.2.3.6: an empty payload compresses to a single
        # 0x00 byte; the strip-trailer rule still applies. Emit
        # exactly one zero byte to match Chrome / Firefox behaviour.
        var out = List[UInt8]()
        out.append(UInt8(0x00))
        return out^
    var lib = OwnedDLHandle(_find_flare_zlib_lib())
    var raw = _do_compress_raw_deflate(lib, data, c_int(level))
    # Strip the trailing 4-byte sync marker. RFC 7692 §7.2.1: the
    # encoder MUST remove the empty deflate block. If the trailer
    # isn't present (zlib emitted Z_FINISH before flush) we leave
    # the bytes untouched -- the decoder side will append the
    # marker unconditionally and inflate will tolerate the trailing
    # 0x00 0x00 0xff 0xff sync block.
    var n = len(raw)
    if (
        n >= 4
        and raw[n - 4] == UInt8(0x00)
        and raw[n - 3] == UInt8(0x00)
        and raw[n - 2] == UInt8(0xFF)
        and raw[n - 1] == UInt8(0xFF)
    ):
        var trimmed = List[UInt8](capacity=n - 4)
        for i in range(n - 4):
            trimmed.append(raw[i])
        return trimmed^
    return raw^


# ── Decompression (re-append sync trailer + raw INFLATE + cap) ───


def _do_decompress_raw_inflate_capped(
    imm lib: OwnedDLHandle,
    data: Span[UInt8, _],
    max_out: Int,
) raises -> List[UInt8]:
    """Decompress raw DEFLATE input, growing the output buffer up to ``max_out`` bytes; raise if the decoder would exceed the
    """
    var fn_decomp = dl_sym[
        def(Int, c_int, Int, c_int, c_int) thin abi("C") -> c_int
    ](lib, "flare_decompress")
    var window_bits = c_int(-15)
    var cap = max(len(data) * 4, 4096)
    if cap > max_out:
        cap = max_out
    while True:
        var out = List[UInt8](capacity=cap)
        out.resize(cap, 0)
        var written = fn_decomp(
            Int(data.unsafe_ptr()),
            c_int(len(data)),
            Int(out.unsafe_ptr()),
            c_int(cap),
            window_bits,
        )
        if Int(written) < 0:
            raise Error("flare_decompress failed: " + String(written))
        if Int(written) < cap:
            out.resize(Int(written), 0)
            return out^
        # Output buffer was completely filled -- might be truncated.
        # Try doubling, but never above ``max_out`` (RFC 7692
        # zip-bomb cap).
        if cap >= max_out:
            raise Error(
                "permessage-deflate: decompressed output exceeded"
                " max_decompressed_bytes ("
                + String(max_out)
                + " bytes)"
            )
        cap *= 2
        if cap > max_out:
            cap = max_out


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
    var n = len(data)
    var with_trailer = List[UInt8](capacity=n + 4)
    for i in range(n):
        with_trailer.append(data[i])
    with_trailer.append(UInt8(0x00))
    with_trailer.append(UInt8(0x00))
    with_trailer.append(UInt8(0xFF))
    with_trailer.append(UInt8(0xFF))
    var lib = OwnedDLHandle(_find_flare_zlib_lib())
    return _do_decompress_raw_inflate_capped(
        lib, Span[UInt8, _](with_trailer), max_decompressed_bytes
    )


# ── Context-takeover (persistent z_streams; RFC 7692 §7.1) ────────


def _do_pmd_compressor_new(
    imm lib: OwnedDLHandle, level: c_int, window_bits: c_int
) raises -> Int:
    """Allocate a persistent deflate z_stream via FFI."""
    var fn_new = dl_sym[def(c_int, c_int) thin abi("C") -> Int](
        lib, "flare_pmd_compressor_new"
    )
    return fn_new(level, window_bits)


def _do_pmd_compress_chunk(
    imm lib: OwnedDLHandle,
    handle: Int,
    in_buf: Int,
    in_len: c_int,
    out_buf: Int,
    out_cap: c_int,
) raises -> c_int:
    """Compress one chunk through a persistent deflate context."""
    var fn_chunk = dl_sym[
        def(Int, Int, c_int, Int, c_int) thin abi("C") -> c_int
    ](lib, "flare_pmd_compress_chunk")
    return fn_chunk(handle, in_buf, in_len, out_buf, out_cap)


def _pmd_run_all(
    imm lib: OwnedDLHandle,
    handle: Int,
    data: Span[UInt8, _],
    inflating: Bool,
    max_out: Int,
) raises -> List[UInt8]:
    """Feed ``data`` once through a persistent stream and return all of its Z_SYNC_FLUSH output (``flare_pmd_*_all``).
    """
    var out_ptr = List[Int](length=1, fill=0)
    var n: Int64
    if inflating:
        var fn_i = dl_sym[def(Int, Int, Int, Int, Int) thin abi("C") -> Int64](
            lib, "flare_pmd_inflate_all"
        )
        n = fn_i(
            handle,
            Int(data.unsafe_ptr()),
            len(data),
            Int(out_ptr.unsafe_ptr()),
            max_out,
        )
    else:
        var fn_d = dl_sym[def(Int, Int, Int, Int) thin abi("C") -> Int64](
            lib, "flare_pmd_deflate_all"
        )
        n = fn_d(
            handle, Int(data.unsafe_ptr()), len(data), Int(out_ptr.unsafe_ptr())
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
    var out = List[UInt8](length=Int(n), fill=0)
    if n > 0:
        unsafe_memcpy(
            dest=out.unsafe_ptr(),
            src=Pointer[UInt8, MutUntrackedOrigin](
                unsafe_from_address=out_ptr[0]
            ),
            count=Int(n),
        )
    var fn_free = dl_sym[def(Int) thin abi("C") -> None](lib, "flare_zlib_free")
    fn_free(out_ptr[0])
    return out^


def _do_pmd_compressor_free(imm lib: OwnedDLHandle, handle: Int) raises -> None:
    """Release a persistent deflate context."""
    var fn_free = dl_sym[def(Int) thin abi("C") -> None](
        lib, "flare_pmd_compressor_free"
    )
    fn_free(handle)


def _do_pmd_decompressor_new(
    imm lib: OwnedDLHandle, window_bits: c_int
) raises -> Int:
    """Allocate a persistent inflate z_stream via FFI."""
    var fn_new = dl_sym[def(c_int) thin abi("C") -> Int](
        lib, "flare_pmd_decompressor_new"
    )
    return fn_new(window_bits)


def _do_pmd_decompress_chunk(
    imm lib: OwnedDLHandle,
    handle: Int,
    in_buf: Int,
    in_len: c_int,
    out_buf: Int,
    out_cap: c_int,
) raises -> c_int:
    var fn_chunk = dl_sym[
        def(Int, Int, c_int, Int, c_int) thin abi("C") -> c_int
    ](lib, "flare_pmd_decompress_chunk")
    return fn_chunk(handle, in_buf, in_len, out_buf, out_cap)


def _do_pmd_decompressor_free(
    imm lib: OwnedDLHandle, handle: Int
) raises -> None:
    var fn_free = dl_sym[def(Int) thin abi("C") -> None](
        lib, "flare_pmd_decompressor_free"
    )
    fn_free(handle)


struct PermessageDeflateContext(Movable):
    """Persistent compressor + decompressor for permessage-deflate with **context-takeover** (RFC 7692 §7.1).
    """

    var _comp_handle: Int
    """Opaque ``z_stream*`` for the encoder."""

    var _decomp_handle: Int
    """Opaque ``z_stream*`` for the decoder."""

    var max_decompressed_bytes: Int
    """Per-message decompressed-size cap."""

    var _level: Int
    """zlib compression level."""

    var _window_bits: Int
    """Negative window-bits value used for raw deflate."""

    var _lib: OwnedDLHandle
    """Cached handle to ``libflare_zlib.so``, opened once for the context's lifetime instead of per ``compress`` / ``decompress``"""

    def __init__(
        out self,
        level: Int = DEFAULT_DEFLATE_LEVEL,
        window_bits: Int = -15,
        max_decompressed_bytes: Int = DEFAULT_MAX_DECOMPRESSED_BYTES,
    ) raises:
        """Allocate a persistent compressor + decompressor pair."""
        self._lib = OwnedDLHandle(_find_flare_zlib_lib())
        var c = _do_pmd_compressor_new(
            self._lib, c_int(level), c_int(window_bits)
        )
        if c == 0:
            raise Error(
                "permessage-deflate: flare_pmd_compressor_new"
                " returned 0 (heap allocation failed)"
            )
        # Negative values are zlib error codes returned through
        # the same channel as the success-handle. zlib error
        # codes are in [-6, -2]; any negative value is treated
        # as an init failure.
        if c < 0:
            raise Error(
                "permessage-deflate: deflateInit2 returned zlib error "
                + String(c)
            )
        var d = _do_pmd_decompressor_new(self._lib, c_int(window_bits))
        if d == 0:
            _do_pmd_compressor_free(self._lib, c)
            raise Error(
                "permessage-deflate: flare_pmd_decompressor_new"
                " returned 0 (heap allocation failed)"
            )
        if d < 0:
            _do_pmd_compressor_free(self._lib, c)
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
        """Transfer ownership; the source is consumed via ``deinit`` so its destructor is never invoked.
        """
        self._comp_handle = move._comp_handle
        self._decomp_handle = move._decomp_handle
        self.max_decompressed_bytes = move.max_decompressed_bytes
        self._level = move._level
        self._window_bits = move._window_bits
        self._lib = move._lib^

    def __deinit__(deinit self):
        """Release both z_streams through the FFI; safe to call on a moved-from instance (handles are zero).
        """
        if self._comp_handle == 0 and self._decomp_handle == 0:
            return
        # Best-effort cleanup; surfaces of failures are limited
        # to log lines (Error in __deinit__ would propagate badly).
        try:
            if self._comp_handle != 0:
                _do_pmd_compressor_free(self._lib, self._comp_handle)
            if self._decomp_handle != 0:
                _do_pmd_decompressor_free(self._lib, self._decomp_handle)
        except:
            pass

    def compress(mut self, data: Span[UInt8, _]) raises -> List[UInt8]:
        """Compress one message fragment with context-takeover."""
        if self._comp_handle == 0:
            raise Error("permessage-deflate: compress on a released context")
        if len(data) == 0:
            # RFC 7692 §7.2.3.6: empty payload encodes to a single
            # 0x00 byte. Don't touch zlib; emit directly so the
            # persistent z_stream's accumulated state survives.
            var out = List[UInt8]()
            out.append(UInt8(0x00))
            return out^
        # One pass over the persistent stream (see _pmd_run_all): the
        # output buffer grows in C instead of the input being re-fed to
        # a stream that had already consumed it.
        var out = _pmd_run_all(self._lib, self._comp_handle, data, False, 0)
        # Strip the sync marker (RFC 7692 sec 7.2.1).
        var w = len(out)
        if (
            w >= 4
            and out[w - 4] == UInt8(0x00)
            and out[w - 3] == UInt8(0x00)
            and out[w - 2] == UInt8(0xFF)
            and out[w - 1] == UInt8(0xFF)
        ):
            out.resize(w - 4, 0)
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
        var n = len(data)
        var with_trailer = List[UInt8](capacity=n + 4)
        for i in range(n):
            with_trailer.append(data[i])
        with_trailer.append(UInt8(0x00))
        with_trailer.append(UInt8(0x00))
        with_trailer.append(UInt8(0xFF))
        with_trailer.append(UInt8(0xFF))
        # One pass: when a message expanded past the first output guess,
        # the old loop re-fed the same input to an inflate stream that had
        # already consumed it, which with context takeover corrupted every
        # later message too.
        return _pmd_run_all(
            self._lib,
            self._decomp_handle,
            Span[UInt8, _](with_trailer),
            True,
            self.max_decompressed_bytes,
        )
