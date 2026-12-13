"""Streaming-response plumbing for the normal Handler path (K1)."""

from std.collections import Optional
from std.memory import unsafe_memcpy

from ..runtime import Pool
from .body import ChunkSource
from .cancel import Cancel


# ── Streaming coalescing budget ───────────────────────────────────────────────

comptime STREAM_BATCH_CHUNKS: Int = 16
"""Max chunks a reactor drains from one source per batch."""
comptime STREAM_BATCH_BYTES: Int = 64 * 1024
"""Max bytes a reactor queues from one source per batch."""


# ── Type-erased chunk-source box ─────────────────────────────────────────────


def _chunk_next_thunk[
    S: ChunkSource
](addr: Int, cancel: Cancel) raises -> Optional[List[UInt8]]:
    """Monomorphised ``next``: reconstruct ``S*`` from ``addr`` and pull one chunk.
    """
    return Pool[S].get_ptr(addr)[].next(cancel)


def _chunk_destroy_thunk[S: ChunkSource](addr: Int) -> None:
    """Monomorphised destroy: run ``S``'s destructor + free the cell."""
    Pool[S].free(addr)


struct ChunkSourceBox(Movable):
    """Move-only, type-erased owner of a heap-boxed ``ChunkSource``."""

    var addr: Int
    """Heap address of the boxed concrete source (0 = empty / moved-from)."""
    var _next: def(Int, Cancel) raises thin -> Optional[List[UInt8]]
    var _destroy: def(Int) thin -> None

    def __init__(
        out self,
        addr: Int,
        next_fn: def(Int, Cancel) raises thin -> Optional[List[UInt8]],
        destroy_fn: def(Int) thin -> None,
    ):
        self.addr = addr
        self._next = next_fn
        self._destroy = destroy_fn

    # Move is memberwise (Mojo-synthesised): the boxed-source address +
    # thunks transfer to the new owner and ``existing`` is moved-from, so
    # its ``__deinit__`` does not run -- the box is freed exactly once by the
    # final owner. An explicit ``__moveinit__`` here tripped ``mojo doc``
    # ('None has no attributes'); the synthesised move is identical.

    def __deinit__(deinit self):
        if self.addr != 0:
            self._destroy(self.addr)

    @staticmethod
    def create[S: ChunkSource](var source: S) raises -> ChunkSourceBox:
        """Heap-box ``source`` and capture its monomorphised thunks."""
        return ChunkSourceBox(
            Pool[S].alloc_move(source^),
            _chunk_next_thunk[S],
            _chunk_destroy_thunk[S],
        )

    def next(mut self, cancel: Cancel) raises -> Optional[List[UInt8]]:
        """Pull the next chunk, or ``None`` at end-of-stream."""
        return self._next(self.addr, cancel)


# ── Chunked (RFC 9112 sec 7.1) framing helpers ───────────────────────────────


@always_inline
def _hex_len_into(mut buf: List[UInt8], n: Int):
    """Append the lowercase-hex chunk size of ``n`` (no leading zeros)."""
    if n <= 0:
        buf.append(48)  # '0'
        return
    # A chunk size is at most 16 hex digits (64-bit). Emit into a stack
    # scratch, least-significant first, then copy it out reversed.
    var digits = Array[UInt8, 16](uninitialized=True)
    var ndigits = 0
    var x = n
    while x > 0:
        var d = x & 0xF
        if d < 10:
            digits[ndigits] = UInt8(48 + d)  # '0'..'9'
        else:
            digits[ndigits] = UInt8(97 + d - 10)  # 'a'..'f'
        ndigits += 1
        x >>= 4
    for i in range(ndigits - 1, -1, -1):
        buf.append(digits[i])


def frame_chunk_into(mut buf: List[UInt8], chunk: List[UInt8]):
    """Append one framed chunk ``{hexlen}\\r\\n{bytes}\\r\\n`` to ``buf``."""
    var n = len(chunk)
    _hex_len_into(buf, n)
    buf.append(13)  # \r
    buf.append(10)  # \n
    # Bulk-copy the payload: the reactor frames every chunk of every
    # streaming response through here, so a per-byte append loop is the
    # hot path's dominant cost.
    var off = len(buf)
    buf.resize(unsafe_uninit_length=off + n)
    unsafe_memcpy(
        dest=buf.unsafe_ptr().unsafe_offset(off),
        src=chunk.unsafe_ptr(),
        count=n,
    )
    buf.append(13)
    buf.append(10)


def frame_terminator_into(mut buf: List[UInt8]):
    """Append the last-chunk terminator ``0\\r\\n\\r\\n`` (no trailers)."""
    buf.append(48)  # '0'
    buf.append(13)
    buf.append(10)
    buf.append(13)
    buf.append(10)
