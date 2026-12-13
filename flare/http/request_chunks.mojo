"""Streaming-shape adapter for inbound request bodies."""

from std.collections import Optional

from flare.errors import ValidationError

from .body import ChunkSource
from .cancel import Cancel
from .request import Request


comptime _DEFAULT_CHUNK_SIZE: Int = 65536
comptime _DEFAULT_CANCEL_CHECK_INTERVAL: Int = 1


@fieldwise_init
struct RequestChunkSource(ChunkSource, Movable):
    """A ``ChunkSource`` that yields successive slices of a request body as bounded-size chunks.
    """

    var buf: List[UInt8]
    var cursor: Int
    var chunk_size: Int
    var cancel_check_chunks: Int
    var _chunks_emitted: Int

    @staticmethod
    def of(req: Request) -> RequestChunkSource:
        """Build a source pulling from ``req.body`` with default chunk size (64 KiB).
        """
        return RequestChunkSource(
            req.body.copy(),
            0,
            _DEFAULT_CHUNK_SIZE,
            _DEFAULT_CANCEL_CHECK_INTERVAL,
            0,
        )

    @staticmethod
    def of_with_chunk_size(
        req: Request, chunk_size: Int
    ) raises ValidationError -> RequestChunkSource:
        """Build a source pulling from ``req.body`` with a caller-specified chunk size.
        """
        if chunk_size <= 0:
            raise ValidationError(
                field=String("chunk_size"),
                reason=String("must be > 0, got ") + String(chunk_size),
            )
        return RequestChunkSource(
            req.body.copy(),
            0,
            chunk_size,
            _DEFAULT_CANCEL_CHECK_INTERVAL,
            0,
        )

    def next(mut self, cancel: Cancel) raises -> Optional[List[UInt8]]:
        """Yield the next chunk, or ``None`` at end-of-body."""
        if self._chunks_emitted % self.cancel_check_chunks == 0:
            if cancel.cancelled():
                return None
        var n = len(self.buf)
        if self.cursor >= n:
            return None
        var end = self.cursor + self.chunk_size
        if end > n:
            end = n
        var chunk = List[UInt8]()
        chunk.reserve(end - self.cursor)
        for i in range(self.cursor, end):
            chunk.append(self.buf[i])
        self.cursor = end
        self._chunks_emitted += 1
        return Optional[List[UInt8]](chunk^)

    def remaining(self) -> Int:
        """Number of bytes that have not yet been emitted as chunks. Returns 0 when fully drained.
        """
        var n = len(self.buf)
        if self.cursor >= n:
            return 0
        return n - self.cursor

    def total(self) -> Int:
        """Total number of bytes in the body (constant once constructed)."""
        return len(self.buf)
