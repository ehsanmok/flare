"""A request body that keeps arriving after the handler has started."""

from std.memory import ArcPointer

from .body import ChunkSource
from .cancel import Cancel


struct BodyPipe(Movable):
    var data: List[UInt8]
    """Body bytes received and not yet read."""
    var done: Bool
    """The request ended (FIN) and everything is in :attr:`data`."""
    var failed: Bool
    """The request stream was reset or abandoned."""

    def __init__(out self, var data: List[UInt8], done: Bool):
        self.data = data^
        self.done = done
        self.failed = False


struct BodyPipeSource(ChunkSource):
    """Reads a :class:`BodyPipe`: data as it arrives, an empty chunk while there is none yet, ``None`` once the body has ended.
    """

    var pipe: ArcPointer[BodyPipe]

    def __init__(out self, pipe: ArcPointer[BodyPipe]):
        self.pipe = pipe

    def next(mut self, cancel: Cancel) raises -> Optional[List[UInt8]]:
        if self.pipe[].failed or cancel.cancelled():
            raise Error("request body aborted")
        if len(self.pipe[].data) > 0:
            var out = List[UInt8]()
            swap(out, self.pipe[].data)
            return out^
        if self.pipe[].done:
            return None
        return List[UInt8]()
