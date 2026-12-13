"""``State[T]`` -- registration-time injection field for ``Extracted[H]``."""

from ._extract_core import Extractor
from .request import Request


struct State[T: Copyable & Defaultable & Deinitable](
    Copyable, Defaultable, Extractor
):
    """A handler field carrying registration-time state, not request data."""

    var value: Self.T

    def __init__(out self):
        self.value = Self.T()

    def __init__(out self, var value: Self.T):
        self.value = value^

    def apply(mut self, req: Request) raises:
        # Registration-time state; nothing is read from the request.
        pass
