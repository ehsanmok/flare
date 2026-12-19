"""``State[T]`` -- registration-time injection field for ``Extracted[H]``."""

from std.collections import Optional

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


struct SharedState[T: Copyable & Deinitable](Copyable, Defaultable, Extractor):
    """Registration-time state extractor for non-``Defaultable`` types
    (such as ``PgPool`` or ``SharedCache``) inside ``Extracted[H]``."""

    var _value: Optional[Self.T]

    def __init__(out self):
        self._value = None

    def __init__(out self, var value: Self.T):
        self._value = Optional[Self.T](value^)

    def is_set(self) -> Bool:
        """Return True if a value was injected at registration time."""
        return Bool(self._value)

    def get(self) raises -> Self.T:
        """Return a copy of the injected value, or raise if unset."""
        if not self._value:
            raise Error("SharedState: state was not initialized on prototype")
        return self._value.value().copy()

    def apply(mut self, req: Request) raises:
        pass
