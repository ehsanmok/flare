"""Per-worker ``Response`` pool."""

from .response import Response
from ..runtime.pool import Pool


struct ResponsePool(Movable):
    """Stack of recycled ``Response`` objects for keep-alive reuse."""

    var _slots: List[Int]
    var _capacity: Int

    def __init__(out self):
        """Construct an empty pool with the default capacity (8)."""
        self._slots = List[Int]()
        self._capacity = 8

    def __deinit__(deinit self):
        """Free every retained cell when the pool is dropped."""
        for i in range(len(self._slots)):
            Pool[Response].free(self._slots[i])

    @staticmethod
    def with_capacity(capacity: Int) -> ResponsePool:
        """Construct an empty pool with a custom maximum capacity."""
        # Defense-in-depth: capacity < 1 is silently clamped to 1
        # rather than asserted. Pool sizing is a configuration
        # knob; a hand-typed `0` should round up to a still-usable
        # 1-slot pool, not abort the worker. The documented
        # invariant is exercised under `-D ASSERT=all` in
        # tests/test_safety_asserts.mojo.
        var p = ResponsePool()
        p._capacity = 1 if capacity < 1 else capacity
        return p^

    def acquire(
        mut self, status: Int = 200, var reason: String = ""
    ) raises -> Response:
        """Return a reusable ``Response`` from the top of the pool, or construct a fresh one if the pool is empty.
        """
        if len(self._slots) > 0:
            var addr = self._slots.pop()
            var ptr = Pool[Response].get_ptr(addr)
            var resp = ptr.unsafe_take_pointee()
            ptr.unsafe_free()
            resp.reset(status=status, reason=reason^)
            return resp^
        return Response(status=status, reason=reason^)

    def release(mut self, var response: Response) raises:
        """Return ``response`` to the pool for future ``acquire`` calls."""
        if len(self._slots) < self._capacity:
            var addr = Pool[Response].alloc_move(response^)
            self._slots.append(addr)
        # else: response goes out of scope → destroyed.

    def size(self) -> Int:
        """Return the number of recycled responses currently sitting in the pool.
        """
        return len(self._slots)

    def capacity(self) -> Int:
        """Return the maximum number of items the pool will hold."""
        return self._capacity
