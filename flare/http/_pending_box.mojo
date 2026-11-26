"""Type-erased owner of a deferred request's ``Pending``.

Kept apart from :mod:`flare.http.deferred` so ``Response`` can carry a
box without importing the module that itself needs ``Response``. All
this file knows about a box is its first word: the thunk that releases
and frees it. ``deferred.mojo`` defines the rest of the layout.
"""

from std.memory import Pointer

comptime _REJECTED: Int = 4
"""``CancelReason.REJECTED``: what a dropped, never-parked box reports."""


struct _PendingHead:
    """The leading field of every box (``deferred._Boxed[P]``)."""

    var release_fn: def(Int, Int) thin -> None
    """(box address, reason): ``release`` the ``Pending``, destroy it and
    free the box."""


def pending_drop(addr: Int, reason: Int):
    """Call ``release(reason)`` and free the box. The caller forgets
    ``addr``: this is the one release."""
    if addr == 0:
        return
    Pointer[_PendingHead, MutUntrackedOrigin](
        unsafe_from_address=addr
    )[].release_fn(addr, reason)


struct PendingBox(Movable):
    """One word: the box address, 0 when empty. Move-only. Dropping a
    non-empty box releases its ``Pending`` with ``REJECTED``, so every
    path that discards a placeholder response releases it exactly once.
    The park table takes the address out (:meth:`take`) on admission and
    owns the release from then on."""

    var addr: Int

    def __init__(out self, addr: Int = 0):
        self.addr = addr

    def __deinit__(deinit self):
        pending_drop(self.addr, _REJECTED)

    def take(mut self) -> Int:
        var a = self.addr
        self.addr = 0
        return a
