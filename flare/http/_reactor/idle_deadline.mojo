"""Idle deadline of a connection, kept apart from its armed timer.

A busy keep-alive connection moves its idle deadline on every request.
Cancelling and re-scheduling the wheel timer each time is the expensive
way to follow it: the deadline almost always moves *later*, and a timer
that fires early can simply be re-armed for what is left. ``IdleDeadline``
holds the two times that decision needs and makes it; it touches no wheel,
socket or clock, so the caller passes the wheel's time in.

States:

* ``armed_ms == 0``: nothing is known about a timer. The caller's timer
  for the connection, if it has one, is due exactly at the deadline.
* ``armed_ms != 0``: the caller holds a timer due at ``armed_ms``, and
  ``armed_ms <= deadline_ms``.

The connection is idle-expired only when a timer fires and ``on_fire``
returns 0: never before ``deadline_ms``, and (because an early timer is
re-armed for exactly the remainder) on the first timer tick at or after it.
"""


struct IdleDeadline(Copyable, ImplicitlyCopyable, Movable):
    """The idle deadline and the fire time of the timer armed for it, both
    on the timer wheel's millisecond clock."""

    var deadline_ms: UInt64
    """When the connection becomes idle-expired."""
    var armed_ms: UInt64
    """Fire time of the armed timer, or 0 when none is tracked."""

    def __init__(out self):
        self.deadline_ms = 0
        self.armed_ms = 0

    @always_inline
    def extend(mut self, now_ms: UInt64, timeout_ms: Int) -> Bool:
        """Move the deadline to ``now_ms + timeout_ms`` (``timeout_ms > 0``).

        Returns True when the caller must replace its timer with one due
        in ``timeout_ms``: none is tracked, or the tracked one would fire
        after the new deadline. Returns False when the tracked timer still
        fires at or before the deadline and is left alone.
        """
        var d = now_ms + UInt64(timeout_ms)
        self.deadline_ms = d
        if self.armed_ms != 0 and self.armed_ms <= d:
            return False
        self.armed_ms = d
        return True

    @always_inline
    def clear(mut self):
        """Forget the deadline and the timer (the caller dropped its timer,
        or made it exact)."""
        self.deadline_ms = 0
        self.armed_ms = 0

    def on_fire(mut self, now_ms: UInt64) -> Int:
        """The caller's timer fired at ``now_ms``.

        Returns the milliseconds left until the deadline when the timer
        was early; the caller arms a new timer for exactly that long and
        the connection lives on. Returns 0 when the connection is
        idle-expired (the deadline has passed, or no timer was tracked and
        the one that fired was exact).
        """
        if self.armed_ms != 0 and self.deadline_ms > now_ms:
            self.armed_ms = self.deadline_ms
            return Int(self.deadline_ms - now_ms)
        self.armed_ms = 0
        return 0

    def settle(mut self, now_ms: UInt64) -> Int:
        """Stop tracking, for a caller about to hand its timer to code that
        expects it to be exact.

        Returns the milliseconds until the deadline when the tracked timer
        is due before it (the caller replaces the timer with one that
        long), 0 when the caller's timer needs no change.
        """
        var left = 0
        if self.armed_ms != 0 and self.armed_ms < self.deadline_ms:
            left = 1
            if self.deadline_ms > now_ms:
                left = Int(self.deadline_ms - now_ms)
        self.clear()
        return left
