"""Idle deadline of a connection, kept apart from its armed timer."""


struct IdleDeadline(Copyable, ImplicitlyCopyable, Movable):
    """The idle deadline and the fire time of the timer armed for it, both on the timer wheel's millisecond clock.
    """

    var deadline_ms: UInt64
    """When the connection becomes idle-expired."""
    var armed_ms: UInt64
    """Fire time of the armed timer, or 0 when none is tracked."""

    def __init__(out self):
        self.deadline_ms = 0
        self.armed_ms = 0

    @always_inline
    def extend(mut self, now_ms: UInt64, timeout_ms: Int) -> Bool:
        """Move the deadline to ``now_ms + timeout_ms`` (``timeout_ms > 0``)."""
        var d = now_ms + UInt64(timeout_ms)
        self.deadline_ms = d
        if self.armed_ms != 0 and self.armed_ms <= d:
            return False
        self.armed_ms = d
        return True

    @always_inline
    def clear(mut self):
        """Forget the deadline and the timer (the caller dropped its timer, or made it exact).
        """
        self.deadline_ms = 0
        self.armed_ms = 0

    def on_fire(mut self, now_ms: UInt64) -> Int:
        """The caller's timer fired at ``now_ms``."""
        if self.armed_ms != 0 and self.deadline_ms > now_ms:
            self.armed_ms = self.deadline_ms
            return Int(self.deadline_ms - now_ms)
        self.armed_ms = 0
        return 0

    def settle(mut self, now_ms: UInt64) -> Int:
        """Stop tracking, for a caller about to hand its timer to code that expects it to be exact.
        """
        var left = 0
        if self.armed_ms != 0 and self.armed_ms < self.deadline_ms:
            left = 1
            if self.deadline_ms > now_ms:
                left = Int(self.deadline_ms - now_ms)
        self.clear()
        return left
