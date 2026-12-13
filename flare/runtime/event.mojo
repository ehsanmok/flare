"""Event primitives for the flare reactor."""


# ── Interest flags (caller -> reactor) ────────────────────────────────────────
comptime INTEREST_READ: Int = 1
comptime INTEREST_WRITE: Int = 2


# ── Event flags (reactor -> caller) ──────────────────────────────────────────
comptime EVENT_READABLE: Int = 1
comptime EVENT_WRITABLE: Int = 2
comptime EVENT_ERROR: Int = 4
comptime EVENT_HUP: Int = 8


# Sentinel token used for the reactor's internal wakeup fd.
# Caller tokens MUST NOT collide with this value. Any UInt64 < UInt64.MAX is
# safe for user code.
comptime WAKEUP_TOKEN: UInt64 = 0xFFFF_FFFF_FFFF_FFFF

# Token the HTTP reactor loops register their listening socket under.
# Connections are registered with ``token = fd``, and ``accept`` returns the
# lowest free fd, so any token an fd can take (0 .. 2^31 - 1) can also belong
# to a client once something in the process has closed that fd (fd 0 after
# stdin is closed is the practical case). ``2^40`` is above every fd and
# distinct from ``WAKEUP_TOKEN``.
comptime LISTENER_TOKEN: UInt64 = 0x100_0000_0000


struct Event(Copyable, ImplicitlyCopyable):
    """A readiness event for a single registered fd."""

    var token: UInt64
    var flags: Int

    def __init__(out self, token: UInt64, flags: Int):
        """Construct an event with the given token and flags."""
        self.token = token
        self.flags = flags

    @always_inline
    def is_readable(self) -> Bool:
        """Return True if ``EVENT_READABLE`` is set."""
        return (self.flags & EVENT_READABLE) != 0

    @always_inline
    def is_writable(self) -> Bool:
        """Return True if ``EVENT_WRITABLE`` is set."""
        return (self.flags & EVENT_WRITABLE) != 0

    @always_inline
    def is_error(self) -> Bool:
        """Return True if ``EVENT_ERROR`` is set."""
        return (self.flags & EVENT_ERROR) != 0

    @always_inline
    def is_hup(self) -> Bool:
        """Return True if ``EVENT_HUP`` is set (remote closed)."""
        return (self.flags & EVENT_HUP) != 0

    @always_inline
    def is_wakeup(self) -> Bool:
        """Return True if this event is the reactor's internal wakeup."""
        return self.token == WAKEUP_TOKEN
