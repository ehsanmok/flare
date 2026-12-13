"""Receive-completion decisions and provided-buffer accounting for the io_uring buffer-ring server loop."""


comptime RECV_STAGE: Int = 0
"""Copy the received bytes into the connection's read buffer."""
comptime RECV_DROP: Int = 1
"""The connection is already gone (a stale completion): skip it."""
comptime RECV_CLOSE: Int = 2
"""Error, EOF, or no buffer to read from: clean the connection up."""


@fieldwise_init
struct RecvDecision(Copyable, ImplicitlyCopyable):
    """What the loop does with one receive completion."""

    var action: Int
    var return_buf: Bool


def classify_recv(conn_live: Bool, res: Int, has_buf: Bool) -> RecvDecision:
    """Decide how the loop handles a receive completion."""
    if not conn_live:
        return RecvDecision(RECV_DROP, has_buf)
    if res <= 0 or not has_buf:
        return RecvDecision(RECV_CLOSE, has_buf)
    return RecvDecision(RECV_STAGE, has_buf)


struct BufLedger(Copyable, Movable):
    """Where the ring's provided buffers are: ``in_ring`` are available to the kernel, ``in_cq`` are held by receive completions the loop has not
    """

    var ring_size: Int
    var in_ring: Int
    var in_cq: Int
    var enobufs: Int

    def __init__(out self, ring_size: Int):
        self.ring_size = ring_size
        self.in_ring = ring_size
        self.in_cq = 0
        self.enobufs = 0

    def on_fill(mut self) -> Bool:
        """The kernel completes a receive into a provided buffer."""
        if self.in_ring == 0:
            self.enobufs += 1
            return False
        self.in_ring -= 1
        self.in_cq += 1
        return True

    def on_complete(
        mut self, conn_live: Bool, res: Int, has_buf: Bool
    ) -> RecvDecision:
        """The loop processes one receive completion."""
        var d = classify_recv(conn_live, res, has_buf)
        if has_buf:
            self.in_cq -= 1
        if d.return_buf:
            self.in_ring += 1
        return d
