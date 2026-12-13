"""ECN validation for a sender that marks ECT(0) (RFC 9000 sec 13.4.2, appendix A.4) and the congestion signal it yields (RFC 9002 sec 7.1)."""

from .frame import EcnCounts


struct EcnValidator(Copyable, Defaultable):
    var ok: Bool
    var counted: Bool
    """An ACK carrying counts has validated."""
    var ect0: UInt64
    var ce: UInt64

    def __init__(out self):
        self.ok = True
        self.counted = False
        self.ect0 = 0
        self.ce = 0

    def on_ack(mut self, newly_acked: Int, counts: List[EcnCounts]) -> Bool:
        """Check an ACK that newly acknowledged ``newly_acked`` marked packets and advanced the largest acknowledged (pass 0 otherwise,
        """
        if not self.ok or newly_acked == 0:
            return False
        if len(counts) == 0:
            self.ok = False
            return False
        ref c = counts[len(counts) - 1]
        if (
            c.ect1 != 0
            or c.ect0 < self.ect0
            or c.ce < self.ce
            or (c.ect0 - self.ect0) + (c.ce - self.ce) < UInt64(newly_acked)
        ):
            self.ok = False
            return False
        var more_ce = c.ce > self.ce
        self.counted = True
        self.ect0 = c.ect0
        self.ce = c.ce
        return more_ce
