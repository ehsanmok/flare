"""Server-side connection-migration support helpers."""

from std.collections import List

from ..net import SocketAddr
from .frame import PathChallengeFrame, encode_path_challenge


comptime _AMPLIFICATION_FACTOR: Int = 3

comptime _PATH_CHALLENGE_LEN: Int = 8


struct MigrationProbe(Copyable):
    """Per-connection path-validation + anti-amplification state."""

    var probing: Bool
    var validated: Bool
    var candidate: SocketAddr
    var rx_bytes: UInt64
    var tx_bytes: UInt64

    def __init__(out self):
        self.probing = False
        self.validated = False
        self.candidate = SocketAddr.localhost(0)
        self.rx_bytes = UInt64(0)
        self.tx_bytes = UInt64(0)

    def should_start(self, new_peer: SocketAddr) -> Bool:
        """True if a fresh probe is needed: either nothing is being probed, or the candidate address changed (the client moved
        """
        if not self.probing:
            return True
        return self.candidate != new_peer

    def start(mut self, new_peer: SocketAddr, first_rx: UInt64):
        """Begin probing ``new_peer``; seed the received-byte counter with the datagram that triggered the migration.
        """
        self.probing = True
        self.validated = False
        self.candidate = new_peer
        self.rx_bytes = first_rx
        self.tx_bytes = UInt64(0)

    def note_rx(mut self, peer: SocketAddr, n: UInt64):
        """Add ``n`` received bytes if they came from the candidate under validation (grows the amplification budget).
        """
        if self.probing and not self.validated and peer == self.candidate:
            self.rx_bytes += n

    def amplification_allows(self, n: Int) -> Bool:
        """RFC 9000 sec 8.1: may the server send ``n`` more bytes to the unvalidated candidate? Always True once validated.
        """
        if self.validated or not self.probing:
            return True
        return (
            self.tx_bytes + UInt64(n)
            <= UInt64(_AMPLIFICATION_FACTOR) * self.rx_bytes
        )

    def note_tx(mut self, n: Int):
        """Charge ``n`` server-sent bytes against the budget."""
        self.tx_bytes += UInt64(n)

    def on_validated(mut self):
        """Mark the candidate path validated -- the amplification cap lifts and no further probe is issued for it.
        """
        self.validated = True
        self.probing = False


def new_path_challenge(data: List[UInt8]) raises -> List[UInt8]:
    """Encode a PATH_CHALLENGE frame carrying ``data`` (must be 8 bytes) into a fresh byte buffer ready to ride a 1-RTT datagram.
    """
    if len(data) != _PATH_CHALLENGE_LEN:
        raise Error("new_path_challenge: data must be 8 bytes")
    var out = List[UInt8]()
    encode_path_challenge(PathChallengeFrame(data=data.copy()), out)
    return out^
