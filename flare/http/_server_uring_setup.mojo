"""Setup-flag probe for the io_uring buffer-ring server loop."""

from flare.runtime.io_uring import IoUringRing
from flare.runtime.io_uring_sqe import (
    IORING_SETUP_COOP_TASKRUN,
    IORING_SETUP_TASKRUN_FLAG,
    IORING_SETUP_SUBMIT_ALL,
    IORING_SETUP_SINGLE_ISSUER,
    IORING_SETUP_DEFER_TASKRUN,
)


def _probe_bufring_setup_flags(entries: Int = 64) -> UInt32:
    """Probe the host kernel for the best ``IORING_SETUP_*`` flag mask the bufring dispatch can use.
    """

    # Probe order: COOP_TASKRUN + TASKRUN_FLAG + SUBMIT_ALL
    # FIRST (5.19+ reliable). DEFER_TASKRUN + SINGLE_ISSUER
    # (6.1+) are tried LAST because they require GETEVENTS-on-
    # every-enter (which we honour in submit_and_wait), but
    # under load the kernel still throttles multishot recv CQE
    # delivery in unpredictable ways with DEFER_TASKRUN. Empirical
    # observation on dev-box (kernel 6.8): bufring throughput is
    # ~60 Hz with DEFER_TASKRUN and significantly higher without.
    # If a future kernel version fixes this, swap the order.
    var t1 = (
        IORING_SETUP_COOP_TASKRUN
        | IORING_SETUP_TASKRUN_FLAG
        | IORING_SETUP_SUBMIT_ALL
    )
    var t2 = IORING_SETUP_SUBMIT_ALL
    var t3 = (
        IORING_SETUP_SINGLE_ISSUER
        | IORING_SETUP_DEFER_TASKRUN
        | IORING_SETUP_COOP_TASKRUN
        | IORING_SETUP_TASKRUN_FLAG
        | IORING_SETUP_SUBMIT_ALL
    )

    var candidates = [t1, t2, t3]
    for i in range(len(candidates)):
        try:
            var probe = IoUringRing(entries, setup_flags=candidates[i])
            _ = probe^
            return candidates[i]
        except:
            pass
    return UInt32(0)
