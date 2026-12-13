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
    # every-enter (which we honour in submit_and_wait), but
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
