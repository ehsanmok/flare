"""Worker-target trait for the multicore :class:`Scheduler`."""


trait Frontend(Copyable, Deinitable):
    """Multicore-scheduler worker-target trait."""

    def run_worker(
        mut self,
        listener_fd: Int,
        mut stopping: Bool,
        stats_addr: Int,
        extra_fds: List[Int],
    ):
        """Run this worker's accept-and-serve loop until ``stopping`` flips."""
        ...

    def requires_per_worker_listener(self) -> Bool:
        """Return ``True`` if this frontend cannot share a single listener fd.
        """
        ...
