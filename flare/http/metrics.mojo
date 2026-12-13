"""Prometheus-text-exposition metrics middleware."""

from std.time import perf_counter_ns

from flare.runtime.pool import Pool

from .handler import Handler
from .request import Request
from .response import Response


# ── Label tables ────────────────────────────────────────────────────────────


comptime _METHOD_COUNT: Int = 10
comptime _STATUS_COUNT: Int = 16
comptime _NUM_BUCKETS: Int = 13


def _method_index(method: String) -> Int:
    """Map an HTTP method to a slot in the per-method counter table."""
    if method == "GET":
        return 0
    if method == "HEAD":
        return 1
    if method == "POST":
        return 2
    if method == "PUT":
        return 3
    if method == "PATCH":
        return 4
    if method == "DELETE":
        return 5
    if method == "CONNECT":
        return 6
    if method == "OPTIONS":
        return 7
    if method == "TRACE":
        return 8
    return 9


def _method_label(idx: Int) -> String:
    """Inverse of :func:`_method_index` — Prometheus label string for the given slot index.
    """
    if idx == 0:
        return String("GET")
    if idx == 1:
        return String("HEAD")
    if idx == 2:
        return String("POST")
    if idx == 3:
        return String("PUT")
    if idx == 4:
        return String("PATCH")
    if idx == 5:
        return String("DELETE")
    if idx == 6:
        return String("CONNECT")
    if idx == 7:
        return String("OPTIONS")
    if idx == 8:
        return String("TRACE")
    return String("other")


def _status_index(status: Int) -> Int:
    """Map an HTTP status code to a slot in the per-status counter table."""
    if status == 200:
        return 0
    if status == 201:
        return 1
    if status == 204:
        return 2
    if status == 301:
        return 3
    if status == 302:
        return 4
    if status == 304:
        return 5
    if status == 400:
        return 6
    if status == 401:
        return 7
    if status == 403:
        return 8
    if status == 404:
        return 9
    if status == 412:
        return 10
    if status == 429:
        return 11
    if status == 500:
        return 12
    if status == 502:
        return 13
    if status == 503:
        return 14
    return 15


def _status_label(idx: Int) -> String:
    """Inverse of :func:`_status_index` — Prometheus label string for the given slot index.
    """
    if idx == 0:
        return String("200")
    if idx == 1:
        return String("201")
    if idx == 2:
        return String("204")
    if idx == 3:
        return String("301")
    if idx == 4:
        return String("302")
    if idx == 5:
        return String("304")
    if idx == 6:
        return String("400")
    if idx == 7:
        return String("401")
    if idx == 8:
        return String("403")
    if idx == 9:
        return String("404")
    if idx == 10:
        return String("412")
    if idx == 11:
        return String("429")
    if idx == 12:
        return String("500")
    if idx == 13:
        return String("502")
    if idx == 14:
        return String("503")
    return String("other")


# ── Histogram buckets ───────────────────────────────────────────────────────


def _bucket_index(seconds_micro: Int) -> Int:
    """Return the smallest bucket index whose ``le`` (less-or- equal) bound covers ``seconds_micro`` microseconds.
    """
    if seconds_micro <= 5_000:
        return 0
    if seconds_micro <= 10_000:
        return 1
    if seconds_micro <= 25_000:
        return 2
    if seconds_micro <= 50_000:
        return 3
    if seconds_micro <= 100_000:
        return 4
    if seconds_micro <= 250_000:
        return 5
    if seconds_micro <= 500_000:
        return 6
    if seconds_micro <= 1_000_000:
        return 7
    if seconds_micro <= 2_500_000:
        return 8
    if seconds_micro <= 5_000_000:
        return 9
    if seconds_micro <= 10_000_000:
        return 10
    return 11


def _bucket_le_label(idx: Int) -> String:
    """Prometheus ``le=`` label for bucket ``idx`` — the upper- inclusive bound, in seconds, formatted to match the
    """
    if idx == 0:
        return String("0.005")
    if idx == 1:
        return String("0.01")
    if idx == 2:
        return String("0.025")
    if idx == 3:
        return String("0.05")
    if idx == 4:
        return String("0.1")
    if idx == 5:
        return String("0.25")
    if idx == 6:
        return String("0.5")
    if idx == 7:
        return String("1")
    if idx == 8:
        return String("2.5")
    if idx == 9:
        return String("5")
    if idx == 10:
        return String("10")
    return String("+Inf")


# ── MetricsRegistry ─────────────────────────────────────────────────────────


struct MetricsRegistry(Copyable, Defaultable):
    """Counter / gauge / histogram aggregate."""

    var requests_total: List[UInt64]
    """Flat ``[method × status]`` table; index = ``method_idx * _STATUS_COUNT + status_idx``."""

    var duration_buckets: List[UInt64]
    """Histogram bucket counts; flat over the 13-bucket layout."""

    var duration_sum_micros: UInt64
    """Cumulative latency in microseconds. Renders as seconds in the exposition output."""

    var duration_count: UInt64
    """Cumulative request count for the histogram (= the value of the ``+Inf`` bucket)."""

    var in_flight: UInt64
    """Gauge of currently-serving requests."""

    var errors_total: UInt64
    """Counter of errors raised by the inner handler."""

    def __init__(out self):
        self.requests_total = List[UInt64]()
        for _ in range(_METHOD_COUNT * _STATUS_COUNT):
            self.requests_total.append(UInt64(0))
        self.duration_buckets = List[UInt64]()
        for _ in range(_NUM_BUCKETS):
            self.duration_buckets.append(UInt64(0))
        self.duration_sum_micros = UInt64(0)
        self.duration_count = UInt64(0)
        self.in_flight = UInt64(0)
        self.errors_total = UInt64(0)

    def record(
        mut self,
        method_idx: Int,
        status_idx: Int,
        latency_micros: UInt64,
    ):
        """Record a successful request-served event."""
        var slot = method_idx * _STATUS_COUNT + status_idx
        self.requests_total[slot] += UInt64(1)
        var b = _bucket_index(Int(latency_micros))
        # Histogram bucket counts in Prometheus are CUMULATIVE:
        # bucket k counts everything ≤ le[k]. Walk forward and
        # bump every bucket from the chosen one through +Inf.
        for i in range(b, _NUM_BUCKETS):
            self.duration_buckets[i] += UInt64(1)
        self.duration_sum_micros += latency_micros
        self.duration_count += UInt64(1)

    def record_error(mut self, latency_micros: UInt64):
        """Record an error from the inner handler."""
        self.errors_total += UInt64(1)
        var b = _bucket_index(Int(latency_micros))
        for i in range(b, _NUM_BUCKETS):
            self.duration_buckets[i] += UInt64(1)
        self.duration_sum_micros += latency_micros
        self.duration_count += UInt64(1)

    def enter(mut self):
        """Bump the in-flight gauge on request entry."""
        self.in_flight += UInt64(1)

    def exit(mut self):
        """Drop the in-flight gauge on request completion (success or error)."""
        if self.in_flight > UInt64(0):
            self.in_flight -= UInt64(1)

    def render(self) -> String:
        """Snapshot the registry as a Prometheus text-format exposition body."""
        var out = String(capacity_bytes=4096)

        # ── flare_http_requests_total ──
        out += (
            "# HELP flare_http_requests_total Total number of HTTP requests"
            " served, partitioned by method and status.\n"
        )
        out += "# TYPE flare_http_requests_total counter\n"
        for m in range(_METHOD_COUNT):
            for s in range(_STATUS_COUNT):
                var slot = m * _STATUS_COUNT + s
                var v = self.requests_total[slot]
                if v == UInt64(0):
                    continue
                out += 'flare_http_requests_total{method="'
                out += _method_label(m)
                out += '",status="'
                out += _status_label(s)
                out += '"} '
                out += String(v)
                out += "\n"

        # ── flare_http_request_duration_seconds histogram ──
        out += (
            "# HELP flare_http_request_duration_seconds Histogram of HTTP"
            " request latency in seconds.\n"
        )
        out += "# TYPE flare_http_request_duration_seconds histogram\n"
        for i in range(_NUM_BUCKETS):
            out += 'flare_http_request_duration_seconds_bucket{le="'
            out += _bucket_le_label(i)
            out += '"} '
            out += String(self.duration_buckets[i])
            out += "\n"
        out += "flare_http_request_duration_seconds_sum "
        out += _format_seconds(self.duration_sum_micros)
        out += "\n"
        out += "flare_http_request_duration_seconds_count "
        out += String(self.duration_count)
        out += "\n"

        # ── flare_http_requests_in_flight ──
        out += (
            "# HELP flare_http_requests_in_flight Gauge of in-flight HTTP"
            " requests.\n"
        )
        out += "# TYPE flare_http_requests_in_flight gauge\n"
        out += "flare_http_requests_in_flight "
        out += String(self.in_flight)
        out += "\n"

        # ── flare_http_request_errors_total ──
        out += (
            "# HELP flare_http_request_errors_total Total number of HTTP"
            " requests that raised from the inner handler.\n"
        )
        out += "# TYPE flare_http_request_errors_total counter\n"
        out += "flare_http_request_errors_total "
        out += String(self.errors_total)
        out += "\n"

        return out^


def _alloc_registry_or_zero() -> Int:
    """Heap-allocate a fresh :class:`MetricsRegistry` and return its address, or 0 on allocator failure.
    """
    try:
        return Pool[MetricsRegistry].alloc_move(MetricsRegistry())
    except:
        return 0


def _format_seconds(micros: UInt64) -> String:
    """Render ``micros`` (microseconds) as a fixed-point seconds value with 6 decimals — matches the Prometheus
    """
    var whole = micros // UInt64(1_000_000)
    var frac = micros - whole * UInt64(1_000_000)
    var out = String(whole)
    out += "."
    var f = String(frac)
    var pad = 6 - f.byte_length()
    for _ in range(pad):
        out += "0"
    out += f
    return out^


# ── Metrics middleware ─────────────────────────────────────────────────────


struct Metrics[Inner: Handler & Copyable](Copyable, Handler):
    """Prometheus-text-exposition middleware around an inner handler."""

    var inner: Self.Inner

    var registry_addr: Int
    """Heap address of the shared :class:`MetricsRegistry` cell."""

    def __init__(out self, var inner: Self.Inner):
        self.inner = inner^
        self.registry_addr = _alloc_registry_or_zero()

    def serve(self, req: Request) raises -> Response:
        var reg = Pool[MetricsRegistry].get_ptr(self.registry_addr)
        var start = perf_counter_ns()
        reg[].enter()
        var resp: Response
        try:
            resp = self.inner.serve(req).lower()
        except e:
            var latency_micros = (perf_counter_ns() - start) // 1_000
            reg[].record_error(UInt64(Int(latency_micros)))
            reg[].exit()
            raise Error(String(e))
        var latency_micros = (perf_counter_ns() - start) // 1_000
        reg[].record(
            _method_index(req.method),
            _status_index(Int(resp.status)),
            UInt64(Int(latency_micros)),
        )
        reg[].exit()
        return resp^

    def render(self) -> String:
        """Convenience accessor that snapshots the underlying registry as Prometheus text exposition.
        """
        return Pool[MetricsRegistry].get_ptr(self.registry_addr)[].render()
