"""``Alt-Svc`` discovery + the HTTP/3 wire-selection policy (RFC 7838)."""

from std.collections import Dict, List, Optional
from std.ffi import c_int, external_call
from std.memory import Layout, Pointer, alloc
from std.sys.info import CompilationTarget

from flare.http.proto.ascii import ascii_lower

# CLOCK_MONOTONIC clock id: 1 on Linux, 6 on Darwin/macOS (id 1 is
# undefined there, so clock_gettime would fail and the clock read 0).
comptime _CLOCK_MONOTONIC: c_int = c_int(
    6
) if CompilationTarget.is_macos() else c_int(1)


def monotonic_now_s() -> UInt64:
    """Return ``CLOCK_MONOTONIC`` whole seconds for Alt-Svc expiry bookkeeping.
    """
    var ts_buf = alloc(Layout[Int](count=2)).unsafe_leak()
    ts_buf[unsafe_offset=0] = 0
    ts_buf[unsafe_offset=1] = 0
    var rc = external_call["clock_gettime", c_int](_CLOCK_MONOTONIC, ts_buf)
    if Int(rc) != 0:
        ts_buf.unsafe_free()
        return UInt64(0)
    var sec = ts_buf[unsafe_offset=0]
    ts_buf.unsafe_free()
    return UInt64(sec)


@fieldwise_init
struct AltSvcEntry(Copyable):
    """A single parsed ``Alt-Svc`` advertisement."""

    var protocol: String
    var host: String
    var port: UInt16
    var max_age: UInt64
    var persist: Bool


@fieldwise_init
struct AltSvcParse(Copyable):
    """The result of parsing one ``Alt-Svc`` header value."""

    var cleared: Bool
    var entries: List[AltSvcEntry]


def parse_alt_svc(value: String) raises -> AltSvcParse:
    """Parse one ``Alt-Svc`` header value into its advertisements."""
    var trimmed = String(value.strip())
    if ascii_lower(trimmed) == "clear":
        return AltSvcParse(cleared=True, entries=List[AltSvcEntry]())
    var entries = List[AltSvcEntry]()
    var raw_values = trimmed.split(",")
    for i in range(len(raw_values)):
        var alt = String(raw_values[i].strip())
        if len(alt.as_bytes()) == 0:
            continue
        try:
            entries.append(_parse_alt_value(alt))
        except:
            continue  # skip a single malformed alt-value
    return AltSvcParse(cleared=False, entries=entries^)


def _parse_alt_value(alt: String) raises -> AltSvcEntry:
    """Parse one ``protocol-id="authority"; params`` advertisement."""
    var parts = alt.split(";")
    var head = String(parts[0].strip())
    var eq = head.find("=")
    if eq < 0:
        raise Error("alt-svc: missing '=' in alt-value")
    var protocol = String(String(head[byte=:eq]).strip())
    var authority = _unquote(String(String(head[byte = eq + 1 :]).strip()))
    if len(protocol.as_bytes()) == 0:
        raise Error("alt-svc: empty protocol-id")
    # alt-authority is ``[host]:port``; the host half may be empty
    # (same host as the origin). Split on the final colon.
    var colon = authority.rfind(":")
    if colon < 0:
        raise Error("alt-svc: alt-authority without ':'")
    var host = String(String(authority[byte=:colon]).strip())
    var port_s = String(String(authority[byte = colon + 1 :]).strip())
    var port = atol(port_s)
    if port <= 0 or port > 65535:
        raise Error("alt-svc: port out of range")
    var max_age = UInt64(86400)
    var persist = False
    for j in range(1, len(parts)):
        var param = String(parts[j].strip())
        var peq = param.find("=")
        if peq < 0:
            continue
        var name = ascii_lower(String(String(param[byte=:peq]).strip()))
        var pval = String(String(param[byte = peq + 1 :]).strip())
        if name == "ma":
            var ma = atol(pval)
            if ma >= 0:
                max_age = UInt64(ma)
        elif name == "persist":
            persist = pval == "1"
    return AltSvcEntry(
        protocol=protocol,
        host=host,
        port=UInt16(port),
        max_age=max_age,
        persist=persist,
    )


def _unquote(s: String) -> String:
    """Strip one layer of surrounding double quotes if present."""
    var b = s.as_bytes()
    if (
        len(b) >= 2
        and b[0] == UInt8(ord('"'))
        and b[len(b) - 1] == UInt8(ord('"'))
    ):
        return String(s[byte = 1 : len(b) - 1])
    return s


# ── Per-origin cache ────────────────────────────────────────────────────────


@fieldwise_init
struct _CachedH3(Copyable):
    """A cached h3 endpoint with an absolute expiry timestamp."""

    var host: String
    var port: UInt16
    var expires_at: UInt64


struct AltSvcCache(Copyable):
    """Per-origin cache of advertised h3 endpoints."""

    var _by_origin: Dict[String, _CachedH3]

    def __init__(out self):
        self._by_origin = Dict[String, _CachedH3]()

    @staticmethod
    def new() -> Self:
        return Self()

    def record(
        mut self, origin: String, header_value: String, now_s: UInt64
    ) raises:
        """Record the ``Alt-Svc`` header for ``origin`` (the ``host:port`` the response arrived from).
        """
        var parsed = parse_alt_svc(header_value)
        if parsed.cleared:
            _ = self._by_origin.pop(origin, _CachedH3("", UInt16(0), UInt64(0)))
            return
        for i in range(len(parsed.entries)):
            var e = parsed.entries[i].copy()
            if e.protocol != "h3":
                continue
            var host = e.host if len(e.host.as_bytes()) > 0 else _origin_host(
                origin
            )
            self._by_origin[origin] = _CachedH3(
                host=host,
                port=e.port,
                expires_at=now_s + e.max_age,
            )
            return  # first (freshest, leftmost) h3 advert wins

    def h3_endpoint(
        self, origin: String, now_s: UInt64
    ) -> Optional[Tuple[String, UInt16]]:
        """Return the cached ``(host, port)`` h3 endpoint for ``origin`` if one is cached and unexpired, else ``None``.
        """
        try:
            var hit = self._by_origin[origin].copy()
            if hit.expires_at <= now_s:
                return None
            return Optional(Tuple[String, UInt16](hit.host, hit.port))
        except:
            return None

    def has_fresh_h3(self, origin: String, now_s: UInt64) -> Bool:
        """Whether ``origin`` has a cached, unexpired h3 advert."""
        return Bool(self.h3_endpoint(origin, now_s))


# ── Interior-mutable store handle ────────────────────────────────────────────


@fieldwise_init
struct _AltSvcState(Movable):
    """Heap-allocated mutable state behind an :class:`AltSvcStore`."""

    var cache: AltSvcCache


struct AltSvcStore(Copyable):
    """Pointer-backed, interior-mutable ``Alt-Svc`` cache handle."""

    var _addr: Int
    """Heap address of the :class:`_AltSvcState`. ``0`` == empty."""

    @staticmethod
    def disabled() -> AltSvcStore:
        """The no-op handle (``_addr == 0``)."""
        return AltSvcStore(0)

    @staticmethod
    def new() -> AltSvcStore:
        """Allocate a fresh, empty store."""
        var p = alloc(Layout[_AltSvcState](count=1)).unsafe_leak()
        p.unsafe_write(_AltSvcState(AltSvcCache()))
        return AltSvcStore(Int(p))

    @always_inline
    def __init__(out self, addr: Int):
        self._addr = addr

    @always_inline
    def enabled(imm self) -> Bool:
        """Return ``True`` when the store is allocated."""
        return self._addr != 0

    def _state(imm self) -> Pointer[_AltSvcState, MutUntrackedOrigin]:
        """Re-materialise a typed pointer from :attr:`_addr` (mirrors the :class:`ClientPool._state` pattern).
        """
        return Pointer[UInt8, MutUntrackedOrigin](
            unsafe_from_address=self._addr
        ).unsafe_bitcast[_AltSvcState]()

    def record(
        imm self, origin: String, header_value: String, now_s: UInt64
    ) raises:
        """Record an origin's ``Alt-Svc`` header into the cache. No-op on the empty handle.
        """
        if not self.enabled():
            return
        self._state()[].cache.record(origin, header_value, now_s)

    def has_fresh_h3(imm self, origin: String, now_s: UInt64) -> Bool:
        """Whether ``origin`` has a cached, unexpired h3 advert. ``False`` on the empty handle.
        """
        if not self.enabled():
            return False
        return self._state()[].cache.has_fresh_h3(origin, now_s)

    def h3_endpoint(
        imm self, origin: String, now_s: UInt64
    ) -> Optional[Tuple[String, UInt16]]:
        """The cached ``(host, port)`` h3 endpoint for ``origin`` if fresh, else ``None`` (also ``None`` on the empty handle).
        """
        if not self.enabled():
            return None
        return self._state()[].cache.h3_endpoint(origin, now_s)

    def free(mut self) raises -> None:
        """Destroy + free the heap state. Idempotent on ``_addr == 0``."""
        if self._addr == 0:
            return
        var sp = self._state()
        sp.unsafe_deinit_pointee()
        sp.unsafe_free()
        self._addr = 0


def _origin_host(origin: String) -> String:
    """The host half of an ``host:port`` origin key."""
    var colon = origin.rfind(":")
    if colon < 0:
        return origin
    return String(origin[byte=:colon])


# ── Wire-selection policy (mirror of WS decide_wire) ─────────────────────────


struct Http3WireChoice:
    """Stable codepoints for the carrier the client attempts after consulting the ``Alt-Svc`` cache + ``prefer_http3`` knob.
    """

    comptime UNDETERMINED: Int = 0
    """The policy has not run yet."""

    comptime HTTP_3: Int = 1
    """Attempt HTTP/3 over QUIC."""

    comptime HTTP_2_OR_LOWER: Int = 2
    """Use the existing ALPN ``["h2", "http/1.1"]`` path."""

    comptime FAILED: Int = 3
    """Reserved for an attempted-but-unusable decision (kept for symmetry with the WS ``decide_wire`` codepoints)."""


def decide_http3_wire(
    url_scheme: String,
    prefer_http3: Bool,
    h3_cached_available: Bool,
    quic_supported: Bool,
) -> Int:
    """The pure h3-vs-h2 wire decision the client executes before dialing."""
    if not quic_supported:
        return Http3WireChoice.HTTP_2_OR_LOWER
    if url_scheme != "https":
        return Http3WireChoice.HTTP_2_OR_LOWER
    if prefer_http3 or h3_cached_available:
        return Http3WireChoice.HTTP_3
    return Http3WireChoice.HTTP_2_OR_LOWER
