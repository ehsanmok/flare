"""Built-in TLS certificate file watcher and copyable reload handle."""

from std.atomic import Atomic, Ordering
from std.ffi import OwnedDLHandle
from std.memory import Layout, Pointer, alloc

from ..runtime._libc_time import libc_nanosleep_ms, monotonic_now_ms
from ..runtime._thread import ThreadHandle, _OpaquePtr
from ..tls._server_ffi import _do_ssl_ctx_set_cert, _find_flare_lib
from ..tls.acceptor import TlsSniCert
from .fs import _fs_stat_fingerprint


struct TlsReloader(Copyable):
    """Copyable handle for triggering TLS certificate reloads on a running
    :class:`HttpServer`. Valid for the lifetime of the server it came from."""

    var _raw_ctx_addr: Int
    var _certs: List[TlsSniCert]

    def __init__(out self, raw_ctx_addr: Int, var certs: List[TlsSniCert]):
        self._raw_ctx_addr = raw_ctx_addr
        self._certs = certs^

    def reload(self) raises:
        """Re-read every certificate and key file and install them atomically.
        """
        if self._raw_ctx_addr == 0:
            raise Error("TlsReloader.reload: not a TLS server")
        var lib = OwnedDLHandle(_find_flare_lib())
        for i in range(len(self._certs)):
            ref c = self._certs[i]
            _do_ssl_ctx_set_cert(
                lib, self._raw_ctx_addr, c.host, c.cert_file, c.key_file
            )


def _certs_fingerprint(certs: List[TlsSniCert]) -> String:
    """Compute a combined (mtime_ns, size, ino) fingerprint across all cert/key files.
    """
    var out = String("")
    for i in range(len(certs)):
        ref c = certs[i]
        out += _fs_stat_fingerprint(c.cert_file)
        out += "|"
        out += _fs_stat_fingerprint(c.key_file)
        out += ";"
    return out^


struct _TlsWatchState(Copyable):
    """Inline, zero-thread certificate file watcher driven from an existing loop.
    """

    var _interval_ms: Int
    var _last_check_ms: Int
    var _last_fp: String

    def __init__(out self, interval_ms: Int, certs: List[TlsSniCert]):
        self._interval_ms = interval_ms
        self._last_check_ms = monotonic_now_ms()
        self._last_fp = _certs_fingerprint(
            certs
        ) if interval_ms > 0 else String("")

    def poll_if_due(
        mut self, reloader: TlsReloader, certs: List[TlsSniCert]
    ) -> Bool:
        """Check file fingerprints when ``_interval_ms`` has elapsed; returns True if reloaded.
        """
        if self._interval_ms <= 0:
            return False
        var now = monotonic_now_ms()
        if now - self._last_check_ms < self._interval_ms:
            return False
        self._last_check_ms = now
        var fp = _certs_fingerprint(certs)
        if fp == self._last_fp:
            return False
        try:
            reloader.reload()
            self._last_fp = fp^
            return True
        except:
            # Cert/key mid-rotation (e.g. cert updated before key); retry next tick.
            return False


struct _WatchThreadCtx(Movable):
    var reloader: TlsReloader
    var interval_ms: Int
    var stop: Atomic[Int32]

    def __init__(out self, var reloader: TlsReloader, interval_ms: Int):
        self.reloader = reloader^
        self.interval_ms = interval_ms
        self.stop = Atomic[Int32](0)


def _watch_thread_entry(arg: _OpaquePtr) -> _OpaquePtr:
    var p = Pointer[UInt8, MutUntrackedOrigin](
        unsafe_from_address=Int(arg)
    ).unsafe_bitcast[_WatchThreadCtx]()
    var last_fp = _certs_fingerprint(p[].reloader._certs)
    var step = p[].interval_ms if p[].interval_ms < 50 else 50
    if step < 10:
        step = 10
    var elapsed = 0
    while p[].stop.load[ordering=Ordering.acquire]() == 0:
        _ = libc_nanosleep_ms(step)
        elapsed += step
        if elapsed < p[].interval_ms:
            continue
        elapsed = 0
        var fp = _certs_fingerprint(p[].reloader._certs)
        if fp != last_fp:
            try:
                p[].reloader.reload()
                last_fp = fp^
            except:
                pass
    return arg


struct _SingleWorkerTlsWatcher(Movable):
    """Owned watcher thread used only when ``num_workers == 1`` and
    ``watch_interval_ms > 0``; cleanly stopped and joined on exit."""

    var _ctx: Int
    var _thread: Optional[ThreadHandle]

    def __init__(out self):
        self._ctx = 0
        self._thread = None

    @staticmethod
    def start(
        reloader: TlsReloader, interval_ms: Int
    ) raises -> _SingleWorkerTlsWatcher:
        var w = _SingleWorkerTlsWatcher()
        if interval_ms <= 0 or reloader._raw_ctx_addr == 0:
            return w^
        var ctx = alloc(Layout[_WatchThreadCtx](length=1)).unsafe_leak()
        ctx.unsafe_write(_WatchThreadCtx(reloader.copy(), interval_ms))
        w._ctx = Int(ctx)
        w._thread = Optional[ThreadHandle](
            ThreadHandle.spawn_os[_watch_thread_entry](
                _OpaquePtr(unsafe_from_address=w._ctx)
            )
        )
        return w^

    def stop_and_join(mut self):
        if self._ctx != 0:
            var p = Pointer[UInt8, MutUntrackedOrigin](
                unsafe_from_address=self._ctx
            ).unsafe_bitcast[_WatchThreadCtx]()
            _ = p[].stop.store[ordering=Ordering.release](1)
        if self._thread:
            try:
                var th = self._thread.take()
                th.join()
            except:
                pass
        if self._ctx != 0:
            var p = Pointer[UInt8, MutUntrackedOrigin](
                unsafe_from_address=self._ctx
            ).unsafe_bitcast[_WatchThreadCtx]()
            p.unsafe_deinit_pointee()
            p.unsafe_bitcast[UInt8]().unsafe_free()
            self._ctx = 0
