"""HTTPS (TLS) HTTP/1.1 client connection pool backed by ``IdleConnPool``."""

from std.collections import Optional

from ...tls import TlsStream
from .quic_pool import IdleConnPool


struct TlsConnectionPool(Copyable):
    """Idle TLS HTTP/1.1 connection pool handle keyed by ``scheme://host:port``.
    """

    var _addr: Int

    @staticmethod
    def disabled() -> TlsConnectionPool:
        return TlsConnectionPool(0)

    @staticmethod
    def new(
        max_idle_per_host: Int = 8,
        idle_timeout_ms: Int = 90_000,
    ) -> TlsConnectionPool:
        return TlsConnectionPool(
            IdleConnPool[TlsStream]
            .new(max_idle_per_host, idle_timeout_ms)
            ._addr
        )

    @always_inline
    def __init__(out self, addr: Int):
        self._addr = addr

    @always_inline
    def enabled(imm self) -> Bool:
        return self._addr != 0

    @staticmethod
    def build_key(scheme: String, host: String, port: Int) -> String:
        return scheme + "://" + host + ":" + String(port)

    def acquire(imm self, key: String) raises -> Optional[TlsStream]:
        return IdleConnPool[TlsStream](self._addr).acquire(key)

    def release(imm self, key: String, var stream: TlsStream) raises:
        IdleConnPool[TlsStream](self._addr).release(key, stream^)

    def idle_count(imm self) -> Int:
        return IdleConnPool[TlsStream](self._addr).idle_count()

    def free(mut self) raises -> None:
        var pool = IdleConnPool[TlsStream](self._addr)
        pool.free()
        self._addr = 0
