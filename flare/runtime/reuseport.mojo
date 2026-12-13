"""``SO_REUSEPORT`` helpers for thread-per-core listeners."""

from ..net import SocketAddr
from ..tcp import TcpListener


def bind_reuseport(addr: SocketAddr, backlog: Int = 8192) raises -> TcpListener:
    """Bind a ``TcpListener`` with ``SO_REUSEPORT`` enabled."""
    return TcpListener.bind_with_options(addr, backlog=backlog, reuse_port=True)


def bind_shared(addr: SocketAddr, backlog: Int = 8192) raises -> TcpListener:
    """Bind a single ``TcpListener`` to be shared across workers."""
    return TcpListener.bind_with_options(
        addr, backlog=backlog, reuse_port=False
    )
