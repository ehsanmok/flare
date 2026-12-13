"""Raw POSIX socket primitives — the foundation of the flare networking stack."""

from .address import IpAddr, SocketAddr
from .socket import RawSocket, _find_flare_lib
from .error import (
    NetworkError,
    ConnectionRefused,
    ConnectionTimeout,
    ConnectionReset,
    AddressInUse,
    AddressParseError,
    BrokenPipe,
    DnsError,
    Timeout,
)
