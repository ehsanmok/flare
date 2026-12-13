"""DNS resolution via `getaddrinfo(3)`."""

from .resolver import resolve, resolve_v4, resolve_v6
from .cache import DnsCache
from .async_resolve import (
    BackgroundResolver,
    order_happy_eyeballs,
    resolve_async,
)
