"""Cache key derivation (RFC 9111 §4 "Constructing Responses from Caches")."""

from std.collections import List
from std.collections.span import Span


@fieldwise_init
struct CacheKey(Copyable):
    """Opaque cache key. ``raw`` is the deterministic string used by store implementations.
    """

    var raw: String

    def __eq__(self, other: CacheKey) -> Bool:
        return self.raw == other.raw


def derive_cache_key(
    method: String,
    scheme: String,
    authority: String,
    path: String,
    vary_headers: List[Tuple[String, String]] = List[Tuple[String, String]](),
) -> CacheKey:
    """Build a cache key for a request."""
    var key = String()
    key += method
    key += " "
    key += scheme
    key += "://"
    key += authority
    key += path
    if len(vary_headers) > 0:
        key += " | vary"
        for i in range(len(vary_headers)):
            key += " "
            key += vary_headers[i][0]
            key += "="
            key += vary_headers[i][1]
    return CacheKey(raw=key^)
