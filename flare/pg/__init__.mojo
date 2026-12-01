"""``flare.pg``: a pure-Mojo PostgreSQL client (protocol v3).

``PgPool`` holds registered statements and one capped sub-pool of
connections per worker thread; ``PgCall`` runs one statement from a
deferred handler without blocking the worker. Underneath are three
sans-I/O pieces: the wire codec (``flare.pg.wire``), the SCRAM-SHA-256
client (``flare.pg.scram``) and the connection state machine
(``flare.pg.session``). See ``docs/features.md#postgresql-client``. Not
re-exported from ``flare.prelude``.
"""

from .error import PgError, PgErrorKind
from .pool import PgCall, PgConfig, PgPool, PgPoolStats, PgStatement
from .session import PgResult
from .wire import PgParams
