"""``flare.pg``: a pure-Mojo PostgreSQL client (protocol v3).

Sans-I/O pieces: the wire codec (``flare.pg.wire``), the SCRAM-SHA-256
client (``flare.pg.scram``) and the connection state machine
(``flare.pg.session``). Not re-exported from ``flare.prelude``.
"""

from .error import PgError, PgErrorKind
from .wire import PgParams
