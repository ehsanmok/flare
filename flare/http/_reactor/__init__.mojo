"""``flare.http._reactor`` -- per-connection state-machine sub-package."""

from .conn_handle import (
    BYTE_SOURCE_BUFRING,
    BYTE_SOURCE_RECV,
    ConnHandle,
)
from .keepalive_scan import (
    STATE_CLOSING,
    STATE_READING,
    STATE_WRITING,
    StepResult,
    _compact_read_buf_drop_prefix,
    _compute_close_after,
    _connection_is_close,
    _connection_is_keepalive,
    _detect_h2c_upgrade_inline,
    _is_connection,
    _is_content_length,
    _is_date,
    _monotonic_ms,
    _wants_close,
)
from .write_path import (
    build_error_response,
    queue_h2c_upgrade_101,
    serialize_response_into,
    serialize_static_into,
)
