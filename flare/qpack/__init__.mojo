"""``flare.qpack`` -- QPACK encoder/decoder (RFC 9204)."""

from .codec import (
    QPACK_DEFAULT_MAX_FIELD_SECTION_SIZE,
    QpackHeader,
    decode_field_section,
    encode_field_line,
    encode_field_section,
)
from .dynamic import (
    QpackDecoder,
    QpackDynamicTable,
    QpackEncoder,
    apply_encoder_instructions,
    apply_encoder_instructions_partial,
    decode_field_section_dynamic,
    decode_required_insert_count,
    encode_field_section_dynamic,
    encode_insert_count_increment,
    encode_insert_with_literal_name,
    encode_insert_with_name_ref,
    encode_required_insert_count,
    encode_section_ack,
    encode_set_capacity,
    entry_size,
    parse_decoder_instruction,
)
from .static_table import (
    QPACK_STATIC_TABLE_SIZE,
    static_table_find,
    static_table_find_name,
    static_table_lookup,
    static_table_match,
)
