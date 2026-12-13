"""Named opt-in flags for HTTP/1.1 parser leniency."""


struct H1LeniencyConfig(Copyable):
    """HTTP/1.1 parser leniency configuration."""

    var allow_lf_only_line_endings: Bool

    var allow_mixed_case_method: Bool

    var allow_ows_around_colon: Bool

    var allow_obs_fold: Bool

    var allow_oversized_request_uri: Bool

    var allow_oversized_header_list: Bool

    var accept_empty_chunk_extensions: Bool

    var allow_multiple_content_length: Bool

    var allow_te_chunked_when_cl_present: Bool

    var accept_obs_text_in_field_value: Bool

    var accept_invalid_chunk_extension_chars: Bool

    var allow_leading_whitespace_before_request_line: Bool

    def __init__(
        out self,
        *,
        allow_lf_only_line_endings: Bool = False,
        allow_mixed_case_method: Bool = False,
        allow_ows_around_colon: Bool = False,
        allow_obs_fold: Bool = False,
        allow_oversized_request_uri: Bool = False,
        allow_oversized_header_list: Bool = False,
        accept_empty_chunk_extensions: Bool = False,
        allow_multiple_content_length: Bool = False,
        allow_te_chunked_when_cl_present: Bool = False,
        accept_obs_text_in_field_value: Bool = False,
        accept_invalid_chunk_extension_chars: Bool = False,
        allow_leading_whitespace_before_request_line: Bool = False,
    ):
        """Build a config with each flag independently set."""
        self.allow_lf_only_line_endings = allow_lf_only_line_endings
        self.allow_mixed_case_method = allow_mixed_case_method
        self.allow_ows_around_colon = allow_ows_around_colon
        self.allow_obs_fold = allow_obs_fold
        self.allow_oversized_request_uri = allow_oversized_request_uri
        self.allow_oversized_header_list = allow_oversized_header_list
        self.accept_empty_chunk_extensions = accept_empty_chunk_extensions
        self.allow_multiple_content_length = allow_multiple_content_length
        self.allow_te_chunked_when_cl_present = allow_te_chunked_when_cl_present
        self.accept_obs_text_in_field_value = accept_obs_text_in_field_value
        self.accept_invalid_chunk_extension_chars = (
            accept_invalid_chunk_extension_chars
        )
        self.allow_leading_whitespace_before_request_line = (
            allow_leading_whitespace_before_request_line
        )

    @staticmethod
    def strict() -> Self:
        """The strict configuration: every flag off."""
        return Self()

    def any_enabled(self) -> Bool:
        """Returns ``True`` if at least one relaxation is on."""
        return (
            self.allow_lf_only_line_endings
            or self.allow_mixed_case_method
            or self.allow_ows_around_colon
            or self.allow_obs_fold
            or self.allow_oversized_request_uri
            or self.allow_oversized_header_list
            or self.accept_empty_chunk_extensions
            or self.allow_multiple_content_length
            or self.allow_te_chunked_when_cl_present
            or self.accept_obs_text_in_field_value
            or self.accept_invalid_chunk_extension_chars
            or self.allow_leading_whitespace_before_request_line
        )


comptime _ExperimentalH1LeniencyConfig = H1LeniencyConfig
