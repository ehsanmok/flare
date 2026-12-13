"""Canonical sans-I/O HPACK / QPACK Huffman codec surface (``flare.http.proto.huffman``) -- RFC 7541 §5.2 + Appendix B."""

from flare.http.hpack_huffman import (
    HuffmanError,
    huffman_decode,
    huffman_decoded_length,
    huffman_encode,
    huffman_encoded_length,
)

from flare.http.hpack_huffman_simd import (
    SIMD_HUFFMAN_THRESHOLD_BYTES,
    huffman_decode_dispatch,
    huffman_decode_simd,
)
