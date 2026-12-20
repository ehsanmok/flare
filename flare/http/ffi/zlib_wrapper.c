/**
 * flare HTTP - minimal zlib wrapper for Mojo FFI.
 *
 * Exposes a single-call compression/decompression API so Mojo never needs to
 * read back z_stream fields through raw pointer arithmetic after an external
 * call -- Mojo's LLVM JIT may serve stale register values for stack slots that
 * were modified by a foreign call, leading to incorrect "have = 0" reads.
 *
 * All functions take pointer arguments as void* (mapped to Mojo Int) and
 * integer parameters as int (mapped to Mojo c_int / Int32).
 *
 * Mojo callers must keep the OwnedDLHandle for this library alive across every
 * call by passing it as a 'read' (borrowed) parameter.  Mojo's ASAP destruction
 * policy otherwise calls dlclose() immediately after get_function() returns --
 * before the retrieved function pointer is ever invoked -- unmapping the library
 * and crashing the JIT on both macOS ARM64 and Linux.
 *
 * Build: see build.sh
 */

#include <zlib.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "scratch_cache.h"

#include <libdeflate.h>
#include "fast_gzip.h"

/* zlib's allocator hooks over the shared scratch cache. */
static voidpf zscratch_alloc(voidpf opaque, uInt items, uInt size) {
    if (size != 0 && items > SIZE_MAX / size) return Z_NULL;
    return scratch_alloc(opaque, (size_t)items * size);
}

static void zscratch_free(voidpf opaque, voidpf address) {
    scratch_free(opaque, address);
}

/* ── Decompress (inflate) ──────────────────────────────────────────────────── */

/**
 * Decompress ``in_len`` bytes from ``in_buf`` into ``out_buf``.
 *
 * Handles both gzip and zlib-wrapped deflate automatically.  Raw deflate is
 * tried as a fallback when ``window_bits = 47`` initial decompression fails.
 *
 * @param in_buf      Pointer to the compressed input bytes.
 * @param in_len      Number of compressed input bytes.
 * @param out_buf     Pointer to the output buffer (pre-allocated by caller).
 * @param out_cap     Size of the output buffer in bytes.
 * @param window_bits zlib windowBits: 47 = auto gzip/zlib, 15 = zlib,
 *                    -15 = raw deflate.
 * @return Number of bytes written to ``out_buf`` on success; negative zlib
 *         error code on failure.
 */
int flare_decompress(const void *in_buf, int in_len,
                     void *out_buf, int out_cap,
                     int window_bits) {
    z_stream strm;
    memset(&strm, 0, sizeof(z_stream));
    strm.next_in  = (Bytef *)in_buf;
    strm.avail_in = (uInt)in_len;

    int rc = inflateInit2(&strm, window_bits);
    if (rc != Z_OK) return rc;

    strm.next_out  = (Bytef *)out_buf;
    strm.avail_out = (uInt)out_cap;

    rc = inflate(&strm, Z_SYNC_FLUSH);
    int written = out_cap - (int)strm.avail_out;
    inflateEnd(&strm);

    if (rc == Z_STREAM_END || rc == Z_OK || rc == Z_BUF_ERROR) {
        return written;
    }
    return rc;  /* negative error code */
}

/**
 * Decompress a deflate-encoded buffer, trying zlib-wrapped first then raw.
 *
 * Matches browser behaviour for the ambiguous HTTP ``deflate`` encoding.
 *
 * @param in_buf   Pointer to the compressed input bytes.
 * @param in_len   Number of compressed input bytes.
 * @param out_buf  Pointer to the output buffer (pre-allocated by caller).
 * @param out_cap  Size of the output buffer in bytes.
 * @return Number of bytes written to ``out_buf`` on success; negative on failure.
 */
int flare_decompress_deflate(const void *in_buf, int in_len,
                              void *out_buf, int out_cap) {
    /* Try zlib-wrapped first (windowBits = 15) */
    int rc = flare_decompress(in_buf, in_len, out_buf, out_cap, 15);
    if (rc >= 0) return rc;

    /* Fall back to raw deflate (windowBits = -15) */
    return flare_decompress(in_buf, in_len, out_buf, out_cap, -15);
}

/* ── One-pass decompression with an owned, growing buffer ─────────────────── */

#define FLARE_INFLATE_TRUNCATED   (-100) /* input ended before the stream did */
#define FLARE_INFLATE_TOO_LARGE   (-101) /* output would exceed max_out */
#define FLARE_INFLATE_NO_MEMORY   (-102)
#define FLARE_INFLATE_NEED_DICT   (-103) /* preset dictionary required */

/**
 * Inflate all of ``in_buf`` into a malloc'ed buffer returned in ``*out``.
 *
 * The single-shot functions above call inflate() once into a
 * caller-sized buffer and report Z_OK / Z_BUF_ERROR as success, so a
 * truncated stream decoded to a partial body with no error, Z_NEED_DICT
 * (2) was returned as "2 bytes written", and the Mojo side re-inflated
 * the whole input from scratch each time it doubled the buffer. This
 * one feeds the input once, grows the output as needed, and succeeds
 * only on Z_STREAM_END.
 *
 * @return decompressed length (>= 0), or one of the negative codes above
 *         or a negative zlib error. On success the caller frees ``*out``
 *         with flare_zlib_free().
 */
int64_t flare_inflate_all(const void *in_buf, size_t in_len, void **out,
                          size_t max_out, int window_bits) {
    *out = NULL;
    z_stream strm;
    memset(&strm, 0, sizeof(z_stream));
    int rc = inflateInit2(&strm, window_bits);
    if (rc != Z_OK) return rc;

    size_t cap = in_len * 4 < 4096 ? 4096 : in_len * 4;
    if (cap > max_out) cap = max_out;
    if (cap == 0) cap = 1;
    unsigned char *buf = (unsigned char *)malloc(cap);
    if (!buf) { inflateEnd(&strm); return FLARE_INFLATE_NO_MEMORY; }
    size_t used = 0;
    const unsigned char *src = (const unsigned char *)in_buf;
    size_t fed = 0;

    for (;;) {
        if (strm.avail_in == 0 && fed < in_len) {
            size_t take = in_len - fed;
            if (take > 0x40000000u) take = 0x40000000u; /* uInt chunks */
            strm.next_in = (Bytef *)(src + fed);
            strm.avail_in = (uInt)take;
            fed += take;
        }
        if (used == cap) {
            if (cap >= max_out) {
                free(buf); inflateEnd(&strm);
                return FLARE_INFLATE_TOO_LARGE;
            }
            size_t ncap = cap * 2 > max_out ? max_out : cap * 2;
            unsigned char *nb = (unsigned char *)realloc(buf, ncap);
            if (!nb) { free(buf); inflateEnd(&strm); return FLARE_INFLATE_NO_MEMORY; }
            buf = nb; cap = ncap;
        }
        size_t room = cap - used;
        if (room > 0x40000000u) room = 0x40000000u;
        strm.next_out = buf + used;
        strm.avail_out = (uInt)room;
        rc = inflate(&strm, Z_NO_FLUSH);
        used += room - strm.avail_out;
        if (rc == Z_STREAM_END) break;
        if (rc == Z_NEED_DICT) { free(buf); inflateEnd(&strm); return FLARE_INFLATE_NEED_DICT; }
        if (rc == Z_BUF_ERROR) {
            /* No progress possible: out of input (truncated) unless the
             * output is simply full, which the loop head grows. */
            if (strm.avail_in == 0 && fed >= in_len) {
                free(buf); inflateEnd(&strm);
                return FLARE_INFLATE_TRUNCATED;
            }
            continue;
        }
        if (rc != Z_OK) { free(buf); inflateEnd(&strm); return rc; }
        if (strm.avail_in == 0 && fed >= in_len && strm.avail_out > 0) {
            /* Consumed everything, room left, and still no end. */
            free(buf); inflateEnd(&strm);
            return FLARE_INFLATE_TRUNCATED;
        }
    }
    inflateEnd(&strm);
    *out = buf;
    return (int64_t)used;
}

/** Deflate: zlib-wrapped first, then raw (browser behaviour). */
int64_t flare_inflate_all_deflate(const void *in_buf, size_t in_len,
                                  void **out, size_t max_out) {
    int64_t n = flare_inflate_all(in_buf, in_len, out, max_out, 15);
    if (n >= 0 || n == FLARE_INFLATE_TOO_LARGE) return n;
    return flare_inflate_all(in_buf, in_len, out, max_out, -15);
}

void flare_zlib_free(void *p) { free(p); }

/* ── Compress (deflate) ────────────────────────────────────────────────────── */

/* One libdeflate compressor per level per thread, made on first use and
 * freed at thread exit. A compressor is not safe to share between
 * threads, and making one per call costs more than compressing a
 * typical response. */
#define GZIP_LEVELS 13

typedef struct {
    struct libdeflate_compressor* by_level[GZIP_LEVELS];
    flare_fgz_state* fgz;
    uint8_t* scratch;
    size_t scratch_cap;
} gzip_compressors;

static pthread_key_t gzip_key;
static pthread_once_t gzip_once = PTHREAD_ONCE_INIT;
static int gzip_key_ok = 0;
static __thread gzip_compressors* tls_gzip = NULL;

static void gzip_release(void* p) {
    gzip_compressors* g = (gzip_compressors*)p;
    for (int i = 0; i < GZIP_LEVELS; i++)
        if (g->by_level[i]) libdeflate_free_compressor(g->by_level[i]);
    free(g->fgz);
    free(g->scratch);
    free(g);
}

static void gzip_key_init(void) {
    gzip_key_ok = pthread_key_create(&gzip_key, gzip_release) == 0;
}

static int compress_gzip_zlib(const void *in_buf, int in_len,
                              void *out_buf, int out_cap, int level);

static gzip_compressors* gzip_tls_state(void) {
    gzip_compressors* g = tls_gzip;
    if (g) return g;
    pthread_once(&gzip_once, gzip_key_init);
    if (!gzip_key_ok) return NULL;
    g = (gzip_compressors*)calloc(1, sizeof(gzip_compressors));
    if (!g) return NULL;
    if (pthread_setspecific(gzip_key, g) != 0) {
        free(g);
        return NULL;
    }
    tls_gzip = g;
    return g;
}

static struct libdeflate_compressor* gzip_compressor(int level) {
    gzip_compressors* g = gzip_tls_state();
    if (!g) return NULL;
    if (!g->by_level[level])
        g->by_level[level] = libdeflate_alloc_compressor(level);
    return g->by_level[level];
}

/**
 * Compress ``in_len`` bytes from ``in_buf`` into a gzip container.
 *
 * @param in_buf   Pointer to the plaintext input bytes.
 * @param in_len   Number of plaintext input bytes.
 * @param out_buf  Pointer to the output buffer (pre-allocated by caller).
 * @param out_cap  Size of the output buffer in bytes.
 * @param level    Compression level (1–9; 0 = no compression; -1 = default).
 * @return Number of bytes written to ``out_buf`` on success; negative on failure.
 */
int flare_gzip_compress_bound(int in_len) {
    if (in_len < 0) return -1;
    size_t b = libdeflate_gzip_compress_bound(NULL, (size_t)in_len);
    return (int)b;
}

int flare_compress_gzip(const void *in_buf, int in_len,
                        void *out_buf, int out_cap,
                        int level) {
    if (in_len < 0 || out_cap < 0) return Z_STREAM_ERROR;
    if (level < 0) level = 6;
    if (level > 9) level = 9;
    struct libdeflate_compressor* c = gzip_compressor(level);
    if (!c) return compress_gzip_zlib(in_buf, in_len, out_buf, out_cap, level);
    size_t n = libdeflate_gzip_compress(c, in_buf, (size_t)in_len,
                                        out_buf, (size_t)out_cap);
    /* 0 means the output did not fit: an error, never a cut stream. */
    if (n == 0) return Z_BUF_ERROR;
    return (int)n;
}

/**
 * Compress ``in_len`` bytes from ``in_buf`` into a reusable per-thread scratch
 * buffer and return the compressed byte count + pointer via ``*out_ptr``.
 * Valid on the calling thread until the next call to ``flare_compress_gzip_tls``.
 */
int flare_compress_gzip_tls(const void *in_buf, int in_len,
                            int level, const uint8_t **out_ptr) {
    if (in_len < 0 || !out_ptr) return Z_STREAM_ERROR;
    if (level < 0) level = 6;
    if (level > 9) level = 9;
    gzip_compressors* g = gzip_tls_state();
    if (!g) return Z_MEM_ERROR;
    /* Fast zero-memset path for level 1 on small/medium HTTP responses. */
    if (level == 1 && in_len > 0 && in_len <= (int)FGZ_MAX_IN) {
        size_t need = (size_t)in_len + 64u;
        if (need > g->scratch_cap) {
            size_t new_cap = need < 16384u ? 16384u : need;
            uint8_t* p = (uint8_t*)realloc(g->scratch, new_cap);
            if (!p) return Z_MEM_ERROR;
            g->scratch = p;
            g->scratch_cap = new_cap;
        }
        if (!g->fgz) {
            g->fgz = (flare_fgz_state*)calloc(1, sizeof(flare_fgz_state));
        }
        if (g->fgz) {
            int n = flare_fgz_compress(
                g->fgz, (const uint8_t*)in_buf, (uint32_t)in_len,
                g->scratch, (uint32_t)g->scratch_cap
            );
            if (n > 0) {
                *out_ptr = g->scratch;
                return n;
            }
        }
    }
    if (!g->by_level[level]) {
        g->by_level[level] = libdeflate_alloc_compressor(level);
        if (!g->by_level[level]) return Z_MEM_ERROR;
    }
    size_t need = libdeflate_gzip_compress_bound(g->by_level[level], (size_t)in_len);
    if (need > g->scratch_cap) {
        size_t new_cap = need < 16384 ? 16384 : need;
        uint8_t* p = (uint8_t*)realloc(g->scratch, new_cap);
        if (!p) return Z_MEM_ERROR;
        g->scratch = p;
        g->scratch_cap = new_cap;
    }
    size_t n = libdeflate_gzip_compress(g->by_level[level], in_buf, (size_t)in_len,
                                        g->scratch, g->scratch_cap);
    if (n == 0) return Z_BUF_ERROR;
    *out_ptr = g->scratch;
    return (int)n;
}

static int compress_gzip_zlib(const void *in_buf, int in_len,
                              void *out_buf, int out_cap, int level) {
    z_stream strm;
    memset(&strm, 0, sizeof(z_stream));
    strm.zalloc = zscratch_alloc;
    strm.zfree = zscratch_free;

    /* windowBits = 15 | 16 = gzip container; method = Z_DEFLATED */
    int rc = deflateInit2(&strm, level, Z_DEFLATED, 15 | 16, 8, Z_DEFAULT_STRATEGY);
    if (rc != Z_OK) return rc;

    strm.next_in   = (Bytef *)in_buf;
    strm.avail_in  = (uInt)in_len;
    strm.next_out  = (Bytef *)out_buf;
    strm.avail_out = (uInt)out_cap;

    rc = deflate(&strm, Z_FINISH);
    int written = out_cap - (int)strm.avail_out;
    deflateEnd(&strm);

    if (rc == Z_STREAM_END) return written;
    /* Anything short of the end of the stream is a cut stream. */
    return rc < 0 ? rc : Z_BUF_ERROR;
}

/**
 * Compress ``in_len`` bytes from ``in_buf`` as a *raw* deflate stream
 * (no zlib or gzip header).  Used by RFC 7692 ``permessage-deflate``:
 * each WebSocket message is encoded as a raw deflate block, the
 * trailing 0x00 0x00 0xff 0xff sync marker is stripped by the
 * caller, and the receiving side restores the marker before
 * inflating.
 *
 * Always uses ``Z_SYNC_FLUSH`` so the output ends with the empty
 * deflate block (0x00 0x00 0xff 0xff).  Callers MUST drop those 4
 * bytes per RFC 7692 §7.2.1.
 *
 * @param in_buf   Pointer to the plaintext input bytes.
 * @param in_len   Number of plaintext input bytes.
 * @param out_buf  Pointer to the output buffer (pre-allocated).
 * @param out_cap  Size of the output buffer in bytes.
 * @param level    Compression level (1-9; 0 = no compression; -1 = default).
 * @return Number of bytes written on success; negative zlib error otherwise.
 */
int flare_compress_raw_deflate(const void *in_buf, int in_len,
                               void *out_buf, int out_cap,
                               int level) {
    z_stream strm;
    memset(&strm, 0, sizeof(z_stream));
    strm.zalloc = zscratch_alloc;
    strm.zfree = zscratch_free;

    /* windowBits = -15 -> raw deflate (no zlib/gzip wrapper). */
    int rc = deflateInit2(&strm, level, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY);
    if (rc != Z_OK) return rc;

    strm.next_in   = (Bytef *)in_buf;
    strm.avail_in  = (uInt)in_len;
    strm.next_out  = (Bytef *)out_buf;
    strm.avail_out = (uInt)out_cap;

    /* Z_SYNC_FLUSH ensures the output ends with 0x00 0x00 0xff 0xff
       so the caller can strip the marker per RFC 7692 §7.2.1. */
    rc = deflate(&strm, Z_SYNC_FLUSH);
    int written = out_cap - (int)strm.avail_out;
    deflateEnd(&strm);

    if (rc == Z_OK || rc == Z_STREAM_END || rc == Z_BUF_ERROR) {
        return written;
    }
    return rc;
}

/**
 * Return the size of z_stream in bytes (for diagnostics).
 */
int flare_zstream_size(void) {
    return (int)sizeof(z_stream);
}

/* ── permessage-deflate persistent contexts (RFC 7692 §7.1) ──────────────── */
/*
 * The one-shot ``flare_compress_raw_deflate`` / ``flare_decompress`` helpers
 * above re-initialise the LZ77 window on every call, which corresponds to
 * the ``no_context_takeover`` mode of permessage-deflate (RFC 7692 §7.1.1.1
 * and §7.1.1.2). The functions below provide the inverse: a heap-allocated
 * ``z_stream`` that lives across multiple ``deflate``/``inflate`` calls so
 * the LZ77 sliding window carries between WebSocket messages.
 *
 * The handle is opaque from the Mojo side -- it is a ``void*`` cast to
 * ``intptr_t`` and passed back through every chunk + free call. The
 * caller is responsible for matching every ``_new`` with exactly one
 * ``_free`` so the wrapping ``deflateEnd`` / ``inflateEnd`` and the
 * heap free both run. Leaking a handle leaks the LZ77 dictionary plus
 * the zlib internal buffers (~256 KiB per stream at default settings).
 *
 * Concurrency: each handle is single-threaded. Calling
 * ``_compress_chunk`` on the same handle from two threads is undefined
 * behaviour (matches zlib's own contract). The WebSocket adapter
 * serialises sends and receives per connection, so this constraint is
 * cheap to honour.
 */

/**
 * Allocate a persistent deflate context for permessage-deflate.
 *
 * @param level        zlib compression level (1-9; -1 = default).
 * @param window_bits  Negative for raw deflate (no zlib/gzip wrapper);
 *                     RFC 7692 §7.1.2.1 negotiates a value in
 *                     [-15, -8] via ``server_max_window_bits`` /
 *                     ``client_max_window_bits``. Default -15 = 32 KiB
 *                     sliding window.
 * @return Non-zero opaque handle on success; 0 on allocation failure;
 *         negative zlib error code if ``deflateInit2`` rejects the
 *         parameters.
 */
intptr_t flare_pmd_compressor_new(int level, int window_bits) {
    z_stream *strm = (z_stream *)calloc(1, sizeof(z_stream));
    if (strm == NULL) return 0;
    int rc = deflateInit2(strm, level, Z_DEFLATED, window_bits, 8,
                          Z_DEFAULT_STRATEGY);
    if (rc != Z_OK) {
        free(strm);
        return (intptr_t)rc;  /* negative zlib code; caller distinguishes
                                  by checking against the negative range */
    }
    return (intptr_t)strm;
}

/**
 * Compress one WebSocket message fragment with context-takeover.
 *
 * Uses ``Z_SYNC_FLUSH`` so the output ends with the empty deflate
 * block ``0x00 0x00 0xff 0xff``; callers strip those 4 bytes per
 * RFC 7692 §7.2.1 before sending the frame on the wire.
 *
 * The handle MUST have come from :func:`flare_pmd_compressor_new`;
 * passing any other pointer is undefined behaviour. The function does
 * not validate the handle because the FFI surface is private to the
 * ``flare.ws.permessage_deflate`` Mojo module.
 *
 * @param handle  Compressor handle from ``flare_pmd_compressor_new``.
 * @param in_buf  Plaintext bytes.
 * @param in_len  Length of ``in_buf``.
 * @param out_buf Pre-allocated output buffer.
 * @param out_cap Capacity of ``out_buf``.
 * @return Bytes written to ``out_buf`` on success; negative zlib error
 *         otherwise. A return of 0 is legal and means the message
 *         compressed to the empty sync marker only -- the marker
 *         strip leaves a zero-byte payload (``Z_SYNC_FLUSH`` on an
 *         already-flushed empty input).
 */
int flare_pmd_compress_chunk(intptr_t handle, const void *in_buf, int in_len,
                             void *out_buf, int out_cap) {
    z_stream *strm = (z_stream *)handle;
    if (strm == NULL) return Z_STREAM_ERROR;
    strm->next_in   = (Bytef *)in_buf;
    strm->avail_in  = (uInt)in_len;
    strm->next_out  = (Bytef *)out_buf;
    strm->avail_out = (uInt)out_cap;
    int rc = deflate(strm, Z_SYNC_FLUSH);
    int written = out_cap - (int)strm->avail_out;
    if (rc == Z_OK || rc == Z_BUF_ERROR) return written;
    return rc;
}

/**
 * Release a persistent deflate context. Must be called exactly once
 * per :func:`flare_pmd_compressor_new` to avoid leaking ~256 KiB of
 * zlib internal state.
 */
void flare_pmd_compressor_free(intptr_t handle) {
    z_stream *strm = (z_stream *)handle;
    if (strm == NULL) return;
    deflateEnd(strm);
    free(strm);
}

/**
 * Allocate a persistent inflate context for permessage-deflate.
 *
 * Parameters mirror :func:`flare_pmd_compressor_new`. Returns a
 * non-zero handle on success, 0 on alloc failure, or a negative zlib
 * code on ``inflateInit2`` failure.
 */
intptr_t flare_pmd_decompressor_new(int window_bits) {
    z_stream *strm = (z_stream *)calloc(1, sizeof(z_stream));
    if (strm == NULL) return 0;
    int rc = inflateInit2(strm, window_bits);
    if (rc != Z_OK) {
        free(strm);
        return (intptr_t)rc;
    }
    return (intptr_t)strm;
}

/**
 * Decompress one WebSocket message fragment with context-takeover.
 *
 * RFC 7692 §7.2.2 requires the receiver to append the deflate
 * sync marker (``0x00 0x00 0xff 0xff``) before inflating, since the
 * sender stripped it on the way out. The caller is responsible for
 * doing that prepend; this function inflates whatever bytes it gets.
 *
 * @return Bytes written to ``out_buf`` on success; negative zlib
 *         error otherwise. A return of 0 is legal and means the
 *         marker-padded payload decoded to no bytes (rare but valid).
 */
int flare_pmd_decompress_chunk(intptr_t handle, const void *in_buf, int in_len,
                               void *out_buf, int out_cap) {
    z_stream *strm = (z_stream *)handle;
    if (strm == NULL) return Z_STREAM_ERROR;
    strm->next_in   = (Bytef *)in_buf;
    strm->avail_in  = (uInt)in_len;
    strm->next_out  = (Bytef *)out_buf;
    strm->avail_out = (uInt)out_cap;
    int rc = inflate(strm, Z_SYNC_FLUSH);
    int written = out_cap - (int)strm->avail_out;
    if (rc == Z_OK || rc == Z_BUF_ERROR) return written;
    if (rc == Z_STREAM_END) return written;
    return rc;
}

/**
 * Run a persistent stream over all of ``in_buf`` with Z_SYNC_FLUSH,
 * draining output into a buffer that grows as needed.
 *
 * The *_chunk functions above hand zlib one caller-sized output buffer.
 * When it filled, the Mojo side doubled it and called again *with the
 * same input* -- but zlib had already consumed that input and advanced
 * the stream, so with context takeover the second call corrupted the
 * compression state: garbage or Z_DATA_ERROR for any message that
 * expanded past the first guess (repetitive JSON does). Here the input
 * is fed once and the output drained until zlib has flushed everything.
 *
 * @return output length, FLARE_INFLATE_TOO_LARGE past ``max_out``,
 *         FLARE_INFLATE_NO_MEMORY, or a negative zlib error. On success
 *         the caller frees ``*out`` with flare_zlib_free().
 */
static int64_t flare_pmd_run(z_stream *strm, int inflating,
                             const void *in_buf, size_t in_len,
                             void **out, size_t max_out) {
    *out = NULL;
    if (strm == NULL) return Z_STREAM_ERROR;
    size_t cap = in_len * 2 + 64;
    if (cap > max_out) cap = max_out;
    if (cap == 0) cap = 1;
    unsigned char *buf = (unsigned char *)malloc(cap);
    if (!buf) return FLARE_INFLATE_NO_MEMORY;
    size_t used = 0;
    strm->next_in = (Bytef *)in_buf;
    strm->avail_in = (uInt)in_len;
    for (;;) {
        if (used == cap) {
            if (cap >= max_out) { free(buf); return FLARE_INFLATE_TOO_LARGE; }
            size_t ncap = cap * 2 > max_out ? max_out : cap * 2;
            unsigned char *nb = (unsigned char *)realloc(buf, ncap);
            if (!nb) { free(buf); return FLARE_INFLATE_NO_MEMORY; }
            buf = nb; cap = ncap;
        }
        strm->next_out = buf + used;
        strm->avail_out = (uInt)(cap - used);
        int rc = inflating ? inflate(strm, Z_SYNC_FLUSH)
                           : deflate(strm, Z_SYNC_FLUSH);
        used = cap - strm->avail_out;
        if (rc == Z_STREAM_END) break;
        if (rc != Z_OK && rc != Z_BUF_ERROR) { free(buf); return rc; }
        /* Done once all input is consumed and zlib left room unused:
         * everything the flush produced has been written. */
        if (strm->avail_in == 0 && strm->avail_out > 0) break;
    }
    *out = buf;
    return (int64_t)used;
}

int64_t flare_pmd_deflate_all(intptr_t handle, const void *in_buf,
                              size_t in_len, void **out) {
    return flare_pmd_run((z_stream *)handle, 0, in_buf, in_len, out,
                         (size_t)1 << 62);
}

int64_t flare_pmd_inflate_all(intptr_t handle, const void *in_buf,
                              size_t in_len, void **out, size_t max_out) {
    return flare_pmd_run((z_stream *)handle, 1, in_buf, in_len, out, max_out);
}

/**
 * Release a persistent inflate context. Mirrors
 * :func:`flare_pmd_compressor_free`.
 */
void flare_pmd_decompressor_free(intptr_t handle) {
    z_stream *strm = (z_stream *)handle;
    if (strm == NULL) return;
    inflateEnd(strm);
    free(strm);
}
