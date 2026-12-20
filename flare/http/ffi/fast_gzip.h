#ifndef FLARE_FAST_GZIP_H
#define FLARE_FAST_GZIP_H

/*
 * Fast zero-memset RFC 1951/1952 gzip encoder for small/medium HTTP responses
 * (<= 64 KiB, level 1). Uses a per-thread 2-way set-associative 4096-bucket
 * hash table with base-offset aging (32 KiB, L1-resident, never memset between
 * bodies), lightweight 1-step lazy LZ77 matching, Moffat-Katajainen dynamic
 * Huffman coding, and libdeflate's SIMD CRC-32.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <libdeflate.h>

#define FGZ_HASH_BITS  12
#define FGZ_HASH_SIZE  (1u << FGZ_HASH_BITS) /* 4096 buckets x 2 ways = 32 KiB (L1 resident) */
#define FGZ_MAX_IN     65536u
#define FGZ_WIN_SIZE   32768u
#define FGZ_MAX_TOKS   65536u

typedef struct {
    uint32_t tab[FGZ_HASH_SIZE][2];
    uint32_t base;
    /* Token encoding:
     *   bit 31 == 0: literal byte in bits 0..7
     *   bit 31 == 1: match — ml (3..258) in bits 0..8, dist (1..32768) in bits 9..24,
     *                dist_sym (0..29) in bits 25..29
     */
    uint32_t toks[FGZ_MAX_TOKS];
} flare_fgz_state;

static inline uint32_t fgz_load32(const uint8_t *p) {
    uint32_t v;
    memcpy(&v, p, 4);
    return v;
}

static inline uint64_t fgz_load64(const uint8_t *p) {
    uint64_t v;
    memcpy(&v, p, 8);
    return v;
}

static inline void fgz_store32(uint8_t *p, uint32_t v) {
    memcpy(p, &v, 4);
}

static inline void fgz_store64(uint8_t *p, uint64_t v) {
    memcpy(p, &v, 8);
}

static inline uint32_t fgz_hash4_v(uint32_t v) {
    return (v * 0x1E35A7BDu) >> (32u - FGZ_HASH_BITS);
}

static inline uint32_t fgz_match_len_from4(const uint8_t *a, const uint8_t *b, uint32_t limit) {
    uint32_t l = 4u;
    if (l + 8u <= limit) {
        uint64_t x = fgz_load64(a + 4u) ^ fgz_load64(b + 4u);
        if (x != 0) return 4u + (uint32_t)(__builtin_ctzll(x) >> 3);
        l = 12u;
        while (l + 8u <= limit) {
            x = fgz_load64(a + l) ^ fgz_load64(b + l);
            if (x != 0) return l + (uint32_t)(__builtin_ctzll(x) >> 3);
            l += 8u;
        }
    }
    while (l < limit && a[l] == b[l]) l++;
    return l;
}

static const uint16_t fgz_len_base[29] = {
    3,4,5,6,7,8,9,10, 11,13,15,17, 19,23,27,31,
    35,43,51,59, 67,83,99,115, 131,163,195,227, 258
};
static const uint8_t fgz_len_extra[29] = {
    0,0,0,0,0,0,0,0, 1,1,1,1, 2,2,2,2,
    3,3,3,3, 4,4,4,4, 5,5,5,5, 0
};
static const uint8_t fgz_len_sym_lut[259] = {
    0,0,0,
    0,1,2,3,4,5,6,7,
    8,8,9,9,10,10,11,11,
    12,12,12,12,13,13,13,13,14,14,14,14,15,15,15,15,
    16,16,16,16,16,16,16,16,17,17,17,17,17,17,17,17,
    18,18,18,18,18,18,18,18,19,19,19,19,19,19,19,19,
    20,20,20,20,20,20,20,20,20,20,20,20,20,20,20,20,
    21,21,21,21,21,21,21,21,21,21,21,21,21,21,21,21,
    22,22,22,22,22,22,22,22,22,22,22,22,22,22,22,22,
    23,23,23,23,23,23,23,23,23,23,23,23,23,23,23,23,
    24,24,24,24,24,24,24,24,24,24,24,24,24,24,24,24,
    24,24,24,24,24,24,24,24,24,24,24,24,24,24,24,24,
    25,25,25,25,25,25,25,25,25,25,25,25,25,25,25,25,
    25,25,25,25,25,25,25,25,25,25,25,25,25,25,25,25,
    26,26,26,26,26,26,26,26,26,26,26,26,26,26,26,26,
    26,26,26,26,26,26,26,26,26,26,26,26,26,26,26,26,
    27,27,27,27,27,27,27,27,27,27,27,27,27,27,27,27,
    27,27,27,27,27,27,27,27,27,27,27,27,27,27,27,
    28
};

static const uint16_t fgz_dist_base[30] = {
    1,2,3,4, 5,7,9,13, 17,25,33,49, 65,97,129,193,
    257,385,513,769, 1025,1537,2049,3073,
    4097,6145,8193,12289, 16385,24577
};
static const uint8_t fgz_dist_extra[30] = {
    0,0,0,0, 1,1,2,2, 3,3,4,4, 5,5,6,6,
    7,7,8,8, 9,9,10,10, 11,11,12,12, 13,13
};

static inline uint32_t fgz_dist_sym(uint32_t dist) {
    uint32_t d = dist - 1u;
    if (d < 4u) return d;
    uint32_t msb = 31u - (uint32_t)__builtin_clz(d);
    return (msb << 1) + ((d >> (msb - 1u)) & 1u);
}

static const uint8_t fgz_cl_order[19] = {
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15
};

static const uint8_t fgz_rev8[256] = {
    0x00,0x80,0x40,0xC0,0x20,0xA0,0x60,0xE0,0x10,0x90,0x50,0xD0,0x30,0xB0,0x70,0xF0,
    0x08,0x88,0x48,0xC8,0x28,0xA8,0x68,0xE8,0x18,0x98,0x58,0xD8,0x38,0xB8,0x78,0xF8,
    0x04,0x84,0x44,0xC4,0x24,0xA4,0x64,0xE4,0x14,0x94,0x54,0xD4,0x34,0xB4,0x74,0xF4,
    0x0C,0x8C,0x4C,0xCC,0x2C,0xAC,0x6C,0xEC,0x1C,0x9C,0x5C,0xDC,0x3C,0xBC,0x7C,0xFC,
    0x02,0x82,0x42,0xC2,0x22,0xA2,0x62,0xE2,0x12,0x92,0x52,0xD2,0x32,0xB2,0x72,0xF2,
    0x0A,0x8A,0x4A,0xCA,0x2A,0xAA,0x6A,0xEA,0x1A,0x9A,0x5A,0xDA,0x3A,0xBA,0x7A,0xFA,
    0x06,0x86,0x46,0xC6,0x26,0xA6,0x66,0xE6,0x16,0x96,0x56,0xD6,0x36,0xB6,0x76,0xF6,
    0x0E,0x8E,0x4E,0xCE,0x2E,0xAE,0x6E,0xEE,0x1E,0x9E,0x5E,0xDE,0x3E,0xBE,0x7E,0xFE,
    0x01,0x81,0x41,0xC1,0x21,0xA1,0x61,0xE1,0x11,0x91,0x51,0xD1,0x31,0xB1,0x71,0xF1,
    0x09,0x89,0x49,0xC9,0x29,0xA9,0x69,0xE9,0x19,0x99,0x59,0xD9,0x39,0xB9,0x79,0xF9,
    0x05,0x85,0x45,0xC5,0x25,0xA5,0x65,0xE5,0x15,0x95,0x55,0xD5,0x35,0xB5,0x75,0xF5,
    0x0D,0x8D,0x4D,0xCD,0x2D,0xAD,0x6D,0xED,0x1D,0x9D,0x5D,0xDD,0x3D,0xBD,0x7D,0xFD,
    0x03,0x83,0x43,0xC3,0x23,0xA3,0x63,0xE3,0x13,0x93,0x53,0xD3,0x33,0xB3,0x73,0xF3,
    0x0B,0x8B,0x4B,0xCB,0x2B,0xAB,0x6B,0xEB,0x1B,0x9B,0x5B,0xDB,0x3B,0xBB,0x7B,0xFB,
    0x07,0x87,0x47,0xC7,0x27,0xA7,0x67,0xE7,0x17,0x97,0x57,0xD7,0x37,0xB7,0x77,0xF7,
    0x0F,0x8F,0x4F,0xCF,0x2F,0xAF,0x6F,0xEF,0x1F,0x9F,0x5F,0xDF,0x3F,0xBF,0x7F,0xFF
};

static inline uint16_t fgz_bitrev(uint16_t code, int len) {
    uint32_t rev = ((uint32_t)fgz_rev8[code & 0xFFu] << 8) | fgz_rev8[code >> 8];
    return (uint16_t)(rev >> (16 - len));
}

static void fgz_build_huffman(
    const uint32_t *freqs,
    int n_syms,
    int max_bits,
    uint8_t *lens_out,
    uint16_t *codes_out
) {
    memset(lens_out, 0, (size_t)n_syms);

    uint32_t A[288];
    int n = 0;
    for (int i = 0; i < n_syms; i++) {
        uint32_t f = freqs[i];
        if (f != 0) {
            A[n++] = (f << 9) | (uint32_t)i;
        }
    }
    if (n == 0) {
        lens_out[0] = 1;
        codes_out[0] = 0;
        return;
    }
    if (n == 1) {
        int s = (int)(A[0] & 0x1FFu);
        lens_out[s] = 1;
        codes_out[s] = 0;
        return;
    }

    for (int gap = n >> 1; gap > 0; gap >>= 1) {
        for (int i = gap; i < n; i++) {
            uint32_t v = A[i];
            int j = i;
            while (j >= gap && A[j - gap] > v) {
                A[j] = A[j - gap];
                j -= gap;
            }
            A[j] = v;
        }
    }

    uint16_t syms[288];
    for (int i = 0; i < n; i++) {
        syms[i] = (uint16_t)(A[i] & 0x1FFu);
        A[i] >>= 9;
    }

    int leaf = 0;
    int root = 0;
    for (int next = 0; next < n - 1; next++) {
        uint32_t sum = 0;
        for (int k = 0; k < 2; k++) {
            if (leaf >= n || (root < next && A[root] < A[leaf])) {
                sum += A[root];
                A[root] = (uint32_t)next;
                root++;
            } else {
                sum += A[leaf];
                leaf++;
            }
        }
        A[next] = sum;
    }

    A[n - 2] = 0;
    for (int next = n - 3; next >= 0; next--) {
        A[next] = A[A[next]] + 1u;
    }

    int bl_count[32];
    memset(bl_count, 0, sizeof(bl_count));
    int avail = 1;
    int used = 0;
    int depth = 0;
    root = n - 2;
    while (avail > 0) {
        while (root >= 0 && (int)A[root] == depth) {
            used++;
            root--;
        }
        int leaves = avail - used;
        if (leaves > 0) {
            int d = depth > max_bits ? max_bits : depth;
            bl_count[d] += leaves;
        }
        avail = 2 * used;
        depth++;
        used = 0;
    }

    uint32_t kraft = 0;
    uint32_t kraft_max = 1u << max_bits;
    for (int d = 1; d <= max_bits; d++) {
        kraft += (uint32_t)bl_count[d] << (max_bits - d);
    }
    while (kraft > kraft_max) {
        int d = max_bits - 1;
        while (d > 0 && bl_count[d] == 0) d--;
        bl_count[d]--;
        bl_count[d + 1]++;
        kraft -= 1u << (max_bits - 1 - d);
    }
    while (kraft < kraft_max) {
        int d = max_bits;
        while (d > 1) {
            if (bl_count[d] > 0) {
                uint32_t gain = 1u << (max_bits - d);
                if (kraft + gain <= kraft_max) {
                    bl_count[d]--;
                    bl_count[d - 1]++;
                    kraft += gain;
                    break;
                }
            }
            d--;
        }
        if (d <= 1) break;
    }

    int idx = n - 1;
    for (int d = 1; d <= max_bits; d++) {
        for (int c = 0; c < bl_count[d]; c++) {
            lens_out[syms[idx--]] = (uint8_t)d;
        }
    }

    uint16_t next_code[16];
    uint16_t code = 0;
    next_code[0] = 0;
    for (int bits = 1; bits <= max_bits; bits++) {
        code = (uint16_t)((code + bl_count[bits - 1]) << 1);
        next_code[bits] = code;
    }
    for (int s = 0; s < n_syms; s++) {
        int l = lens_out[s];
        if (l > 0) {
            codes_out[s] = fgz_bitrev(next_code[l]++, l);
        }
    }
}

typedef struct {
    uint8_t *out;
    uint8_t *end;
    uint64_t buf;
    int bits;
} fgz_bitwriter;

static inline void fgz_bw_put(fgz_bitwriter *bw, uint64_t val, int nbits) {
    bw->buf |= (val << bw->bits);
    bw->bits += nbits;
    if (bw->bits >= 48) {
        if (bw->out + 8 <= bw->end) {
            fgz_store64(bw->out, bw->buf);
        }
        int bytes = bw->bits >> 3;
        bw->out += bytes;
        bw->buf >>= (bytes << 3);
        bw->bits &= 7;
    }
}

static inline void fgz_bw_flush32(fgz_bitwriter *bw) {
    if (bw->bits >= 32) {
        if (bw->out + 4 <= bw->end) {
            fgz_store32(bw->out, (uint32_t)bw->buf);
        }
        bw->out += 4;
        bw->buf >>= 32;
        bw->bits -= 32;
    }
}

static inline void fgz_bw_flush(fgz_bitwriter *bw) {
    while (bw->bits > 0) {
        if (bw->out < bw->end) {
            *bw->out = (uint8_t)(bw->buf & 0xFFu);
        }
        bw->out++;
        bw->buf >>= 8;
        bw->bits -= 8;
    }
    bw->bits = 0;
    bw->buf = 0;
}

static int flare_fgz_compress(
    flare_fgz_state *st,
    const uint8_t *src,
    uint32_t in_len,
    uint8_t *out_buf,
    uint32_t out_cap
) {
    if (in_len == 0 || in_len > FGZ_MAX_IN || out_cap < in_len + 32u) return 0;

    if (st->base > 0x7FF00000u || st->base == 0) {
        memset(st->tab, 0, sizeof(st->tab));
        st->base = 1u;
    }
    uint32_t base = st->base;
    st->base = base + in_len + 1u;

    uint32_t ll_freq[286];
    uint32_t d_freq[30];
    memset(ll_freq, 0, sizeof(ll_freq));
    memset(d_freq, 0, sizeof(d_freq));
    ll_freq[256] = 1;

    uint32_t *toks = st->toks;
    uint32_t ntoks = 0;
    uint32_t pos = 0;
    uint32_t match_end = (in_len >= 5u) ? (in_len - 4u) : 0u;

    while (pos < match_end) {
        uint32_t cur_v = fgz_load32(src + pos);
        uint32_t h = fgz_hash4_v(cur_v);
        uint32_t e0 = st->tab[h][0];
        uint32_t e1 = st->tab[h][1];
        st->tab[h][1] = e0;
        st->tab[h][0] = base + pos;

        uint32_t limit = in_len - pos;
        if (limit > 258u) limit = 258u;
        uint32_t ml = 0;
        uint32_t dist = 0;

        if (e0 >= base) {
            uint32_t prev = e0 - base;
            uint32_t d = pos - prev;
            if (d <= FGZ_WIN_SIZE && fgz_load32(src + prev) == cur_v) {
                ml = fgz_match_len_from4(src + prev, src + pos, limit);
                dist = d;
            }
        }
        if (ml < 24u && e1 >= base) {
            uint32_t prev = e1 - base;
            uint32_t d = pos - prev;
            if (d <= FGZ_WIN_SIZE
                && (ml < 4u || (ml < limit && src[prev + ml] == src[pos + ml]))
                && fgz_load32(src + prev) == cur_v) {
                uint32_t m1 = fgz_match_len_from4(src + prev, src + pos, limit);
                if (m1 > ml) {
                    ml = m1;
                    dist = d;
                }
            }
        }

        if (ml >= 4u) {
            /* 1-step lazy match for short/medium matches */
            if (ml < 16u && pos + 1u < match_end) {
                uint32_t v2 = fgz_load32(src + pos + 1u);
                uint32_t h2 = fgz_hash4_v(v2);
                uint32_t limit2 = in_len - (pos + 1u);
                if (limit2 > 258u) limit2 = 258u;
                uint32_t ml2 = ml;
                uint32_t dist2 = 0;
                uint32_t c0 = st->tab[h2][0];
                if (c0 >= base) {
                    uint32_t prev = c0 - base;
                    uint32_t d = (pos + 1u) - prev;
                    if (d <= FGZ_WIN_SIZE
                        && (ml2 < limit2 && src[prev + ml2] == src[pos + 1u + ml2])
                        && fgz_load32(src + prev) == v2) {
                        uint32_t m = fgz_match_len_from4(src + prev, src + pos + 1u, limit2);
                        if (m > ml2) { ml2 = m; dist2 = d; }
                    }
                    uint32_t c1 = st->tab[h2][1];
                    if (c1 >= base && ml2 < 24u) {
                        uint32_t prev1 = c1 - base;
                        uint32_t d1 = (pos + 1u) - prev1;
                        if (d1 <= FGZ_WIN_SIZE
                            && (ml2 < limit2 && src[prev1 + ml2] == src[pos + 1u + ml2])
                            && fgz_load32(src + prev1) == v2) {
                            uint32_t m = fgz_match_len_from4(src + prev1, src + pos + 1u, limit2);
                            if (m > ml2) { ml2 = m; dist2 = d1; }
                        }
                    }
                }
                if (dist2 != 0) {
                    uint8_t lit = src[pos];
                    toks[ntoks++] = (uint32_t)lit;
                    ll_freq[lit]++;
                    pos++;
                    st->tab[h2][1] = st->tab[h2][0];
                    st->tab[h2][0] = base + pos;
                    ml = ml2;
                    dist = dist2;
                }
            }
            uint32_t ds = fgz_dist_sym(dist);
            toks[ntoks++] = 0x80000000u | (ds << 25) | (dist << 9) | ml;
            ll_freq[257u + fgz_len_sym_lut[ml]]++;
            d_freq[ds]++;

            uint32_t next_pos = pos + ml;
            if (ml < 20u && pos + 1u < match_end) {
                uint32_t vh = fgz_hash4_v(fgz_load32(src + pos + 1u));
                st->tab[vh][1] = st->tab[vh][0];
                st->tab[vh][0] = base + pos + 1u;
            }
            pos = next_pos;
        } else {
            uint8_t lit = src[pos];
            toks[ntoks++] = (uint32_t)lit;
            ll_freq[lit]++;
            pos++;
        }
    }
    while (pos < in_len) {
        uint8_t lit = src[pos++];
        toks[ntoks++] = (uint32_t)lit;
        ll_freq[lit]++;
    }

    out_buf[0] = 0x1Fu;
    out_buf[1] = 0x8Bu;
    out_buf[2] = 0x08u;
    out_buf[3] = 0x00u;
    out_buf[4] = 0x00u; out_buf[5] = 0x00u; out_buf[6] = 0x00u; out_buf[7] = 0x00u;
    out_buf[8] = 0x04u;
    out_buf[9] = 0xFFu;

    uint8_t ll_lens[286];
    uint16_t ll_codes[286];
    uint8_t d_lens[30];
    uint16_t d_codes[30];
    fgz_build_huffman(ll_freq, 286, 15, ll_lens, ll_codes);
    fgz_build_huffman(d_freq, 30, 15, d_lens, d_codes);

    int hlit = 286;
    while (hlit > 257 && ll_lens[hlit - 1] == 0) hlit--;
    int hdist = 30;
    while (hdist > 1 && d_lens[hdist - 1] == 0) hdist--;

    uint8_t combined[316];
    memcpy(combined, ll_lens, (size_t)hlit);
    memcpy(combined + hlit, d_lens, (size_t)hdist);
    int total_lens = hlit + hdist;

    uint8_t rle_sym[320];
    uint8_t rle_extra[320];
    uint32_t cl_freq[19];
    memset(cl_freq, 0, sizeof(cl_freq));
    int nrle = 0;

    for (int i = 0; i < total_lens; ) {
        uint8_t v = combined[i];
        int run = 1;
        while (i + run < total_lens && combined[i + run] == v) run++;
        if (v == 0) {
            int rem = run;
            while (rem >= 11) {
                int take = rem > 138 ? 138 : rem;
                rle_sym[nrle] = 18;
                rle_extra[nrle++] = (uint8_t)(take - 11);
                cl_freq[18]++;
                rem -= take;
            }
            if (rem >= 3) {
                rle_sym[nrle] = 17;
                rle_extra[nrle++] = (uint8_t)(rem - 3);
                cl_freq[17]++;
                rem = 0;
            }
            while (rem > 0) {
                rle_sym[nrle] = 0;
                rle_extra[nrle++] = 0;
                cl_freq[0]++;
                rem--;
            }
        } else {
            rle_sym[nrle] = v;
            rle_extra[nrle++] = 0;
            cl_freq[v]++;
            int rem = run - 1;
            while (rem >= 3) {
                int take = rem > 6 ? 6 : rem;
                rle_sym[nrle] = 16;
                rle_extra[nrle++] = (uint8_t)(take - 3);
                cl_freq[16]++;
                rem -= take;
            }
            while (rem > 0) {
                rle_sym[nrle] = v;
                rle_extra[nrle++] = 0;
                cl_freq[v]++;
                rem--;
            }
        }
        i += run;
    }

    uint8_t cl_lens[19];
    uint16_t cl_codes[19];
    fgz_build_huffman(cl_freq, 19, 7, cl_lens, cl_codes);

    int hclen = 19;
    while (hclen > 4 && cl_lens[fgz_cl_order[hclen - 1]] == 0) hclen--;

    fgz_bitwriter bw;
    bw.out = out_buf + 10;
    bw.end = out_buf + out_cap - 8;
    bw.buf = 0;
    bw.bits = 0;

    fgz_bw_put(&bw, 5u, 3);
    fgz_bw_put(&bw, (uint64_t)(hlit - 257), 5);
    fgz_bw_put(&bw, (uint64_t)(hdist - 1), 5);
    fgz_bw_put(&bw, (uint64_t)(hclen - 4), 4);
    for (int i = 0; i < hclen; i++) {
        fgz_bw_put(&bw, cl_lens[fgz_cl_order[i]], 3);
    }
    for (int i = 0; i < nrle; i++) {
        uint8_t s = rle_sym[i];
        fgz_bw_put(&bw, cl_codes[s], cl_lens[s]);
        if (s == 16) fgz_bw_put(&bw, rle_extra[i], 2);
        else if (s == 17) fgz_bw_put(&bw, rle_extra[i], 3);
        else if (s == 18) fgz_bw_put(&bw, rle_extra[i], 7);
    }

    for (uint32_t i = 0; i < ntoks; i++) {
        uint32_t t = toks[i];
        if ((t & 0x80000000u) == 0) {
            bw.buf |= ((uint64_t)ll_codes[t] << bw.bits);
            bw.bits += ll_lens[t];
            fgz_bw_flush32(&bw);
        } else {
            uint32_t ml = t & 0x1FFu;
            uint32_t dist = (t >> 9) & 0xFFFFu;
            uint32_t ds = (t >> 25) & 0x1Fu;
            uint32_t li = fgz_len_sym_lut[ml];
            uint32_t ls = 257u + li;
            int l_len = ll_lens[ls];
            uint64_t lv = (uint64_t)ll_codes[ls] | ((uint64_t)(ml - fgz_len_base[li]) << l_len);
            bw.buf |= (lv << bw.bits);
            bw.bits += l_len + fgz_len_extra[li];
            fgz_bw_flush32(&bw);

            int d_len = d_lens[ds];
            uint64_t dv = (uint64_t)d_codes[ds] | ((uint64_t)(dist - fgz_dist_base[ds]) << d_len);
            bw.buf |= (dv << bw.bits);
            bw.bits += d_len + fgz_dist_extra[ds];
            fgz_bw_flush32(&bw);
        }
    }
    fgz_bw_put(&bw, ll_codes[256], ll_lens[256]);
    fgz_bw_flush(&bw);

    uint32_t deflate_len = (uint32_t)(bw.out - (out_buf + 10));
    if (deflate_len > in_len + 5u && in_len <= 65535u) {
        uint8_t *p = out_buf + 10;
        p[0] = 0x01u;
        uint16_t len16 = (uint16_t)in_len;
        uint16_t nlen16 = (uint16_t)~len16;
        memcpy(p + 1, &len16, 2);
        memcpy(p + 3, &nlen16, 2);
        memcpy(p + 5, src, in_len);
        bw.out = p + 5 + in_len;
    } else if (bw.out > out_buf + out_cap - 8u) {
        return 0;
    }

    uint32_t crc = libdeflate_crc32(0, src, in_len);
    fgz_store32(bw.out, crc);
    fgz_store32(bw.out + 4, in_len);
    return (int)((bw.out + 8) - out_buf);
}

#endif /* FLARE_FAST_GZIP_H */
