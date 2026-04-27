#include "wkdm.h"
#include <stdlib.h>
#include <string.h>

#define WK_MIN_COMPRESSED_BYTES 64u

#define WK_CMD_ZERO 0u
#define WK_CMD_MISS 1u
#define WK_CMD_HIT  2u
#define WK_CMD_EXT  3u

#define WK_EXT_BITS            14u
#define WK_HIT_INDEX_BITS       4u
#define WK_RLE_MAX_REPEAT    4095u
#define WK_RLE_PACKET_BITS     16u

typedef struct {
    uint8_t cmd;
    uint32_t val;
} wk_pkt_t;

static void init_dict(uint32_t *dict) {
    for (size_t i = 0; i < WK_DICT_SIZE; i++) dict[i] = WK_DICT_INIT_VAL;
}

static inline size_t round_up_64(size_t x) {
    return (x + 63u) & ~(size_t)63u;
}

static inline uint16_t partial_ext(uint8_t idx, uint16_t low9) {
    /* bit0=0 => PARTIAL, bits[9:1]=low9, bits[13:10]=dict index */
    return (uint16_t)(((uint16_t)idx << 10) | ((low9 & WK_LOW_BITS_MASK) << 1));
}

static inline uint16_t rle_ext(uint16_t repeat_count) {
    /* bit0=1 => RLE, bits[13:2]=repeat count */
    return (uint16_t)(((repeat_count & WK_RLE_MAX_REPEAT) << 2) | 1u);
}

static inline int pkt_equal(const wk_pkt_t *a, const wk_pkt_t *b) {
    return a->cmd == b->cmd && a->val == b->val;
}

static inline unsigned pkt_bits(uint8_t cmd) {
    switch (cmd) {
        case WK_CMD_ZERO: return 2u;
        case WK_CMD_MISS: return 34u;
        case WK_CMD_HIT:  return 6u;
        case WK_CMD_EXT:  return 16u;
        default:          return 0u;
    }
}

static void classify_words(const uint32_t *src, size_t num_words, const uint32_t *init_dict,
                           uint8_t *tags, wk_pkt_t *raw_pkts, wkdm_result_t *stats) {
    uint32_t dict[WK_DICT_SIZE];
    size_t zero_count = 0, exact_count = 0, partial_count = 0, miss_count = 0;

    memcpy(dict, init_dict, WK_DICT_SIZE * sizeof(uint32_t));

    for (size_t i = 0; i < num_words; i++) {
        uint32_t word = src[i];
        wk_pkt_t pkt = { WK_CMD_ZERO, 0 };

        if (word == 0) {
            if (tags) tags[i] = WK_ZERO_TAG;
            zero_count++;
            if (raw_pkts) raw_pkts[i] = pkt;
            continue;
        }

        uint8_t idx = WK_HASH(word);
        uint32_t dict_word = dict[idx];

        if (word == dict_word) {
            if (tags) tags[i] = WK_EXACT_TAG;
            exact_count++;
            pkt.cmd = WK_CMD_HIT;
            pkt.val = idx;
        } else if (WK_HIGH_BITS(word) == WK_HIGH_BITS(dict_word)) {
            if (tags) tags[i] = WK_PARTIAL_TAG;
            partial_count++;
            pkt.cmd = WK_CMD_EXT;
            pkt.val = partial_ext(idx, (uint16_t)(word & WK_LOW_BITS_MASK));
            dict[idx] = word;
        } else {
            if (tags) tags[i] = WK_MISS_TAG;
            miss_count++;
            pkt.cmd = WK_CMD_MISS;
            pkt.val = word;
            dict[idx] = word;
        }

        if (raw_pkts) raw_pkts[i] = pkt;
    }

    if (stats) {
        stats->zero_count = zero_count;
        stats->exact_count = exact_count;
        stats->partial_count = partial_count;
        stats->miss_count = miss_count;
    }
}

static size_t apply_rle_filter(const wk_pkt_t *in, size_t in_count, wk_pkt_t *out) {
    size_t i = 0, out_count = 0;

    while (i < in_count) {
        size_t run_len = 1;
        unsigned base_bits = pkt_bits(in[i].cmd);

        while ((i + run_len) < in_count && pkt_equal(&in[i], &in[i + run_len])) run_len++;

        out[out_count++] = in[i];

        if (run_len > 1) {
            size_t repeats = run_len - 1;
            while (repeats > 0) {
                size_t chunk = repeats > WK_RLE_MAX_REPEAT ? WK_RLE_MAX_REPEAT : repeats;
                if ((size_t)WK_RLE_PACKET_BITS <= (size_t)base_bits * chunk) {
                    out[out_count].cmd = WK_CMD_EXT;
                    out[out_count].val = rle_ext((uint16_t)chunk);
                    out_count++;
                } else {
                    for (size_t k = 0; k < chunk; k++) out[out_count++] = in[i];
                }
                repeats -= chunk;
            }
        }

        i += run_len;
    }

    return out_count;
}

static size_t packet_bit_count(const wk_pkt_t *pkts, size_t n) {
    size_t bits = 0;

    for (size_t i = 0; i < n; i += 4) {
        size_t g = (n - i) < 4 ? (n - i) : 4;
        bits += 8; /* command byte (4 x 2-bit lanes) */
        for (size_t j = 0; j < g; j++) {
            switch (pkts[i + j].cmd) {
                case WK_CMD_MISS: bits += 32; break;
                case WK_CMD_HIT:  bits += WK_HIT_INDEX_BITS; break;
                case WK_CMD_EXT:  bits += WK_EXT_BITS; break;
                default: break;
            }
        }
    }

    return bits;
}

static void write_bits(uint8_t *buf, size_t *bit_pos, uint32_t val, unsigned width) {
    for (unsigned i = 0; i < width; i++) {
        size_t bpos = *bit_pos;
        size_t byte = bpos >> 3;
        unsigned bit = (unsigned)(bpos & 7u);
        uint8_t v = (uint8_t)((val >> i) & 1u);
        buf[byte] |= (uint8_t)(v << bit);
        *bit_pos = bpos + 1;
    }
}

static size_t pack_packets(const wk_pkt_t *pkts, size_t n, uint8_t *out) {
    size_t bit_pos = 0;

    for (size_t i = 0; i < n; i += 4) {
        size_t g = (n - i) < 4 ? (n - i) : 4;
        uint8_t cmd_byte = 0;

        for (size_t lane = 0; lane < g; lane++) {
            cmd_byte |= (uint8_t)((pkts[i + lane].cmd & 0x3u) << (2u * lane));
        }
        write_bits(out, &bit_pos, cmd_byte, 8);

        for (size_t lane = 0; lane < g; lane++) {
            wk_pkt_t p = pkts[i + lane];
            switch (p.cmd) {
                case WK_CMD_MISS:
                    write_bits(out, &bit_pos, p.val, 32);
                    break;
                case WK_CMD_HIT:
                    write_bits(out, &bit_pos, p.val, WK_HIT_INDEX_BITS);
                    break;
                case WK_CMD_EXT:
                    write_bits(out, &bit_pos, p.val, WK_EXT_BITS);
                    break;
                default:
                    break;
            }
        }
    }

    return (bit_pos + 7u) >> 3u;
}

size_t wkdm_compress(const uint32_t *src, uint32_t *dst, size_t num_words, wkdm_result_t *result) {
    uint32_t init_dict_vals[WK_DICT_SIZE];
    wk_pkt_t raw_local[WK_PAGE_WORDS_16K];
    wk_pkt_t filt_local[WK_PAGE_WORDS_16K];
    uint8_t packed_local[WK_PAGE_WORDS_16K * sizeof(uint32_t)];
    wk_pkt_t *raw_pkts = raw_local;
    wk_pkt_t *filt_pkts = filt_local;
    uint8_t *packed = packed_local;
    int raw_heap = 0, filt_heap = 0, packed_heap = 0;
    size_t page_bytes = num_words * sizeof(uint32_t);
    size_t out_size = 0;
    wkdm_result_t local_stats;
    size_t filt_count, packed_bits, packed_bytes;
    size_t nz_bytes = 0;

    if (!src || num_words == 0) {
        if (result) memset(result, 0, sizeof(*result));
        if (dst) memset(dst, 0, page_bytes);
        return 0;
    }

    memset(&local_stats, 0, sizeof(local_stats));
    init_dict(init_dict_vals);

    if (num_words > WK_PAGE_WORDS_16K) {
        raw_pkts = (wk_pkt_t *)malloc(num_words * sizeof(wk_pkt_t));
        filt_pkts = (wk_pkt_t *)malloc(num_words * sizeof(wk_pkt_t));
        raw_heap = raw_pkts != NULL;
        filt_heap = filt_pkts != NULL;
        if (!raw_pkts || !filt_pkts) {
            free(raw_pkts);
            free(filt_pkts);
            if (result) memset(result, 0, sizeof(*result));
            if (dst) memset(dst, 0, page_bytes);
            return 0;
        }
    }

    classify_words(src, num_words, init_dict_vals, NULL, raw_pkts, &local_stats);
    filt_count = apply_rle_filter(raw_pkts, num_words, filt_pkts);
    packed_bits = packet_bit_count(filt_pkts, filt_count);
    packed_bytes = (packed_bits + 7u) >> 3u;

    if (packed_bytes > page_bytes) {
        /* Hardware falls back to raw page copy when packet stream overflows page size. */
        out_size = page_bytes;
        if (dst) memcpy(dst, src, page_bytes);
    } else {
        if (packed_bytes > sizeof(packed_local)) {
            packed = (uint8_t *)calloc(packed_bytes ? packed_bytes : 1, 1);
            packed_heap = packed != NULL;
            if (!packed) {
                if (raw_heap) free(raw_pkts);
                if (filt_heap) free(filt_pkts);
                if (result) memset(result, 0, sizeof(*result));
                if (dst) memset(dst, 0, page_bytes);
                return 0;
            }
        } else {
            memset(packed, 0, packed_bytes ? packed_bytes : 1);
        }

        (void)pack_packets(filt_pkts, filt_count, packed);

        while (nz_bytes < packed_bytes && packed[packed_bytes - 1 - nz_bytes] == 0) nz_bytes++;
        nz_bytes = packed_bytes - nz_bytes;

        if (nz_bytes == 0) nz_bytes = 1;
        out_size = round_up_64(nz_bytes);
        if (out_size < WK_MIN_COMPRESSED_BYTES) out_size = WK_MIN_COMPRESSED_BYTES;
        if (out_size > page_bytes) out_size = page_bytes;

        if (dst) {
            memset(dst, 0, out_size);
            memcpy((uint8_t *)dst, packed, packed_bytes);
        }
    }

    if (result) {
        *result = local_stats;
        result->compressed_size = out_size;
    }

    if (packed_heap) free(packed);
    if (raw_heap) free(raw_pkts);
    if (filt_heap) free(filt_pkts);
    return out_size;
}

int wkdm_decompress(const uint32_t *src, uint32_t *dst, size_t num_words) {
    (void)src;
    (void)dst;
    (void)num_words;
    return -1;
}

void wkdm_get_tags(const uint32_t *src, uint8_t *tags, size_t num_words) {
    uint32_t init_dict_vals[WK_DICT_SIZE];
    init_dict(init_dict_vals);
    classify_words(src, num_words, init_dict_vals, tags, NULL, NULL);
}

void wkdm_get_tags_with_dict(const uint32_t *src, uint8_t *tags, size_t num_words,
                             const uint32_t *init_dict_vals) {
    classify_words(src, num_words, init_dict_vals, tags, NULL, NULL);
}
