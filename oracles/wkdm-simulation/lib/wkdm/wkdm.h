#ifndef WKDM_H
#define WKDM_H

#include <stdint.h>
#include <stddef.h>

// Constants
#define WK_PAGE_WORDS      1024
#define WK_PAGE_WORDS_16K  4096
#define WK_DICT_SIZE       16
#define WK_NUM_LOW_BITS    9
#define WK_LOW_BITS_MASK   0x1FFu
#define WK_HIGH_BITS_MASK  0xFFFFFE00u

// Tag values
#define WK_ZERO_TAG     0x0u
#define WK_PARTIAL_TAG  0x1u
#define WK_MISS_TAG     0x2u
#define WK_EXACT_TAG    0x3u

// Dictionary initial value (hardware behavior)
#define WK_DICT_INIT_VAL 0u

// Apple Silicon hardware bucket (empirically validated on lab11/lab62):
// hi = bits[10:17], bucket = hi_high_nibble XOR hi_low_nibble
static inline uint8_t wk_hw_bucket(uint32_t word) {
    uint8_t hi = (uint8_t)((word >> 10) & 0xFF);
    return (uint8_t)(((hi >> 4) ^ (hi & 0xF)) & 0xF);
}

#define WK_HASH(word) (wk_hw_bucket(word))

// Macros
#define WK_HIGH_BITS(w) ((w) >> WK_NUM_LOW_BITS)
#define WK_LOW_BITS(w)  ((w) & WK_LOW_BITS_MASK)

// Compression result structure for analysis
typedef struct {
    size_t compressed_size;
    size_t zero_count;
    size_t exact_count;
    size_t partial_count;
    size_t miss_count;
} wkdm_result_t;

// Hardware packet clone:
// - Apple Silicon classing rules (hash + upper-23 partial matching)
// - Packet grammar: ZERO/MISS/HIT/EXT( PARTIAL | RLE )
// - RLE filter and bit packing mirror lab11 hardware observations
// - Falls back to raw page copy when packet stream exceeds input size
// - Returns rounded 64-byte compressed size (capped at input size)
size_t wkdm_compress(const uint32_t *src, uint32_t *dst, size_t num_words, wkdm_result_t *result);

// Not implemented in this API shape (compressed size/mode is not passed in).
int wkdm_decompress(const uint32_t *src, uint32_t *dst, size_t num_words);

// Return tag sequence for analysis (tags array must be at least num_words bytes)
void wkdm_get_tags(const uint32_t *src, uint8_t *tags, size_t num_words);

// Same as wkdm_get_tags(), but with custom dictionary initialization.
void wkdm_get_tags_with_dict(const uint32_t *src, uint8_t *tags, size_t num_words,
                              const uint32_t *init_dict);

#endif // WKDM_H
