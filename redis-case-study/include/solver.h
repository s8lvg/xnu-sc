#ifndef SOLVER_H
#define SOLVER_H

#include <stdint.h>

#include "wkdm/wkdm.h"

/*
 * Group-based dynamic-programming change-making for filler calibration.
 *
 * Filler is composed of 4-packet groups. Each group has a bit cost from
 * a set of 29 RLE-safe values: 8 cmd + {32.m + 14.p + 4.e : m+p+e+z = 4}
 * (excluding all-ZERO and 4-EXACT).
 *
 * Adding N = 4k packets at position 0 of the page: total groups increase
 * by exactly k, cmd overhead by 8k. Filler's contribution = target_bits
 * (independent of non-filler).
 *
 * The dynamic-programming table is built at load time via
 * __attribute__((constructor)).
 */
#define MAX_TARGET_BITS 800
#define N_BLOCK_KINDS 29

/* Packet composition (miss, partial, exact, zero). Local to solver because
 * redis-case-study's wkdm.h predates the shared typedef in the baseline. */
typedef struct {
  int miss;
  int partial;
  int exact;
  int zero;
} packet_counts_t;

static inline int total_packets(const packet_counts_t *c) {
  return c->miss + c->partial + c->exact + c->zero;
}

static const int block_bitsize[N_BLOCK_KINDS] = {
  12, 16, 20, 22, 26, 30, 34, 36, 40, 44, 48, 50, 52, 54, 58,
  62, 64, 68, 72, 76, 80, 82, 86, 90, 100, 104, 108, 118, 136
};
/* (miss, partial, exact, zero) per block kind; positional initializers. */
static const packet_counts_t blocks[N_BLOCK_KINDS] = {
  {0,0,1,3},{0,0,2,2},{0,0,3,1},{0,1,0,3},{0,1,1,2},{0,1,2,1},{0,1,3,0},
  {0,2,0,2},{1,0,0,3},{1,0,1,2},{1,0,2,1},{0,3,0,1},{1,0,3,0},{0,3,1,0},
  {1,1,1,1},{1,1,2,0},{0,4,0,0},{1,2,0,1},{1,2,1,0},{2,0,1,1},{2,0,2,0},
  {1,3,0,0},{2,1,0,1},{2,1,1,0},{2,2,0,0},{3,0,0,1},{3,0,1,0},{3,1,0,0},{4,0,0,0}
};

/* Per-target optimal decomposition. miss < 0 marks an infeasible target
 * (no combination of block bitsizes sums exactly to t). */
static packet_counts_t decomposition_table[MAX_TARGET_BITS + 1];

__attribute__((constructor)) static void precompute_decompositions(void) {
  for (int t = 0; t <= MAX_TARGET_BITS; t++) decomposition_table[t].miss = -1;
  decomposition_table[0] = (packet_counts_t){0, 0, 0, 0};

  int min_blocks[MAX_TARGET_BITS + 1];
  for (int t = 0; t <= MAX_TARGET_BITS; t++) min_blocks[t] = -1;
  min_blocks[0] = 0;

  for (int t = 1; t <= MAX_TARGET_BITS; t++) {
    int best_g = -1, best_i = -1;
    for (int i = 0; i < N_BLOCK_KINDS; i++) {
      int d = block_bitsize[i];
      if (d > t || min_blocks[t - d] < 0) continue;
      int cand = min_blocks[t - d] + 1;
      if (best_g < 0 || cand < best_g) { best_g = cand; best_i = i; }
    }
    if (best_i < 0) continue;
    min_blocks[t] = best_g;
    const packet_counts_t *prev = &decomposition_table[t - block_bitsize[best_i]];
    const packet_counts_t *add = &blocks[best_i];
    decomposition_table[t] = (packet_counts_t){
      prev->miss + add->miss,
      prev->partial + add->partial,
      prev->exact + add->exact,
      prev->zero + add->zero,
    };
  }
}

/*
 * Look up the optimal filler composition at target_bits. Returns 1 on
 * success, filling *out. Returns 0 if the target is out of range,
 * infeasible, or requires miss=0 (no MISS to seed the WKdm dictionary).
 */
static inline __attribute__((unused)) int prefix_decompose(int target, packet_counts_t *out) {
  if (target < 0 || target > MAX_TARGET_BITS || decomposition_table[target].miss < 1) return 0;
  *out = decomposition_table[target];
  return 1;
}

/*
 * Build filler: [miss_0, up-to-3 EXACT copies, miss_1, up-to-3 EXACT copies,
 *                ..., PARTIALs, ZEROs]. All at one bucket. Filler bit9 is
 * set per `bit9` - pass the opposite of the probe's bit9 so filler upper-23
 * values can never collide with probe candidates in the same bucket.
 * HIT runs <= 3, no trailing ZEROs that could merge with page zeros.
 * Returns the filler word count (= total packets in counts).
 */
static inline __attribute__((unused)) int build_prefix_filler(const packet_counts_t *counts,
                                                              int bucket, int bit9, uint32_t *out) {
  int pos = 0;
  int e_left = counts->exact;
  uint32_t last_miss = 0;
  uint32_t bucket_hi = ((uint32_t)bucket & 0xFu) << 10;
  uint32_t bit9_bit = bit9 ? 0x200u : 0u;

  for (int i = 0; i < counts->miss; i++) {
    uint32_t miss_word = ((uint32_t)(i + 1) << 18) | bucket_hi | bit9_bit;
    out[pos++] = miss_word;
    last_miss = miss_word;
    int chunk = e_left > 3 ? 3 : e_left;
    for (int j = 0; j < chunk; j++) out[pos++] = miss_word;
    e_left -= chunk;
  }
  /* Shouldn't happen given exact <= 3.miss constraint from block composition. */
  for (int j = 0; j < e_left; j++) {
    if (pos > 0) out[pos] = out[pos - 1];
    pos++;
  }

  uint32_t upper = last_miss & WK_HIGH_BITS_MASK;
  for (int j = 0; j < counts->partial; j++) out[pos++] = upper | (uint32_t)(j + 1);

  for (int j = 0; j < counts->zero; j++) out[pos++] = 0;

  return pos;
}

#endif /* SOLVER_H */
