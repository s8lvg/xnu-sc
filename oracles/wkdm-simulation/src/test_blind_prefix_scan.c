/*
 * test_blind_prefix_scan.c
 *
 * Empirically verify the blind mixed-prefix calibration scan using the
 * software WKdm compressor.
 *
 * Claim: without knowing c, sweeping (M1 MISS + M2 EXACT filler, probe)
 * always finds a valid prefix with N = M1+M2 <= 17 (Stage 1) or <= 18
 * (Stage 2) for every possible victim page.
 *
 * For each stage, the "crossing condition" is:
 *   Stage 1: step(sz_MISS) != step(sz_PARTIAL)   gap = 18 bits
 *   Stage 2: step(sz_PARTIAL) != step(sz_EXACT)  gap = 10 bits
 *
 * The probe encodes the signal:
 *   Stage 1 PARTIAL probe: bits[31:9] == victim bits[31:9], bits[8:0] differ
 *   Stage 1 MISS probe:    same bucket as victim, bits[31:9] differ
 *   Stage 2 EXACT probe:   == victim_word exactly
 *   Stage 2 PARTIAL probe: same as Stage 1 PARTIAL probe
 *
 * IMPORTANT: WK_HIGH_BITS_MASK = 0xFFFFFE00 = bits[31:9].  The PARTIAL
 * match uses 23 bits (bits[31:9]), not 22.  Bit 9 must match.
 *
 * The test sweeps diverse page configurations:
 *   1. All-zero + single victim (worst-case / minimal c diversity)
 *   2. Victim with random non-zero suffix content (exercises diverse c values)
 *   3. Dense random non-zero pages (maximum c diversity)
 *
 * For each page and both stages, the blind scan iterates N=0..MAX_N_LIMIT,
 * M1=0..N (with M2=N-M1 EXACT copies of miss_words[0]), stopping at first
 * crossing.  Reports max N found and asserts bounds.
 */

#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <assert.h>
#include "wkdm/wkdm.h"

#define PAGE_WORDS      4096
#define VICTIM_POS      2048
#define B_BYTES           64   /* pool step in bytes */
#define MAX_N_LIMIT       25   /* generous upper bound; expect <=17/18 */

#define S1_MAX_CLAIMED    17
#define S2_MAX_CLAIMED    18

/* ── helpers ─────────────────────────────────────────────────────────────── */

static inline size_t pool_step(size_t bytes) {
    return (bytes + B_BYTES - 1) / B_BYTES;
}

/*
 * Generate n unique MISS filler words.  All map to bucket 0 so they
 * never interfere with the victim's dictionary slot (which is typically
 * in a different bucket).  Each word has unique bits[31:9] → always MISS.
 * Bit 9 = filler_bit9 (use opposite of victim's bit9 to avoid accidental
 * upper-23-bit overlap with any probe candidate).
 */
static void gen_filler(uint32_t *out, int n, int filler_bit9) {
    for (int i = 0; i < n; i++) {
        uint32_t nibble = (uint32_t)(i % 16);
        uint32_t hi_val = (nibble << 4) | nibble;      /* bucket 0 */
        uint32_t prefix = (uint32_t)(i / 16) + 1;      /* unique bits[28:18] */
        out[i] = (prefix << 18) | (hi_val << 10)
                 | (filler_bit9 ? 0x200u : 0u);
    }
}

/*
 * Find a MISS-probe word: same WK bucket as victim_word, but
 * bits[31:9] DIFFERENT from victim_word.  The probe must produce MISS
 * when the victim arrives (i.e. not pre-load the matching upper-23 bits).
 */
static uint32_t make_miss_probe(uint32_t victim_word) {
    int target_bucket = WK_HASH(victim_word);
    uint32_t victim_upper23 = victim_word & WK_HIGH_BITS_MASK; /* bits[31:9] */

    for (uint32_t u = 1; u < (1u << 22); u++) {
        uint32_t w = (u << 10) | 0x1u; /* bit[9] = 0, bits[8:0] = 1 */
        if (WK_HASH(w) != target_bucket) continue;
        if ((w & WK_HIGH_BITS_MASK) == victim_upper23) continue;
        return w;
    }
    assert(0 && "no miss probe found");
    return 0;
}

/*
 * Blind scan for Stage 1 (MISS/PARTIAL signal, gap = 18 bits).
 *
 * Filler: M1 unique MISS words + M2 EXACT copies of filler[0].
 * Probe A (PARTIAL-inducing): same bits[31:9] as victim, different bits[8:0]
 *   → after probe writes to dict[slot(victim)], victim encodes as PARTIAL.
 * Probe B (MISS-inducing): same bucket, different bits[31:9]
 *   → victim encodes as MISS.
 *
 * Returns N = M1+M2 of first crossing, or -1.
 * Sets *hit_m1 to the M1 value that triggered the crossing.
 * Sets *multi to 1 if more than one M1 at the same N also crosses.
 */
static int blind_scan_s1(const uint32_t *base_page,
                         uint32_t victim_word,
                         int *hit_m1_out,
                         int *multi_out) {
    /* Build probes */
    uint32_t victim_upper23 = victim_word & WK_HIGH_BITS_MASK;
    /* partial-inducing probe: same bits[31:9], different bits[8:0] */
    uint32_t probe_p = victim_upper23
                       | ((WK_LOW_BITS(victim_word) + 1u) & WK_LOW_BITS_MASK);
    if (probe_p == victim_word)
        probe_p = victim_upper23 | ((WK_LOW_BITS(victim_word) + 2u) & WK_LOW_BITS_MASK);
    assert((probe_p & WK_HIGH_BITS_MASK) == victim_upper23);
    assert(probe_p != victim_word);

    uint32_t probe_m = make_miss_probe(victim_word);
    assert(WK_HASH(probe_m) == WK_HASH(victim_word));
    assert((probe_m & WK_HIGH_BITS_MASK) != victim_upper23);

    /* filler bit9 = opposite of probe's bit9 */
    int filler_bit9 = (probe_p & 0x200u) ? 0 : 1;
    uint32_t filler[MAX_N_LIMIT + 2];
    gen_filler(filler, MAX_N_LIMIT + 1, filler_bit9);

    uint32_t page[PAGE_WORDS];
    uint32_t cbuf[PAGE_WORDS * 2];

    int found_n = -1;
    *hit_m1_out = -1;
    *multi_out  = 0;

    for (int N = 0; N <= MAX_N_LIMIT; N++) {
        int hits_this_n = 0;
        for (int M1 = 0; M1 <= N; M1++) {
            int M2 = N - M1;

            memcpy(page, base_page, PAGE_WORDS * sizeof(uint32_t));
            for (int i = 0; i < M1; i++) page[i] = filler[i];
            for (int i = 0; i < M2; i++) page[M1 + i] = filler[0]; /* EXACT */
            page[N] = probe_p;
            size_t szp = wkdm_compress(page, cbuf, PAGE_WORDS, NULL);

            memcpy(page, base_page, PAGE_WORDS * sizeof(uint32_t));
            for (int i = 0; i < M1; i++) page[i] = filler[i];
            for (int i = 0; i < M2; i++) page[M1 + i] = filler[0];
            page[N] = probe_m;
            size_t szm = wkdm_compress(page, cbuf, PAGE_WORDS, NULL);

            if (pool_step(szp) != pool_step(szm)) {
                hits_this_n++;
                if (found_n < 0) {
                    found_n    = N;
                    *hit_m1_out = M1;
                }
            }
        }
        if (found_n >= 0) {
            if (hits_this_n > 1) *multi_out = 1;
            break;
        }
    }
    return found_n;
}

/*
 * Blind scan for Stage 2 (PARTIAL/EXACT signal, gap = 10 bits).
 *
 * Probe A (EXACT-inducing):   == victim_word → victim encodes as EXACT.
 * Probe B (PARTIAL-inducing): same bits[31:9] as victim, different bits[8:0]
 *                              → victim encodes as PARTIAL.
 *
 * Returns N or -1.
 */
static int blind_scan_s2(const uint32_t *base_page,
                         uint32_t victim_word,
                         int *hit_m1_out,
                         int *multi_out) {
    uint32_t victim_upper23 = victim_word & WK_HIGH_BITS_MASK;
    uint32_t probe_exact   = victim_word;
    uint32_t probe_partial = victim_upper23
                             | ((WK_LOW_BITS(victim_word) + 1u) & WK_LOW_BITS_MASK);
    if (probe_partial == victim_word)
        probe_partial = victim_upper23 | ((WK_LOW_BITS(victim_word) + 2u) & WK_LOW_BITS_MASK);

    int filler_bit9 = (probe_exact & 0x200u) ? 0 : 1;
    uint32_t filler[MAX_N_LIMIT + 2];
    gen_filler(filler, MAX_N_LIMIT + 1, filler_bit9);

    uint32_t page[PAGE_WORDS];
    uint32_t cbuf[PAGE_WORDS * 2];

    int found_n = -1;
    *hit_m1_out = -1;
    *multi_out  = 0;

    for (int N = 0; N <= MAX_N_LIMIT; N++) {
        int hits_this_n = 0;
        for (int M1 = 0; M1 <= N; M1++) {
            int M2 = N - M1;

            memcpy(page, base_page, PAGE_WORDS * sizeof(uint32_t));
            for (int i = 0; i < M1; i++) page[i] = filler[i];
            for (int i = 0; i < M2; i++) page[M1 + i] = filler[0];
            page[N] = probe_exact;
            size_t sze = wkdm_compress(page, cbuf, PAGE_WORDS, NULL);

            memcpy(page, base_page, PAGE_WORDS * sizeof(uint32_t));
            for (int i = 0; i < M1; i++) page[i] = filler[i];
            for (int i = 0; i < M2; i++) page[M1 + i] = filler[0];
            page[N] = probe_partial;
            size_t szp = wkdm_compress(page, cbuf, PAGE_WORDS, NULL);

            if (pool_step(sze) != pool_step(szp)) {
                hits_this_n++;
                if (found_n < 0) {
                    found_n    = N;
                    *hit_m1_out = M1;
                }
            }
        }
        if (found_n >= 0) {
            if (hits_this_n > 1) *multi_out = 1;
            break;
        }
    }
    return found_n;
}

/* ── page generators ──────────────────────────────────────────────────────── */

/* Simple LCG for deterministic pseudo-random words */
static uint32_t lcg_next(uint32_t *state) {
    *state = *state * 1664525u + 1013904223u;
    return *state ? *state : (*state = 1); /* avoid zero */
}

/*
 * Build a base page for testing.  The victim word is placed at VICTIM_POS.
 * suffix_words non-zero MISS-like words are appended after VICTIM_POS to
 * vary the c residue.  extra_content fills positions in [VICTIM_POS/2 ..
 * VICTIM_POS-1] with pseudo-random non-zero data when use_rand is set.
 */
static void build_page(uint32_t *page,
                       uint32_t victim_word,
                       int suffix_words,
                       int use_rand,
                       uint32_t rand_seed) {
    memset(page, 0, PAGE_WORDS * sizeof(uint32_t));
    page[VICTIM_POS] = victim_word;

    /* suffix: unique MISS words after victim to shift c residue */
    for (int k = 0; k < suffix_words && VICTIM_POS + 1 + k < PAGE_WORDS; k++) {
        uint32_t idx = (uint32_t)(k + 200);
        page[VICTIM_POS + 1 + k] = (idx << 18) | (7u << 10) | 0x77u;
    }

    /* optional random non-zero content in first half of page */
    if (use_rand) {
        uint32_t st = rand_seed;
        for (int i = 1; i < VICTIM_POS / 2; i++) {
            uint32_t w = lcg_next(&st);
            if (w != 0) page[i] = w;
        }
    }
}

/* ── main ─────────────────────────────────────────────────────────────────── */

typedef struct {
    int s1_max_n, s1_min_n, s1_fails, s1_multi;
    int s2_max_n, s2_min_n, s2_fails, s2_multi;
    double s1_sum, s2_sum;
    int count;
} stats_t;

static void update_stats(stats_t *s,
                          int s1_n, int s2_n,
                          int s1_multi, int s2_multi) {
    s->count++;
    if (s1_n < 0 || s1_n > S1_MAX_CLAIMED) s->s1_fails++;
    else {
        if (s1_n > s->s1_max_n) s->s1_max_n = s1_n;
        if (s1_n < s->s1_min_n) s->s1_min_n = s1_n;
        s->s1_sum += s1_n;
    }
    if (s2_n < 0 || s2_n > S2_MAX_CLAIMED) s->s2_fails++;
    else {
        if (s2_n > s->s2_max_n) s->s2_max_n = s2_n;
        if (s2_n < s->s2_min_n) s->s2_min_n = s2_n;
        s->s2_sum += s2_n;
    }
    if (s1_multi) s->s1_multi++;
    if (s2_multi) s->s2_multi++;
}

static void print_stats(const char *label, const stats_t *s) {
    printf("\n%s (n=%d configs):\n", label, s->count);
    printf("  Stage 1 (MISS/PARTIAL, claimed N<=%d):\n", S1_MAX_CLAIMED);
    printf("    min/max/avg N = %d / %d / %.1f\n",
           s->s1_min_n, s->s1_max_n,
           s->count > 0 ? s->s1_sum / (s->count - s->s1_fails) : 0.0);
    printf("    failures      = %d\n", s->s1_fails);
    printf("    multi-M1 hits = %d\n", s->s1_multi);
    printf("  Stage 2 (PARTIAL/EXACT, claimed N<=%d):\n", S2_MAX_CLAIMED);
    printf("    min/max/avg N = %d / %d / %.1f\n",
           s->s2_min_n, s->s2_max_n,
           s->count > 0 ? s->s2_sum / (s->count - s->s2_fails) : 0.0);
    printf("    failures      = %d\n", s->s2_fails);
    printf("    multi-M1 hits = %d\n", s->s2_multi);
    int ok = (s->s1_fails == 0 && s->s2_fails == 0
              && s->s1_max_n <= S1_MAX_CLAIMED
              && s->s2_max_n <= S2_MAX_CLAIMED);
    printf("  => %s\n", ok ? "PASS" : "FAIL");
}

int main(void) {
    printf("=== Blind mixed-prefix scan — empirical verification ===\n");
    printf("Checks Stage 1 (N<=%d) and Stage 2 (N<=%d) for diverse pages.\n\n",
           S1_MAX_CLAIMED, S2_MAX_CLAIMED);

    uint32_t page[PAGE_WORDS];

    /* ── Test 1: all-zero page + victim, vary victim word ────────────────── */
    printf("--- Test 1: all-zero background, 32 victim words ---\n");
    {
        stats_t s = {.s1_min_n = MAX_N_LIMIT+1, .s2_min_n = MAX_N_LIMIT+1};
        uint32_t seed = 0xDEADBEEFu;
        for (int i = 0; i < 32; i++) {
            uint32_t victim = lcg_next(&seed);
            if (victim == 0) victim = 0x12345678u;
            build_page(page, victim, 0, 0, 0);
            int m1, multi;
            int s1 = blind_scan_s1(page, victim, &m1, &multi);
            int s2 = blind_scan_s2(page, victim, &m1, &multi);
            update_stats(&s, s1, s2, 0, multi);
            if (i < 8)
                printf("  victim=0x%08X  S1_N=%2d  S2_N=%2d\n", victim, s1, s2);
        }
        print_stats("Test 1", &s);
    }

    /* ── Test 2: all-zero page, vary suffix length to shift c residue ────── */
    printf("\n--- Test 2: all-zero background, fixed victim, suffix K=0..511 ---\n");
    {
        stats_t s = {.s1_min_n = MAX_N_LIMIT+1, .s2_min_n = MAX_N_LIMIT+1};
        uint32_t victim = 0x12345678u;
        int reported = 0;
        for (int K = 0; K < 512; K++) {
            build_page(page, victim, K, 0, 0);
            int m1, multi_s1, multi_s2;
            int s1 = blind_scan_s1(page, victim, &m1, &multi_s1);
            int s2 = blind_scan_s2(page, victim, &m1, &multi_s2);
            update_stats(&s, s1, s2, multi_s1, multi_s2);
            /* print one sample every 64 steps and any failures */
            if ((K % 64 == 0 && reported < 8) ||
                s1 < 0 || s1 > S1_MAX_CLAIMED ||
                s2 < 0 || s2 > S2_MAX_CLAIMED) {
                printf("  K=%3d  S1_N=%2d  S2_N=%2d%s\n",
                       K, s1, s2,
                       (s1 < 0 || s2 < 0) ? "  *** FAIL ***" : "");
                reported++;
            }
        }
        print_stats("Test 2 (suffix sweep)", &s);
    }

    /* ── Test 3: random non-zero page content ────────────────────────────── */
    printf("\n--- Test 3: random non-zero page content, 256 pages ---\n");
    {
        stats_t s = {.s1_min_n = MAX_N_LIMIT+1, .s2_min_n = MAX_N_LIMIT+1};
        uint32_t vseed = 0xCAFEBABEu;
        for (int i = 0; i < 256; i++) {
            uint32_t victim = lcg_next(&vseed);
            if (victim == 0) victim = 0xABCDEF01u;
            build_page(page, victim, 0, 1, vseed + (uint32_t)i);
            int m1, multi_s1, multi_s2;
            int s1 = blind_scan_s1(page, victim, &m1, &multi_s1);
            int s2 = blind_scan_s2(page, victim, &m1, &multi_s2);
            update_stats(&s, s1, s2, multi_s1, multi_s2);
            if (i < 8)
                printf("  page=%3d victim=0x%08X  S1_N=%2d  S2_N=%2d\n",
                       i, victim, s1, s2);
        }
        print_stats("Test 3 (random pages)", &s);
    }

    /* ── Test 4: dense random non-zero pages (max c diversity) ───────────── */
    printf("\n--- Test 4: dense random non-zero content, 256 pages ---\n");
    {
        stats_t s = {.s1_min_n = MAX_N_LIMIT+1, .s2_min_n = MAX_N_LIMIT+1};
        uint32_t pseed = 0xFEEDF00Du;
        for (int trial = 0; trial < 256; trial++) {
            /* fill entire page with pseudo-random non-zero words */
            uint32_t st = lcg_next(&pseed);
            for (int i = 0; i < PAGE_WORDS; i++) {
                page[i] = lcg_next(&st);
                if (page[i] == 0) page[i] = 0xFFFFFFFFu;
            }
            uint32_t victim = page[VICTIM_POS]; /* keep victim in place */

            int m1, multi_s1, multi_s2;
            int s1 = blind_scan_s1(page, victim, &m1, &multi_s1);
            int s2 = blind_scan_s2(page, victim, &m1, &multi_s2);
            update_stats(&s, s1, s2, multi_s1, multi_s2);
            if (trial < 8)
                printf("  trial=%3d victim=0x%08X  S1_N=%2d  S2_N=%2d\n",
                       trial, victim, s1, s2);
        }
        print_stats("Test 4 (dense random)", &s);
    }

    printf("\n=== Done ===\n");
    return 0;
}
