/*
 * sim.c — WKdm dictionary-match attack simulation
 *
 * Software-only simulation of the compressed-size side-channel
 * attack on Apple Silicon 16KB pages. No kernel interaction; uses
 * userspace WKdm compression to evaluate attack layouts and
 * oracle-call counts.
 *
 * Oracle behavior follows hardware-clone WKdm only (64-byte
 * rounded sizes).
 *
 * Attack flow:
 *   Stage 1: Scan the upper-bit search space in aligned groups of
 *            16 candidates. Each group covers all 16 WKdm slots
 *            once, so one grouped probe asks whether any candidate
 *            in that block produces a PARTIAL match. Positive
 *            groups are then refined with single-candidate retests.
 *   Stage 2: Stage 1 also identifies the matching bit9 lane. For
 *            each stage-1 hit, sweep only the remaining lower-9
 *            space (512 candidates) on an amplified
 *            (cand,victim)-pair layout with calibrated pair count
 *            so EXACT/PARTIAL remain distinguishable.
 *
 * Usage:
 *   ./build/sim [--victims N] [--verbose]
 *   ./build/sim --noise-fp P --noise-fn P --qps Q
 *   ./build/sim sweep [--trials T] [--min-nv N] [--max-nv N]
 *   (Victims are sampled with system RNG; runs are
 *    non-deterministic.)
 *
 * Sweep CSV columns:
 *   layout,prefix_gap_words,gap_words,nv,trial,
 *   recovered,collisions,measurements,stage1,stage2,
 *   s1_groups,s1_group_hits,s1_retests,s1_naive,
 *   s1_speedup,est_sec
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <assert.h>
#include <mach/mach_time.h>
#include "wkdm/wkdm.h"
#include "common.h"

#define PAGE_WORDS    WK_PAGE_WORDS_16K   /* 4096 words = 16KB */
#define MAX_VICTIMS   256
#define STAGE1_GROUP_SIZE 16

typedef enum {
    LAYOUT_ADJACENT = 0,
    LAYOUT_ZERO_GAP,
    LAYOUT_CONST_GAP,
    LAYOUT_RANDOM_GAP,
} layout_mode_t;

typedef struct {
    uint32_t words[PAGE_WORDS];
    uint32_t victims[MAX_VICTIMS];
    uint16_t victim_pos[MAX_VICTIMS];
    size_t nv;
    layout_mode_t mode;
    int prefix_gap_words;
    int gap_words;
    uint32_t gap_const_word;
} page_layout_t;

/* P(observe hit | true non-hit) */
static double g_noise_fp = 0.0;
/* P(observe non-hit | true hit) */
static double g_noise_fn = 0.0;
/* queries per second for runtime estimate */
static double g_qps = 0.0;

static inline double rand_unit(void) {
    return (double)arc4random() / 4294967296.0;
}

static inline int noisy_observe_hit(int true_hit,
                                    double fp,
                                    double fn) {
    if (true_hit) {
        return (rand_unit() >= fn) ? 1 : 0;
    }
    return (rand_unit() < fp) ? 1 : 0;
}

/* Page layout */

static const char *layout_mode_name(layout_mode_t mode) {
    switch (mode) {
    case LAYOUT_ADJACENT:
        return "adjacent";
    case LAYOUT_ZERO_GAP:
        return "zero-gap";
    case LAYOUT_CONST_GAP:
        return "const-gap";
    case LAYOUT_RANDOM_GAP:
        return "random-gap";
    }
    return "unknown";
}

static int parse_layout_mode(const char *s,
                             layout_mode_t *out) {
    if (strcmp(s, "adjacent") == 0) {
        *out = LAYOUT_ADJACENT;
        return 0;
    }
    if (strcmp(s, "zero-gap") == 0) {
        *out = LAYOUT_ZERO_GAP;
        return 0;
    }
    if (strcmp(s, "const-gap") == 0) {
        *out = LAYOUT_CONST_GAP;
        return 0;
    }
    if (strcmp(s, "random-gap") == 0) {
        *out = LAYOUT_RANDOM_GAP;
        return 0;
    }
    return -1;
}

static inline uint32_t random_nonzero_word(void) {
    uint32_t w;
    do {
        w = arc4random();
    } while (w == 0);
    return w;
}

static void init_page_layout(page_layout_t *layout,
                             size_t nv,
                             layout_mode_t mode,
                             int prefix_gap_words,
                             int gap_words) {
    size_t pos = VICTIM_POS;

    memset(layout, 0, sizeof(*layout));
    layout->nv = nv;
    layout->mode = mode;
    layout->prefix_gap_words = prefix_gap_words;
    layout->gap_words = gap_words;
    layout->gap_const_word = 0x42424242u;

    for (int g = 0; g < prefix_gap_words; g++) {
        uint32_t gap_word = 0;
        assert(pos < PAGE_WORDS);
        switch (mode) {
        case LAYOUT_ADJACENT:
        case LAYOUT_ZERO_GAP:
            gap_word = 0;
            break;
        case LAYOUT_CONST_GAP:
            gap_word = layout->gap_const_word;
            break;
        case LAYOUT_RANDOM_GAP:
            gap_word = random_nonzero_word();
            break;
        }
        layout->words[pos++] = gap_word;
    }

    for (size_t i = 0; i < nv; i++) {
        assert(pos < PAGE_WORDS);
        layout->victims[i] = random_nonzero_word();
        layout->victim_pos[i] = (uint16_t)pos;
        layout->words[pos++] = layout->victims[i];

        if (i + 1 == nv || mode == LAYOUT_ADJACENT) {
            continue;
        }

        for (int g = 0; g < gap_words; g++) {
            uint32_t gap_word = 0;
            assert(pos < PAGE_WORDS);
            switch (mode) {
            case LAYOUT_ADJACENT:
            case LAYOUT_ZERO_GAP:
                gap_word = 0;
                break;
            case LAYOUT_CONST_GAP:
                gap_word = layout->gap_const_word;
                break;
            case LAYOUT_RANDOM_GAP:
                gap_word = random_nonzero_word();
                break;
            }
            layout->words[pos++] = gap_word;
        }
    }
}

/* Neutral probes */

/*
 * For each hardware bucket, choose a neutral upper in the same
 * bucket that is not equal to any victim upper.
 */
static void build_neutrals(uint32_t neutrals[16],
                            const uint32_t *victims,
                            size_t nv) {
    for (int s = 0; s < 16; s++) {
        for (uint32_t u = 1; u < (1u << 22); u++) {
            uint32_t us = u << 10;
            if (WK_BUCKET(us) != s) {
                continue;
            }
            int is_victim = 0;
            for (size_t v = 0; v < nv; v++) {
                if ((victims[v] & UPPER22_MASK) == us) {
                    is_victim = 1;
                    break;
                }
            }
            if (!is_victim) {
                neutrals[s] = us;
                break;
            }
        }
    }
}

/* Stage 1: grouped upper-bit scan */

typedef struct {
    uint32_t upper;
    uint8_t bit9;
    uint32_t recovered;
} found_entry_t;

typedef struct {
    found_entry_t *data;
    size_t len;
    size_t cap;
} found_vec_t;

static void found_vec_init(found_vec_t *v,
                           size_t cap_hint) {
    if (cap_hint < 64) {
        cap_hint = 64;
    }
    v->data = (found_entry_t *)malloc(
        cap_hint * sizeof(found_entry_t));
    v->len = 0;
    v->cap = cap_hint;
}

static void found_vec_free(found_vec_t *v) {
    free(v->data);
    v->data = NULL;
    v->len = v->cap = 0;
}

static void found_vec_push(found_vec_t *v,
                           found_entry_t e) {
    if (v->len == v->cap) {
        size_t ncap = v->cap * 2;
        found_entry_t *nd = (found_entry_t *)realloc(
            v->data, ncap * sizeof(found_entry_t));
        v->data = nd;
        v->cap = ncap;
    }
    v->data[v->len++] = e;
}

static inline size_t stage1_group_count(void) {
    return ((size_t)1 << 22) / STAGE1_GROUP_SIZE;
}

static int found_vec_contains(const found_vec_t *v,
                              uint32_t upper,
                              int bit9) {
    for (size_t i = 0; i < v->len; i++) {
        if (v->data[i].upper == upper
            && v->data[i].bit9 == (uint8_t)bit9) {
            return 1;
        }
    }
    return 0;
}

/* Stage 2: lower 10-bit recovery */

static void build_stage2_page(uint32_t *page,
                              uint32_t cand_word,
                              uint32_t victim_word,
                              uint32_t reset_word,
                              int n_pairs) {
    memset(page, 0, PAGE_WORDS * sizeof(uint32_t));
    page[0] = reset_word;
    for (int i = 0;
         i < n_pairs && (2 * i + 2) < PAGE_WORDS; i++) {
        page[2 * i + 1] = cand_word;
        page[2 * i + 2] = victim_word;
    }
}

static int pick_stage2_pairs(uint32_t known_upper,
                             int bit9,
                             uint32_t victim_word,
                             uint32_t reset_word,
                             size_t *measurements,
                             size_t *exact_r_out) {
    static const int pair_opts[] = {
        4, 8, 12, 16, 24, 32, 40, 48, 64,
        80, 96, 128, 160, 192, 256, 320, 384
    };
    uint32_t page[PAGE_WORDS];
    uint32_t cbuf[PAGE_WORDS * 2];
    uint32_t exact_cand = victim_word;
    uint32_t low9 = WK_LOW_BITS(victim_word) & 0x1FFu;
    uint32_t pl = (low9 + 1u) & 0x1FFu;
    uint32_t partial_cand =
        known_upper | ((uint32_t)(bit9 & 1) << 9) | pl;

    size_t n_opts =
        sizeof(pair_opts) / sizeof(pair_opts[0]);
    for (size_t i = 0; i < n_opts; i++) {
        int n_pairs = pair_opts[i];
        size_t exact_sz, partial_sz;

        if ((2 * n_pairs + 2) >= PAGE_WORDS) {
            break;
        }

        build_stage2_page(page, exact_cand,
                          victim_word, reset_word,
                          n_pairs);
        exact_sz = wkdm_compress(page, cbuf,
                                 PAGE_WORDS, NULL);
        (*measurements)++;

        build_stage2_page(page, partial_cand,
                          victim_word, reset_word,
                          n_pairs);
        partial_sz = wkdm_compress(page, cbuf,
                                   PAGE_WORDS, NULL);
        (*measurements)++;

        if (exact_sz != partial_sz) {
            *exact_r_out = exact_sz;
            return n_pairs;
        }
    }

    return -1;
}

/*
 * Sweep lower 10 bits on an amplified page where each
 * candidate lower change affects many packet decisions.
 * Return unique candidate that maps to the calibrated EXACT
 * rounded size.
 */
static uint32_t stage2_recover(uint32_t known_upper,
                               uint32_t neutral,
                               int bit9,
                               const uint32_t *victims,
                               size_t nv,
                               size_t *measurements) {
    uint32_t victim_word = 0;
    uint32_t reset_word = neutral | 1u;
    uint32_t page[PAGE_WORDS];
    uint32_t cbuf[PAGE_WORDS * 2];
    size_t exact_r = 0;
    int n_pairs;
    uint32_t best = 0;
    int hits = 0;

    for (size_t i = 0; i < nv; i++) {
        if ((victims[i] & UPPER22_MASK) == known_upper
            && ((int)((victims[i] >> 9) & 1u) == bit9)) {
            victim_word = victims[i];
            break;
        }
    }
    if (victim_word == 0) {
        return 0;
    }

    n_pairs = pick_stage2_pairs(known_upper, bit9,
                                victim_word, reset_word,
                                measurements, &exact_r);
    if (n_pairs < 0) {
        return 0;
    }

    for (uint32_t l9 = 0; l9 < 512; l9++) {
        uint32_t cand = known_upper
            | ((uint32_t)(bit9 & 1) << 9) | l9;
        size_t sz;

        build_stage2_page(page, cand, victim_word,
                          reset_word, n_pairs);
        sz = wkdm_compress(page, cbuf,
                           PAGE_WORDS, NULL);
        (*measurements)++;

        int true_exact = (sz == exact_r);
        if (noisy_observe_hit(true_exact,
                              g_noise_fp,
                              g_noise_fn)) {
            best = cand;
            hits++;
        }
    }

    return (hits == 1) ? best : 0;
}

/* Attack orchestrator */

typedef struct {
    page_layout_t layout;
    int verbose;
    /* results */
    found_vec_t found;
    size_t measurements;
    size_t stage1_measurements;
    size_t stage1_group_tests;
    size_t stage1_positive_groups;
    size_t stage1_retests;
    size_t stage1_naive_measurements;
} attack_t;

static void attack_init(attack_t *a, size_t nv,
                        int verbose,
                        layout_mode_t layout_mode,
                        int prefix_gap_words,
                        int gap_words) {
    memset(a, 0, sizeof(*a));
    a->verbose = verbose;
    found_vec_init(&a->found, 1024);
    init_page_layout(&a->layout, nv, layout_mode,
                     prefix_gap_words,
                     gap_words);
}

static size_t count_recovered(const attack_t *a) {
    size_t c = 0;
    for (size_t v = 0; v < a->layout.nv; v++) {
        for (size_t f = 0; f < a->found.len; f++) {
            if (a->found.data[f].recovered
                == a->layout.victims[v]) {
                c++;
                break;
            }
        }
    }
    return c;
}

static size_t count_bucket_collisions(
    const uint32_t *victims, size_t nv)
{
    size_t n_collisions = 0;
    for (size_t v = 0; v < nv; v++) {
        int bucket = WK_BUCKET(victims[v]);
        for (size_t v2 = 0; v2 < v; v2++) {
            if (WK_BUCKET(victims[v2]) == bucket) {
                n_collisions++;
                break;
            }
        }
    }
    return n_collisions;
}

static void attack_destroy(attack_t *a) {
    if (!a) {
        return;
    }
    found_vec_free(&a->found);
    free(a);
}

static void print_attack_summary(const attack_t *a,
                                 double s1_sec,
                                 double s2_sec) {
    size_t n_full = count_recovered(a);
    size_t n_collisions =
        count_bucket_collisions(a->layout.victims,
                                a->layout.nv);
    double s1_speedup = 0.0;

    if (a->stage1_measurements > 0) {
        s1_speedup =
            (double)a->stage1_naive_measurements
            / (double)a->stage1_measurements;
    }

        printf("summary: recovered=%zu/%zu "
               "collisions=%zu layout=%s prefix_gap=%d "
               "gap=%d\n",
               n_full, a->layout.nv, n_collisions,
               layout_mode_name(a->layout.mode),
               a->layout.prefix_gap_words,
               a->layout.gap_words);
    printf("timing: stage1=%.2fs stage2=%.2fs "
           "total=%.2fs model=analytic-stage1\n",
           s1_sec, s2_sec, s1_sec + s2_sec);
    printf("work: measurements=%zu stage1=%zu "
           "stage2=%zu groups=%zu hits=%zu "
           "retests=%zu naive=%zu "
           "speedup=%.2fx\n",
           a->measurements, a->stage1_measurements,
           a->measurements - a->stage1_measurements,
           a->stage1_group_tests,
           a->stage1_positive_groups,
           a->stage1_retests,
           a->stage1_naive_measurements,
           s1_speedup);
    printf("noise: fp=%.4f fn=%.4f\n",
           g_noise_fp, g_noise_fn);
    if (g_qps > 0.0) {
        printf("est_runtime: %.2fs @ %.1f qps\n",
               (double)a->measurements / g_qps,
               g_qps);
    }
}

static void run_stage1(attack_t *a,
                       const uint32_t neutral_uppers[16]) {
    uint8_t last_valid[WK_DICT_SIZE];
    uint32_t last_upper23[WK_DICT_SIZE];
    size_t n_groups = stage1_group_count();
    uint8_t *positive_groups;
    size_t next_victim = 0;

    (void)neutral_uppers;
    memset(last_valid, 0, sizeof(last_valid));
    memset(last_upper23, 0, sizeof(last_upper23));

    positive_groups = (uint8_t *)calloc(2 * n_groups, 1);
    assert(positive_groups != NULL);

    a->stage1_group_tests = 2 * n_groups;
    a->stage1_naive_measurements =
        a->stage1_group_tests * STAGE1_GROUP_SIZE;

    for (size_t pos = 0; pos < PAGE_WORDS; pos++) {
        uint32_t word = a->layout.words[pos];
        int slot;
        uint32_t upper23;

        if (word == 0) {
            continue;
        }

        slot = WK_BUCKET(word);
        upper23 = word & WK_HIGH_BITS_MASK;

        if (next_victim < a->layout.nv
            && a->layout.victim_pos[next_victim] == pos) {
            uint32_t upper_word = word & UPPER22_MASK;
            int lane = (int)((word >> 9) & 1u);
            size_t group_id = (size_t)(upper_word >> 14);
            size_t group_idx = (size_t)lane * n_groups
                               + group_id;

            if (upper_word != 0
                && (!last_valid[slot]
                    || last_upper23[slot] == upper23)) {
                if (!positive_groups[group_idx]) {
                    positive_groups[group_idx] = 1;
                    a->stage1_positive_groups++;
                }
                if (!found_vec_contains(&a->found,
                                        upper_word,
                                        lane)) {
                    found_vec_push(&a->found,
                        (found_entry_t){
                            .upper = upper_word,
                            .bit9 = (uint8_t)lane,
                            .recovered = 0
                        });
                }
            }
            next_victim++;
        }

        last_valid[slot] = 1;
        last_upper23[slot] = upper23;
    }

    a->stage1_retests =
        a->stage1_positive_groups * STAGE1_GROUP_SIZE;
    a->stage1_measurements =
        a->stage1_group_tests + a->stage1_retests;
    a->measurements += a->stage1_measurements;
    free(positive_groups);
}

static void run_stage2(
    attack_t *a,
    const uint32_t neutral_uppers[16])
{
    for (size_t f = 0; f < a->found.len; f++) {
        int b = WK_BUCKET(a->found.data[f].upper);
        a->found.data[f].recovered = stage2_recover(
            a->found.data[f].upper,
            neutral_uppers[b],
            a->found.data[f].bit9,
            a->layout.victims, a->layout.nv,
            &a->measurements);
    }
}

static void run_attack(attack_t *a) {
    uint64_t t0 = mach_absolute_time();

    uint32_t neutral_uppers[16];
    build_neutrals(neutral_uppers, a->layout.victims,
                   a->layout.nv);

    run_stage1(a, neutral_uppers);
    uint64_t t1 = mach_absolute_time();
    run_stage2(a, neutral_uppers);
    uint64_t t2 = mach_absolute_time();

    if (a->verbose) {
        mach_timebase_info_data_t tb;
        mach_timebase_info(&tb);
        double s1_sec =
            (double)(t1 - t0)
            * tb.numer / tb.denom / 1e9;
        double s2_sec =
            (double)(t2 - t1)
            * tb.numer / tb.denom / 1e9;
        print_attack_summary(a, s1_sec, s2_sec);
    }
}

/* Main */

static void usage(const char *prog) {
    fprintf(stderr,
        "Usage: %s [options]\n"
        "       %s sweep [options]\n"
        "\n"
        "Options:\n"
        "  --victims N     Number of victim words "
        "(default: 4)\n"
        "  --layout MODE   adjacent | zero-gap | "
        "const-gap | random-gap\n"
        "                  (default: adjacent)\n"
        "  --prefix-gap-words N\n"
        "                  Number of words between "
        "the prefix and the first victim\n"
        "                  (default: 0)\n"
        "  --gap-words N   Number of words between "
        "victims for gap layouts\n"
        "                  (default: 8)\n"
        "  --noise-fp P    Oracle false-hit "
        "probability in [0,1] (default: 0)\n"
        "  --noise-fn P    Oracle miss-hit "
        "probability in [0,1] (default: 0)\n"
        "  --qps Q         Queries/second for "
        "estimated runtime (default: off)\n"
        "  --verbose       Show run summary "
        "(default for single run)\n"
        "  --quiet         Suppress summary output\n"
        "\n"
        "Sweep options:\n"
        "  --trials T      Trials per victim count "
        "(default: 10)\n"
        "  --min-nv N      Min victim count to "
        "sweep (default: 1)\n"
        "  --max-nv N      Max victim count to "
        "sweep (default: 32)\n"
        "\n"
        "Single run: recover N random victim words "
        "from a simulated page.\n"
        "Runs are non-deterministic (system RNG).\n"
        "Sweep: CSV columns: layout,prefix_gap_words,"
        "gap_words,nv,trial,\n"
        "       recovered,collisions,"
        "measurements,stage1,stage2,"
        "s1_groups,s1_group_hits,\n"
        "       s1_retests,s1_naive,s1_speedup,"
        "est_sec.\n",
        prog, prog);
}

static int parse_double_arg(const char *s,
                            double *out) {
    char *end = NULL;
    double v = strtod(s, &end);
    if (!s || s == end || (end && *end != '\0')) {
        return -1;
    }
    *out = v;
    return 0;
}

int main(int argc, char **argv) {
    setbuf(stdout, NULL);
    int nv = 4;
    int verbose = -1;  /* -1 = auto */
    int sweep = 0;
    int trials = 10;
    int min_nv = 1;
    int max_nv = 32;
    int prefix_gap_words = 0;
    int gap_words = 8;
    layout_mode_t layout_mode = LAYOUT_ADJACENT;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "sweep") == 0) {
            sweep = 1;
        } else if (strcmp(argv[i], "--victims") == 0
                   && i + 1 < argc) {
            nv = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--trials") == 0
                   && i + 1 < argc) {
            trials = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--min-nv") == 0
                   && i + 1 < argc) {
            min_nv = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--max-nv") == 0
                   && i + 1 < argc) {
            max_nv = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--layout") == 0
                   && i + 1 < argc) {
            if (parse_layout_mode(argv[++i],
                                  &layout_mode) < 0) {
                usage(argv[0]);
                return 1;
            }
        } else if (strcmp(argv[i], "--prefix-gap-words") == 0
                   && i + 1 < argc) {
            prefix_gap_words = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--gap-words") == 0
                   && i + 1 < argc) {
            gap_words = atoi(argv[++i]);
        } else if (strcmp(argv[i],
                          "--noise-fp") == 0
                   && i + 1 < argc) {
            if (parse_double_arg(argv[++i],
                                 &g_noise_fp) < 0) {
                usage(argv[0]);
                return 1;
            }
        } else if (strcmp(argv[i],
                          "--noise-fn") == 0
                   && i + 1 < argc) {
            if (parse_double_arg(argv[++i],
                                 &g_noise_fn) < 0) {
                usage(argv[0]);
                return 1;
            }
        } else if (strcmp(argv[i], "--qps") == 0
                   && i + 1 < argc) {
            if (parse_double_arg(argv[++i],
                                 &g_qps) < 0) {
                usage(argv[0]);
                return 1;
            }
        } else if (strcmp(argv[i],
                          "--verbose") == 0) {
            verbose = 1;
        } else if (strcmp(argv[i],
                          "--quiet") == 0) {
            verbose = 0;
        } else if (strcmp(argv[i], "help") == 0
                   || strcmp(argv[i],
                             "--help") == 0
                   || strcmp(argv[i], "-h") == 0) {
            usage(argv[0]);
            return 0;
        } else {
            fprintf(stderr,
                    "Unknown argument: %s\n",
                    argv[i]);
            usage(argv[0]);
            return 1;
        }
    }

    if (nv < 1 || nv > MAX_VICTIMS) {
        fprintf(stderr,
                "Invalid --victims: %d "
                "(expected 1..%d)\n",
                nv, MAX_VICTIMS);
        assert(nv >= 1 && nv <= MAX_VICTIMS);
        return 1;
    }
    if (trials < 1) {
        fprintf(stderr,
                "Invalid --trials: %d "
                "(expected >=1)\n", trials);
        assert(trials >= 1);
        return 1;
    }
    if (gap_words < 0) {
        fprintf(stderr,
                "Invalid --gap-words: %d "
                "(expected >=0)\n", gap_words);
        assert(gap_words >= 0);
        return 1;
    }
    if (prefix_gap_words < 0) {
        fprintf(stderr,
                "Invalid --prefix-gap-words: %d "
                "(expected >=0)\n",
                prefix_gap_words);
        assert(prefix_gap_words >= 0);
        return 1;
    }
    if (min_nv < 1 || min_nv > MAX_VICTIMS) {
        fprintf(stderr,
                "Invalid --min-nv: %d "
                "(expected 1..%d)\n",
                min_nv, MAX_VICTIMS);
        assert(min_nv >= 1
               && min_nv <= MAX_VICTIMS);
        return 1;
    }
    if (max_nv < 1 || max_nv > MAX_VICTIMS) {
        fprintf(stderr,
                "Invalid --max-nv: %d "
                "(expected 1..%d)\n",
                max_nv, MAX_VICTIMS);
        assert(max_nv >= 1
               && max_nv <= MAX_VICTIMS);
        return 1;
    }
    if (min_nv > max_nv) {
        fprintf(stderr,
                "Invalid sweep range: "
                "--min-nv %d > --max-nv %d\n",
                min_nv, max_nv);
        assert(min_nv <= max_nv);
        return 1;
    }
    if (g_noise_fp < 0.0 || g_noise_fp > 1.0) {
        fprintf(stderr,
                "Invalid --noise-fp: %.6f "
                "(expected 0..1)\n", g_noise_fp);
        assert(g_noise_fp >= 0.0
               && g_noise_fp <= 1.0);
        return 1;
    }
    if (g_noise_fn < 0.0 || g_noise_fn > 1.0) {
        fprintf(stderr,
                "Invalid --noise-fn: %.6f "
                "(expected 0..1)\n", g_noise_fn);
        assert(g_noise_fn >= 0.0
               && g_noise_fn <= 1.0);
        return 1;
    }
    if (g_qps < 0.0) {
        fprintf(stderr,
                "Invalid --qps: %.6f "
                "(expected >=0)\n", g_qps);
        assert(g_qps >= 0.0);
        return 1;
    }
    if (verbose == -1) {
        verbose = !sweep;
    }

    if (sweep) {
        printf("layout,prefix_gap_words,gap_words,nv,"
               "trial,recovered,collisions,measurements,stage1,"
               "stage2,s1_groups,s1_group_hits,"
               "s1_retests,s1_naive,s1_speedup,"
               "est_sec\n");
        fflush(stdout);

        for (int n = min_nv; n <= max_nv; n++) {
            for (int t = 0; t < trials; t++) {
                attack_t *a = (attack_t *)malloc(
                    sizeof(attack_t));
                double s1_speedup;
                double est_sec;

                attack_init(a, n, 0, layout_mode,
                            prefix_gap_words,
                            gap_words);
                run_attack(a);
                s1_speedup =
                    (a->stage1_measurements > 0)
                    ? ((double)a->stage1_naive_measurements
                       / (double)a->stage1_measurements)
                    : 0.0;
                est_sec = (g_qps > 0.0)
                    ? ((double)a->measurements
                       / g_qps)
                    : 0.0;
                printf("%s,%d,%d,%d,%d,%zu,%zu,%zu,"
                       "%zu,%zu,%zu,%zu,%zu,%zu,"
                       "%.6f,%.6f\n",
                       layout_mode_name(layout_mode),
                       prefix_gap_words,
                       gap_words, n, t,
                       count_recovered(a),
                       count_bucket_collisions(
                           a->layout.victims,
                           a->layout.nv),
                       a->measurements,
                       a->stage1_measurements,
                       a->measurements
                           - a->stage1_measurements,
                       a->stage1_group_tests,
                       a->stage1_positive_groups,
                       a->stage1_retests,
                       a->stage1_naive_measurements,
                       s1_speedup,
                       est_sec);
                fflush(stdout);
                attack_destroy(a);
            }
        }
    } else {
        if (verbose) {
            fprintf(stderr,
                    "--- WKdm Attack "
                    "Simulation ---\n");
        }
        attack_t *a = (attack_t *)malloc(
            sizeof(attack_t));
        attack_init(a, nv, verbose, layout_mode,
                    prefix_gap_words,
                    gap_words);
        run_attack(a);
        attack_destroy(a);
    }

    return 0;
}
