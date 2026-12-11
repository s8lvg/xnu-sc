/*
 * sim.c - WKdm dictionary-match attack simulation
 *
 * Software-only simulation of the WKdm dictionary state across 16KB pages on
 * Apple Silicon. Evaluates how multi-victim bucket collisions and non-zero
 * words between the attacker-controlled prefix and target words affect
 * recovery.
 *
 * Usage:
 *   ./build/sim [--victims N] [--layout MODE] [--prefix-gap-words N]
 *   ./build/sim sweep [--trials T] [--min-nv N] [--max-nv N] [--layout MODE] [--prefix-gap-words N]
 *   (Victims are sampled with system RNG; runs are non-deterministic.)
 *
 * Sweep CSV columns:
 *   layout,prefix_gap_words,nv,trial,recovered
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <assert.h>
#include "wkdm/wkdm.h"

#define PAGE_WORDS   WK_PAGE_WORDS_16K   /* 4096 words = 16KB */
#define VICTIM_POS   2048                /* victim word position (middle of 16KB page) */
#define UPPER22_MASK 0xFFFFFC00u
#define WK_BUCKET(w) ((int)WK_HASH(w))
#define MAX_VICTIMS  256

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
    uint32_t gap_const_word;
} page_layout_t;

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

static int parse_layout_mode(const char *s, layout_mode_t *out) {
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

static void init_page_layout(page_layout_t *layout, size_t nv, layout_mode_t mode, int prefix_gap_words) {
    size_t pos = VICTIM_POS;

    memset(layout, 0, sizeof(*layout));
    layout->nv = nv;
    layout->mode = mode;
    layout->prefix_gap_words = prefix_gap_words;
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
    }
}

/*
 * Simulate whether each victim word's dictionary slot is still intact when the
 * compressor reaches it (either untouched since the prefix or overwritten by a
 * word with identical upper 23 bits).
 */
static size_t simulate_recovery(const page_layout_t *layout) {
    uint8_t last_valid[WK_DICT_SIZE] = {0};
    uint32_t last_upper23[WK_DICT_SIZE] = {0};
    uint8_t victim_hit[MAX_VICTIMS] = {0};
    size_t next_victim = 0;

    for (size_t pos = 0; pos < PAGE_WORDS; pos++) {
        uint32_t word = layout->words[pos];
        if (word == 0) {
            continue;
        }

        int slot = WK_BUCKET(word);
        uint32_t upper23 = word & WK_HIGH_BITS_MASK;

        if (next_victim < layout->nv && layout->victim_pos[next_victim] == pos) {
            if ((word & UPPER22_MASK) != 0 && (!last_valid[slot] || last_upper23[slot] == upper23)) {
                victim_hit[next_victim] = 1;
            }
            next_victim++;
        }

        last_valid[slot] = 1;
        last_upper23[slot] = upper23;
    }

    /* Count distinct victim words recovered */
    size_t recovered = 0;
    for (size_t v = 0; v < layout->nv; v++) {
        for (size_t f = 0; f < layout->nv; f++) {
            if (victim_hit[f] && layout->victims[f] == layout->victims[v]) {
                recovered++;
                break;
            }
        }
    }
    return recovered;
}

static void usage(const char *prog) {
    fprintf(stderr,
        "Usage: %s [options]\n"
        "       %s sweep [options]\n"
        "\n"
        "Options:\n"
        "  --victims N          Number of victim words (default: 4)\n"
        "  --layout MODE        adjacent | zero-gap | const-gap | random-gap (default: adjacent)\n"
        "  --prefix-gap-words N Number of words between the prefix and the first victim (default: 0)\n"
        "  --verbose            Show run summary (default for single run)\n"
        "  --quiet              Suppress summary output\n"
        "\n"
        "Sweep options:\n"
        "  --trials T           Trials per victim count (default: 10)\n"
        "  --min-nv N           Min victim count to sweep (default: 1)\n"
        "  --max-nv N           Max victim count to sweep (default: 32)\n"
        "\n"
        "Sweep CSV columns: layout,prefix_gap_words,nv,trial,recovered\n",
        prog, prog);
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
    layout_mode_t layout_mode = LAYOUT_ADJACENT;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "sweep") == 0) {
            sweep = 1;
        } else if (strcmp(argv[i], "--victims") == 0 && i + 1 < argc) {
            nv = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--trials") == 0 && i + 1 < argc) {
            trials = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--min-nv") == 0 && i + 1 < argc) {
            min_nv = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--max-nv") == 0 && i + 1 < argc) {
            max_nv = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--layout") == 0 && i + 1 < argc) {
            if (parse_layout_mode(argv[++i], &layout_mode) < 0) {
                usage(argv[0]);
                return 1;
            }
        } else if (strcmp(argv[i], "--prefix-gap-words") == 0 && i + 1 < argc) {
            prefix_gap_words = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--verbose") == 0) {
            verbose = 1;
        } else if (strcmp(argv[i], "--quiet") == 0) {
            verbose = 0;
        } else if (strcmp(argv[i], "help") == 0 || strcmp(argv[i], "--help") == 0 ||
                   strcmp(argv[i], "-h") == 0) {
            usage(argv[0]);
            return 0;
        } else {
            fprintf(stderr, "Unknown argument: %s\n", argv[i]);
            usage(argv[0]);
            return 1;
        }
    }

    if (nv < 1 || nv > MAX_VICTIMS) {
        fprintf(stderr, "Invalid --victims: %d (expected 1..%d)\n", nv, MAX_VICTIMS);
        return 1;
    }
    if (trials < 1) {
        fprintf(stderr, "Invalid --trials: %d (expected >=1)\n", trials);
        return 1;
    }
    if (prefix_gap_words < 0) {
        fprintf(stderr, "Invalid --prefix-gap-words: %d (expected >=0)\n", prefix_gap_words);
        return 1;
    }
    if (min_nv < 1 || min_nv > MAX_VICTIMS) {
        fprintf(stderr, "Invalid --min-nv: %d (expected 1..%d)\n", min_nv, MAX_VICTIMS);
        return 1;
    }
    if (max_nv < 1 || max_nv > MAX_VICTIMS) {
        fprintf(stderr, "Invalid --max-nv: %d (expected 1..%d)\n", max_nv, MAX_VICTIMS);
        return 1;
    }
    if (min_nv > max_nv) {
        fprintf(stderr, "Invalid sweep range: --min-nv %d > --max-nv %d\n", min_nv, max_nv);
        return 1;
    }
    if (verbose == -1) {
        verbose = !sweep;
    }

    page_layout_t *layout = (page_layout_t *)malloc(sizeof(page_layout_t));
    assert(layout != NULL);

    if (sweep) {
        printf("layout,prefix_gap_words,nv,trial,recovered\n");
        for (int n = min_nv; n <= max_nv; n++) {
            for (int t = 0; t < trials; t++) {
                init_page_layout(layout, (size_t)n, layout_mode, prefix_gap_words);
                size_t recovered = simulate_recovery(layout);
                printf("%s,%d,%d,%d,%zu\n",
                       layout_mode_name(layout_mode), prefix_gap_words, n, t, recovered);
            }
        }
    } else {
        init_page_layout(layout, (size_t)nv, layout_mode, prefix_gap_words);
        size_t recovered = simulate_recovery(layout);
        if (verbose) {
            printf("summary: recovered=%zu/%d layout=%s prefix_gap=%d\n",
                   recovered, nv, layout_mode_name(layout_mode), prefix_gap_words);
        }
    }

    free(layout);
    return 0;
}
