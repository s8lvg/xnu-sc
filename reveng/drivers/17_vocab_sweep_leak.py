#!/usr/bin/env python3
"""
Characterize the WKDM side-channel across random but compressible pages.

For each vocabulary size X in a sweep, generate N pages by sampling X
distinct non-zero 32-bit values and placing them randomly across the
non-secret/non-guess word positions of a 4096-word page. Place the
SECRET at offset 0 and repeated cookie=<guess> blocks at a fixed
offset. For each of the 26 dictionary guesses, simulate the WKDM tag
trace. Larger X gives more diverse (less compressible) pages;
smaller X gives highly redundant pages.

Report per X:
  - fraction of layouts with trace divergence across the 26 guesses
  - bit-gap distribution (correct-vs-nearest-wrong) where divergent
  - optional hardware measurement of min cycles per guess (K reruns)

Usage: pin to a Firestorm core on lab11 with the wkdmc_probe.ko module
loaded. `--hw` enables hardware cycle measurement (slower).
"""

import argparse
import json
import os
import random
import statistics
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
FUZZER_DIR = os.path.abspath(os.path.join(HERE, "..", "wkdm-fuzzer"))
if FUZZER_DIR not in sys.path:
    sys.path.insert(0, FUZZER_DIR)

from trace_fuzzer import (
    GUESS_SET, GUESS_LEN, SECRET_WORDS, GUESS_WORDS_PER_REP,
    PAGE_WORDS, cookie_secret_words, pack_cookie_guess,
    page_words_to_bytes, trace_words, bit_cost_of_trace)

WKDMC = "/proc/wkdmc"
CYCLES_C = "/proc/wkdmc_cycles"
ITERS_CTRL = "/proc/wkdmc_bench_iters"


def set_iters(n):
    with open(ITERS_CTRL, "wb") as f:
        f.write(struct.pack("<I", n))


def push_and_min_cy(page_bytes):
    with open(WKDMC, "wb") as f:
        f.write(page_bytes)
    with open(CYCLES_C, "rb") as f:
        raw = f.read()
    (n,) = struct.unpack_from("<I", raw, 0)
    samples = struct.unpack_from("<%dQ" % n, raw, 4)
    return min(samples)


def sample_vocab(X, rng):
    vocab = set()
    while len(vocab) < X:
        w = rng.randrange(1, 1 << 32)
        vocab.add(w)
    return list(vocab)


def build_random_page_words(vocab, offset_guess_words, num_reps,
                            guess_bytes, rng):
    a_start = SECRET_WORDS
    g_start = offset_guess_words
    g_end = offset_guess_words + num_reps * GUESS_WORDS_PER_REP
    words = [0] * PAGE_WORDS
    words[0:SECRET_WORDS] = cookie_secret_words()
    # Fill scratch regions with uniform samples from vocab
    for i in range(a_start, g_start):
        words[i] = rng.choice(vocab)
    for i in range(g_end, PAGE_WORDS):
        words[i] = rng.choice(vocab)
    # Place guess replicas
    block = pack_cookie_guess(guess_bytes)
    for r in range(num_reps):
        base = g_start + r * GUESS_WORDS_PER_REP
        words[base:base + GUESS_WORDS_PER_REP] = block
    return words


def analyze_layout_sim(vocab, offset_guess_words, num_reps, rng):
    """Return per-guess (trace, bit_cost). Uses SAME vocab-sample for all
    26 guesses (i.e. scratch bytes fixed; only guess bytes vary)."""
    # Freeze the scratch sample by reseeding so all 26 builds share it
    scratch_seed = rng.randrange(0, 1 << 32)
    traces = []
    bit_costs = []
    for g in GUESS_SET:
        scratch_rng = random.Random(scratch_seed)
        words = build_random_page_words(vocab, offset_guess_words,
                                        num_reps, g, scratch_rng)
        t = trace_words(words)
        traces.append(t)
        bit_costs.append(bit_cost_of_trace(t))
    return traces, bit_costs, scratch_seed


def reconstruct_page(vocab, offset_guess_words, num_reps, scratch_seed,
                     guess_bytes):
    scratch_rng = random.Random(scratch_seed)
    return build_random_page_words(vocab, offset_guess_words,
                                   num_reps, guess_bytes, scratch_rng)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--X", type=int, nargs="+",
                    default=[2, 4, 8, 16, 32, 64, 128, 256, 512, 1024])
    ap.add_argument("-N", "--pages", type=int, default=200,
                    help="random pages per X (drawn via fresh vocab each)")
    ap.add_argument("--offset-guess-words", type=int, default=2048)
    ap.add_argument("--num-reps", type=int, default=10)
    ap.add_argument("--hw", action="store_true",
                    help="measure hardware cycles on divergent layouts")
    ap.add_argument("-K", "--reruns", type=int, default=30,
                    help="hardware reruns per guess (only if --hw)")
    ap.add_argument("--bench-iters", type=int, default=512)
    ap.add_argument("--hw-layouts-per-x", type=int, default=5,
                    help="divergent layouts to hardware-measure per X")
    ap.add_argument("--seed", type=int, default=1)
    args = ap.parse_args()

    if args.hw:
        set_iters(args.bench_iters)

    print(f"sweep: X={args.X}  N={args.pages}  offset_guess_words="
          f"{args.offset_guess_words}  num_reps={args.num_reps}")
    if args.hw:
        print(f"hardware: K={args.reruns} reruns on up to "
              f"{args.hw_layouts_per_x} divergent layouts per X")
    print()

    header_sim = (f"{'X':>5} {'N':>4} {'div%':>6} {'bit_gap_min':>11} "
                  f"{'bit_gap_med':>11} {'bit_gap_max':>11}")
    if args.hw:
        header_sim += (f" {'hw_layouts':>10} {'cy_gap_mean':>11} "
                       f"{'cy_gap_std':>10} {'cy_recov%':>9}")
    print(header_sim)

    rng = random.Random(args.seed)
    for X in args.X:
        divergent = []
        for _ in range(args.pages):
            vocab = sample_vocab(X, rng)
            traces, bits, scratch_seed = analyze_layout_sim(
                vocab, args.offset_guess_words, args.num_reps, rng)
            correct = traces[0]
            wrong = traces[1:]
            correct_class_size = traces.count(correct)
            if len(set(traces)) > 1 and correct_class_size == 1:
                bit_gap = min(bits[1:]) - bits[0]
                if bit_gap > 0:
                    divergent.append((vocab, scratch_seed, bit_gap))

        frac = 100.0 * len(divergent) / args.pages
        if divergent:
            gaps = sorted(g for _, _, g in divergent)
            bg_min, bg_med, bg_max = gaps[0], gaps[len(gaps)//2], gaps[-1]
        else:
            bg_min = bg_med = bg_max = 0

        line = (f"{X:>5d} {args.pages:>4d} {frac:>5.1f}% "
                f"{bg_min:>11d} {bg_med:>11d} {bg_max:>11d}")

        if args.hw and divergent:
            hw_n = min(args.hw_layouts_per_x, len(divergent))
            cy_gaps_mean = []
            cy_recoveries = []
            for vocab, scratch_seed, bit_gap in divergent[:hw_n]:
                per_guess_means = []
                per_trial_gaps = []
                cy_per_guess = [[] for _ in range(26)]
                for k in range(args.reruns):
                    trial_cy = []
                    for i, g in enumerate(GUESS_SET):
                        words = reconstruct_page(
                            vocab, args.offset_guess_words, args.num_reps,
                            scratch_seed, g)
                        cy = push_and_min_cy(page_words_to_bytes(words))
                        cy_per_guess[i].append(cy)
                        trial_cy.append(cy)
                    # strict cycle recovery per trial
                    correct_cy = trial_cy[0]
                    wrong_cy = trial_cy[1:]
                    if correct_cy < min(wrong_cy):
                        cy_recoveries.append(1)
                    else:
                        cy_recoveries.append(0)
                    # per-trial gap
                    per_trial_gaps.append(min(wrong_cy) - correct_cy)
                mean_correct = statistics.mean(cy_per_guess[0])
                mean_wrong = statistics.mean(
                    [statistics.mean(cy_per_guess[i]) for i in range(1, 26)])
                cy_gaps_mean.append(mean_wrong - mean_correct)
            line += (f" {hw_n:>10d} "
                     f"{statistics.mean(cy_gaps_mean):>11.2f} "
                     f"{statistics.pstdev(cy_gaps_mean):>10.2f} "
                     f"{100.0*sum(cy_recoveries)/len(cy_recoveries):>8.1f}%")
        elif args.hw:
            line += f" {'0':>10} {'-':>11} {'-':>10} {'-':>9}"
        print(line)


if __name__ == "__main__":
    main()
