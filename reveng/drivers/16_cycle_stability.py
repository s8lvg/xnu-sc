#!/usr/bin/env python3
"""
Cycle-stability characterization for a trace_fuzzer layout.

Runs each of the 26 guesses K times against the hardware, records min
cycle count per trial, reports per-guess distribution and the cycle
gap between the correct guess and each wrong guess across K trials.
"""

import argparse
import json
import os
import struct
import sys
import statistics

HERE = os.path.dirname(os.path.abspath(__file__))
FUZZER_DIR = os.path.abspath(os.path.join(HERE, "..", "wkdm-fuzzer"))
if FUZZER_DIR not in sys.path:
    sys.path.insert(0, FUZZER_DIR)

from trace_fuzzer import (
    GUESS_SET, build_page_words, page_words_to_bytes, trace_words)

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


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--layout-json", required=True)
    ap.add_argument("--bench-iters", type=int, default=512)
    ap.add_argument("-K", "--reruns", type=int, default=50)
    args = ap.parse_args()

    with open(args.layout_json) as f:
        L = json.load(f)
    program = L["program"]
    ogw = L["offset_guess_words"]
    nr  = L["num_reps"]

    set_iters(args.bench_iters)
    K = args.reruns

    # Precompute pages once per guess
    pages = []
    for g in GUESS_SET:
        words = build_page_words(program, ogw, nr, g)
        pages.append(page_words_to_bytes(words))

    # Record per-guess cycle distribution across K trials
    cy = [[] for _ in range(len(GUESS_SET))]
    # Interleave trials so environmental drift hits all guesses similarly
    for k in range(K):
        for i, p in enumerate(pages):
            cy[i].append(push_and_min_cy(p))

    # Per-guess stats
    print(f"per-guess min-cycle distribution across K={K} reruns "
          f"(bench_iters={args.bench_iters}):")
    stats = []
    for i, cs in enumerate(cy):
        s = sorted(cs)
        st = {
            "min": s[0], "p05": s[max(0, int(0.05 * K))],
            "med": s[K // 2], "p95": s[min(K - 1, int(0.95 * K))],
            "max": s[-1], "mean": statistics.mean(s),
            "stdev": statistics.pstdev(s),
        }
        stats.append(st)
        tag = " <-- CORRECT" if i == 0 else ""
        print(f"  [{i:2d}] {GUESS_SET[i]!r:10s} min={st['min']:5d} "
              f"p05={st['p05']:5d} med={st['med']:5d} p95={st['p95']:5d} "
              f"max={st['max']:5d} mean={st['mean']:7.1f} "
              f"std={st['stdev']:4.1f}{tag}")

    # Single-shot recovery rate: per trial, argmin of per-guess cycles
    size_like_recovery = 0
    for k in range(K):
        vec = [cy[i][k] for i in range(len(GUESS_SET))]
        m = min(vec)
        if vec[0] < min(vec[1:]):  # strict: correct uniquely smallest
            size_like_recovery += 1
    print(f"\nstrict cycle oracle single-shot recovery: "
          f"{size_like_recovery}/{K} ({100.0*size_like_recovery/K:.1f}%)")

    # Correct vs minimum-across-wrong at each trial
    gaps = []
    for k in range(K):
        wrong_min = min(cy[i][k] for i in range(1, len(GUESS_SET)))
        gaps.append(wrong_min - cy[0][k])  # positive = correct is lower
    s = sorted(gaps)
    print(f"\ngap (min_wrong - correct) per trial:")
    print(f"  n={K} min={s[0]} p05={s[max(0, int(0.05*K))]} "
          f"med={s[K//2]} p95={s[min(K-1, int(0.95*K))]} max={s[-1]} "
          f"mean={statistics.mean(gaps):.1f} std={statistics.pstdev(gaps):.1f}")
    n_positive = sum(1 for g in gaps if g > 0)
    print(f"  gap > 0 in {n_positive}/{K} trials "
          f"({100.0*n_positive/K:.1f}%)")


if __name__ == "__main__":
    main()
