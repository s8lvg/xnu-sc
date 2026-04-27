#!/usr/bin/env python3
"""
Bound the per-word content-dependence of WKDM timing empirically.

For each tag class where we can vary content without changing the tag
sequence, scan every word position in the page and record the cycle delta
from a fixed reference page. The maximum delta observed across all scans
bounds single-word content leakage for that tag class.

Two scans:
  A)  PARTIAL low9 sweep
      reference: 1 MISS(H_prime) + 4095 PARTIAL(slot=0, low9 = f(i))
      perturbation: flip one word's low9 to low9 ^ mask
      all words stay PARTIAL, tag sequence unchanged
  B)  MISS top14 sweep
      reference: 2 primes + 1999 PARTIAL(slot=0) + 2095 MISS(slot=1)
      perturbation: change one slot-1 MISS's top14 (still MISS)
      tag sequence unchanged, no RLE in either page

For each perturbation we measure both compress and decompress cycles as
min over N kernel iterations. We also re-measure each perturbation M times
independently and take the MIN across pushes so transient jitter doesn't
leak in as spurious signal.

Run pinned: taskset -c 4 python3 08_single_word_bound.py
"""

import os
import struct
import sys
import statistics
import argparse
import time

PAGE_WORDS = 4096
PAGE_BYTES = 16384

WKDMC    = "/proc/wkdmc"
CYCLES_C = "/proc/wkdmc_cycles"
CYCLES_D = "/proc/wkdmd_cycles"
D_STATUS = "/proc/wkdmd_status"
ITERS    = "/proc/wkdmc_bench_iters"


def xor_slot(hi8):
    return ((hi8 >> 4) ^ hi8) & 0xF


HI8_BY_SLOT = {s: [h for h in range(256) if xor_slot(h) == s] for s in range(16)}
SLOT0_HI8 = HI8_BY_SLOT[0][0]  # 0x00
SLOT1_HI8 = HI8_BY_SLOT[1][0]  # first slot-1 hi8


def mk_word(top14, hi8, low10):
    return ((top14 & 0x3FFF) << 18) | ((hi8 & 0xFF) << 10) | (low10 & 0x3FF)


def pack(words):
    assert len(words) == PAGE_WORDS
    return struct.pack("<%dI" % PAGE_WORDS, *words)


def set_iters(n):
    with open(ITERS, "wb") as f:
        f.write(struct.pack("<I", n))


def push_once(page_bytes):
    with open(WKDMC, "wb") as f:
        f.write(page_bytes)
    with open(CYCLES_C, "rb") as f:
        raw = f.read()
    (n,) = struct.unpack_from("<I", raw, 0)
    comp_min = min(struct.unpack_from("<%dQ" % n, raw, 4))
    with open(CYCLES_D, "rb") as f:
        raw = f.read()
    (n,) = struct.unpack_from("<I", raw, 0)
    dec_min = min(struct.unpack_from("<%dQ" % n, raw, 4))
    with open(D_STATUS, "rb") as f:
        _, mism, _ = struct.unpack("<QII", f.read(16))
    # Compressed size is the tag-structure-derived length; any mid-run
    # tag-sequence drift shows up here.
    with open(WKDMC, "rb") as f:
        csize = len(f.read())
    return comp_min, dec_min, csize, mism


def push_repeated_min(page_bytes, n_pushes):
    comps = []
    decs = []
    csize0 = None
    mism0 = None
    for _ in range(n_pushes):
        c, d, cs, m = push_once(page_bytes)
        comps.append(c)
        decs.append(d)
        if csize0 is None:
            csize0 = cs
            mism0 = m
    return min(comps), min(decs), csize0, mism0


# ---------------------- Scan A: PARTIAL low9 sweep ----------------------

def scan_partial(bench_iters, n_pushes, positions=None, verbose=True):
    """Reference: word0 = MISS(prime_high22), words 1..4095 = PARTIAL(slot=0, low9=i).
    Perturbation: flip word i's low9 with XOR mask."""
    # Choose prime value: slot 0 (hi8=0x00), nonzero top14, low9 = 0
    prime_top14 = 0x0001
    H_hi8 = SLOT0_HI8
    prime_low10 = 0x000
    prime = mk_word(prime_top14, H_hi8, prime_low10)
    assert xor_slot(H_hi8) == 0
    assert prime >> 9 != 0  # MISS on first word

    # Reference uses two-value alternating low9 so any perturbation to a
    # third value is guaranteed to remain PARTIAL (doesn't collide with
    # either neighbor, doesn't collide with dict[0].low9 at its time).
    LOW9_A = 0x001
    LOW9_B = 0x002
    PERTURB_LOW9 = 0x1AA  # distinct from LOW9_A and LOW9_B

    def ref_low9(i):
        return LOW9_A if (i % 2 == 1) else LOW9_B

    ref_words = [0] * PAGE_WORDS
    ref_words[0] = prime
    for i in range(1, PAGE_WORDS):
        ref_words[i] = mk_word(prime_top14, H_hi8, ref_low9(i))
    ref_page = pack(ref_words)

    ref_comp, ref_dec, ref_csize, ref_mism = push_repeated_min(ref_page, n_pushes)
    if verbose:
        print(f"  reference:  comp_min={ref_comp}  dec_min={ref_dec}  "
              f"csize={ref_csize}  mism={ref_mism}")

    if positions is None:
        positions = range(1, PAGE_WORDS)

    comp_diffs, dec_diffs = [], []
    skipped = 0
    for i in positions:
        words = list(ref_words)
        words[i] = mk_word(prime_top14, H_hi8, PERTURB_LOW9)
        page = pack(words)
        comp_min, dec_min, csize, mism = push_repeated_min(page, n_pushes)
        if csize != ref_csize or mism != ref_mism:
            skipped += 1
            continue
        comp_diffs.append(abs(comp_min - ref_comp))
        dec_diffs.append(abs(dec_min - ref_dec))
    if skipped and verbose:
        print(f"  skipped {skipped} positions (tag-sequence drift)")
    return ref_comp, ref_dec, comp_diffs, dec_diffs


# ---------------------- Scan B: MISS top14 sweep ----------------------

def scan_miss(bench_iters, n_pushes, positions=None, verbose=True):
    """Reference with 2 primes, PARTIALs on slot 0, MISSes on slot 1.
    Perturbation: change one slot-1 MISS's top14 (still MISS)."""
    prime_s0 = mk_word(0x0001, SLOT0_HI8, 0)
    prime_s1 = mk_word(0x0001, SLOT1_HI8, 0)
    assert xor_slot(SLOT0_HI8) == 0
    assert xor_slot(SLOT1_HI8) == 1

    # Structure:
    #   word 0: MISS prime slot 0
    #   word 1: MISS prime slot 1
    #   words 2..2000: PARTIAL on slot 0 (1999 words)
    #   words 2001..4095: MISS on slot 1 (2095 words, distinct high22 each)
    n_partial = 1999
    n_miss = PAGE_WORDS - 2 - n_partial  # 2095

    def miss_top14(idx_in_chain):
        # distinct values, avoid 0, avoid the prime's top14 (0x0001)
        v = (idx_in_chain + 2) & 0x3FFF
        if v == 0:
            v = 1
        return v

    ref_words = [0] * PAGE_WORDS
    ref_words[0] = prime_s0
    ref_words[1] = prime_s1
    for i in range(n_partial):
        low9 = (i % 0x1FE) + 1  # avoid 0
        ref_words[2 + i] = mk_word(0x0001, SLOT0_HI8, low9)
    miss_start = 2 + n_partial
    for i in range(n_miss):
        ref_words[miss_start + i] = mk_word(miss_top14(i), SLOT1_HI8, 0)
    ref_page = pack(ref_words)

    ref_comp, ref_dec, ref_csize, ref_mism = push_repeated_min(ref_page, n_pushes)
    if verbose:
        print(f"  reference:  comp_min={ref_comp}  dec_min={ref_dec}  "
              f"csize={ref_csize}  mism={ref_mism}")

    if positions is None:
        positions = range(miss_start, PAGE_WORDS)
    # Use a fixed perturbation top14 well away from our iota sequence so it
    # can't collide with neighbors. Our reference miss_top14 values go up to
    # ~2097; pick perturb = 0x3F00 (way higher) to stay clear.
    PERTURB_TOP14 = 0x3F00

    comp_diffs, dec_diffs = [], []
    skipped = 0
    for i in positions:
        words = list(ref_words)
        words[i] = mk_word(PERTURB_TOP14, SLOT1_HI8, 0)
        page = pack(words)
        comp_min, dec_min, csize, mism = push_repeated_min(page, n_pushes)
        if csize != ref_csize or mism != ref_mism:
            skipped += 1
            continue
        comp_diffs.append(abs(comp_min - ref_comp))
        dec_diffs.append(abs(dec_min - ref_dec))
    if skipped and verbose:
        print(f"  skipped {skipped} positions (tag-sequence drift)")
    return ref_comp, ref_dec, comp_diffs, dec_diffs


# ---------------------- reporting ----------------------

def report(label, ref_comp, ref_dec, comp_diffs, dec_diffs):
    def stats(xs, oracle):
        xs_sorted = sorted(xs)
        n = len(xs_sorted)
        print(f"  {oracle:<8s}  n={n:5d}  max={xs_sorted[-1]:5d}  "
              f"p99={xs_sorted[int(0.99*(n-1))]:5d}  "
              f"p95={xs_sorted[int(0.95*(n-1))]:5d}  "
              f"med={xs_sorted[n//2]:5d}  "
              f"mean={statistics.mean(xs_sorted):6.2f}  "
              f"stdev={statistics.pstdev(xs_sorted):5.2f}")
        # Show distribution histogram (bucketed)
        buckets = {}
        for v in xs_sorted:
            buckets[v] = buckets.get(v, 0) + 1
        top = sorted(buckets.items(), key=lambda kv: -kv[1])[:5]
        print(f"            top diffs: {', '.join(f'{v}cy:{c}' for v, c in top)}")
    print(f"\n[{label}]  ref_comp_min={ref_comp}  ref_dec_min={ref_dec}")
    print(f"  |cyc(perturbed) - cyc(ref)| distribution:")
    stats(comp_diffs, "compress")
    stats(dec_diffs, "decomp")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--bench-iters", type=int, default=4096)
    p.add_argument("--n-pushes", type=int, default=3,
                   help="independent pushes per measurement; min across them")
    p.add_argument("--limit", type=int, default=0,
                   help="if >0, limit positions scanned to this many (for speed)")
    args = p.parse_args()

    set_iters(args.bench_iters)
    print(f"bench_iters={args.bench_iters}  n_pushes_per_meas={args.n_pushes}")

    t0 = time.perf_counter()

    # Experiment C: sweep a SINGLE position through all 512 low9 values,
    # record cycle delta to low9=0 baseline. This pinpoints the shape of
    # the decompress-side content-dependence within PARTIAL.
    print("\n=== scan C: value sweep at fixed PARTIAL position ===")
    prime = mk_word(0x0001, SLOT0_HI8, 0)
    ref_pos = 2048
    ref_words_c = [0] * PAGE_WORDS
    ref_words_c[0] = prime
    for i in range(1, PAGE_WORDS):
        ref_words_c[i] = mk_word(0x0001, SLOT0_HI8, 0x001 if (i % 2 == 1) else 0x002)

    # Sweep the perturbation low9 value at ref_pos.
    sweep_results = []
    baseline_low9 = 0x002 if (ref_pos % 2 == 0) else 0x001
    for low9 in range(0, 0x200):
        if low9 == baseline_low9:
            continue
        # also skip values that might collide with neighbors
        neighbor_prev = 0x001 if ((ref_pos - 1) % 2 == 1) else 0x002
        neighbor_next = 0x001 if ((ref_pos + 1) % 2 == 1) else 0x002
        if low9 == neighbor_prev or low9 == neighbor_next:
            continue
        words = list(ref_words_c)
        words[ref_pos] = mk_word(0x0001, SLOT0_HI8, low9)
        page = pack(words)
        c, d, cs, m = push_repeated_min(page, args.n_pushes)
        sweep_results.append((low9, c, d, cs, m))

    # Report: for each low9, print the decomp delta vs low9 with HW=0 (if we have one).
    # Find the sweep entry with low9=0 if present, else use the minimum decomp.
    dec_baseline = min(r[2] for r in sweep_results)
    comp_baseline = min(r[1] for r in sweep_results)
    print(f"  scan_C: {len(sweep_results)} values swept at pos {ref_pos}")
    # Group by HW of low9
    from collections import defaultdict
    by_hw = defaultdict(list)
    for low9, c, d, cs, m in sweep_results:
        hw = bin(low9).count("1")
        by_hw[hw].append((low9, c - comp_baseline, d - dec_baseline))
    print(f"  mean decomp delta vs min, grouped by HW(low9):")
    for hw in sorted(by_hw):
        entries = by_hw[hw]
        comp_mean = sum(x[1] for x in entries) / len(entries)
        dec_mean = sum(x[2] for x in entries) / len(entries)
        dec_max = max(x[2] for x in entries)
        print(f"    HW={hw:2d}  n={len(entries):3d}  "
              f"comp_mean={comp_mean:6.1f}  "
              f"dec_mean={dec_mean:6.1f}  dec_max={dec_max:4d}")

    # Experiment A: PARTIAL sweep
    print("\n=== scan A: PARTIAL low9 sweep ===")
    pos = range(1, PAGE_WORDS)
    if args.limit:
        import random
        pos = sorted(random.Random(0).sample(list(pos), args.limit))
    ref_c, ref_d, c_diffs, d_diffs = scan_partial(args.bench_iters, args.n_pushes,
                                                  positions=pos)
    report("PARTIAL low9 sweep", ref_c, ref_d, c_diffs, d_diffs)
    print(f"  (scan A took {time.perf_counter()-t0:.1f}s)")

    # Experiment B: MISS sweep
    t1 = time.perf_counter()
    print("\n=== scan B: MISS top14 sweep ===")
    ref_c, ref_d, c_diffs, d_diffs = scan_miss(args.bench_iters, args.n_pushes,
                                               positions=None if not args.limit
                                               else list(range(2001, 2001 + args.limit)))
    report("MISS top14 sweep", ref_c, ref_d, c_diffs, d_diffs)
    print(f"  (scan B took {time.perf_counter()-t1:.1f}s)")

    print(f"\ntotal wall time: {time.perf_counter()-t0:.1f}s")


if __name__ == "__main__":
    main()
