#!/usr/bin/env python3
"""
Triage: what drives the 42-cy decompression spread within compressible pages?

Hold tag counts fixed at an outlier config (e=1000, p=100, m=2002) and
vary the content of the extra MISSes in controlled ways. Measure decomp
cycles for each variant. Whichever content feature moves the cycles is
the driver.

Variants tested:
  A. low-HW top14 sequence (distinct top14s with popcount <= 7)
  B. high-HW top14 sequence (distinct top14s with popcount >= 7)
  C. alternating low/high
  D. top14 as iota starting from 2 (the original grid builder)
  E. low9 set to 0x3FF on MISSes vs 0x000
  F. hi8 slot varied across all 16 slots (scatter) vs fixed slot 2
"""

import argparse
import os
import statistics
import struct
import sys
import time
from itertools import combinations

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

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
    with open(WKDMC, "rb") as f:
        compressed = f.read()
    return comp_min, dec_min, len(compressed), mism


def measure(page_bytes, n_pushes):
    cs, ds = [], []
    csize0, mism0 = None, None
    for _ in range(n_pushes):
        c, d, cs0, m = push_once(page_bytes)
        cs.append(c)
        ds.append(d)
        if csize0 is None:
            csize0 = cs0
            mism0 = m
    def med(xs): s = sorted(xs); return s[len(s)//2]
    return med(cs), med(ds), csize0, mism0


def enum_top14_by_hw(hw_range, limit):
    out = []
    for pop in hw_range:
        if pop > 14 or pop < 0:
            continue
        for combo in combinations(range(14), pop):
            v = 0
            for b in combo:
                v |= (1 << b)
            if v != 0:
                out.append(v)
            if len(out) >= limit:
                return out
    return out


def build_page(e, p, miss_values, partial_low9_alt=(0x001, 0x002),
               exact_val=None, partial_prime_top14=0x0001,
               partial_prime_hi8=None, exact_hi8=None):
    """Build a page with:
       - word 0: MISS priming PARTIAL chain on slot 0
       - words 1..p: PARTIALs on slot 0
       - word p+1: MISS priming EXACT chain on slot 1
       - words p+2..p+1+e: EXACTs on slot 1
       - next len(miss_values) words: MISSes with literals from miss_values
       - rest: ZERO
    """
    if partial_prime_hi8 is None:
        partial_prime_hi8 = HI8_BY_SLOT[0][0]
    if exact_hi8 is None:
        exact_hi8 = HI8_BY_SLOT[1][0]
    if exact_val is None:
        exact_val = mk_word(0x0001, exact_hi8, 0x100)

    words = []
    prime0 = mk_word(partial_prime_top14, partial_prime_hi8, 0)
    words.append(prime0)
    for i in range(p):
        lo = partial_low9_alt[i % len(partial_low9_alt)]
        words.append(mk_word(partial_prime_top14, partial_prime_hi8, lo))

    words.append(exact_val)
    for _ in range(e):
        words.append(exact_val)

    words.extend(miss_values)

    while len(words) < PAGE_WORDS:
        words.append(0)

    assert len(words) == PAGE_WORDS, f"got {len(words)} words"
    return pack(words)


def variant_misses_iota(em, hi8):
    return [mk_word(((i + 2) & 0x3FFF) or 1, hi8, 0) for i in range(em)]


def variant_misses_low_hw(em, hi8):
    top14s = enum_top14_by_hw(range(1, 8), em)
    return [mk_word(t, hi8, 0) for t in top14s[:em]]


def variant_misses_high_hw(em, hi8):
    top14s = enum_top14_by_hw(range(7, 15), em)
    return [mk_word(t, hi8, 0) for t in top14s[:em]]


def variant_misses_alternating_hw(em, hi8):
    lo = enum_top14_by_hw(range(1, 8), em // 2 + 1)
    hi = enum_top14_by_hw(range(7, 15), em // 2 + 1)
    out = []
    for i in range(em):
        t = (lo if i % 2 == 0 else hi)[i // 2]
        out.append(mk_word(t, hi8, 0))
    return out


def variant_misses_low9_high(em, hi8):
    """All MISSes with low9=0x3FF."""
    top14s = enum_top14_by_hw(range(1, 8), em)
    return [mk_word(t, hi8, 0x3FF) for t in top14s[:em]]


def variant_misses_low9_zero(em, hi8):
    """All MISSes with low9=0x000."""
    top14s = enum_top14_by_hw(range(1, 8), em)
    return [mk_word(t, hi8, 0x000) for t in top14s[:em]]


def variant_misses_scatter_slots(em):
    """MISSes whose hash slots scatter across all 16 dict slots."""
    out = []
    slot_idx = [0] * 16
    for i in range(em):
        slot = i % 16
        hi8_opts = HI8_BY_SLOT[slot]
        h = hi8_opts[slot_idx[slot] % len(hi8_opts)]
        slot_idx[slot] += 1
        t = (((i // 16) + 1) & 0x3FFF) or 1
        out.append(mk_word(t, h, 0))
    return out


def hamming(x):
    return bin(x & 0xFFFFFFFF).count("1")


def byte_hw(page_bytes):
    return sum(bin(b).count("1") for b in page_bytes)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--bench-iters", type=int, default=16384)
    parser.add_argument("--n-pushes", type=int, default=10)
    parser.add_argument("-e", type=int, default=1000)
    parser.add_argument("-p", type=int, default=100)
    parser.add_argument("-em", type=int, default=2000)
    args = parser.parse_args()

    set_iters(args.bench_iters)

    slot2 = HI8_BY_SLOT[2][0]
    variants = [
        ("iota           (grid baseline, slot 2)",  variant_misses_iota(args.em, slot2)),
        ("low_hw_top14   (HW<=7,        slot 2)",  variant_misses_low_hw(args.em, slot2)),
        ("high_hw_top14  (HW>=7,        slot 2)",  variant_misses_high_hw(args.em, slot2)),
        ("alternating_hw (low/high,     slot 2)",  variant_misses_alternating_hw(args.em, slot2)),
        ("low9=0x000     (tail bits 0,  slot 2)",  variant_misses_low9_zero(args.em, slot2)),
        ("low9=0x3FF     (tail bits 1,  slot 2)",  variant_misses_low9_high(args.em, slot2)),
        ("scatter_slots  (hash across 16)       ", variant_misses_scatter_slots(args.em)),
    ]

    print(f"fixed counts: e={args.e}, p={args.p}, em={args.em}")
    print(f"bench_iters={args.bench_iters}, n_pushes={args.n_pushes}")
    print()

    print(f"  {'variant':<42s}  "
          f"{'c_cy':>5} {'d_cy':>5}  {'csize':>5}  "
          f"{'pg_hw':>6} {'pg_nz':>6}")
    for name, miss_vals in variants:
        if len(miss_vals) < args.em:
            print(f"  {name:<42s}  (insufficient top14 values: {len(miss_vals)})")
            continue
        page = build_page(args.e, args.p, miss_vals[:args.em])
        c, d, csize, mism = measure(page, args.n_pushes)
        overflow = "OVERFLOW" if mism != 0 else ""
        pg_hw = byte_hw(page)
        pg_nz = sum(1 for b in page if b != 0)
        print(f"  {name:<42s}  {c:>5} {d:>5}  {csize:>5}  "
              f"{pg_hw:>6} {pg_nz:>6}  {overflow}")


if __name__ == "__main__":
    main()
