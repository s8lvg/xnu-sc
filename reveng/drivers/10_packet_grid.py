#!/usr/bin/env python3
"""
Grid-sweep WKDM over (exact, partial, extra_miss) tag-count triples and
measure cycles.  This covers the tag-count space much more uniformly
than Zipfian sampling, including corners we'd never naturally hit.

For each valid (e, p, em) the script builds a page with exactly:
  - 1 MISS priming a PARTIAL chain on slot 0, then p PARTIALs on slot 0
  - 1 MISS priming an EXACT chain on slot 1, then e EXACTs on slot 1
  - em extra MISSes on slot 2 (distinct high22 each)
  - 4096 - (2 + p + e + em) ZEROs padding the rest

Measures min cycles over n_pushes * bench_iters kernel invocations, decodes
the compressed output, and verifies the realised tag counts match intent.

Reports cycle range across the grid, and fits a linear model cycles ~ tag
counts to attribute variance.
"""

import argparse
import os
import statistics
import struct
import sys
import time
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from wkdm_decode import decode, summary as pkt_summary  # noqa: E402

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
    with open(WKDMC, "rb") as f:
        compressed = f.read()
    with open(D_STATUS, "rb") as f:
        _, mism, _ = struct.unpack("<QII", f.read(16))
    return comp_min, dec_min, compressed, mism


def push_stable(page_bytes, n_pushes):
    c_mins, d_mins, compressed, mism = [], [], None, None
    for _ in range(n_pushes):
        c, d, comp, m = push_once(page_bytes)
        c_mins.append(c)
        d_mins.append(d)
        if compressed is None:
            compressed = comp
            mism = m
    def med(xs):
        s = sorted(xs)
        return s[len(s) // 2]
    return med(c_mins), med(d_mins), compressed, mism, statistics.pstdev(c_mins), statistics.pstdev(d_mins)


def build_page(e, p, em):
    """Return (page_bytes, intended_counts_dict) or None if infeasible."""
    # Sum check
    z = PAGE_WORDS - 2 - e - p - em
    if z < 0:
        return None

    words = []
    # Slot 0 PARTIAL chain: 1 MISS priming + p PARTIALs
    hi0 = HI8_BY_SLOT[0][0]  # 0x00
    prime0 = mk_word(0x0001, hi0, 0)     # non-zero top14 so first word is MISS
    words.append(prime0)
    for i in range(p):
        # alternate low9 so each word is PARTIAL (not EXACT against prev word)
        low = 0x001 if (i % 2 == 0) else 0x002
        words.append(mk_word(0x0001, hi0, low))

    # Slot 1 EXACT chain: 1 MISS + e EXACTs (all equal to the prime)
    hi1 = HI8_BY_SLOT[1][0]  # 0x01
    prime1 = mk_word(0x0001, hi1, 0x100)
    words.append(prime1)
    for _ in range(e):
        words.append(prime1)

    # Slot 2 extra MISSes: distinct high22, all hash to slot 2
    hi2 = HI8_BY_SLOT[2][0]
    for i in range(em):
        t = ((i + 2) & 0x3FFF) or 1
        words.append(mk_word(t, hi2, 0))

    # Zero padding
    while len(words) < PAGE_WORDS:
        words.append(0)

    assert len(words) == PAGE_WORDS
    return pack(words), {"z": z, "e": e, "p": p, "m": 2 + em}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--bench-iters", type=int, default=16384)
    parser.add_argument("--n-pushes", type=int, default=10)
    parser.add_argument("--e-steps", type=int, nargs="+",
                        default=[0, 100, 500, 1000, 2000, 3000, 4000])
    parser.add_argument("--p-steps", type=int, nargs="+",
                        default=[0, 100, 500, 1000, 2000, 3000, 4000])
    parser.add_argument("--em-steps", type=int, nargs="+",
                        default=[0, 100, 500, 1000, 2000, 3000, 3500])
    args = parser.parse_args()

    set_iters(args.bench_iters)
    print(f"grid: e={args.e_steps}")
    print(f"      p={args.p_steps}")
    print(f"      em={args.em_steps}")
    print(f"bench_iters={args.bench_iters}  n_pushes={args.n_pushes}")

    results = []
    skipped_infeasible = 0
    skipped_overflow = 0
    skipped_mismatch = 0
    t0 = time.perf_counter()

    for em in args.em_steps:
        for p in args.p_steps:
            for e in args.e_steps:
                built = build_page(e, p, em)
                if built is None:
                    skipped_infeasible += 1
                    continue
                page, intent = built
                c_med, d_med, compressed, mism, c_stdev, d_stdev = \
                    push_stable(page, args.n_pushes)
                if mism != 0:
                    skipped_overflow += 1
                    continue
                # Decode and verify tag counts
                _, packets, _ = decode(compressed)
                counts = pkt_summary(packets)
                realised = {
                    "z": counts.get("ZERO", 0) + counts.get("RLE_ZERO", 0),
                    "e": counts.get("HIT", 0) + counts.get("RLE_HIT", 0),
                    "p": counts.get("PARTIAL", 0) + counts.get("RLE_PARTIAL", 0),
                    "m": counts.get("MISS", 0) + counts.get("RLE_MISS", 0),
                }
                if realised != intent:
                    skipped_mismatch += 1
                    if skipped_mismatch <= 5:
                        print(f"  intent/realised mismatch: "
                              f"intent={intent} realised={realised}", file=sys.stderr)
                    continue
                # Content-level features of the input page and output stream
                page_hw = sum(bin(b).count("1") for b in page)
                page_nonzero_bytes = sum(1 for b in page if b != 0)
                compr_hw = sum(bin(b).count("1") for b in compressed)
                compr_nonzero_bytes = sum(1 for b in compressed if b != 0)
                results.append({
                    "e": e, "p": p, "em": em,
                    "m": intent["m"], "z": intent["z"],
                    "c_cy": c_med, "d_cy": d_med,
                    "c_stdev": c_stdev, "d_stdev": d_stdev,
                    "csize": len(compressed),
                    "page_hw": page_hw,
                    "page_nz_bytes": page_nonzero_bytes,
                    "compr_hw": compr_hw,
                    "compr_nz_bytes": compr_nonzero_bytes,
                })
    t1 = time.perf_counter()

    total_points = len(args.e_steps) * len(args.p_steps) * len(args.em_steps)
    print(f"\nexplored {total_points} grid points, "
          f"{len(results)} valid (compressible & counts-match) in {t1-t0:.1f}s")
    print(f"  skipped infeasible (z<0): {skipped_infeasible}")
    print(f"  skipped overflow:         {skipped_overflow}")
    print(f"  skipped count-mismatch:   {skipped_mismatch}")

    c_cycles = [r["c_cy"] for r in results]
    d_cycles = [r["d_cy"] for r in results]
    print(f"\ncompress cycles: min={min(c_cycles)}  max={max(c_cycles)}  "
          f"range={max(c_cycles)-min(c_cycles)}")
    print(f"decomp   cycles: min={min(d_cycles)}  max={max(d_cycles)}  "
          f"range={max(d_cycles)-min(d_cycles)}")

    print(f"\nper-push stability across grid:")
    print(f"  compress push-stdev: mean={statistics.mean(r['c_stdev'] for r in results):.2f}  "
          f"max={max(r['c_stdev'] for r in results):.2f}")
    print(f"  decomp   push-stdev: mean={statistics.mean(r['d_stdev'] for r in results):.2f}  "
          f"max={max(r['d_stdev'] for r in results):.2f}")

    # Correlation with features
    def pearson(xs, ys):
        n = len(xs)
        mx = sum(xs) / n
        my = sum(ys) / n
        num = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
        dx = (sum((x - mx) ** 2 for x in xs)) ** 0.5
        dy = (sum((y - my) ** 2 for y in ys)) ** 0.5
        if dx * dy == 0:
            return 0.0
        return num / (dx * dy)

    features = ["e", "p", "m", "z", "csize",
                "page_hw", "page_nz_bytes", "compr_hw", "compr_nz_bytes"]
    print(f"\nPearson correlation with cycle counts:")
    print(f"  {'feature':<20s}  {'r_compress':>10s}  {'r_decompress':>12s}")
    c_cy = [r["c_cy"] for r in results]
    d_cy = [r["d_cy"] for r in results]
    for f in features:
        xs = [r[f] for r in results]
        rc = pearson(xs, c_cy)
        rd = pearson(xs, d_cy)
        print(f"  {f:<20s}  {rc:>+10.4f}  {rd:>+12.4f}")

    # Sort by decomp cycles descending to see what's in the slow tail
    results.sort(key=lambda r: -r["d_cy"])
    print(f"\ntop 20 slowest decomp cycles:")
    print(f"  {'e':>4} {'p':>4} {'m':>4} {'z':>4}  "
          f"{'csize':>5}  {'c_cy':>5} {'d_cy':>5}  "
          f"{'page_hw':>7} {'pnz':>5}  {'c_hw':>5} {'cnz':>5}")
    for r in results[:20]:
        print(f"  {r['e']:>4} {r['p']:>4} {r['m']:>4} {r['z']:>4}  "
              f"{r['csize']:>5}  {r['c_cy']:>5} {r['d_cy']:>5}  "
              f"{r['page_hw']:>7} {r['page_nz_bytes']:>5}  "
              f"{r['compr_hw']:>5} {r['compr_nz_bytes']:>5}")

    results.sort(key=lambda r: r["d_cy"])
    print(f"\ntop 10 fastest decomp cycles (for comparison):")
    for r in results[:10]:
        print(f"  {r['e']:>4} {r['p']:>4} {r['m']:>4} {r['z']:>4}  "
              f"{r['csize']:>5}  {r['c_cy']:>5} {r['d_cy']:>5}  "
              f"{r['page_hw']:>7} {r['page_nz_bytes']:>5}  "
              f"{r['compr_hw']:>5} {r['compr_nz_bytes']:>5}")


if __name__ == "__main__":
    main()
