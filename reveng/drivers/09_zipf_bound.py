#!/usr/bin/env python3
"""
Zipfian-sampled pages: measure cycles, decode packet summary, attribute
cycle counts to packet structure via linear regression, and print the
per-page table so we can see where any residual differences come from.

For each page we record:
  - comp_min, dec_min        (min cycles over bench_iters, min of n_pushes)
  - csize                    (compressed output size reported by the kernel)
  - packet counts            (ZERO/MISS/HIT/PARTIAL + their RLE variants)
  - total_output_bits        (structure-derived estimate from tag counts)

Reports:
  1. Linear regression: comp_min ~ packet_counts, residuals per page
  2. Same for dec_min
  3. Top-10 pages by residual (where timing differs MORE than packets explain)
  4. Full sorted table dump
"""

import os
import random
import struct
import sys
import time
import argparse
from collections import defaultdict
import statistics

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

TAG_KEYS = ("ZERO", "MISS", "HIT", "PARTIAL",
            "RLE_ZERO", "RLE_MISS", "RLE_HIT", "RLE_PARTIAL")


def set_iters(n):
    with open(ITERS, "wb") as f:
        f.write(struct.pack("<I", n))


def push_page(page_bytes, n_pushes=10):
    """Push the page n_pushes times. Return lists of per-push comp_min and
    dec_min (each min is taken over bench_iters kernel samples), plus the
    compressed-size and mismatch flags from the first push."""
    comp_mins = []
    dec_mins = []
    csize0 = None
    mism0 = None
    for _ in range(n_pushes):
        with open(WKDMC, "wb") as f:
            f.write(page_bytes)
        with open(CYCLES_C, "rb") as f:
            raw = f.read()
        (n,) = struct.unpack_from("<I", raw, 0)
        comp_mins.append(min(struct.unpack_from("<%dQ" % n, raw, 4)))
        with open(CYCLES_D, "rb") as f:
            raw = f.read()
        (n,) = struct.unpack_from("<I", raw, 0)
        dec_mins.append(min(struct.unpack_from("<%dQ" % n, raw, 4)))
        with open(WKDMC, "rb") as f:
            cs = len(f.read())
        with open(D_STATUS, "rb") as f:
            _, mism, _ = struct.unpack("<QII", f.read(16))
        if csize0 is None:
            csize0 = cs
            mism0 = mism
    return comp_mins, dec_mins, csize0, mism0


def zipfian_page(rng, vocab_size=64, s=1.2, zero_prob=0.5):
    vocab = [rng.getrandbits(32) | 1 for _ in range(vocab_size)]
    weights = [1.0 / (k + 1) ** s for k in range(vocab_size)]
    total = sum(weights)
    cum = []
    acc = 0.0
    for w in weights:
        acc += w / total
        cum.append(acc)

    words = []
    for _ in range(PAGE_WORDS):
        if rng.random() < zero_prob:
            words.append(0)
        else:
            r = rng.random()
            lo, hi = 0, vocab_size
            while lo < hi:
                mid = (lo + hi) // 2
                if cum[mid] < r:
                    lo = mid + 1
                else:
                    hi = mid
            words.append(vocab[lo])
    return struct.pack("<%dI" % PAGE_WORDS, *words)


def linreg(ys, xs_list):
    """Ordinary least-squares regression: y = a + sum(b_i * x_i) + residual.
    Returns (intercept, coeffs, predictions, residuals, r2)."""
    n = len(ys)
    k = len(xs_list[0])
    # Build normal equations A @ beta = b where A[0..k, 0..k], beta has k+1
    # entries (intercept + k coeffs).
    A = [[0.0] * (k + 1) for _ in range(k + 1)]
    b = [0.0] * (k + 1)
    for i in range(n):
        xi = [1.0] + [float(x) for x in xs_list[i]]
        y = float(ys[i])
        for a in range(k + 1):
            b[a] += xi[a] * y
            for c in range(k + 1):
                A[a][c] += xi[a] * xi[c]

    # Solve via Gaussian elimination with partial pivoting
    M = [row[:] + [b[i]] for i, row in enumerate(A)]
    for col in range(k + 1):
        # Pivot
        max_row = col
        for r in range(col + 1, k + 1):
            if abs(M[r][col]) > abs(M[max_row][col]):
                max_row = r
        M[col], M[max_row] = M[max_row], M[col]
        if abs(M[col][col]) < 1e-12:
            # Singular; bail with zero coeffs
            return float(statistics.mean(ys)), [0.0] * k, ys[:], [0.0] * n, 0.0
        for r in range(k + 1):
            if r == col:
                continue
            factor = M[r][col] / M[col][col]
            for c in range(col, k + 2):
                M[r][c] -= factor * M[col][c]
    beta = [M[r][k + 1] / M[r][r] for r in range(k + 1)]
    intercept = beta[0]
    coeffs = beta[1:]
    preds = []
    resids = []
    for i in range(n):
        pred = intercept + sum(coeffs[j] * xs_list[i][j] for j in range(k))
        preds.append(pred)
        resids.append(ys[i] - pred)
    y_mean = sum(ys) / n
    ss_tot = sum((y - y_mean) ** 2 for y in ys)
    ss_res = sum(r * r for r in resids)
    r2 = 1.0 - ss_res / ss_tot if ss_tot > 0 else 1.0
    return intercept, coeffs, preds, resids, r2


def main():
    p = argparse.ArgumentParser()
    p.add_argument("-n", "--num-pages", type=int, default=300)
    p.add_argument("--bench-iters", type=int, default=16384)
    p.add_argument("--n-pushes", type=int, default=10)
    p.add_argument("--vocab", type=int, default=64)
    p.add_argument("--zipf-s", type=float, default=1.2)
    p.add_argument("--zero-prob", type=float, default=0.5)
    p.add_argument("--seed", type=int, default=42)
    args = p.parse_args()

    set_iters(args.bench_iters)
    rng = random.Random(args.seed)

    print(f"generating {args.num_pages} Zipfian pages "
          f"(vocab={args.vocab}, s={args.zipf_s}, zero_prob={args.zero_prob})")

    records = []
    n_overflow = 0
    t0 = time.perf_counter()
    for i in range(args.num_pages):
        page = zipfian_page(rng, args.vocab, args.zipf_s, args.zero_prob)
        c_mins, d_mins, csize, mism = push_page(page, args.n_pushes)
        if mism != 0:
            n_overflow += 1
            continue
        with open(WKDMC, "rb") as f:
            compressed = f.read()
        _, packets, _ = decode(compressed)
        counts = pkt_summary(packets)
        records.append({
            "id": i,
            "comp_mins": c_mins,       # list of n_pushes min-over-bench_iters
            "dec_mins":  d_mins,
            "comp_med":  sorted(c_mins)[len(c_mins) // 2],
            "dec_med":   sorted(d_mins)[len(d_mins) // 2],
            "comp_stdev": statistics.pstdev(c_mins),
            "dec_stdev":  statistics.pstdev(d_mins),
            "csize": csize,
            "counts": counts,
        })
    t1 = time.perf_counter()
    total_pushes = args.num_pages * args.n_pushes
    print(f"collected {len(records)} compressible pages in {t1-t0:.1f}s "
          f"({n_overflow} overflowed and were skipped), "
          f"{total_pushes} total pushes, "
          f"{total_pushes * args.bench_iters} total wkdmc invocations")

    # Build feature matrix.  Tag counts sum to 4096 so the system is
    # rank-deficient if we include all tag types.  Drop ZERO (its count is
    # implicit) and any column that is all-zero across samples.
    # Use the median of per-push mins as the stable per-page timing. Also
    # report how tight that is across the n_pushes.
    push_stdev_c = [r["comp_stdev"] for r in records]
    push_stdev_d = [r["dec_stdev"] for r in records]
    print(f"\nper-page push-to-push stability (stdev of {args.n_pushes} per-push mins):")
    print(f"  compress:   mean={statistics.mean(push_stdev_c):.2f} cy  "
          f"p95={sorted(push_stdev_c)[int(0.95*(len(records)-1))]:.2f}  "
          f"max={max(push_stdev_c):.2f}")
    print(f"  decompress: mean={statistics.mean(push_stdev_d):.2f} cy  "
          f"p95={sorted(push_stdev_d)[int(0.95*(len(records)-1))]:.2f}  "
          f"max={max(push_stdev_d):.2f}")

    ys_c = [r["comp_med"] for r in records]
    ys_d = [r["dec_med"] for r in records]

    candidate_keys = [k for k in TAG_KEYS if k != "ZERO"]
    feature_keys = []
    for k in candidate_keys:
        col = [r["counts"].get(k, 0) for r in records]
        if max(col) - min(col) > 0:
            feature_keys.append(k)

    xs = [[r["counts"].get(k, 0) for k in feature_keys] for r in records]
    print(f"\nregression features used (non-constant, ZERO dropped due to "
          f"sum constraint): {feature_keys}")

    print("\n=== compress regression ===")
    a_c, b_c, preds_c, resid_c, r2_c = linreg(ys_c, xs)
    print(f"  intercept = {a_c:7.1f}")
    for name, c in zip(feature_keys, b_c):
        print(f"  {name:<12s} coef = {c:+7.4f} cy/packet")
    print(f"  R^2 = {r2_c:.4f}")
    print(f"  residual stdev = {statistics.pstdev(resid_c):.2f} cy, "
          f"max |residual| = {max(abs(r) for r in resid_c):.1f} cy")

    print("\n=== decompress regression ===")
    a_d, b_d, preds_d, resid_d, r2_d = linreg(ys_d, xs)
    print(f"  intercept = {a_d:7.1f}")
    for name, c in zip(feature_keys, b_d):
        print(f"  {name:<12s} coef = {c:+7.4f} cy/packet")
    print(f"  R^2 = {r2_d:.4f}")
    print(f"  residual stdev = {statistics.pstdev(resid_d):.2f} cy, "
          f"max |residual| = {max(abs(r) for r in resid_d):.1f} cy")

    # Top residuals: pages where cycles differ most from what packets predict
    for oracle, ys, preds, resid, r2 in [
        ("compress", ys_c, preds_c, resid_c, r2_c),
        ("decompress", ys_d, preds_d, resid_d, r2_d),
    ]:
        sorted_by_resid = sorted(
            range(len(records)),
            key=lambda i: -abs(resid[i]))
        print(f"\ntop residual-|cy| pages for {oracle}:")
        print(f"  {'id':>4}  {'cy':>5}  {'pred':>7}  {'resid':>7}  "
              f"{'ZERO':>5} {'MISS':>5} {'HIT':>5} {'PART':>5} "
              f"{'RLZ':>5} {'csize':>5}")
        for j in sorted_by_resid[:10]:
            r = records[j]
            print(f"  {r['id']:>4}  {ys[j]:>5}  {preds[j]:>7.1f}  "
                  f"{resid[j]:>+7.1f}  "
                  f"{r['counts'].get('ZERO', 0):>5} "
                  f"{r['counts'].get('MISS', 0):>5} "
                  f"{r['counts'].get('HIT', 0):>5} "
                  f"{r['counts'].get('PARTIAL', 0):>5} "
                  f"{r['counts'].get('RLE_ZERO', 0):>5} "
                  f"{r['csize']:>5}")


if __name__ == "__main__":
    main()
