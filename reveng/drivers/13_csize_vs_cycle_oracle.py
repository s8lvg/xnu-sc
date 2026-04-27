#!/usr/bin/env python3
"""
For a given attacker layout, compare the cycle-oracle signal against the
deterministic csize-oracle signal per guess.

Reconstructs the 16 KiB page exactly as wkdm-fuzzer/test_wkdm.c does, sweeps
the 26-entry dictionary, and for each guess records:
  - min cycle count across the kernel's batch (read from /proc/wkdmc_cycles)
  - compressed output size (read from /proc/wkdmc itself)

Both the input page and the WKDM output are deterministic per guess, so csize
per guess never changes across reruns. Any recovery flakiness in the GA
fuzzer therefore lives entirely in cycle noise on the argmin.

Inputs: a layout row from findings_rerun_long/<ts>-summary.csv, supplied
either as flags or via --csv + --row. Run pinned to CPU 4 on lab11.
"""

import argparse
import os
import struct
import sys
import csv as csvmod

PAGE_BYTES = 16384
WKDMC = "/proc/wkdmc"
CYCLES_C = "/proc/wkdmc_cycles"
ITERS_CTRL = "/proc/wkdmc_bench_iters"

PREFIX = b"cookie="
SECRET = b"SECRET"


def build_dict(guess_len, num_guesses=26):
    """Replicates create_dict() in test_wkdm.c.

    Entry 0 is SECRET itself (the correct guess). Remaining entries differ
    in the last byte by an offset of (i+1) from SECRET's last byte, same
    as upstream.
    """
    dict_ = []
    for i in range(num_guesses):
        entry = bytearray(SECRET)
        last = SECRET[guess_len - 1]
        if i == 0:
            entry[guess_len - 1] = last
        else:
            entry[guess_len - 1] = (last + (i + 1)) & 0xFF
        dict_.append(bytes(entry[:guess_len]))
    return dict_


def build_page(template_bytes, offset_secret, offset_guess, guess_len,
               num_reps, rand_modulus, guess_bytes):
    """Matches the memcpy layout in test_wkdm.c main()."""
    page = bytearray(template_bytes)

    # Seed-1 refill of first 4 KiB, matching test_wkdm
    import random as pyrand
    r = pyrand.Random()
    # C rand(1) emits a specific sequence; Python's random with seed 1 does
    # NOT match libc. We mirror glibc rand() using ctypes-free LCG? Simpler:
    # use the same bytes that test_wkdm would produce by delegating to libc.
    import ctypes
    libc = ctypes.CDLL("libc.so.6")
    libc.srand(1)
    refill_bytes = min(PAGE_BYTES, 4096)
    for i in range(refill_bytes):
        page[i] = libc.rand() % rand_modulus

    # Place real secret
    payload = PREFIX + SECRET
    page[offset_secret:offset_secret + len(payload)] = payload

    # Place repeated guesses with matching stride math
    prefix_len = len(PREFIX)
    stride_raw = prefix_len + guess_len
    space_between = ((stride_raw + 3) // 4) * 4 - stride_raw
    if space_between < 1:
        space_between = 4
    stride = prefix_len + guess_len + space_between

    for tmp in range(num_reps):
        slot = offset_guess + tmp * stride
        page[slot:slot + prefix_len] = PREFIX
        page[slot + prefix_len:slot + prefix_len + guess_len] = guess_bytes
        term = slot + prefix_len + guess_len
        if term < PAGE_BYTES:
            page[term] = ord(' ')

    return bytes(page)


def set_iters(n):
    with open(ITERS_CTRL, "wb") as f:
        f.write(struct.pack("<I", n))


def push_and_measure(page_bytes):
    with open(WKDMC, "wb") as f:
        f.write(page_bytes)
    with open(CYCLES_C, "rb") as f:
        raw = f.read()
    (n,) = struct.unpack_from("<I", raw, 0)
    samples = struct.unpack_from("<%dQ" % n, raw, 4)
    min_cy = min(samples)
    with open(WKDMC, "rb") as f:
        csize = len(f.read())
    return min_cy, csize


def load_row(csv_path, row_idx):
    with open(csv_path) as f:
        rows = list(csvmod.DictReader(f, delimiter=";"))
    return rows[row_idx]


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--csv")
    p.add_argument("--row", type=int, default=0,
                   help="0-indexed row into summary CSV (already sorted by score)")
    p.add_argument("--memfile")
    p.add_argument("--offset-secret", type=int, default=0)
    p.add_argument("--offset-guess", type=int)
    p.add_argument("--guess-length", type=int, default=6)
    p.add_argument("--num-reps", type=int)
    p.add_argument("--rand-modulus", type=int)
    p.add_argument("--bench-iters", type=int, default=512)
    p.add_argument("--reruns", type=int, default=50,
                   help="how many times to repeat the 26-dict sweep")
    args = p.parse_args()

    if args.csv:
        row = load_row(args.csv, args.row)
        memfile = row["memFile"]
        offset_secret = int(row["offsetSecret"])
        offset_guess = int(row["offsetGuess"])
        guess_len = int(row["guessLength"])
        num_reps = int(row["numberOfTimesOfGuess"])
        rand_modulus = int(row["random_modulus"])
        print(f"layout: {memfile} offsetSecret={offset_secret} "
              f"offsetGuess={offset_guess} num_reps={num_reps} "
              f"rand_mod={rand_modulus} "
              f"(csv row {args.row}, score={row['score']})")
    else:
        memfile = args.memfile
        offset_secret = args.offset_secret
        offset_guess = args.offset_guess
        guess_len = args.guess_length
        num_reps = args.num_reps
        rand_modulus = args.rand_modulus

    with open(memfile, "rb") as f:
        template = f.read()
    assert len(template) == PAGE_BYTES

    dict_ = build_dict(guess_len)
    set_iters(args.bench_iters)

    # First pass: deterministic csize per guess (verify determinism)
    print(f"\ndeterministic csize probe (per guess, 1 run each):")
    csizes = []
    first_cycles = []
    for i, g in enumerate(dict_):
        page = build_page(template, offset_secret, offset_guess,
                          guess_len, num_reps, rand_modulus, g)
        cy, csize = push_and_measure(page)
        csizes.append(csize)
        first_cycles.append(cy)
        mark = " <-- CORRECT" if i == 0 else ""
        print(f"  [{i:2d}] guess={g!r:10s} csize={csize:5d}  min_cy={cy:5d}{mark}")

    argmin_size = min(range(26), key=lambda i: csizes[i])
    argmin_cy   = min(range(26), key=lambda i: first_cycles[i])
    size_range  = max(csizes) - min(csizes)
    size_unique = len(set(csizes))
    print(f"\ncsize spread across 26 guesses: min={min(csizes)} max={max(csizes)} "
          f"range={size_range}  unique_values={size_unique}")
    if size_range == 0:
        print("  -> csize is FLAT across guesses; csize oracle carries no signal "
              "(argmin is tie-broken by guess index)")
    print(f"first-pass winners: argmin_csize=guess[{argmin_size}]  "
          f"argmin_cy=guess[{argmin_cy}]  correct=guess[0]")

    # Multi-rerun pass: cycle argmin stability, csize stability
    K = args.reruns
    print(f"\nstability sweep: K={K} reruns, {args.bench_iters} kernel iters each")
    csize_runs = [[] for _ in range(26)]
    cy_runs    = [[] for _ in range(26)]
    size_wins  = 0
    cy_wins    = 0
    for k in range(K):
        per_guess_cy = []
        per_guess_sz = []
        for i, g in enumerate(dict_):
            page = build_page(template, offset_secret, offset_guess,
                              guess_len, num_reps, rand_modulus, g)
            cy, csize = push_and_measure(page)
            per_guess_cy.append(cy)
            per_guess_sz.append(csize)
            csize_runs[i].append(csize)
            cy_runs[i].append(cy)
        # A true csize recovery requires the correct guess to be strictly
        # smaller than every other guess, not just to win on tie-break.
        size_win = (per_guess_sz[0] < min(per_guess_sz[1:]))
        cy_win   = (per_guess_cy[0] < min(per_guess_cy[1:]))
        size_wins += int(size_win)
        cy_wins   += int(cy_win)

    print(f"\ncycle  oracle recovery (strict): {cy_wins}/{K}  ({100*cy_wins/K:.1f}%)")
    print(f"csize  oracle recovery (strict): {size_wins}/{K}  ({100*size_wins/K:.1f}%)")

    # Verify csize is deterministic per guess
    n_csize_variations = sum(len(set(sz)) > 1 for sz in csize_runs)
    print(f"\ncsize determinism check: "
          f"{n_csize_variations}/26 guesses had any csize variation across {K} runs")

    # Cycle stats for correct guess vs nearest competitor
    correct_cy = cy_runs[0]
    wrong_cy_mins = [min(cy_runs[i]) for i in range(1, 26)]
    print(f"correct-guess cycles:  min={min(correct_cy)} med={sorted(correct_cy)[K//2]} "
          f"max={max(correct_cy)}")
    print(f"nearest wrong min_cy:  {min(wrong_cy_mins)} (guess[{1 + wrong_cy_mins.index(min(wrong_cy_mins))}])")


if __name__ == "__main__":
    main()
