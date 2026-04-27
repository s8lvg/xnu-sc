#!/usr/bin/env python3
"""
WKDM operation-trace equivalence across the 26-entry guess dictionary.

For each layout, build the 26 attacker pages (one per dict guess) and
simulate WKDM classification word-by-word. Record only the per-word TAG
(ZERO / EXACT / PARTIAL / MISS), not the literal data written. Two guesses
that produce identical tag sequences are indistinguishable by any timing
side channel: the hardware executes the same operations in the same order
regardless of guess, so cycle counts can only differ via microarchitectural
noise (bus contention, cache state, etc.), never via algorithmic work.

Iterate over layouts in a GA summary CSV; for each, report:
  - unique_traces: number of distinct tag sequences across the 26 guesses
  - correct_unique: whether the correct guess sits alone in its class
  - first_diff_word: first word index where any two guesses' tags differ

If unique_traces == 1 for every layout, the timing channel is structurally
dead: no layout in the search space produces a guess-dependent trace.
"""

import argparse
import csv as csvmod
import ctypes
import os
import struct
import sys
from collections import Counter

PAGE_BYTES = 16384
PAGE_WORDS = 4096
WK_LOW_MASK = 0x1FF
WK_HIGH_MASK = 0xFFFFFE00
PREFIX = b"cookie="
SECRET = b"SECRET"


def wkdm_trace(page_bytes):
    """Return the per-word tag sequence as a bytes object (one byte per
    word: Z/E/P/M). Matches the classification rules used by Apple WKDM
    as reverse-engineered in drivers/wkdm_decode.py. RLE is ignored — the
    tag sequence is the underlying operation stream the hardware sees,
    RLE is a purely encoding-layer collapse of adjacent identical ops.
    """
    words = struct.unpack("<%dI" % PAGE_WORDS, page_bytes)
    dict_ = [0] * 16
    out = bytearray(PAGE_WORDS)
    for i, w in enumerate(words):
        if w == 0:
            out[i] = ord('Z')
            continue
        hi = (w >> 10) & 0xFF
        slot = ((hi >> 4) ^ (hi & 0xF)) & 0xF
        d = dict_[slot]
        if d == w:
            out[i] = ord('E')
        elif (d & WK_HIGH_MASK) == (w & WK_HIGH_MASK):
            out[i] = ord('P')
            dict_[slot] = w
        else:
            out[i] = ord('M')
            dict_[slot] = w
    return bytes(out)


def build_dict(guess_len, num_guesses=26):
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
    page = bytearray(template_bytes)
    libc = ctypes.CDLL("libc.so.6")
    libc.srand(1)
    refill = min(PAGE_BYTES, 4096)
    for i in range(refill):
        page[i] = libc.rand() % rand_modulus

    page[offset_secret:offset_secret + len(PREFIX) + len(SECRET)] = PREFIX + SECRET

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


def analyze_layout(template_bytes, offset_secret, offset_guess, guess_len,
                   num_reps, rand_modulus):
    dict_ = build_dict(guess_len)
    traces = []
    for i, g in enumerate(dict_):
        page = build_page(template_bytes, offset_secret, offset_guess,
                          guess_len, num_reps, rand_modulus, g)
        traces.append(wkdm_trace(page))

    unique = list(set(traces))
    correct_trace = traces[0]
    correct_in_class_size = traces.count(correct_trace)
    first_diff = None
    if len(unique) > 1:
        for w in range(PAGE_WORDS):
            seen = set(t[w] for t in traces)
            if len(seen) > 1:
                first_diff = w
                break
    return {
        "unique_traces": len(unique),
        "correct_class_size": correct_in_class_size,
        "correct_is_unique": correct_in_class_size == 1,
        "first_diff_word": first_diff,
    }


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--csv", required=True,
                   help="GA summary CSV (findings_*/<ts>-summary.csv)")
    p.add_argument("--filter-nonoverflow", action="store_true",
                   help="only process rows where overflowed=False")
    p.add_argument("--limit", type=int, default=0,
                   help="stop after N rows (0 = all)")
    p.add_argument("--print-every", type=int, default=50)
    args = p.parse_args()

    with open(args.csv) as f:
        rows = list(csvmod.DictReader(f, delimiter=";"))

    if args.filter_nonoverflow:
        rows = [r for r in rows if r.get("overflowed") != "True"]

    if args.limit:
        rows = rows[:args.limit]

    # template cache
    templates = {}

    counts_unique = Counter()
    unique_correct = 0
    processed = 0
    first_unique_layout = None

    for idx, r in enumerate(rows):
        memfile = r["memFile"]
        if memfile not in templates:
            with open(memfile, "rb") as f:
                templates[memfile] = f.read()
        try:
            res = analyze_layout(
                templates[memfile],
                int(r["offsetSecret"]),
                int(r["offsetGuess"]),
                int(r["guessLength"]),
                int(r["numberOfTimesOfGuess"]),
                int(r["random_modulus"]))
        except Exception as e:
            print(f"row {idx} skipped: {e}", file=sys.stderr)
            continue
        counts_unique[res["unique_traces"]] += 1
        if res["correct_is_unique"]:
            unique_correct += 1
            if first_unique_layout is None:
                first_unique_layout = (idx, r, res)
        processed += 1
        if processed % args.print_every == 0:
            print(f"[{processed}/{len(rows)}] unique_traces dist: "
                  f"{dict(counts_unique)}  unique_correct={unique_correct}")

    print()
    print(f"processed {processed} layouts")
    print(f"unique_traces distribution across layouts:")
    for k in sorted(counts_unique):
        print(f"  {k}: {counts_unique[k]}")
    print(f"layouts where correct guess is in a UNIQUE trace class: "
          f"{unique_correct}")
    if first_unique_layout:
        idx, r, res = first_unique_layout
        print(f"first such layout (row {idx}):")
        print(f"  memFile={r['memFile']}")
        print(f"  offsetSecret={r['offsetSecret']}  "
              f"offsetGuess={r['offsetGuess']}  "
              f"reps={r['numberOfTimesOfGuess']}  mod={r['random_modulus']}")
        print(f"  first_diff_word={res['first_diff_word']}  "
              f"unique_traces={res['unique_traces']}")


if __name__ == "__main__":
    main()
