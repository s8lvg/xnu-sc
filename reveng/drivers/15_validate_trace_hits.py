#!/usr/bin/env python3
"""
Validate a trace_fuzzer top layout on the Apple M1 wkdmc hardware.

Given a JSON layout description emitted by
`experiments/reveng/wkdm-fuzzer/trace_fuzzer.py --best-json`, rebuild
the 26 attacker pages (one per dictionary guess), push each through
/proc/wkdmc, read the compressed bytes back, decode them, and:

  1. Compare the decoded per-word tag sequence against the Python
     simulator's prediction. Any mismatch means our WKDM model
     disagrees with the hardware.
  2. Record the exact bit-precise compressed length from the decoder.
  3. Record the min cycle count per guess across the kernel's batch.

Report:
  - trace match rate
  - bit-precise csize per guess (bit_cost_max - bit_cost_min is the
    real size-oracle signal)
  - per-guess min cycles and cycle gap between correct and runner-up

Assumes the wkdmc_probe.ko kernel module is loaded and /proc/wkdmc is
writable by the invoking user. Pin to a Firestorm core on lab11.
"""

import argparse
import json
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
FUZZER_DIR = os.path.abspath(os.path.join(HERE, "..", "wkdm-fuzzer"))
if FUZZER_DIR not in sys.path:
    sys.path.insert(0, FUZZER_DIR)
if HERE not in sys.path:
    sys.path.insert(0, HERE)

from trace_fuzzer import (
    GUESS_SET, build_page_words, page_words_to_bytes, trace_words)
from wkdm_decode import decode

WKDMC = "/proc/wkdmc"
CYCLES_C = "/proc/wkdmc_cycles"
ITERS_CTRL = "/proc/wkdmc_bench_iters"


def set_iters(n):
    with open(ITERS_CTRL, "wb") as f:
        f.write(struct.pack("<I", n))


def push_and_measure(page_bytes):
    """Write page to /proc/wkdmc, read cycles and compressed output."""
    with open(WKDMC, "wb") as f:
        f.write(page_bytes)
    with open(CYCLES_C, "rb") as f:
        raw = f.read()
    (n,) = struct.unpack_from("<I", raw, 0)
    samples = struct.unpack_from("<%dQ" % n, raw, 4)
    min_cy = min(samples)
    with open(WKDMC, "rb") as f:
        compressed = f.read()
    return min_cy, compressed


def derive_trace_from_compressed(compressed, expected_words):
    """Decode the compressed buffer and reconstruct the per-word tag
    sequence as bytes matching trace_words()."""
    words, packets, _dict, bits_used = decode(
        compressed, num_words=len(expected_words), return_bits=True)
    tag_for = {
        "ZERO": 'Z', "RLE_ZERO": 'Z',
        "MISS": 'M', "RLE_MISS": 'M',
        "HIT":  'E', "RLE_HIT":  'E',
        "PARTIAL": 'P', "RLE_PARTIAL": 'P',
    }
    out = bytearray(len(packets))
    for i, p in enumerate(packets):
        out[i] = ord(tag_for[p.kind])
    return bytes(out), words, bits_used


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--layout-json", required=True)
    ap.add_argument("--bench-iters", type=int, default=512)
    args = ap.parse_args()

    with open(args.layout_json) as f:
        L = json.load(f)
    program = L["program"]
    offset_guess_words = L["offset_guess_words"]
    num_reps = L["num_reps"]

    print(f"layout: offset_guess_words={offset_guess_words} "
          f"num_reps={num_reps} predicted_n_unique={L.get('n_unique')} "
          f"predicted_correct_singleton={L.get('correct_singleton')}")
    print(f"program: {len(program)} generators\n")

    set_iters(args.bench_iters)

    correct_idx = 0  # GUESS_SET[0] is the correct SECRET

    rows = []
    traces_sim = []
    traces_hw = []
    match_count = 0

    for i, g in enumerate(GUESS_SET):
        words = build_page_words(program, offset_guess_words, num_reps, g)
        page_bytes = page_words_to_bytes(words)

        sim_trace = trace_words(words)
        min_cy, compressed = push_and_measure(page_bytes)
        hw_trace, dec_words, bits_used = derive_trace_from_compressed(
            compressed, words)

        match = (sim_trace == hw_trace)
        if match:
            match_count += 1
        traces_sim.append(sim_trace)
        traces_hw.append(hw_trace)
        csize_bytes = (bits_used + 7) // 8  # byte-precise ceiling
        rows.append({
            "i": i, "guess": g, "min_cy": min_cy,
            "bits": bits_used, "csize_bytes": csize_bytes,
            "match": match,
        })
        tag = " <-- CORRECT" if i == correct_idx else ""
        print(f"  [{i:2d}] {g!r:10s} cy={min_cy:6d} bits={bits_used:6d} "
              f"bytes={csize_bytes:5d} sim_eq_hw={match}{tag}")

    print()
    print(f"simulator/hardware trace match: {match_count}/{len(GUESS_SET)}")

    sim_unique = len(set(traces_sim))
    hw_unique = len(set(traces_hw))
    print(f"sim  unique_traces: {sim_unique}")
    print(f"hw   unique_traces: {hw_unique}")

    correct_bits = rows[correct_idx]["bits"]
    other_bits = [r["bits"] for r in rows if r["i"] != correct_idx]
    correct_cy = rows[correct_idx]["min_cy"]
    other_cy = [r["min_cy"] for r in rows if r["i"] != correct_idx]

    print(f"correct bit_cost={correct_bits}; min wrong={min(other_bits)} "
          f"max wrong={max(other_bits)} -> gap={correct_bits - min(other_bits)}")
    print(f"correct min_cy={correct_cy}; min wrong={min(other_cy)} "
          f"max wrong={max(other_cy)} -> gap={correct_cy - min(other_cy)}")

    # Strict oracles (correct must be uniquely smallest)
    size_oracle_wins = (correct_bits < min(other_bits))
    cy_oracle_wins   = (correct_cy   < min(other_cy))
    print(f"single-shot size oracle strict recovery: {size_oracle_wins}")
    print(f"single-shot cy   oracle strict recovery: {cy_oracle_wins}")


if __name__ == "__main__":
    main()
