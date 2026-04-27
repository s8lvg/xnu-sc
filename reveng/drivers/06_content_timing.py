#!/usr/bin/env python3
"""
Content-dependent timing benchmark for the Apple M1 wkdmc instruction.

For each canned 16KB pattern:
  - write page to /proc/wkdmc (which runs wkdmc once plus a timed batch)
  - read /proc/wkdmc_cycles and summarize per-iteration PMC0 cycle deltas

Run on lab11 after loading the wkdmc_probe.ko module. Pin to a Firestorm
(performance) core for stable numbers: `taskset -c 4 python3 06_content_timing.py`.

WKdm operates on 4096 u32 words with a 16-entry dictionary indexed by a hash
of the high 22 bits. Tags per word:
  00 ZERO    - word is zero, no dict update
  01 EXACT   - dict[hash] == word, no dict update
  10 PARTIAL - dict[hash] high22 matches but low10 differs, DICT UPDATED
  11 MISS    - no match, DICT UPDATED

The patterns below target each tag class to probe whether dict updates or
tag-dependent work paths leak as content-dependent cycle counts.
"""

import os
import struct
import statistics
import sys

WKDMC = "/proc/wkdmc"
CYCLES_C = "/proc/wkdmc_cycles"
CYCLES_D = "/proc/wkdmd_cycles"
ITERS_CTRL = "/proc/wkdmc_bench_iters"

PAGE_BYTES = 16384
PAGE_WORDS = PAGE_BYTES // 4


def make_page(words):
    assert len(words) == PAGE_WORDS
    return struct.pack("<%dI" % PAGE_WORDS, *words)


def pattern_all_zero():
    return make_page([0] * PAGE_WORDS)


def pattern_all_same_nonzero():
    # First word misses (dict update), rest are EXACT (no update).
    w = 0xDEADBEEF
    return make_page([w] * PAGE_WORDS)


def pattern_exact_cycle_16():
    # 16 distinct high22 values, cycled. First 16 words MISS and fill the dict,
    # remaining words should be EXACT assuming the hash places each in its own
    # slot (collisions force a few extra MISS/PARTIAL but still dominated by EXACT).
    base = [((0x100 + i) << 10) | 0x001 for i in range(16)]
    words = [base[i % 16] for i in range(PAGE_WORDS)]
    return make_page(words)


def pattern_partial_heavy():
    # Constant high22, varying low10. First word MISS, all subsequent PARTIAL
    # (dict is updated every word). Targets the "update every word" pathway.
    high = 0x123456 << 10
    words = [high | (i & 0x3FF) for i in range(PAGE_WORDS)]
    return make_page(words)


def pattern_miss_heavy():
    # Every word has a unique high22 (varying pseudo-randomly) so almost every
    # word misses. Dict is updated on (nearly) every word.
    import random
    rng = random.Random(0x5EED)
    words = [((rng.getrandbits(22) << 10) | rng.getrandbits(10)) & 0xFFFFFFFF
             for _ in range(PAGE_WORDS)]
    # Guarantee non-zero (zero would be ZERO-tagged, not MISS).
    words = [w if w != 0 else 0xA5A5A5A5 for w in words]
    return make_page(words)


def pattern_sparse_nonzero():
    # Mostly zeros, with one non-zero word every 16. ~94% ZERO tags.
    words = [0] * PAGE_WORDS
    for i in range(0, PAGE_WORDS, 16):
        words[i] = 0xDEAD0000 | (i & 0xFFFF)
    return make_page(words)


def pattern_random_bytes():
    # Fully random bytes, no structure. High MISS rate, incompressible-ish.
    import random
    rng = random.Random(0xC0FFEE)
    return bytes(rng.getrandbits(8) for _ in range(PAGE_BYTES))


def pattern_english_like():
    # Low-entropy ASCII: repeats a Lorem ipsum block up to 16KB. Mixed tags.
    seed = (b"Lorem ipsum dolor sit amet, consectetur adipiscing elit. "
            b"Sed do eiusmod tempor incididunt ut labore et dolore magna aliqua. ")
    buf = (seed * (PAGE_BYTES // len(seed) + 1))[:PAGE_BYTES]
    return buf


PATTERNS = [
    ("zero",           pattern_all_zero),
    ("same_nonzero",   pattern_all_same_nonzero),
    ("exact_cycle16",  pattern_exact_cycle_16),
    ("partial_heavy",  pattern_partial_heavy),
    ("miss_heavy",     pattern_miss_heavy),
    ("sparse_nonzero", pattern_sparse_nonzero),
    ("random_bytes",   pattern_random_bytes),
    ("english_like",   pattern_english_like),
]


def set_iters(n):
    with open(ITERS_CTRL, "wb") as f:
        f.write(struct.pack("<I", n))


def _read_cycles(path):
    with open(path, "rb") as f:
        raw = f.read()
    (n,) = struct.unpack_from("<I", raw, 0)
    return list(struct.unpack_from("<%dQ" % n, raw, 4))


def run_one(page):
    with open(WKDMC, "wb") as f:
        f.write(page)
    cyc_c = _read_cycles(CYCLES_C)
    cyc_d = _read_cycles(CYCLES_D)
    with open(WKDMC, "rb") as f:
        csize = len(f.read())
    with open("/proc/wkdmc_status", "rb") as f:
        c_status = struct.unpack("<Q", f.read(8))[0]
    with open("/proc/wkdmd_status", "rb") as f:
        d_status, mismatches, _ = struct.unpack("<QII", f.read(16))
    return cyc_c, cyc_d, csize, c_status, d_status, mismatches


def _stats(cyc):
    s = sorted(cyc)
    n = len(s)
    def pct(p): return s[int(round((p / 100.0) * (n - 1)))]
    return {
        "n": n, "min": s[0], "p05": pct(5), "med": s[n // 2],
        "p95": pct(95), "max": s[-1],
        "mean": statistics.mean(s), "stdev": statistics.pstdev(s),
    }


def summarize(name, cyc_c, cyc_d, csize, c_status, d_status, mismatches):
    c = _stats(cyc_c)
    d = _stats(cyc_d)
    print(f"{name:<16} csize={csize:5d} miss={mismatches}")
    print(f"  compress  min={c['min']:5d}  med={c['med']:5d}  p95={c['p95']:5d}  "
          f"max={c['max']:5d}  mean={c['mean']:7.1f}  stdev={c['stdev']:5.1f}  "
          f"status=0x{c_status:016x}")
    print(f"  decompr   min={d['min']:5d}  med={d['med']:5d}  p95={d['p95']:5d}  "
          f"max={d['max']:5d}  mean={d['mean']:7.1f}  stdev={d['stdev']:5.1f}  "
          f"status=0x{d_status:016x}")


def main():
    iters = int(os.environ.get("ITERS", "2048"))
    set_iters(iters)
    print(f"iterations per pattern: {iters}")
    print()
    for name, gen in PATTERNS:
        page = gen()
        assert len(page) == PAGE_BYTES, (name, len(page))
        # warm-up: one throwaway run to stabilize CPU freq / caches
        run_one(page)
        cyc_c, cyc_d, csize, c_status, d_status, mismatches = run_one(page)
        summarize(name, cyc_c, cyc_d, csize, c_status, d_status, mismatches)


if __name__ == "__main__":
    main()
