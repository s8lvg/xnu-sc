#!/usr/bin/env python3
"""
Check whether WKDM timing is determined purely by the tag-packet stream or
whether the literal content emitted within packets also affects cycles.

Three sweeps, each holding the packet STRUCTURE fixed while varying the
content inside packets:

  Test A:  MISS(V) then 4095 x EXACT(slot=0)              vary V
  Test B:  4096 x MISS(slot=0)                            vary literal HW profile
  Test C:  MISS(V0) then 4095 x PARTIAL(slot=0)           vary low10 payload

Every variant is constrained so that
  - hash(hi8) = 0, so every EXACT / PARTIAL packet carries the same 4-bit
    dict index (the "slot" field) and the tag stream is truly bit-identical
    everywhere except inside MISS literals / PARTIAL low10 fields.
  - For Test A/C, the first word has high22 != 0 so it is classified as MISS
    (not PARTIAL against the zero-initialised dictionary).

If every variant inside a sweep has the same median cycles within the
measurement noise floor (~30 cy stdev), the in-packet content does not
affect WKDM timing and the channel is a pure function of the tag sequence.

Run pinned to a Firestorm core: taskset -c 4 python3 07_packet_invariance.py
Requires wkdmc_probe.ko loaded.
"""

import os
import statistics
import struct
import sys
from itertools import combinations

PAGE_WORDS = 4096
PAGE_BYTES = PAGE_WORDS * 4

WKDMC      = "/proc/wkdmc"
CYCLES_C   = "/proc/wkdmc_cycles"
CYCLES_D   = "/proc/wkdmd_cycles"
ITERS_CTRL = "/proc/wkdmc_bench_iters"


def xor_slot(hi8):
    return ((hi8 >> 4) ^ hi8) & 0xF


SLOT0_HI8 = [h for h in range(256) if xor_slot(h) == 0]
assert len(SLOT0_HI8) == 16


def mk_word(top14, hi8, low10):
    return ((top14 & 0x3FFF) << 18) | ((hi8 & 0xFF) << 10) | (low10 & 0x3FF)


def hamming(x):
    return bin(x & 0xFFFFFFFF).count("1")


def slot_of(word):
    return xor_slot((word >> 10) & 0xFF)


def high22_of(word):
    return (word >> 10) & 0x3FFFFF


def make_page(words):
    assert len(words) == PAGE_WORDS
    return struct.pack("<%dI" % PAGE_WORDS, *words)


def _read_cycles(path):
    with open(path, "rb") as f:
        raw = f.read()
    (n,) = struct.unpack_from("<I", raw, 0)
    return list(struct.unpack_from("<%dQ" % n, raw, 4))


def set_iters(n):
    with open(ITERS_CTRL, "wb") as f:
        f.write(struct.pack("<I", n))


def run(page):
    with open(WKDMC, "wb") as f:
        f.write(page)
    cyc_c = _read_cycles(CYCLES_C)
    cyc_d = _read_cycles(CYCLES_D)
    with open(WKDMC, "rb") as f:
        csize = len(f.read())
    with open("/proc/wkdmd_status", "rb") as f:
        _, miss, _ = struct.unpack("<QII", f.read(16))
    return cyc_c, cyc_d, csize, miss


def stats(cyc):
    s = sorted(cyc)
    n = len(s)
    return {
        "min":   s[0],
        "med":   s[n // 2],
        "max":   s[-1],
        "mean":  statistics.mean(s),
        "stdev": statistics.pstdev(s),
    }


def fmt(st):
    return (f"min={st['min']:5d}  med={st['med']:5d}  max={st['max']:5d}  "
            f"mean={st['mean']:7.1f}  stdev={st['stdev']:5.1f}")


def measure(page):
    run(page)  # warmup
    cyc_c, cyc_d, csize, miss = run(page)
    return stats(cyc_c), stats(cyc_d), csize, miss


def print_row(label, page, extra=""):
    c, d, csize, miss = measure(page)
    print(f"  {label:44s} csize={csize:5d} mism={miss:4d} {extra}")
    print(f"    comp   {fmt(c)}")
    print(f"    decomp {fmt(d)}")
    return c, d, csize


def section(title):
    print(f"\n=== {title} ===")


# ----------------------- Test A: EXACT body invariance -----------------------

def test_a():
    section("Test A  MISS(V) then 4095 x EXACT(slot=0)   -- vary V")
    # All candidates slot-0, high22 != 0 so first word is MISS (not PARTIAL)
    candidates = []
    # hi8 = 0x00 variants (varying top14 with non-zero top14)
    for top14, lo, lbl in [
        (0x0001, 0x000, "t14=1_lo=0"),                 # HW=1
        (0x0001, 0x001, "t14=1_lo=1"),                 # HW=2
        (0x0003, 0x000, "t14=3_lo=0"),                 # HW=2
        (0x0001, 0x3FF, "t14=1_lo=0x3FF"),             # HW=11
        (0x3FFF, 0x000, "t14=0x3FFF_lo=0"),            # HW=14
        (0x3FFF, 0x3FF, "t14=0x3FFF_lo=0x3FF"),        # HW=24
    ]:
        v = mk_word(top14, 0x00, lo)
        candidates.append((f"{lbl}_hi8=0x00", v))

    # hi8 != 0 variants (different alternating patterns)
    for hi8, top14, lo, lbl in [
        (0x11, 0x0000, 0x000, "hi8=0x11_t14=0_lo=0"),     # HW=2
        (0xFF, 0x0000, 0x000, "hi8=0xFF_t14=0_lo=0"),     # HW=8
        (0x55, 0x1555, 0x155, "alt_0x55555555"),          # HW=16
        (0xAA, 0x2AAA, 0x2AA, "alt_0xAAAAAAAA"),          # HW=16
        (0xFF, 0x3FFF, 0x3FF, "all_ones_0xFFFFFFFF"),     # HW=32
    ]:
        v = mk_word(top14, hi8, lo)
        candidates.append((lbl, v))

    for lbl, v in candidates:
        assert slot_of(v) == 0, (lbl, hex(v), slot_of(v))
        assert high22_of(v) != 0, (lbl, hex(v))
        assert v != 0
        page = make_page([v] * PAGE_WORDS)
        print_row(f"V={hex(v):<12} HW={hamming(v):2d} {lbl}", page)


# ----------------------- Test B: MISS body invariance ------------------------

def enum_top14_by_hw(hw_range, limit):
    out = []
    for pop in hw_range:
        if pop > 14 or pop < 0:
            continue
        for combo in combinations(range(14), pop):
            v = 0
            for b in combo:
                v |= (1 << b)
            out.append(v)
            if len(out) >= limit:
                return out
    return out


def test_b():
    section("Test B  4096 x MISS(slot=0)   -- vary literal Hamming weight")
    # All variants: fix hi8 (slot 0), pick 4096 distinct top14, pick one low10.
    # Each word is MISS because consecutive top14 differ (distinct top14 list)
    # and high22 = (top14 << 8) | hi8 varies every word.
    variants = [
        ("low_HW_top14_hi8=0x00_lo10=0",
         enum_top14_by_hw(range(1, 7), PAGE_WORDS), 0x00, 0x000),
        ("high_HW_top14_hi8=0xFF_lo10=0x3FF",
         enum_top14_by_hw(range(8, 15), PAGE_WORDS), 0xFF, 0x3FF),
        ("mid_HW_top14=7_hi8=0x55_lo10=0x155",
         enum_top14_by_hw([7] + list(range(8, 15)) + list(range(1, 7)), PAGE_WORDS), 0x55, 0x155),
        ("low_HW_top14_hi8=0xFF_lo10=0x3FF",
         enum_top14_by_hw(range(1, 7), PAGE_WORDS), 0xFF, 0x3FF),
        ("high_HW_top14_hi8=0x00_lo10=0",
         enum_top14_by_hw(range(8, 15), PAGE_WORDS), 0x00, 0x000),
    ]
    for lbl, top14_list, hi8, low10 in variants:
        assert xor_slot(hi8) == 0, (lbl, hi8)
        assert len(top14_list) >= PAGE_WORDS, (lbl, len(top14_list))
        words = [mk_word(t, hi8, low10) for t in top14_list[:PAGE_WORDS]]
        # Sanity: consecutive distinct high22 so every word is MISS
        for i in range(1, len(words)):
            if (words[i] >> 10) == (words[i - 1] >> 10):
                raise RuntimeError(f"Test B: consecutive high22 equal at {i}")
        total_hw = sum(hamming(w) for w in words)
        print_row(lbl, make_page(words), extra=f"total_HW={total_hw}")


# ----------------------- Test C: PARTIAL body invariance ---------------------

def test_c():
    section("Test C  MISS(V0) then 4095 x PARTIAL(slot=0)   -- vary low10 payload")
    # Fixed high22 (slot-0 hi8, non-zero top14 so first word is MISS).
    # Consecutive low10 must differ so every subsequent word is PARTIAL.
    top14, hi8 = 0x1234, 0x55  # slot 0, non-zero top14
    assert xor_slot(hi8) == 0

    variants = [
        ("lo10_counter_mod1024",
         [i % 1024 for i in range(PAGE_WORDS)]),
        ("lo10_alt_0x001_0x002",
         [0x001 if i % 2 == 0 else 0x002 for i in range(PAGE_WORDS)]),
        ("lo10_alt_0x3FE_0x3FF",
         [0x3FE if i % 2 == 0 else 0x3FF for i in range(PAGE_WORDS)]),
        ("lo10_alt_0x000_0x3FF",
         [0x000 if i % 2 == 0 else 0x3FF for i in range(PAGE_WORDS)]),
        ("lo10_alt_0x155_0x2AA",
         [0x155 if i % 2 == 0 else 0x2AA for i in range(PAGE_WORDS)]),
    ]
    for lbl, low10s in variants:
        for i in range(1, PAGE_WORDS):
            if low10s[i] == low10s[i - 1]:
                raise RuntimeError(f"Test C {lbl}: consecutive low10 equal at {i}")
        words = [mk_word(top14, hi8, lo) for lo in low10s]
        total_hw = sum(hamming(w) for w in words)
        print_row(lbl, make_page(words), extra=f"total_HW={total_hw}")


def main():
    iters = int(os.environ.get("ITERS", "2048"))
    set_iters(iters)
    print(f"iterations per variant: {iters}")
    test_a()
    test_b()
    test_c()


if __name__ == "__main__":
    main()
