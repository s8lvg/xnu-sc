#!/usr/bin/env python3
"""
Does the dict-slot concentration effect we found on MISSes also show up on
EXACT lookups?

Two pages with identical tag counts and identical packet layout. Only
difference: where the EXACT packets look in the dictionary.

  page A (concentrated):
    words 0..15:    16 MISSes priming dict[0..15] with values X0..X15
    words 16..4095: 2040 pairs of (EXACT matching X0, ZERO)
                    -> every EXACT reads dict[0]

  page B (scattered):
    words 0..15:    same 16 MISSes priming dict[0..15]
    words 16..4095: 2040 pairs of (EXACT matching X_{j mod 16}, ZERO)
                    -> EXACTs cycle through all 16 dict slots

The interleaved ZERO breaks RLE so both pages have 2040 independent
EXACT packets + 2040 ZERO packets. Both should produce identical
compressed size. Any cycle-count difference is pure slot-concentration.
"""

import argparse
import struct
import statistics

PAGE_WORDS = 4096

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
        csize = len(f.read())
    with open(D_STATUS, "rb") as f:
        _, mism, _ = struct.unpack("<QII", f.read(16))
    return comp_min, dec_min, csize, mism


def measure(page, n_pushes):
    cs, ds = [], []
    csize0, mism0 = None, None
    for _ in range(n_pushes):
        c, d, cs0, m = push_once(page)
        cs.append(c)
        ds.append(d)
        if csize0 is None:
            csize0 = cs0
            mism0 = m
    cs_sorted = sorted(cs)
    ds_sorted = sorted(ds)
    n = len(cs)

    def q(xs_sorted, p):
        return xs_sorted[int(p * (n - 1))]

    return {
        "csize": csize0, "mism": mism0,
        "c_min": min(cs), "c_p25": q(cs_sorted, 0.25),
        "c_med": cs_sorted[n // 2],
        "c_p75": q(cs_sorted, 0.75), "c_max": max(cs),
        "c_stdev": statistics.pstdev(cs),
        "d_min": min(ds), "d_p25": q(ds_sorted, 0.25),
        "d_med": ds_sorted[n // 2],
        "d_p75": q(ds_sorted, 0.75), "d_max": max(ds),
        "d_stdev": statistics.pstdev(ds),
    }


def build_primes():
    """16 MISSes, one per slot, with different top14 values so high22 distinct
    across consecutive words (avoid accidental PARTIAL)."""
    primes = []
    for slot in range(16):
        hi8 = HI8_BY_SLOT[slot][0]
        # pick top14 distinct per slot to ensure high22 differs between slots
        top14 = slot + 1
        primes.append(mk_word(top14, hi8, 0))
    # verify consecutive high22 values differ (they do, different hi8)
    return primes


def build_page_concentrated(primes):
    """All 2040 HITs land on dict[0]."""
    words = list(primes)  # 16 words
    target = primes[0]
    while len(words) < PAGE_WORDS:
        words.append(target)
        words.append(0)
    return pack(words[:PAGE_WORDS])


def build_page_scattered(primes):
    """HITs cycle through all 16 dict slots."""
    words = list(primes)
    j = 0
    while len(words) < PAGE_WORDS:
        words.append(primes[j % 16])
        words.append(0)
        j += 1
    return pack(words[:PAGE_WORDS])


def build_page_partial_concentrated(partial_chain_len=2040):
    """PARTIAL-version of the concentration test:
       word 0        -- MISS priming dict[0]
       word 1..N     -- PARTIALs on dict[0] (high22 fixed, low9 alternating)
       ZERO pad
    Every PARTIAL re-writes dict[0]: N consecutive writes to the same slot."""
    top14 = 0x0001
    hi8 = HI8_BY_SLOT[0][0]
    words = [mk_word(top14, hi8, 0)]
    for i in range(partial_chain_len):
        lo = 0x001 if (i % 2 == 0) else 0x002
        words.append(mk_word(top14, hi8, lo))
    # Pad with ZEROs to PAGE_WORDS
    while len(words) < PAGE_WORDS:
        words.append(0)
    return pack(words[:PAGE_WORDS])


def build_page_partial_scattered(partial_chain_len=2040):
    """PARTIAL-version with writes distributed across 16 slots:
       16 priming MISSes (one per slot), then PARTIALs cycling through slots,
       each with alternating low9 to avoid degenerating to EXACT."""
    primes = []
    for slot in range(16):
        hi8 = HI8_BY_SLOT[slot][0]
        primes.append(mk_word(slot + 1, hi8, 0))
    words = list(primes)
    # per-slot low9 rolling state
    slot_low9 = [0] * 16
    for i in range(partial_chain_len):
        slot = i % 16
        hi8 = HI8_BY_SLOT[slot][0]
        slot_low9[slot] ^= 0x003
        if slot_low9[slot] == 0:
            slot_low9[slot] = 0x002
        words.append(mk_word(slot + 1, hi8, slot_low9[slot]))
    while len(words) < PAGE_WORDS:
        words.append(0)
    return pack(words[:PAGE_WORDS])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--bench-iters", type=int, default=32768)
    parser.add_argument("--n-pushes", type=int, default=100)
    args = parser.parse_args()

    set_iters(args.bench_iters)
    primes = build_primes()

    page_A_ex = build_page_concentrated(primes)
    page_B_ex = build_page_scattered(primes)
    page_A_pt = build_page_partial_concentrated()
    page_B_pt = build_page_partial_scattered()

    print(f"bench_iters={args.bench_iters}  n_pushes={args.n_pushes}")
    print()

    tests = [
        ("EXACT concentrated (all HITs on dict[0])",   page_A_ex),
        ("EXACT scattered    (HITs cycle 16 slots)",   page_B_ex),
        ("PARTIAL concentrated (all on dict[0])",      page_A_pt),
        ("PARTIAL scattered    (cycle 16 slots)",      page_B_pt),
    ]

    results = {}
    for label, page in tests:
        r = measure(page, args.n_pushes)
        results[label] = r
        overflow = " (OVERFLOW)" if r["mism"] != 0 else ""
        print(f"  {label}")
        print(f"    csize={r['csize']:5d}{overflow}")
        print(f"    comp:   min={r['c_min']:5d}  p25={r['c_p25']:5d}  "
              f"med={r['c_med']:5d}  p75={r['c_p75']:5d}  max={r['c_max']:5d}  "
              f"stdev={r['c_stdev']:6.2f}")
        print(f"    decomp: min={r['d_min']:5d}  p25={r['d_p25']:5d}  "
              f"med={r['d_med']:5d}  p75={r['d_p75']:5d}  max={r['d_max']:5d}  "
              f"stdev={r['d_stdev']:6.2f}")

    # Packet decode to confirm identical tag structures within each pair
    import os
    import sys
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from wkdm_decode import decode, summary
    print()
    for label, page in tests:
        with open(WKDMC, "wb") as f:
            f.write(page)
        with open(WKDMC, "rb") as f:
            compressed = f.read()
        _, packets, _ = decode(compressed)
        s = summary(packets)
        nonzero = {k: v for k, v in s.items() if v}
        print(f"  {label}:  {nonzero}")

    # Pair-wise summary
    def diff(a_key, b_key):
        a, b = results[a_key], results[b_key]
        print(f"\n  ({a_key})  vs  ({b_key}):")
        for field in ["c_min", "c_med", "c_max", "d_min", "d_med", "d_max"]:
            print(f"    Δ{field:<7s} = {a[field] - b[field]:+5d}  "
                  f"({a[field]} - {b[field]})")

    diff("EXACT concentrated (all HITs on dict[0])",
         "EXACT scattered    (HITs cycle 16 slots)")
    diff("PARTIAL concentrated (all on dict[0])",
         "PARTIAL scattered    (cycle 16 slots)")


if __name__ == "__main__":
    main()


if __name__ == "__main__":
    main()
