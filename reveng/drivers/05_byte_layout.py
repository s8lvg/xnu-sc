#!/usr/bin/env python3

from common import compress, hex_prefix, page

base = 0x048D1400
miss = 0xDEADBEEF

print("== 05 byte layout ==")
print("zero:", len(compress(page())), hex_prefix(compress(page())))
print("single miss positions 0..8:")
for pos in range(9):
    raw = compress(page((pos, miss)))
    print(f"  pos={pos}: {hex_prefix(raw)}")

print("seed at 0, vary word 1:")
for label, second in [
    ("exact", base),
    ("partial", base | 1),
    ("miss", miss),
    ("upper-bit-flip", base ^ (1 << 9)),
]:
    raw = compress(page((0, base), (1, second)))
    print(f"  {label:14s} 0x{second:08x} {hex_prefix(raw, 24)}")
