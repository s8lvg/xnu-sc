#!/usr/bin/env python3

from common import PROBE_INDEX, compress, filler, hi, page

base = 0xFFFFFFFF
prefix = filler(12, {hi(base)})
exact = len(compress(page((12, base), (PROBE_INDEX, base), prefix=prefix)))

print("== 01 lowbits split ==")
print(f"{'bit':>3}  {'probe':>10}  {'size':>4}  {'delta':>5}")
for bit in range(24):
    probe = base ^ (1 << bit)
    current = len(compress(page((12, base), (PROBE_INDEX, probe), prefix=prefix)))
    print(f"{bit:3d}  0x{probe:08x}  {current:4d}  {current - exact:+5d}")
