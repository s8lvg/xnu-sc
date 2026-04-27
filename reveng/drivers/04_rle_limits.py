#!/usr/bin/env python3

from common import compress, hex_prefix, page

MISS = 0xDEADBEEF
BASE = 0x12345 << 10


def zero_run(zeros: int) -> bytes:
    return compress(page((0, 0x00000001), (1 + zeros, MISS)))


def exact_run(exacts: int) -> bytes:
    return compress(page((0, BASE), *((index + 1, BASE) for index in range(exacts)), (1 + exacts, MISS)))


def first_rle_limit(bits_per_repeat: int) -> int:
    return next(run for run in range(1, 65) if 16 <= bits_per_repeat * (run - 1))


def show_case(label: str, noun: str, threshold: int, builder) -> None:
    before = builder(threshold - 1)
    after = builder(threshold)
    print(f"{label}: RLE wins at {threshold} {noun}")
    print(f"  {threshold - 1:2d} {noun}: {len(before):3d}B  {hex_prefix(before)}")
    print(f"  {threshold:2d} {noun}: {len(after):3d}B  {hex_prefix(after)}")


print("== 04 rle limits ==")
show_case("zero run", "zeros", first_rle_limit(2), zero_run)
print()
show_case("exact run", "exacts", first_rle_limit(6), exact_run)
