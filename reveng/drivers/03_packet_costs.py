#!/usr/bin/env python3

from common import compress, page, word


def boundaries(builder, limit: int, jumps: int) -> list[tuple[int, int, int]]:
    out = []
    last = 64
    for count in range(1, limit + 1):
        current = len(compress(builder(count)))
        if current > last:
            out.append((count, last, current))
            last = current
            if len(out) == jumps:
                break
    return out


def first_fit(bounds: list[tuple[int, int, int]]) -> int:
    return bounds[0][0] - 1


def extra_per_block(bounds: list[tuple[int, int, int]]) -> str:
    steps = [bounds[index][0] - bounds[index - 1][0] for index in range(1, len(bounds))]
    low = min(steps)
    high = max(steps)
    return str(low) if low == high else f"{low}-{high}"


def miss_page(count: int) -> list[int]:
    return page(*((index, 0x80000000 | ((index + 1) << 10) | 1) for index in range(count)))


def partial_page(count: int) -> list[int]:
    base = 0x12345 << 10
    return page((0, base), *((index + 1, base | ((index + 1) & 0x1FF)) for index in range(count)))


def hit_page(count: int) -> list[int]:
    seeds = [word(0x1111, 0x00), word(0x1111, 0x01)]
    return page(
        (0, seeds[0]),
        (1, seeds[1]),
        *((index + 2, seeds[index % 2]) for index in range(count)),
    )


miss = boundaries(miss_page, 100, 5)
partial = boundaries(partial_page, 200, 5)
hit = boundaries(hit_page, 500, 5)

print("== 03 packet costs ==")
print("64B fits:")
print(f"  MISS:    {first_fit(miss)} packets")
print(f"  PARTIAL: {first_fit(partial)} packets (+1 seed)")
print(f"  HIT:     {first_fit(hit)} packets (+2 seeds, alternating)")
