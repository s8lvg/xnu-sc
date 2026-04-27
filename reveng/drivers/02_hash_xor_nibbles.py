#!/usr/bin/env python3

from common import collision_delta, word, xor_slot

classes: dict[int, int] = {}
reps: list[int] = []

for hi in range(256):
    a = word(0x1111, hi)
    for class_id, rep_hi in enumerate(reps):
        if collision_delta(a, word(0x2222, rep_hi)) == 0:
            classes[hi] = class_id
            break
    else:
        classes[hi] = len(reps)
        reps.append(hi)

basis = [classes[1 << bit] for bit in range(8)]
closed_form_errors = sum(classes[hi] != xor_slot(hi) for hi in range(256))
linearity_errors = 0
for x in range(256):
    for y in range(256):
        if classes[x ^ y] != (classes[x] ^ classes[y]):
            linearity_errors += 1
            break
    if linearity_errors:
        break

sizes = [0] * len(reps)
for class_id in classes.values():
    sizes[class_id] += 1

print()
print("== 02 hash xor nibbles ==")
print("representatives:", [f"0x{hi:02x}" for hi in reps])
print("class sizes:", sizes)
print("basis:", basis)
print("closed-form errors:", closed_form_errors)
print("linearity errors:", linearity_errors)
for hi in range(16):
    print(f"hi=0x{hi:02x} -> class {classes[hi]:2d} xor {xor_slot(hi):2d}")
