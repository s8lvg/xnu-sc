#!/usr/bin/env python3

from pathlib import Path
import struct

WORDS = 4096
PROBE_INDEX = 2048
PROC = Path("/proc/wkdmc")

def hi(word: int) -> int:
    return (word >> 10) & 0xFF


def xor_slot(hi_byte: int) -> int:
    return ((hi_byte >> 4) ^ hi_byte) & 0xF


def word(top14: int, hi8: int, low10: int = 0) -> int:
    return ((top14 & 0x3FFF) << 18) | ((hi8 & 0xFF) << 10) | (low10 & 0x3FF)


def filler(count: int, skip: set[int]) -> list[int]:
    out: list[int] = []
    top14 = 1
    while len(out) < count:
        for hi8 in range(256):
            if hi8 in skip:
                continue
            out.append(word(top14, hi8))
            if len(out) == count:
                return out
        top14 += 1
    return out


def page(*pairs: tuple[int, int], prefix: list[int] | tuple[int, ...] = ()) -> list[int]:
    out = [0] * WORDS
    out[:len(prefix)] = prefix
    for index, value in pairs:
        out[index] = value
    return out


def compress(words: list[int]) -> bytes:
    if not PROC.exists():
        root = Path(__file__).resolve().parent.parent
        raise SystemExit(f"missing {PROC}; build and load {root / 'kernel-module' / 'wkdmc_probe.c'}")
    if len(words) != WORDS:
        raise ValueError(f"expected {WORDS} words, got {len(words)}")
    with PROC.open("wb") as handle:
        handle.write(struct.pack("<%dI" % WORDS, *words))
    return PROC.read_bytes()

def hex_prefix(raw: bytes, count: int = 16) -> str:
    return " ".join(f"{byte:02x}" for byte in raw[:count])


def collision_delta(a: int, b: int, prefix_words: int = 11) -> int:
    prefix = filler(prefix_words, {hi(a), hi(b)})
    blocked = {hi(a), hi(b), *(hi(x) for x in prefix)}

    miss_word = None
    for top14 in (0x2AAA, 0x1555, 0x3AAA, 0x0AAA, 0x1111):
        for hi8 in range(256):
            if hi8 not in blocked:
                miss_word = word(top14, hi8, 1)
                break
        if miss_word is not None:
            break
    if miss_word is None:
        raise RuntimeError("unable to choose nonmatching probe word")

    match = len(compress(page((prefix_words, a), (prefix_words + 1, b), (PROBE_INDEX, a | 1), prefix=prefix)))
    miss = len(compress(page((prefix_words, a), (prefix_words + 1, b), (PROBE_INDEX, miss_word), prefix=prefix)))
    return miss - match
