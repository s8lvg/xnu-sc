#!/usr/bin/env python3
"""
Decode the wkdm compressed byte stream (Apple Silicon variant) into a
packet sequence plus the reconstructed 4096-word page.

Format (from experiments/baseline/wkdm-simulation/lib/wkdm/wkdm.[ch],
reverse-engineered on lab11/lab62; Apple WKDM differs from textbook WK):

  - 9-bit low field, 23-bit high field. low_mask=0x1FF, high_mask=0xFFFFFE00.
  - Hash:  ((hi >> 4) ^ (hi & 0xF)) & 0xF   where hi = (word >> 10) & 0xFF.
  - Wire tag numbering (NOT the classification tags):
      00  ZERO    no payload
      01  MISS    32-bit literal
      10  HIT     4-bit dict index (EXACT match)
      11  EXT     14-bit ext field:
                    bit0=0 -> PARTIAL: [13:10]=slot, [9:1]=low9
                    bit0=1 -> RLE:     [13:2]=repeat count (1..4095);
                              emits `repeat` more copies of the preceding
                              non-RLE packet.
  - Packing: 4 lanes per group. 8-bit command byte first (2 bits/lane,
    LSB = lane 0), then payloads in lane order.
  - Output buffer is rounded up to 64 bytes and may be zero-padded past
    the real packet stream end. BitReader returns zero past the buffer
    so a short stream still decodes to ZERO-padded output.
"""

from dataclasses import dataclass
from typing import Optional, List
import argparse
import struct
import sys

WK_LOW_MASK  = 0x1FF
WK_HIGH_MASK = 0xFFFFFE00
WK_NUM_DICT  = 16
WK_PAGE_WORDS_16K = 4096

CMD_ZERO = 0
CMD_MISS = 1
CMD_HIT  = 2
CMD_EXT  = 3


def wk_hash(word: int) -> int:
    hi = (word >> 10) & 0xFF
    return ((hi >> 4) ^ (hi & 0xF)) & 0xF


class BitReader:
    """LSB-first bit reader. Returns zero for reads past end of buffer so
    the caller can treat a short compressed stream as zero-padded."""

    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0

    def read_bits(self, n: int) -> int:
        val = 0
        for i in range(n):
            byte_idx = self.pos >> 3
            if byte_idx < len(self.data):
                bit_idx = self.pos & 7
                b = (self.data[byte_idx] >> bit_idx) & 1
                val |= b << i
            self.pos += 1
        return val


@dataclass
class Packet:
    kind: str                       # ZERO, MISS, HIT, PARTIAL, RLE_*
    word_index: int                 # output word index this packet produced
    slot: Optional[int] = None      # dictionary slot touched
    word: Optional[int] = None      # 32-bit word produced
    low9: Optional[int] = None      # PARTIAL low9 field
    anchor_index: Optional[int] = None  # for RLE_* entries: index of the anchor


def decode(compressed: bytes, num_words: int = WK_PAGE_WORDS_16K,
           init_dict: Optional[List[int]] = None, return_bits: bool = False):
    """Decode compressed bytes into (output_words, packets, final_dict).

    If return_bits is True, returns (output, packets, final_dict, bits_used)
    where bits_used is the exact number of bits consumed from the input
    stream to produce num_words output words. This is the bit-precise
    compressed size (no byte or 64-byte rounding).

    Every output word has a corresponding packets[i] entry; RLE-expanded
    copies are flattened into individual packets tagged RLE_<KIND>.
    """
    if init_dict is None:
        init_dict = [0] * WK_NUM_DICT
    assert len(init_dict) == WK_NUM_DICT
    dict_ = list(init_dict)

    reader = BitReader(compressed)
    output: List[int] = []
    packets: List[Packet] = []

    # Anchor state for RLE expansion
    a_kind: Optional[str] = None
    a_slot: Optional[int] = None
    a_low9: Optional[int] = None
    a_word: Optional[int] = None
    a_index: Optional[int] = None

    while len(output) < num_words:
        cmd_byte = reader.read_bits(8)
        cmds = [(cmd_byte >> (2 * i)) & 0x3 for i in range(4)]

        for cmd in cmds:
            if len(output) >= num_words:
                break
            widx = len(output)

            if cmd == CMD_ZERO:
                output.append(0)
                packets.append(Packet("ZERO", widx, None, 0, None, None))
                a_kind, a_slot, a_low9, a_word, a_index = "ZERO", None, None, 0, widx

            elif cmd == CMD_MISS:
                lit = reader.read_bits(32)
                slot = wk_hash(lit)
                dict_[slot] = lit
                output.append(lit)
                packets.append(Packet("MISS", widx, slot, lit, None, None))
                a_kind, a_slot, a_low9, a_word, a_index = "MISS", slot, None, lit, widx

            elif cmd == CMD_HIT:
                slot = reader.read_bits(4)
                word = dict_[slot]
                output.append(word)
                packets.append(Packet("HIT", widx, slot, word, None, None))
                a_kind, a_slot, a_low9, a_word, a_index = "HIT", slot, None, word, widx

            elif cmd == CMD_EXT:
                ext = reader.read_bits(14)
                if ext & 1:
                    repeat = (ext >> 2) & 0xFFF
                    if a_kind is None:
                        raise ValueError(
                            f"RLE packet without anchor at word {widx} "
                            f"(ext=0x{ext:04x})")
                    for _ in range(repeat):
                        if len(output) >= num_words:
                            break
                        i_widx = len(output)
                        if a_kind == "ZERO":
                            output.append(0)
                            packets.append(Packet("RLE_ZERO", i_widx,
                                                  None, 0, None, a_index))
                        elif a_kind == "MISS":
                            # Re-running MISS re-writes the same dict slot
                            # with the same literal; value stays stable.
                            dict_[a_slot] = a_word
                            output.append(a_word)
                            packets.append(Packet("RLE_MISS", i_widx,
                                                  a_slot, a_word, None, a_index))
                        elif a_kind == "HIT":
                            w = dict_[a_slot]
                            output.append(w)
                            packets.append(Packet("RLE_HIT", i_widx,
                                                  a_slot, w, None, a_index))
                        elif a_kind == "PARTIAL":
                            w = (dict_[a_slot] & WK_HIGH_MASK) | a_low9
                            dict_[a_slot] = w
                            output.append(w)
                            packets.append(Packet("RLE_PARTIAL", i_widx,
                                                  a_slot, w, a_low9, a_index))
                        else:
                            raise AssertionError(f"bad anchor kind {a_kind}")
                    # RLE doesn't update the anchor pointer
                else:
                    slot = (ext >> 10) & 0xF
                    low9 = (ext >> 1) & WK_LOW_MASK
                    word = (dict_[slot] & WK_HIGH_MASK) | low9
                    dict_[slot] = word
                    output.append(word)
                    packets.append(Packet("PARTIAL", widx, slot, word, low9, None))
                    a_kind, a_slot, a_low9, a_word, a_index = \
                        "PARTIAL", slot, low9, word, widx

    if return_bits:
        return output[:num_words], packets[:num_words], dict_, reader.pos
    return output[:num_words], packets[:num_words], dict_


# --------------------------- pretty printers ---------------------------

def summary(packets: List[Packet]) -> dict:
    cnt = {
        "ZERO": 0, "MISS": 0, "HIT": 0, "PARTIAL": 0,
        "RLE_ZERO": 0, "RLE_MISS": 0, "RLE_HIT": 0, "RLE_PARTIAL": 0,
    }
    for p in packets:
        cnt[p.kind] = cnt.get(p.kind, 0) + 1
    return cnt


def dump(packets: List[Packet], limit: Optional[int] = None,
         start: int = 0) -> None:
    for i, p in enumerate(packets):
        if i < start:
            continue
        if limit is not None and (i - start) >= limit:
            print(f"  ... ({len(packets) - i} more)")
            break
        if p.kind == "ZERO":
            line = "ZERO"
        elif p.kind in ("MISS", "RLE_MISS"):
            line = f"{p.kind:<11s} slot={p.slot:2d}  word=0x{p.word:08x}"
        elif p.kind in ("HIT", "RLE_HIT"):
            line = f"{p.kind:<11s} slot={p.slot:2d}  word=0x{p.word:08x}"
        elif p.kind in ("PARTIAL", "RLE_PARTIAL"):
            line = (f"{p.kind:<11s} slot={p.slot:2d}  word=0x{p.word:08x}  "
                    f"low9=0x{p.low9:03x}")
        elif p.kind == "RLE_ZERO":
            line = f"{p.kind:<11s}"
        else:
            line = f"{p.kind}  {p}"
        suffix = f"  <-@{p.anchor_index}" if p.anchor_index is not None else ""
        print(f"  {i:5d}: {line}{suffix}")


# --------------------------- verification helpers ----------------------

def verify_against_page(page_bytes: bytes, compressed_bytes: bytes) -> dict:
    """Decode `compressed_bytes`, compare with `page_bytes`. Returns a dict
    with {match, mismatches, first_mismatch, total_words}."""
    src = list(struct.unpack("<%dI" % WK_PAGE_WORDS_16K, page_bytes))
    decoded, _, _ = decode(compressed_bytes)
    mism = 0
    first = None
    for i, (s, d) in enumerate(zip(src, decoded)):
        if s != d:
            if first is None:
                first = (i, s, d)
            mism += 1
    return {
        "match": mism == 0,
        "mismatches": mism,
        "first_mismatch": first,
        "total_words": len(src),
    }


# --------------------------- CLI ---------------------------------------

def _push_and_read_compressed(page_bytes: bytes) -> bytes:
    """Write page to /proc/wkdmc and read compressed output back."""
    with open("/proc/wkdmc", "wb") as f:
        f.write(page_bytes)
    with open("/proc/wkdmc", "rb") as f:
        return f.read()


def main():
    p = argparse.ArgumentParser()
    p.add_argument("page", nargs="?",
                   help="path to a 16 KiB page file; if given, push it to "
                        "/proc/wkdmc and decode the result")
    p.add_argument("--compressed", help="path to a compressed byte stream "
                   "(bypass /proc/wkdmc)")
    p.add_argument("--verify", action="store_true",
                   help="compare decoded output with input page")
    p.add_argument("--dump", type=int, default=0,
                   help="print first N packets (default 0 = summary only)")
    p.add_argument("--start", type=int, default=0,
                   help="starting packet index for --dump")
    args = p.parse_args()

    if args.compressed:
        with open(args.compressed, "rb") as f:
            compressed = f.read()
        page_bytes = None
        if args.page:
            with open(args.page, "rb") as f:
                page_bytes = f.read()
    else:
        if not args.page:
            p.error("must provide either a page file or --compressed")
        with open(args.page, "rb") as f:
            page_bytes = f.read()
        if len(page_bytes) != WK_PAGE_WORDS_16K * 4:
            print(f"warn: page is {len(page_bytes)} bytes (expected "
                  f"{WK_PAGE_WORDS_16K*4})", file=sys.stderr)
        compressed = _push_and_read_compressed(page_bytes)

    words, packets, final_dict = decode(compressed)
    s = summary(packets)
    total_tag_bits = (s["ZERO"] + s["RLE_ZERO"]) * 2 \
        + (s["MISS"] + s["RLE_MISS"]) * 34 \
        + (s["HIT"] + s["RLE_HIT"]) * 6 \
        + (s["PARTIAL"] + s["RLE_PARTIAL"]) * 16

    print(f"compressed bytes received: {len(compressed)}")
    print(f"decoded words:             {len(words)}")
    print(f"packet counts:")
    for k in ("ZERO", "MISS", "HIT", "PARTIAL",
              "RLE_ZERO", "RLE_MISS", "RLE_HIT", "RLE_PARTIAL"):
        if s[k]:
            print(f"  {k:<12s} {s[k]:5d}")
    print(f"approximate tag-stream bit cost (ignoring RLE credit): "
          f"{total_tag_bits} bits = {total_tag_bits//8} bytes")

    print(f"final dictionary:")
    for i, v in enumerate(final_dict):
        print(f"  dict[{i:2d}] = 0x{v:08x}")

    if args.dump:
        print(f"\npackets {args.start}..{args.start+args.dump}:")
        dump(packets, limit=args.dump, start=args.start)

    if args.verify:
        if page_bytes is None:
            print("cannot verify without the source page", file=sys.stderr)
            sys.exit(2)
        res = verify_against_page(page_bytes, compressed)
        print(f"\nverify: match={res['match']}  mismatches={res['mismatches']}"
              f" / {res['total_words']}")
        if res["first_mismatch"] is not None:
            i, s_, d_ = res["first_mismatch"]
            print(f"  first mismatch at word {i}: src=0x{s_:08x}  "
                  f"decoded=0x{d_:08x}")


if __name__ == "__main__":
    main()
