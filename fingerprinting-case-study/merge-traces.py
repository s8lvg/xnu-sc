#!/usr/bin/env python3

# /// script
# requires-python = ">=3.9"
# dependencies = ["numpy>=2.0"]
# ///

"""Merge two or more fingerprint-websites.py output directories into one.

Trace indices are re-numbered per label to avoid collisions.

Label rewriting modes (mutually exclusive):
  --suffixes   append a string to each source's original label
               e.g. "google.com" + "-vpn" -> "google.com-vpn"
  --labels     replace each source's label entirely
               e.g. any website -> "vpn" or "novpn"

Usage examples:
  # plain merge - same class labels, just more traces
  python3 merge-traces.py results_novpn/ results_vpn/ --out merged/

  # per-website VPN vs no-VPN classes
  python3 merge-traces.py results_novpn/ results_vpn/ \\
      --suffixes -novpn -vpn --out merged/

  # binary VPN vs no-VPN classifier (website-independent)
  python3 merge-traces.py results_novpn/ results_vpn/ \\
      --labels novpn vpn --out merged_binary/
"""

import shutil
from argparse import ArgumentParser, Namespace
from pathlib import Path

import numpy as np


def _parse_stem(stem: str) -> tuple[str, int]:
    """Split 'label_42' into ('label', 42). Label may contain underscores."""
    label, _, idx_str = stem.rpartition("_")
    return label, int(idx_str)


def main(args: Namespace) -> int:
    sources = [Path(s) for s in args.sources]
    out_dir = Path(args.out)

    for opt_name, opt_val in (("--suffixes", args.suffixes), ("--labels", args.labels)):
        if opt_val is not None and len(opt_val) != len(sources):
            parser.error(
                f"{opt_name} needs exactly {len(sources)} values, got {len(opt_val)}"
            )

    for src in sources:
        if not src.is_dir():
            parser.error(f"not a directory: {src}")

    out_dir.mkdir(parents=True, exist_ok=True)

    # next_index[label] tracks the next free trace index in out_dir
    next_index: dict[str, int] = {}

    for src_idx, src in enumerate(sources):
        paths = sorted(src.glob("*.npz"))
        if not paths:
            print(f"warning: no .npz files in {src}")
            continue

        replacement = args.labels[src_idx] if args.labels else None
        suffix = args.suffixes[src_idx] if args.suffixes else ""
        print(
            f"{src}  ({len(paths)} traces"
            + (f", label={replacement!r}" if replacement else f", suffix={suffix!r}")
            + ")"
        )

        for path in paths:
            orig_label, _ = _parse_stem(path.stem)

            if replacement is not None:
                new_label = replacement
            else:
                new_label = orig_label + suffix

            idx = next_index.get(new_label, 0)
            next_index[new_label] = idx + 1

            dest = out_dir / f"{new_label}_{idx}.npz"

            if new_label != orig_label:
                with np.load(path) as d:
                    arrays = {k: d[k].copy() for k in d.files}
                arrays["label"] = np.array(new_label)
                np.savez_compressed(dest, **arrays)
            else:
                shutil.copy2(path, dest)

    total = sum(next_index.values())
    classes = len(next_index)
    print(f"merged -> {out_dir=} ({total} traces, {classes} classes)")
    return 0


if __name__ == "__main__":
    parser = ArgumentParser(description="Merge fingerprint trace directories")
    parser.add_argument("sources", nargs="+", metavar="DIR", help="source directories")
    parser.add_argument("--out", required=True, help="output directory")

    label_group = parser.add_mutually_exclusive_group()
    label_group.add_argument(
        "--suffixes",
        nargs="+",
        metavar="SUFFIX",
        help="one suffix per source directory appended to the original label",
    )
    label_group.add_argument(
        "--labels",
        nargs="+",
        metavar="LABEL",
        help="one replacement label per source directory (discards original website label)",
    )

    raise SystemExit(main(parser.parse_args()))
