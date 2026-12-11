#!/usr/bin/env python3
"""Convert a .tar.gz stream of raw NPZ traces without storing the archive.

Example:
    cat data.tar.gz | ssh host 'python stream_convert_tar.py OUT --traces 9400'

In normal use, pass the compressed archive directly on stdin; ``tarfile``
performs streaming gzip decompression.  Counter wraps are repaired before
interpolation and no trace is discarded.
"""

from __future__ import annotations

import argparse
import io
import json
import sys
import tarfile
from collections import Counter
from pathlib import Path

import numpy as np
from numpy.lib.format import open_memmap


WINDOW_MS = 12_000
EXCLUDED_COUNTERS = {"vm.wk_compressed_bytes_total"}
MODULI = (1 << 31, 1 << 32)


def linearize_counter(values: np.ndarray) -> tuple[np.ndarray, Counter]:
    linear = values.astype(np.float64)
    original_delta = np.diff(linear)
    events: Counter = Counter()
    for index in np.flatnonzero(original_delta < -1e9):
        drop = -float(original_delta[index])
        modulus = min(MODULI, key=lambda candidate: abs(drop - candidate))
        if abs(drop - modulus) <= 2e7:
            adjustment = float(modulus)
            events[f"wrap_2^{modulus.bit_length() - 1}"] += 1
        else:
            # Keep genuine resets by joining the post-reset segment to the
            # preceding value.  Only activity within the reset interval is
            # unknowable; all later changes remain intact.
            adjustment = float(linear[index] - linear[index + 1])
            events["reset_rebased"] += 1
        linear[index + 1 :] += adjustment
    return linear, events


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("output_dir", type=Path)
    parser.add_argument("--traces", type=int, required=True)
    parser.add_argument("--time-steps", type=int, nargs="+", default=[5, 10, 20, 25])
    args = parser.parse_args()

    output = args.output_dir.resolve()
    output.mkdir(parents=True, exist_ok=False)
    points = {
        step: np.arange(0, WINDOW_MS + 1, step, dtype=np.int64) * 1_000_000
        for step in args.time_steps
    }
    arrays = {
        step: open_memmap(
            output / f"X_{step}ms.npy.partial",
            mode="w+",
            dtype=np.float32,
            shape=(args.traces, 10, len(points[step])),
        )
        for step in args.time_steps
    }
    labels = []
    totals: Counter = Counter()

    archive = tarfile.open(fileobj=sys.stdin.buffer, mode="r|gz")
    try:
        for member in archive:
            if not member.isfile() or not member.name.endswith(".npz"):
                continue
            if Path(member.name).name.startswith("._"):
                continue
            if len(labels) >= args.traces:
                raise ValueError(f"archive contains more than {args.traces} traces")
            extracted = archive.extractfile(member)
            if extracted is None:
                raise OSError(f"could not read {member.name}")
            with np.load(io.BytesIO(extracted.read())) as data:
                t_ns = data["t_ns"].astype(np.float64)
                xp = t_ns - t_ns[0]
                counter_names = [
                    name
                    for name in sorted(data.files)
                    if name not in ("label", "t_ns") and name not in EXCLUDED_COUNTERS
                ]
                if len(counter_names) != 5:
                    raise ValueError(
                        f"{member.name}: expected five active counters, got {counter_names}"
                    )
                label = str(data["label"])
                rows_by_step = {step: [] for step in args.time_steps}
                for counter_name in counter_names:
                    linear, events = linearize_counter(data[counter_name])
                    totals.update(
                        {f"{counter_name}:{event}": count for event, count in events.items()}
                    )
                    linear -= linear[0]
                    for step in args.time_steps:
                        cumulative = np.interp(
                            points[step], xp, linear, right=linear[-1]
                        )
                        delta = np.empty_like(cumulative)
                        delta[0] = 0.0
                        delta[1:] = np.diff(cumulative)
                        rows_by_step[step].extend((cumulative, delta))
            index = len(labels)
            for step in args.time_steps:
                arrays[step][index] = np.asarray(rows_by_step[step], dtype=np.float32)
            labels.append(label)
            if len(labels) % 250 == 0:
                print(f"converted {len(labels)}/{args.traces}", flush=True)
    finally:
        archive.close()

    if len(labels) != args.traces:
        raise ValueError(f"expected {args.traces} traces, found {len(labels)}")
    y = np.asarray(labels)
    for step, array in arrays.items():
        array.flush()
        del array
        partial = output / f"X_{step}ms.npy.partial"
        partial.rename(output / f"X_{step}ms.npy")
        np.save(output / f"y_{step}ms.npy", y)
    with (output / "conversion-report.json").open("w", encoding="utf-8") as handle:
        json.dump(
            {
                "traces": len(labels),
                "classes": len(set(labels)),
                "time_steps_ms": args.time_steps,
                "events": dict(sorted(totals.items())),
            },
            handle,
            indent=2,
        )
        handle.write("\n")
    print(f"done: traces={len(labels)} classes={len(set(labels))} events={dict(totals)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
