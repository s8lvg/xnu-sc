#!/usr/bin/env python3
"""Repair modular counter discontinuities in prepared fingerprint datasets.

The prepared arrays contain cumulative/delta row pairs.  Older datasets have
12 rows (six counters); the final pair is the inactive
vm.wk_compressed_bytes_total counter and is omitted from the output.

Large negative zval/nzval transitions are lifted into a monotonic domain.  A
drop close to 2**31 or 2**32 is repaired with that modulus.  Any other large
negative transition is retained by rebasing the post-reset segment onto the
last pre-reset value; no trace is discarded.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
from collections import Counter
from pathlib import Path

import numpy as np
from numpy.lib.format import open_memmap


ACTIVE_FEATURE_CHANNELS = 10
LEGACY_FEATURE_CHANNELS = 12
COUNTER_NAMES = (
    "vm.compressor.svp.nzval_compressions",
    "vm.compressor.svp.nzval_decompressions",
    "vm.compressor.svp.zval_compressions",
    "vm.compressor.svp.zval_decompressions",
    "vm.compressor_compressed_bytes",
)
WRAPPING_COUNTER_INDICES = range(4)
MODULI = (1 << 31, 1 << 32)


def _repair_trace(
    rows: np.ndarray,
    negative_threshold: float,
    modulus_tolerance: float,
) -> Counter:
    events: Counter = Counter()
    for counter_index in WRAPPING_COUNTER_INDICES:
        cumulative_index = 2 * counter_index
        delta_index = cumulative_index + 1
        cumulative = rows[cumulative_index]
        original_delta = rows[delta_index].copy()

        for time_index in np.flatnonzero(original_delta < -negative_threshold):
            drop = -float(original_delta[time_index])
            modulus = min(MODULI, key=lambda candidate: abs(drop - candidate))
            if abs(drop - modulus) <= modulus_tolerance:
                adjustment = float(modulus)
                event = f"{COUNTER_NAMES[counter_index]}:wrap_2^{modulus.bit_length() - 1}"
            else:
                # Preserve a trace containing a genuine reset.  The reset
                # interval has unknowable activity, so make its increment zero
                # and retain all subsequent observed increments.
                previous = cumulative[time_index - 1] if time_index else cumulative[time_index]
                adjustment = float(previous - cumulative[time_index])
                event = f"{COUNTER_NAMES[counter_index]}:reset_rebased"
            cumulative[time_index:] += adjustment
            events[event] += 1

        rows[delta_index, 0] = 0.0
        rows[delta_index, 1:] = np.diff(cumulative)
    return events


def process_array(
    source_path: Path,
    destination_path: Path,
    *,
    chunk_size: int,
    negative_threshold: float,
    modulus_tolerance: float,
) -> dict:
    source = np.load(source_path, mmap_mode="r")
    if source.ndim != 3 or source.shape[1] not in (
        ACTIVE_FEATURE_CHANNELS,
        LEGACY_FEATURE_CHANNELS,
    ):
        raise ValueError(
            f"{source_path}: expected a 3-D array with "
            f"{ACTIVE_FEATURE_CHANNELS} or {LEGACY_FEATURE_CHANNELS} channels, "
            f"got {source.shape}"
        )

    destination_path.parent.mkdir(parents=True, exist_ok=True)
    partial_path = destination_path.with_suffix(destination_path.suffix + ".partial")
    if destination_path.exists() or partial_path.exists():
        raise FileExistsError(f"refusing to overwrite {destination_path} or its partial file")

    output_shape = (source.shape[0], ACTIVE_FEATURE_CHANNELS, source.shape[2])
    destination = open_memmap(
        partial_path,
        mode="w+",
        dtype=source.dtype,
        shape=output_shape,
    )
    events: Counter = Counter()
    minimum_delta = float("inf")

    try:
        for start in range(0, len(source), chunk_size):
            stop = min(start + chunk_size, len(source))
            block = np.array(source[start:stop, :ACTIVE_FEATURE_CHANNELS, :], copy=True)
            for rows in block:
                events.update(
                    _repair_trace(rows, negative_threshold, modulus_tolerance)
                )
            minimum_delta = min(minimum_delta, float(block[:, 1:8:2, :].min()))
            destination[start:stop] = block
        destination.flush()
        del destination
        os.replace(partial_path, destination_path)
    except BaseException:
        del destination
        if partial_path.exists():
            partial_path.unlink()
        raise

    return {
        "source": str(source_path),
        "destination": str(destination_path),
        "input_shape": list(source.shape),
        "output_shape": list(output_shape),
        "events": dict(sorted(events.items())),
        "minimum_repaired_delta": minimum_delta,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("input_root", type=Path)
    parser.add_argument("output_root", type=Path)
    parser.add_argument("--chunk-size", type=int, default=256)
    parser.add_argument("--negative-threshold", type=float, default=1e9)
    parser.add_argument("--modulus-tolerance", type=float, default=2e7)
    args = parser.parse_args()

    input_root = args.input_root.resolve()
    output_root = args.output_root.resolve()
    if input_root == output_root:
        raise SystemExit("input_root and output_root must differ")

    sources = sorted(input_root.rglob("X_*ms.npy"))
    if not sources:
        raise SystemExit(f"no X_*ms.npy arrays found under {input_root}")

    reports = []
    for index, source_path in enumerate(sources, 1):
        relative_path = source_path.relative_to(input_root)
        destination_path = output_root / relative_path
        print(f"[{index}/{len(sources)}] {relative_path}", flush=True)
        report = process_array(
            source_path,
            destination_path,
            chunk_size=args.chunk_size,
            negative_threshold=args.negative_threshold,
            modulus_tolerance=args.modulus_tolerance,
        )
        reports.append(report)
        print(f"  shape={report['output_shape']} events={report['events']}", flush=True)

        time_step = source_path.stem.removeprefix("X_")
        label_source = source_path.with_name(f"y_{time_step}.npy")
        label_destination = destination_path.with_name(f"y_{time_step}.npy")
        if not label_source.exists():
            raise FileNotFoundError(label_source)
        label_destination.parent.mkdir(parents=True, exist_ok=True)
        if label_destination.exists():
            raise FileExistsError(f"refusing to overwrite {label_destination}")
        shutil.copy2(label_source, label_destination)

    summary = {
        "input_root": str(input_root),
        "output_root": str(output_root),
        "arrays": reports,
        "totals": dict(
            sorted(
                sum((Counter(report["events"]) for report in reports), Counter()).items()
            )
        ),
    }
    report_path = output_root / "postprocess-report.json"
    with report_path.open("w", encoding="utf-8") as handle:
        json.dump(summary, handle, indent=2)
        handle.write("\n")
    print(f"report: {report_path}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
