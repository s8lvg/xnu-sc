#!/usr/bin/env python3

# /// script
# requires-python = ">=3.9"
# dependencies = ["numpy>=2.0.0"]
# ///

"""Convert a directory of per-trace .npz files into pre-resampled .npy datasets.

Run once per data directory; classify.py can then load the .npy files instantly.

Usage:
    python3 convert.py data/results_30x100_newheadless --out data/prepared_30x100
"""

import argparse
from concurrent.futures import ProcessPoolExecutor
from functools import partial
from pathlib import Path

import numpy as np
from numpy.lib.format import open_memmap

WINDOW_MS = 12_000
DEFAULT_TIME_STEPS = [25, 50, 100, 200]
EXCLUDED_COUNTERS = {"vm.wk_compressed_bytes_total"}


def _bin_edges_ns(time_step_ms):
    return np.arange(0, WINDOW_MS + 1, time_step_ms, dtype=np.int64) * 1_000_000


def _resample_one(path, time_steps):
    """Load one trace and resample it. Returns {time_step: rows}, label.

    Resampling happens in the worker so the ~11 MB of raw samples never leaves
    it - only the ~50 kB of resampled rows crosses the process boundary.
    """
    try:
        with np.load(path) as d:
            t_ns = d["t_ns"]
            xp = t_ns.astype(np.float64) - float(t_ns[0])
            channels = [
                d[c].astype(np.float64) for c in sorted(d.files)
                if c not in ("label", "t_ns") and c not in EXCLUDED_COUNTERS
            ]
            label = str(d["label"])
    except Exception:
        print(f"Error loading {path}", flush=True)
        raise

    out = {}
    for ts in time_steps:
        edges = _bin_edges_ns(ts)
        rows = []
        for vf in channels:
            vf = vf - vf[0]
            cum = np.interp(edges, xp, vf, right=vf[-1])
            delta = np.empty_like(cum)
            delta[0] = 0.0
            delta[1:] = np.diff(cum)
            rows.extend([cum, delta])
        out[ts] = np.array(rows)
    return out, label


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("data_dir")
    parser.add_argument("--out", required=True, help="output directory for .npy files")
    parser.add_argument("--time-steps", type=int, nargs="+", default=DEFAULT_TIME_STEPS)
    args = parser.parse_args()

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    paths = sorted(Path(args.data_dir).glob("*.npz"))
    n = len(paths)
    if not n:
        raise SystemExit(f"no .npz files in {args.data_dir}")
    print(f"Converting {n} traces …", flush=True)

    # X arrays are written straight to disk as they stream in, so peak memory is
    # one trace per worker rather than the whole dataset.
    Xs, labels = {}, []
    worker = partial(_resample_one, time_steps=args.time_steps)
    with ProcessPoolExecutor() as ex:
        for i, (rows, label) in enumerate(ex.map(worker, paths, chunksize=8)):
            if not Xs:
                Xs = {
                    ts: open_memmap(
                        out / f"X_{ts}ms.npy",
                        mode="w+",
                        dtype=np.float64,
                        shape=(n,) + rows[ts].shape,
                    )
                    for ts in args.time_steps
                }
            for ts in args.time_steps:
                Xs[ts][i] = rows[ts]
            labels.append(label)
            if (i + 1) % 500 == 0:
                print(f"  {i + 1}/{n}", flush=True)

    y = np.array(labels)
    for ts in args.time_steps:
        Xs[ts].flush()
        np.save(out / f"y_{ts}ms.npy", y)
        print(f"{ts}ms: shape={Xs[ts].shape}  saved to {out}")
    print(f"done — {n} traces, {len(set(labels))} classes")


if __name__ == "__main__":
    main()
