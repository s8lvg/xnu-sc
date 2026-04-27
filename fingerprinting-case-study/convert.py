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
from pathlib import Path

import numpy as np

WINDOW_MS = 12_000
DEFAULT_TIME_STEPS = [25, 50, 100, 200]


def _load_one(path):
    with np.load(path) as d:
        t_ns = d["t_ns"].copy()
        channels = [d[c].copy() for c in sorted(d.files) if c not in ("label", "t_ns")]
        label = str(d["label"])
    return t_ns, channels, label


def build(records, time_step_ms):
    bin_edges_ns = np.arange(0, WINDOW_MS + 1, time_step_ms, dtype=np.int64) * 1_000_000
    X, y = [], []
    for t_ns, channels, label in records:
        rows = []
        for v in channels:
            vf = v.astype(np.float64) - float(v[0])
            xp = t_ns.astype(np.float64) - float(t_ns[0])
            cum = np.interp(bin_edges_ns, xp, vf, right=vf[-1])
            delta = np.empty_like(cum)
            delta[0] = 0.0
            delta[1:] = np.diff(cum)
            rows.extend([cum, delta])
        X.append(np.array(rows))
        y.append(label)
    return np.stack(X), np.array(y)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("data_dir")
    parser.add_argument("--out", required=True, help="output directory for .npy files")
    parser.add_argument("--time-steps", type=int, nargs="+", default=DEFAULT_TIME_STEPS)
    args = parser.parse_args()

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    paths = sorted(Path(args.data_dir).glob("*.npz"))
    print(f"Loading {len(paths)} traces …", flush=True)
    with ProcessPoolExecutor() as ex:
        records = list(ex.map(_load_one, paths))
    print(f"  done — {len(records)} traces, {len(set(r[2] for r in records))} classes")

    for ts in args.time_steps:
        print(f"Resampling {ts}ms … ", end="", flush=True)
        X, y = build(records, ts)
        np.save(out / f"X_{ts}ms.npy", X)
        np.save(out / f"y_{ts}ms.npy", y)
        print(f"shape={X.shape}  saved to {out}")


if __name__ == "__main__":
    main()
