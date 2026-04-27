#!/usr/bin/env python3

# /// script
# requires-python = ">=3.9"
# dependencies = [
#     "numpy>=2.0.0",
#     "scikit-learn>=1.5.0",
#     "sktime>=0.30",
#     "numba",
# ]
# ///
"""Build a normalised confusion matrix from compressor-trace fingerprints.

Takes a directory of .npz traces (or a pre-built X/y .npy pair from
convert.py), runs cross_val_predict with the MiniRocket+Ridge pipeline
from classify.py, and writes two CSV files intended for direct
consumption by a pgfplots matrix plot:

    <out>-labels.csv    idx,label            -- class ordering
    <out>.csv           x,y,value            -- long-format matrix
                                                (rows normalised to 1)

Usage:
    uv run confusion.py data/results_30x100 \\
        --out ../../article/data/fingerprint-confusion
"""

import argparse
import os
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

os.environ.setdefault("NUMBA_NUM_THREADS", str(os.cpu_count() or 1))

import numpy as np
from sklearn.linear_model import RidgeClassifierCV
from sklearn.metrics import confusion_matrix
from sklearn.model_selection import StratifiedKFold, cross_val_predict
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sktime.transformations.panel.rocket import MiniRocketMultivariate

WINDOW_MS = 12_000
SEED = 42


def _load_one(path):
    with np.load(path) as d:
        t_ns = d["t_ns"].copy()
        channels = [d[c].copy() for c in sorted(d.files) if c not in ("label", "t_ns")]
        label = str(d["label"])
    return t_ns, channels, label


def build_from_traces(trace_dir, time_step_ms):
    bin_edges_ns = np.arange(0, WINDOW_MS + 1, time_step_ms, dtype=np.int64) * 1_000_000
    paths = sorted(Path(trace_dir).glob("*.npz"))
    print(f"Loading {len(paths)} traces ...", flush=True)
    with ProcessPoolExecutor() as ex:
        records = list(ex.map(_load_one, paths))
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


def build_from_prepared(prepared_dir, time_step_ms):
    d = Path(prepared_dir)
    X = np.load(d / f"X_{time_step_ms}ms.npy")
    y = np.load(d / f"y_{time_step_ms}ms.npy", allow_pickle=True)
    return X, y


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("data_dir",
                        help="directory with .npz traces or pre-built X_<ts>ms.npy / y_<ts>ms.npy")
    parser.add_argument("--out", required=True,
                        help="output prefix; writes <out>.csv and <out>-labels.csv")
    parser.add_argument("--time-step", type=int, default=200, help="bin width in ms")
    parser.add_argument("--num-kernels", type=int, default=10_000)
    parser.add_argument("--folds", type=int, default=5)
    args = parser.parse_args()

    d = Path(args.data_dir)
    if list(d.glob("X_*ms.npy")):
        print(f"Using prepared data in {d}", flush=True)
        X, y = build_from_prepared(d, args.time_step)
    else:
        X, y = build_from_traces(d, args.time_step)
    X = X.astype(np.float64)
    print(f"X={X.shape}  y={y.shape}  classes={len(np.unique(y))}", flush=True)

    n_jobs = os.cpu_count() or 1
    pipeline = make_pipeline(
        MiniRocketMultivariate(num_kernels=args.num_kernels, random_state=SEED, n_jobs=n_jobs),
        StandardScaler(with_mean=False),
        RidgeClassifierCV(alphas=np.logspace(-3, 3, 10)),
    )
    cv = StratifiedKFold(n_splits=args.folds, random_state=SEED, shuffle=True)

    print("Running cross_val_predict ...", flush=True)
    # transform-once, predict under CV (mirrors classify.evaluate)
    rocket, scaler, clf = pipeline.steps[0][1], pipeline.steps[1][1], pipeline.steps[2][1]
    Xt = scaler.fit_transform(rocket.fit_transform(X))
    y_pred = cross_val_predict(clf, Xt, y, cv=cv, n_jobs=-1)

    labels = sorted(np.unique(y).tolist())
    cm = confusion_matrix(y, y_pred, labels=labels).astype(np.float64)
    row_sums = cm.sum(axis=1, keepdims=True)
    cm_norm = np.divide(cm, row_sums, where=row_sums > 0)

    acc = (y_pred == y).mean()
    print(f"overall accuracy = {acc:.4f}")

    out_base = Path(args.out)
    out_base.parent.mkdir(parents=True, exist_ok=True)

    labels_path = out_base.with_name(out_base.name + "-labels.csv")
    with labels_path.open("w") as f:
        f.write("idx,label\n")
        for i, lbl in enumerate(labels):
            f.write(f"{i},{lbl}\n")
    print(f"wrote {labels_path}")

    # long format for pgfplots matrix plot with mesh/cols=N
    # x = predicted column, y = true-label row
    data_path = out_base.with_suffix(".csv")
    with data_path.open("w") as f:
        f.write("x,y,value\n")
        for yi in range(cm_norm.shape[0]):
            for xi in range(cm_norm.shape[1]):
                f.write(f"{xi},{yi},{cm_norm[yi, xi]:.6f}\n")
    print(f"wrote {data_path}")


if __name__ == "__main__":
    main()
