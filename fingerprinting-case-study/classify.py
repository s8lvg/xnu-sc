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
"""Classifier for compressor-trace .npz fingerprints."""

import argparse
import os
from pathlib import Path

os.environ.setdefault("NUMBA_NUM_THREADS", str(os.cpu_count() or 1))

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import RidgeClassifierCV
from sklearn.model_selection import StratifiedKFold, cross_val_score
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sktime.transformations.panel.rocket import MiniRocketMultivariate, MultiRocketMultivariate

WINDOW_MS = 12_000     # longest trace the tracer can record
SEED = 42


def load_dataset(prepared_dir, time_step_ms):
    """Load pre-resampled X/y .npy files produced by convert.py."""
    d = Path(prepared_dir)
    return (
        np.load(d / f"X_{time_step_ms}ms.npy"),
        np.load(d / f"y_{time_step_ms}ms.npy", allow_pickle=True),
    )


def evaluate(name, estimator, X, y, cv):
    print(f"  {name:<16s} … ", end="", flush=True)
    # transform-once for rocket: fit on all data, then CV only on Ridge
    if hasattr(estimator, "steps"):
        rocket, scaler = estimator.steps[0][1], estimator.steps[1][1]
        clf = estimator.steps[2][1]
        Xt = scaler.fit_transform(rocket.fit_transform(X))
        s = cross_val_score(clf, Xt, y, cv=cv, n_jobs=-1)
    else:
        s = cross_val_score(estimator, X, y, cv=cv, n_jobs=-1)
    print(f"mean={s.mean():.3f}  std={s.std():.3f}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("data_dir", help="directory with pre-built X_<ts>ms.npy / y_<ts>ms.npy (from convert.py)")
    parser.add_argument(
        "--time-steps", type=int, nargs="+", default=[100, 200],
        help="bin widths in ms to evaluate",
    )
    args = parser.parse_args()

    cv = StratifiedKFold(n_splits=5, random_state=SEED, shuffle=True)
    n_jobs = os.cpu_count() or 1

    mini_mv  = lambda: make_pipeline(
        MiniRocketMultivariate(num_kernels=10_000, random_state=SEED, n_jobs=n_jobs),
        StandardScaler(with_mean=False),
        RidgeClassifierCV(alphas=np.logspace(-3, 3, 10)),
    )

    for ts in args.time_steps:
        print(f"\n--- time_step={ts}ms ---")
        X_both, y = load_dataset(args.data_dir, ts)
        for mode, X in (("both", X_both), ("delta", X_both[:, 1::2, :]), ("cum", X_both[:, 0::2, :])):
            Xf = X.astype(np.float64)
            print(f"  channels={mode}  shape={Xf.shape}")
            evaluate("RF flatten",
                     RandomForestClassifier(n_estimators=300, random_state=SEED, n_jobs=-1),
                     Xf.reshape(Xf.shape[0], -1), y, cv)
            evaluate("MiniRocketMV",  mini_mv(), Xf, y, cv)


if __name__ == "__main__":
    main()
