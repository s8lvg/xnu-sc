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
from sktime.transformations.panel.rocket import MiniRocketMultivariate

WINDOW_MS = 12_000  # longest trace the tracer can record
SEED = 42
ACTIVE_FEATURE_CHANNELS = 10
LEGACY_FEATURE_CHANNELS = 12


def _active_channels(X):
    """Drop the legacy cumulative/delta pair for the inactive wk counter."""
    if X.ndim != 3:
        raise ValueError(f"expected a 3-D feature array, got shape {X.shape}")
    if X.shape[1] == LEGACY_FEATURE_CHANNELS:
        return X[:, :ACTIVE_FEATURE_CHANNELS, :]
    if X.shape[1] != ACTIVE_FEATURE_CHANNELS:
        raise ValueError(
            f"expected {ACTIVE_FEATURE_CHANNELS} active or "
            f"{LEGACY_FEATURE_CHANNELS} legacy channels, got shape {X.shape}"
        )
    return X


def load_dataset(prepared_dir, time_step_ms):
    """Load pre-resampled X/y .npy files produced by convert.py."""
    d = Path(prepared_dir)
    return (
        _active_channels(np.load(d / f"X_{time_step_ms}ms.npy")),
        np.load(d / f"y_{time_step_ms}ms.npy", allow_pickle=True),
    )


def evaluate_cv(name, estimator, X, y, cv):
    print(f"  {name:<16s} … ", end="", flush=True)
    s = cross_val_score(estimator, X, y, cv=cv, n_jobs=-1)
    print(f"mean={s.mean():.3f}  std={s.std():.3f}")


def evaluate_holdout(name, estimator, X_train, y_train, X_test, y_test):
    print(f"  {name:<16s} … ", end="", flush=True)
    estimator.fit(X_train, y_train)
    acc = estimator.score(X_test, y_test)
    print(f"acc={acc:.3f}  (n_test={len(y_test)})")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "data_dir",
        help="training data: directory with X_<ts>ms.npy / y_<ts>ms.npy (from convert.py)",
    )
    parser.add_argument(
        "--eval-dir",
        default=None,
        help="eval data: if given, train on data_dir and score on this directory instead of cross-validating",
    )
    parser.add_argument(
        "--time-steps",
        type=int,
        nargs="+",
        default=[25, 50, 100, 200],
        help="bin widths in ms to evaluate",
    )
    args = parser.parse_args()

    cv = StratifiedKFold(n_splits=5, random_state=SEED, shuffle=True)
    n_jobs = os.cpu_count() or 1

    mini_mv = lambda: make_pipeline(
        MiniRocketMultivariate(num_kernels=10_000, random_state=SEED, n_jobs=n_jobs),
        StandardScaler(with_mean=False),
        RidgeClassifierCV(alphas=np.logspace(-3, 3, 10)),
    )

    for ts in args.time_steps:
        print(f"\n--- time_step={ts}ms ---")
        X_both, y = load_dataset(args.data_dir, ts)

        if args.eval_dir:
            X_eval_both, y_eval = load_dataset(args.eval_dir, ts)
            print(f"  train={len(y)}  eval={len(y_eval)}")

        for mode, X in (
            ("both", X_both),
            ("delta", X_both[:, 1::2, :]),
            ("cum", X_both[:, 0::2, :]),
        ):
            Xf = X.astype(np.float64)
            print(f"  channels={mode}  shape={Xf.shape}")

            if args.eval_dir:
                X_eval = {
                    "both": X_eval_both,
                    "delta": X_eval_both[:, 1::2, :],
                    "cum": X_eval_both[:, 0::2, :],
                }[mode]
                Xf_eval = X_eval.astype(np.float64)
                evaluate_holdout(
                    "RF flatten",
                    RandomForestClassifier(
                        n_estimators=300, random_state=SEED, n_jobs=-1
                    ),
                    Xf.reshape(Xf.shape[0], -1),
                    y,
                    Xf_eval.reshape(Xf_eval.shape[0], -1),
                    y_eval,
                )
                evaluate_holdout("MiniRocketMV", mini_mv(), Xf, y, Xf_eval, y_eval)
            else:
                evaluate_cv(
                    "RF flatten",
                    RandomForestClassifier(
                        n_estimators=300, random_state=SEED, n_jobs=-1
                    ),
                    Xf.reshape(Xf.shape[0], -1),
                    y,
                    cv,
                )
                evaluate_cv("MiniRocketMV", mini_mv(), Xf, y, cv)


if __name__ == "__main__":
    main()
