#!/usr/bin/env python3
"""Fold-contained MultiRocket evaluation for the post-update M4 traces."""

from __future__ import annotations

import argparse
import json
import math
import os
import time
from pathlib import Path

os.environ.setdefault("NUMBA_NUM_THREADS", str(os.cpu_count() or 1))

import numpy as np
from sklearn.linear_model import RidgeClassifierCV
from sklearn.metrics import balanced_accuracy_score
from sklearn.model_selection import StratifiedKFold
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sktime.transformations.panel.rocket import MultiRocketMultivariate


SEED = 42


def estimator(num_kernels: int):
    return make_pipeline(
        MultiRocketMultivariate(
            num_kernels=num_kernels,
            normalise=False,
            n_jobs=os.cpu_count() or 1,
            random_state=SEED,
        ),
        StandardScaler(with_mean=False),
        RidgeClassifierCV(alphas=np.logspace(-3, 3, 10)),
    )


def wilson_interval(
    correct: int, total: int, z: float = 1.959963984540054
) -> tuple[float, float]:
    proportion = correct / total
    denominator = 1.0 + z * z / total
    center = (proportion + z * z / (2.0 * total)) / denominator
    half_width = (
        z
        * math.sqrt(
            proportion * (1.0 - proportion) / total
            + z * z / (4.0 * total * total)
        )
        / denominator
    )
    return center - half_width, center + half_width


def normalized_scores(scores: np.ndarray) -> np.ndarray:
    center = scores.mean(axis=1, keepdims=True)
    scale = scores.std(axis=1, keepdims=True)
    return (scores - center) / np.maximum(scale, 1e-12)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("data_dir", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--predictions-output", type=Path, required=True)
    parser.add_argument("--time-step-ms", type=int, default=25)
    parser.add_argument("--folds", type=int, default=5)
    parser.add_argument("--num-kernels", type=int, default=10_000)
    args = parser.parse_args()

    X = np.load(
        args.data_dir / f"X_{args.time_step_ms}ms.npy", mmap_mode="r"
    )
    y = np.load(
        args.data_dir / f"y_{args.time_step_ms}ms.npy", allow_pickle=True
    )
    if X.ndim != 3 or X.shape[1] != 10:
        raise ValueError(f"expected ten cumulative/delta channels, got {X.shape}")

    classes = np.unique(y)
    oof_scores = np.zeros((len(y), len(classes)), dtype=np.float32)
    fold_accuracies = []
    cv = StratifiedKFold(
        n_splits=args.folds, shuffle=True, random_state=SEED
    )

    print(
        f"MultiRocket CV: traces={len(y)} classes={len(classes)} "
        f"folds={args.folds} step={args.time_step_ms}ms "
        f"kernels={args.num_kernels}",
        flush=True,
    )
    started_all = time.monotonic()
    for fold, (train, test) in enumerate(cv.split(X, y), 1):
        started = time.monotonic()
        # sktime 1.1.0's multivariate MultiRocket kernels require float64.
        X_train = np.asarray(X[train], dtype=np.float64)
        X_test = np.asarray(X[test], dtype=np.float64)
        model = estimator(args.num_kernels)
        model.fit(X_train, y[train])
        model_classes = model.steps[-1][1].classes_
        if not np.array_equal(classes, model_classes):
            raise ValueError(f"fold {fold}: class order changed")
        scores = normalized_scores(model.decision_function(X_test))
        oof_scores[test] = scores.astype(np.float32)
        predictions = classes[np.argmax(scores, axis=1)]
        accuracy = float(np.mean(predictions == y[test]))
        fold_accuracies.append(accuracy)
        print(
            f"fold={fold}/{args.folds} acc={accuracy:.4f} "
            f"elapsed={time.monotonic() - started:.1f}s",
            flush=True,
        )

    order = np.argsort(-oof_scores, axis=1)
    predictions = classes[order[:, 0]]
    correct = predictions == y
    low, high = wilson_interval(int(correct.sum()), len(y))
    result = {
        "protocol": {
            "dataset": str(args.data_dir.resolve()),
            "traces": len(y),
            "classes": len(classes),
            "folds": args.folds,
            "shuffle": True,
            "seed": SEED,
            "time_step_ms": args.time_step_ms,
            "num_kernels": args.num_kernels,
            "classifier": "MultiRocketMultivariate + RidgeClassifierCV",
        },
        "accuracy": float(correct.mean()),
        "balanced_accuracy": float(balanced_accuracy_score(y, predictions)),
        "top3_accuracy": float(
            np.mean(
                [
                    truth in classes[order[index, :3]]
                    for index, truth in enumerate(y)
                ]
            )
        ),
        "correct": int(correct.sum()),
        "total": len(y),
        "accuracy_wilson_95": [low, high],
        "fold_accuracies": fold_accuracies,
        "fold_mean": float(np.mean(fold_accuracies)),
        "fold_std": float(np.std(fold_accuracies)),
        "elapsed_seconds": time.monotonic() - started_all,
    }

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.predictions_output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", encoding="utf-8") as handle:
        json.dump(result, handle, indent=2)
        handle.write("\n")
    np.savez_compressed(
        args.predictions_output,
        y=y,
        classes=classes,
        scores=oof_scores,
    )
    print(
        f"top1={result['accuracy']:.4f} top3={result['top3_accuracy']:.4f} "
        f"95%CI={result['accuracy_wilson_95']}",
        flush=True,
    )
    print(f"results: {args.output}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
