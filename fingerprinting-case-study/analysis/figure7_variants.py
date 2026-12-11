#!/usr/bin/env python3

# /// script
# requires-python = ">=3.10"
# dependencies = ["numpy", "matplotlib", "scikit-learn", "sktime", "numba"]
# ///
"""Render paper Figure 7 (website-fingerprint top-k + recall CDF).
Compares lab94 (A18 Pro) and lab62 (M4) datasets.

Outputs:
    analysis/out/fig7/fig7_recall_cdf.png      per-site recall CDF
    analysis/out/fig7/fig7_topk.png            top-k accuracy curves
    analysis/out/fig7/fig7_combined_topk_cdf.png  two-panel combined
    article/data/fingerprint-topk.csv          CSV for TikZ
    article/data/fingerprint-recall-cdf.csv    CSV for TikZ
"""
import argparse
import os
from pathlib import Path

os.environ.setdefault("NUMBA_NUM_THREADS", str(os.cpu_count() or 1))

import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from sklearn.base import clone
from sklearn.linear_model import RidgeClassifierCV
from sklearn.metrics import confusion_matrix
from sklearn.model_selection import StratifiedKFold, cross_val_predict
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sktime.transformations.panel.rocket import MiniRocketMultivariate

ROOT = Path(__file__).resolve().parents[1]
OUT = Path(__file__).resolve().parent / "out" / "fig7"
OUT.mkdir(parents=True, exist_ok=True)

DATASETS = {
    "A18 Pro (lab94)": ROOT / "data/seinzinger/webistes-50-many.converted",
    "M4 (lab62)":      ROOT / "data/seinzinger/websites-50-new.converted",
}

SEED = 42
TIME_STEP = 100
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


def evaluate(prepared_dir):
    X = _active_channels(
        np.load(prepared_dir / f"X_{TIME_STEP}ms.npy")
    ).astype(np.float64)
    y = np.load(prepared_dir / f"y_{TIME_STEP}ms.npy", allow_pickle=True)
    n_jobs = os.cpu_count() or 1
    pipe = make_pipeline(
        MiniRocketMultivariate(num_kernels=10_000, random_state=SEED, n_jobs=n_jobs),
        StandardScaler(with_mean=False),
        RidgeClassifierCV(alphas=np.logspace(-3, 3, 10)),
    )
    cv = StratifiedKFold(n_splits=5, random_state=SEED, shuffle=True)
    y_pred = cross_val_predict(pipe, X, y, cv=cv, n_jobs=-1)
    # decision-function scores for top-k
    scores = np.zeros((X.shape[0], len(np.unique(y))), dtype=np.float64)
    classes = None
    for tr, te in cv.split(X, y):
        fold_pipe = clone(pipe)
        fold_pipe.fit(X[tr], y[tr])
        s = fold_pipe.decision_function(X[te])
        clf = fold_pipe.steps[-1][1]
        if classes is None:
            classes = clf.classes_.copy()
        else:
            assert (classes == clf.classes_).all()
        scores[te] = s
    labels = sorted(np.unique(y).tolist())
    cm = confusion_matrix(y, y_pred, labels=labels).astype(np.float64)
    rs = cm.sum(axis=1, keepdims=True)
    cm_norm = np.divide(cm, rs, where=rs > 0)
    per_recall = np.diag(cm_norm)
    return dict(
        labels=labels, cm=cm_norm, recall=per_recall,
        y=y, scores=scores, classes=classes, acc=(y_pred == y).mean(),
    )


def load_predictions(path):
    """Load fold-contained scores emitted by the final CV scripts."""
    with np.load(path, allow_pickle=True) as data:
        y = data["y"]
        classes = data["classes"]
        scores = data["scores"]
    y_pred = classes[np.argmax(scores, axis=1)]
    labels = sorted(np.unique(y).tolist())
    cm = confusion_matrix(y, y_pred, labels=labels).astype(np.float64)
    row_sums = cm.sum(axis=1, keepdims=True)
    cm_norm = np.divide(cm, row_sums, where=row_sums > 0)
    return dict(
        labels=labels,
        cm=cm_norm,
        recall=np.diag(cm_norm),
        y=y,
        scores=scores,
        classes=classes,
        acc=(y_pred == y).mean(),
    )


def topk_acc(scores, classes, y_true, k):
    order = np.argsort(-scores, axis=1)[:, :k]
    topk_labels = classes[order]
    return np.mean([yt in topk_labels[i] for i, yt in enumerate(y_true)])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--a18-predictions", type=Path)
    parser.add_argument("--m4-predictions", type=Path)
    parser.add_argument("--article-data", type=Path)
    args = parser.parse_args()

    supplied = (args.a18_predictions is not None, args.m4_predictions is not None)
    if any(supplied) and not all(supplied):
        parser.error("provide both prediction files or neither")

    if all(supplied):
        print("Loading saved fold-contained predictions ...", flush=True)
        res = {
            "A18 Pro (lab94)": load_predictions(args.a18_predictions),
            "M4 (lab62)": load_predictions(args.m4_predictions),
        }
        for name, result in res.items():
            print(f"  {name}: acc={result['acc']:.4f}", flush=True)
    else:
        print("Computing CV predictions for both legacy datasets ...", flush=True)
        res = {}
        for name, d in DATASETS.items():
            print(f"  {name}", flush=True)
            res[name] = evaluate(d)
            print(f"    acc={res[name]['acc']:.4f}", flush=True)

    a_name, m_name = list(DATASETS)
    a, m = res[a_name], res[m_name]
    assert a["labels"] == m["labels"], "label sets differ"
    labels = a["labels"]
    n = len(labels)

    # --- recall CDF -------------------------------------------------------
    fig, ax = plt.subplots(figsize=(7, 5))
    for label, r, color in ((a_name, a["recall"], "#1f77b4"), (m_name, m["recall"], "#d62728")):
        rs = np.sort(r)
        ax.step(rs, np.arange(1, n+1) / n, where="post", label=f"{label} (mean={r.mean():.3f})", color=color, lw=2)
    ax.set_xlabel("per-site recall")
    ax.set_ylabel("fraction of sites with recall <= x")
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.grid(alpha=0.3)
    ax.legend(loc="upper left")
    ax.set_title("per-site recall CDF")
    plt.tight_layout(); plt.savefig(OUT / "fig7_recall_cdf.png", dpi=150, bbox_inches="tight"); plt.close(fig)
    print(f"wrote {OUT/'fig7_recall_cdf.png'}")

    # --- top-k ------------------------------------------------------------
    ks = list(range(1, 11))
    fig, ax = plt.subplots(figsize=(7, 5))
    for label, d, color in ((a_name, a, "#1f77b4"), (m_name, m, "#d62728")):
        accs = [topk_acc(d["scores"], d["classes"], d["y"], k) for k in ks]
        ax.plot(ks, accs, marker="o", label=f"{label}", color=color, lw=2)
        for k, val in zip(ks, accs):
            if k in (1, 3, 5):
                ax.annotate(f"{val:.2f}", (k, val), fontsize=7,
                            xytext=(4, -10 if color=='#d62728' else 4), textcoords="offset points")
    ax.set_xticks(ks)
    ax.set_xlabel("k")
    ax.set_ylabel("top-k accuracy")
    ax.set_ylim(0.7, 1.005)
    ax.grid(alpha=0.3)
    ax.legend(loc="lower right")
    ax.set_title("top-k accuracy")
    plt.tight_layout(); plt.savefig(OUT / "fig7_topk.png", dpi=150, bbox_inches="tight"); plt.close(fig)
    print(f"wrote {OUT/'fig7_topk.png'}")

    # --- CSV exports for article/data (consumed by TikZ) ------------------
    article_data = (
        args.article_data
        if args.article_data is not None
        else ROOT.parent.parent / "article" / "data"
    )
    article_data.mkdir(parents=True, exist_ok=True)

    ks_export = list(range(1, 11))
    a_topk = [topk_acc(a["scores"], a["classes"], a["y"], k) for k in ks_export]
    m_topk = [topk_acc(m["scores"], m["classes"], m["y"], k) for k in ks_export]
    topk_csv = article_data / "fingerprint-topk.csv"
    with topk_csv.open("w") as f:
        f.write("k,a18,m4\n")
        for k, va, vm in zip(ks_export, a_topk, m_topk):
            f.write(f"{k},{va:.6f},{vm:.6f}\n")
    print(f"wrote {topk_csv}")

    grid = np.linspace(0.0, 1.0, 201)

    def cdf_at(grid, recall):
        return np.array([(recall <= x).mean() for x in grid])

    a_cdf = cdf_at(grid, a["recall"])
    m_cdf = cdf_at(grid, m["recall"])
    cdf_csv = article_data / "fingerprint-recall-cdf.csv"
    with cdf_csv.open("w") as f:
        f.write("recall,a18,m4\n")
        for x, ca, cm_ in zip(grid, a_cdf, m_cdf):
            f.write(f"{x:.4f},{ca:.6f},{cm_:.6f}\n")
    print(f"wrote {cdf_csv}")

    # ===================================================================
    # Combined top-k + recall CDF (two-panel candidate for paper Fig.7)
    # ===================================================================
    ks = list(range(1, 11))
    fig, axes = plt.subplots(1, 2, figsize=(11, 4.2))

    # left panel: top-k accuracy
    ax = axes[0]
    for label, d, color in ((a_name, a, "#1f77b4"), (m_name, m, "#d62728")):
        accs = [topk_acc(d["scores"], d["classes"], d["y"], k) for k in ks]
        ax.plot(ks, accs, marker="o", color=color, lw=2, label=label)
        for k_ann in (1, 3):
            v = accs[k_ann - 1]
            ax.annotate(f"{v:.2f}", (k_ann, v), fontsize=8,
                        xytext=(6, -10 if color == "#d62728" else 6),
                        textcoords="offset points", color=color)
    ax.axvline(3, color="grey", lw=0.8, ls=":")
    ax.set_xticks(ks)
    ax.set_xlabel("k")
    ax.set_ylabel("top-k accuracy")
    ax.set_ylim(0.7, 1.005)
    ax.grid(alpha=0.3)
    ax.legend(loc="lower right")
    ax.set_title("(a) top-k accuracy")

    # right panel: per-site recall CDF
    ax = axes[1]
    for label, r, color in ((a_name, a["recall"], "#1f77b4"), (m_name, m["recall"], "#d62728")):
        rs = np.sort(r)
        ax.step(rs, np.arange(1, n+1) / n, where="post", color=color, lw=2,
                label=f"{label}  (mean={r.mean():.3f})")
    for thr in (0.8, 0.9):
        ax.axvline(thr, color="grey", lw=0.8, ls=":")
        ax.text(thr, 1.01, f"{thr:.1f}", ha="center", va="bottom", fontsize=7, color="grey")
    ax.set_xlabel("per-site recall")
    ax.set_ylabel("fraction of sites with recall <= x")
    ax.set_xlim(0, 1); ax.set_ylim(0, 1)
    ax.grid(alpha=0.3)
    ax.legend(loc="upper left")
    ax.set_title("(b) per-site recall CDF")

    plt.tight_layout(); plt.savefig(OUT / "fig7_combined_topk_cdf.png", dpi=150, bbox_inches="tight"); plt.close(fig)
    print(f"wrote {OUT/'fig7_combined_topk_cdf.png'}")


if __name__ == "__main__":
    main()
