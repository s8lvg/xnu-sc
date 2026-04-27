#!/usr/bin/env python3

import argparse
import csv
import math
import re
import statistics
from collections import defaultdict
from pathlib import Path


WIDTH_RE = re.compile(r"stage1_scale_w(\d+)_")


def parse_args():
    p = argparse.ArgumentParser(description="Summarize Stage-1 scaling CSV batches.")
    p.add_argument("paths", nargs="+", help="CSV files or directories containing CSV files")
    p.add_argument(
        "--format",
        choices=("table", "csv"),
        default="table",
        help="Output format",
    )
    return p.parse_args()


def iter_csv_paths(paths):
    for raw in paths:
        path = Path(raw)
        if path.is_dir():
            yield from sorted(path.glob("stage1_scale_w*_n*_seed*.csv"))
        else:
            yield path


def parse_width(path, row):
    raw = row.get("scan_hi") and row.get("scan_lo")
    if raw:
        try:
            lo = int(row["scan_lo"], 0)
            hi = int(row["scan_hi"], 0)
            return hi - lo + 1
        except ValueError:
            pass
    match = WIDTH_RE.search(path.name)
    if match:
        return int(match.group(1))
    raise ValueError(f"cannot infer width from {path}")


def summarize_group(width, rows):
    successful = [row for row in rows if row.get("success") == "1" and row.get("wall_time_s")]
    times = [float(row["wall_time_s"]) for row in successful]
    return {
        "width": width,
        "bits": int(round(math.log2(width))),
        "trials": len(rows),
        "successes": len(successful),
        "success_rate": (len(successful) / len(rows)) if rows else 0.0,
        "mean_wall_s": statistics.mean(times) if times else float("nan"),
        "stdev_wall_s": statistics.stdev(times) if len(times) >= 2 else 0.0,
        "median_wall_s": statistics.median(times) if times else float("nan"),
        "min_wall_s": min(times) if times else float("nan"),
        "max_wall_s": max(times) if times else float("nan"),
    }


def linear_regression(xs, ys):
    x_mean = statistics.mean(xs)
    y_mean = statistics.mean(ys)
    ss_xx = sum((x - x_mean) ** 2 for x in xs)
    ss_xy = sum((x - x_mean) * (y - y_mean) for x, y in zip(xs, ys))
    slope = ss_xy / ss_xx
    intercept = y_mean - slope * x_mean
    ss_tot = sum((y - y_mean) ** 2 for y in ys)
    ss_res = sum((y - (intercept + slope * x)) ** 2 for x, y in zip(xs, ys))
    r2 = 1.0 - (ss_res / ss_tot) if ss_tot else 1.0
    return intercept, slope, r2


def main():
    args = parse_args()
    grouped = defaultdict(list)

    for path in iter_csv_paths(args.paths):
        with path.open(newline="") as fh:
            reader = csv.DictReader(fh)
            rows = list(reader)
        if not rows:
            continue
        width = parse_width(path, rows[0])
        grouped[width].extend(rows)

    summaries = [summarize_group(width, grouped[width]) for width in sorted(grouped)]
    regression_points = []
    for width, rows in grouped.items():
        for row in rows:
            if row.get("success") == "1" and row.get("wall_time_s"):
                regression_points.append((width, float(row["wall_time_s"])))

    if args.format == "csv":
        writer = csv.writer(__import__("sys").stdout)
        writer.writerow(
            [
                "width",
                "bits",
                "trials",
                "successes",
                "success_rate",
                "mean_wall_s",
                "stdev_wall_s",
                "median_wall_s",
                "min_wall_s",
                "max_wall_s",
            ]
        )
        for row in summaries:
            writer.writerow(
                [
                    row["width"],
                    row["bits"],
                    row["trials"],
                    row["successes"],
                    f"{row['success_rate']:.6f}",
                    f"{row['mean_wall_s']:.6f}",
                    f"{row['stdev_wall_s']:.6f}",
                    f"{row['median_wall_s']:.6f}",
                    f"{row['min_wall_s']:.6f}",
                    f"{row['max_wall_s']:.6f}",
                ]
            )
        return

    print(
        f"{'width':>8}  {'bits':>4}  {'ok':>7}  {'mean':>10}  {'stddev':>10}  "
        f"{'median':>10}  {'min':>10}  {'max':>10}"
    )
    for row in summaries:
        print(
            f"{row['width']:8d}  {row['bits']:4d}  "
            f"{row['successes']:2d}/{row['trials']:<4d}  "
            f"{row['mean_wall_s']:10.2f}  {row['stdev_wall_s']:10.2f}  "
            f"{row['median_wall_s']:10.2f}  {row['min_wall_s']:10.2f}  "
            f"{row['max_wall_s']:10.2f}"
        )

    if len(regression_points) >= 2:
        xs = [width for width, _ in regression_points]
        ys = [wall_s for _, wall_s in regression_points]
        intercept, slope, r2 = linear_regression(xs, ys)
        predicted_2_22 = intercept + slope * (1 << 22)
        print()
        print(
            "fit: wall_time_s = "
            f"{intercept:.6f} + {slope:.12f} * width  "
            f"(R^2={r2:.4f}, predicted width 2^22={predicted_2_22/3600.0:.2f}h)"
        )


if __name__ == "__main__":
    main()
