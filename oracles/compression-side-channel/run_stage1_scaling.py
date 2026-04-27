#!/usr/bin/env python3

import argparse
import json
import os
import random
import signal
import subprocess
import sys
import time
from pathlib import Path


def parse_int(raw):
    return int(raw, 0)


def parse_csv_ints(raw):
    values = []
    for item in raw.split(","):
        item = item.strip()
        if not item:
            continue
        values.append(parse_int(item))
    return values


def parse_args():
    p = argparse.ArgumentParser(description="Run Stage-1-only scaling batches.")
    p.add_argument("--output-dir", default="results")
    p.add_argument("--base-upper22", default="0x48D15")
    p.add_argument("--widths", default="1024,2048,4096,8192,16384")
    p.add_argument("--timeouts", default="900,1500,2100,3000,4200")
    p.add_argument("--repeats", type=int, default=3)
    p.add_argument("--seed", type=int, default=202603282)
    p.add_argument("--wait-for-pid", type=int, default=0)
    p.add_argument("--retries", type=int, default=20)
    p.add_argument("--margin", type=int, default=0)
    p.add_argument("--find-attempts", type=int, default=8)
    p.add_argument("--find-timeout", type=float, default=20.0)
    p.add_argument("--timeout-scale", type=float, default=1.0)
    p.add_argument("--dry-run", action="store_true")
    return p.parse_args()


def wait_for_pid(pid):
    while True:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return
        time.sleep(30.0)


def main():
    args = parse_args()
    widths = parse_csv_ints(args.widths)
    timeouts = parse_csv_ints(args.timeouts)
    if len(widths) != len(timeouts):
        raise SystemExit("--widths and --timeouts must have the same number of entries")

    base_upper22 = parse_int(args.base_upper22)
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    run_batch = Path(__file__).with_name("run_batch.py")

    if args.wait_for_pid:
        print(f"[suite] waiting for pid {args.wait_for_pid}", flush=True)
        wait_for_pid(args.wait_for_pid)

    manifest = []
    for width, timeout_s in zip(widths, timeouts):
        rng = random.Random((args.seed << 16) ^ width)
        scan_lo = base_upper22
        scan_hi = base_upper22 + width - 1
        secrets = []
        for _ in range(args.repeats):
            upper22 = scan_lo + rng.randrange(width)
            low9 = rng.randrange(512)
            secrets.append((upper22 << 10) | low9)
        manifest.append(
            {
                "width_upper22": width,
                "timeout_s": timeout_s,
                "scan_lo": hex(scan_lo),
                "scan_hi": hex(scan_hi),
                "secrets": [hex(secret) for secret in secrets],
            }
        )

    manifest_path = output_dir / f"stage1_scaling_seed{args.seed}.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
    print(f"[suite] wrote manifest to {manifest_path}", flush=True)

    for entry in manifest:
        width = entry["width_upper22"]
        timeout_s = max(1, int(round(entry["timeout_s"] * args.timeout_scale)))
        output_path = output_dir / f"stage1_scale_w{width}_n{args.repeats}_seed{args.seed}.csv"
        cmd = [
            sys.executable,
            str(run_batch),
            "--stage1-only",
            "--output",
            str(output_path),
            "--scan-lo",
            entry["scan_lo"],
            "--scan-hi",
            entry["scan_hi"],
            "--repeat-each",
            "1",
            "--repeat-mode",
            "block",
            "--retries",
            str(args.retries),
            "--margin",
            str(args.margin),
            "--find-attempts",
            str(args.find_attempts),
            "--find-timeout",
            str(args.find_timeout),
            "--timeout",
            str(timeout_s),
        ]
        for secret in entry["secrets"]:
            cmd.extend(["--secret", secret])

        print("[suite] RUN", " ".join(cmd), flush=True)
        if args.dry_run:
            continue

        completed = subprocess.run(cmd)
        print(f"[suite] DONE width={width} rc={completed.returncode}", flush=True)
        if completed.returncode != 0:
            print(f"[suite] width={width} failed; continuing", flush=True)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        signal.signal(signal.SIGINT, signal.SIG_DFL)
        raise
