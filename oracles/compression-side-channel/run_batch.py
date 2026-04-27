#!/usr/bin/env python3

import argparse
import csv
import os
import re
import subprocess
import sys
import time
from pathlib import Path


ATTEMPT_RE = re.compile(r"Attempt (\d+)/(\d+):")
RECOVERED_RE = re.compile(r"Recovered:\s*(0x[0-9A-Fa-f]+)")
STAGE1_COMPLETE_RE = re.compile(r"Stage 1 complete:\s*upper=(0x[0-9A-Fa-f]+) bit9=(\d+)")
STAGE1_ONLY_RE = re.compile(r"Stage 1 recovered:\s*upper=(0x[0-9A-Fa-f]+) bit9=(\d+)")
STAGE1_CAL_RE = re.compile(r"Stage 1 calibration:\s*([0-9.]+)s")
STAGE1_SEARCH_RE = re.compile(r"Stage 1 search:\s*(\d+) candidates in ([0-9.]+)s")
STAGE2_SEARCH_RE = re.compile(r"Stage 2 search:\s*(\d+) candidates in ([0-9.]+)s")
STAGE2_CAL_RE = re.compile(r"Stage 2 calibration:\s*([0-9.]+)s")
PRESSURE_RE = re.compile(r"Pressure setup:\s*([0-9.]+)s")
DISCOVERY_RE = re.compile(r"Page discovery:\s*([0-9.]+)s")
MEASURED_RE = re.compile(r"Measured stages total:\s*([0-9.]+)s")
WALL_RE = re.compile(r"Wall time:\s*([0-9.]+)s")
FOUND_LOWER_RE = re.compile(r"Found lower=(0x[0-9A-Fa-f]+)")


def parse_args():
    p = argparse.ArgumentParser(description="Run batched compression-side-channel trials.")
    p.add_argument("--output", required=True, help="CSV output path")
    p.add_argument("--victim", default="./build/victim")
    p.add_argument("--attacker", default="./build/attacker")
    p.add_argument("--scan-lo", required=True, help="lower upper22 scan bound")
    p.add_argument("--scan-hi", required=True, help="upper upper22 scan bound")
    p.add_argument("--secret", action="append", default=[], help="secret word to recover")
    p.add_argument("--upper-word", help="upper bits for generated secrets")
    p.add_argument("--low9-list", help="comma-separated low-9 values for generated secrets")
    p.add_argument("--repeat-each", type=int, default=1)
    p.add_argument(
        "--repeat-mode",
        choices=["block", "round-robin"],
        default="block",
        help="order repeated trials either by secret blocks or interleaved rounds",
    )
    p.add_argument("--timeout", type=float, default=300.0, help="per-trial timeout in seconds")
    p.add_argument("--startup-timeout", type=float, default=5.0, help="victim socket startup timeout")
    p.add_argument("--socket-path", default="/tmp/wkdm-disclosure.sock")
    p.add_argument("--retries", type=int, default=None)
    p.add_argument("--margin", type=int, default=None, help="decision margin")
    p.add_argument("--find-attempts", type=int, default=None)
    p.add_argument("--find-timeout", type=float, default=None)
    p.add_argument("--pressure-margin-mb", type=int, default=None)
    p.add_argument("--pressure-window-pct", type=int, default=None)
    p.add_argument("--pressure-workers", type=int, default=None)
    p.add_argument("--stage1-only", action="store_true")
    return p.parse_args()


def parse_int(raw):
    return int(raw, 0)


def build_secrets(args):
    secrets = [parse_int(s) for s in args.secret]
    if args.low9_list:
      if not args.upper_word:
        raise SystemExit("--low9-list requires --upper-word")
      upper_word = parse_int(args.upper_word)
      for item in args.low9_list.split(","):
        item = item.strip()
        if not item:
          continue
        low9 = parse_int(item)
        if low9 < 0 or low9 >= 512:
          raise SystemExit(f"low9 out of range: {item}")
        secrets.append(upper_word | low9)
    if not secrets:
      raise SystemExit("need at least one --secret or --upper-word/--low9-list")
    return secrets


def build_trials(args):
    secrets = build_secrets(args)
    trials = []

    if args.repeat_mode == "round-robin":
        for repeat_index in range(args.repeat_each):
            for secret_index, secret in enumerate(secrets, start=1):
                trials.append(
                    {
                        "secret": secret,
                        "secret_index": secret_index,
                        "repeat_index": repeat_index + 1,
                    }
                )
    else:
        for secret_index, secret in enumerate(secrets, start=1):
            for repeat_index in range(args.repeat_each):
                trials.append(
                    {
                        "secret": secret,
                        "secret_index": secret_index,
                        "repeat_index": repeat_index + 1,
                    }
                )

    return trials


def build_env(args):
    env = os.environ.copy()
    mapping = {
        "WKDM_ATTACK_RETRIES": args.retries,
        "WKDM_ATTACK_MARGIN": args.margin,
        "WKDM_FIND_ATTEMPTS": args.find_attempts,
        "WKDM_FIND_TIMEOUT_S": args.find_timeout,
        "WKDM_PRESSURE_MARGIN_MB": args.pressure_margin_mb,
        "WKDM_CHURN_WINDOW_PCT": args.pressure_window_pct,
        "WKDM_CHURN_WORKERS": args.pressure_workers,
        "WKDM_STAGE1_ONLY": 1 if args.stage1_only else None,
    }
    for key, value in mapping.items():
        if value is not None:
            env[key] = str(value)
    return env


def wait_for_socket(path, timeout_s):
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if os.path.exists(path):
            return True
        time.sleep(0.05)
    return False


def terminate_process(proc):
    if proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=2.0)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=2.0)


def detect_error_kind(output, returncode):
    if "could not identify victim page" in output:
        return "discover_fail"
    if "Stage 1 failed" in output:
        return "stage1_fail"
    if "No suitable filler configuration found" in output:
        return "stage2_no_filler"
    if returncode == 124:
        return "timeout"
    if returncode != 0:
        return "attacker_error"
    if "Recovered:" in output:
        return "wrong_recovery"
    return "unknown"


def parse_metrics(output):
    attempts = [int(m.group(1)) for m in ATTEMPT_RE.finditer(output)]
    recovered = RECOVERED_RE.search(output)
    stage1_complete = STAGE1_ONLY_RE.search(output) or STAGE1_COMPLETE_RE.search(output)
    stage1_cal = STAGE1_CAL_RE.search(output)
    stage1_search = STAGE1_SEARCH_RE.search(output)
    stage2_search = STAGE2_SEARCH_RE.search(output)
    stage2_cal = STAGE2_CAL_RE.search(output)
    pressure = PRESSURE_RE.search(output)
    discovery = DISCOVERY_RE.search(output)
    measured = MEASURED_RE.search(output)
    wall = WALL_RE.search(output)
    found_lower = FOUND_LOWER_RE.search(output)
    return {
        "attempts_used": max(attempts) if attempts else "",
        "recovered_word": parse_int(recovered.group(1)) if recovered else "",
        "stage1_recovered_upper": parse_int(stage1_complete.group(1)) if stage1_complete else "",
        "stage1_recovered_bit9": int(stage1_complete.group(2)) if stage1_complete else "",
        "stage1_candidates": int(stage1_search.group(1)) if stage1_search else "",
        "stage1_search_s": float(stage1_search.group(2)) if stage1_search else "",
        "stage1_calibration_s": float(stage1_cal.group(1)) if stage1_cal else "",
        "stage2_candidates": int(stage2_search.group(1)) if stage2_search else "",
        "stage2_search_s": float(stage2_search.group(2)) if stage2_search else "",
        "stage2_calibration_s": float(stage2_cal.group(1)) if stage2_cal else "",
        "pressure_setup_s": float(pressure.group(1)) if pressure else "",
        "page_discovery_s": float(discovery.group(1)) if discovery else "",
        "measured_total_s": float(measured.group(1)) if measured else "",
        "wall_time_s": float(wall.group(1)) if wall else "",
        "found_lower": parse_int(found_lower.group(1)) if found_lower else "",
    }


def run_trial(args, env, secret):
    socket_path = args.socket_path
    try:
        os.unlink(socket_path)
    except FileNotFoundError:
        pass

    victim = subprocess.Popen(
        [args.victim, hex(secret)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    attacker_rc = None
    output = ""
    started = wait_for_socket(socket_path, args.startup_timeout)
    if not started:
        terminate_process(victim)
        return {
            "secret": secret,
            "success": 0,
            "returncode": "",
            "error_kind": "victim_startup",
            "raw_output": "",
        }

    try:
        attacker = subprocess.run(
            [args.attacker, str(victim.pid), args.scan_lo, args.scan_hi],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            env=env,
            timeout=args.timeout,
            check=False,
        )
        attacker_rc = attacker.returncode
        output = attacker.stdout
    except subprocess.TimeoutExpired as exc:
        attacker_rc = 124
        output = exc.stdout or ""
    finally:
        terminate_process(victim)
        try:
            os.unlink(socket_path)
        except FileNotFoundError:
            pass

    metrics = parse_metrics(output)
    recovered_word = metrics["recovered_word"]
    stage1_prefix = ""
    if metrics["stage1_recovered_upper"] != "" and metrics["stage1_recovered_bit9"] != "":
        stage1_prefix = metrics["stage1_recovered_upper"] | (metrics["stage1_recovered_bit9"] << 9)

    if args.stage1_only:
        success = int(attacker_rc == 0 and stage1_prefix != "" and stage1_prefix == (secret & ~0x1FF))
        if success:
            error_kind = ""
        elif attacker_rc == 0 and stage1_prefix != "":
            error_kind = "wrong_stage1"
        else:
            error_kind = detect_error_kind(output, attacker_rc)
    else:
        success = int(attacker_rc == 0 and recovered_word != "" and recovered_word == secret)
        error_kind = "" if success else detect_error_kind(output, attacker_rc)
    row = {
        "scan_lo": args.scan_lo,
        "scan_hi": args.scan_hi,
        "retries": args.retries if args.retries is not None else "",
        "margin": args.margin if args.margin is not None else "",
        "find_attempts": args.find_attempts if args.find_attempts is not None else "",
        "find_timeout": args.find_timeout if args.find_timeout is not None else "",
        "pressure_margin_mb": args.pressure_margin_mb if args.pressure_margin_mb is not None else "",
        "pressure_window_pct": args.pressure_window_pct if args.pressure_window_pct is not None else "",
        "pressure_workers": args.pressure_workers if args.pressure_workers is not None else "",
        "secret": secret,
        "success": success,
        "returncode": attacker_rc,
        "error_kind": error_kind,
        **metrics,
        "raw_output": output.strip(),
    }
    return row


def main():
    args = parse_args()
    trials = build_trials(args)
    env = build_env(args)

    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    fieldnames = [
        "scan_lo",
        "scan_hi",
        "retries",
        "margin",
        "find_attempts",
        "find_timeout",
        "pressure_margin_mb",
        "pressure_window_pct",
        "pressure_workers",
        "trial_index",
        "secret_index",
        "repeat_index",
        "secret",
        "success",
        "returncode",
        "error_kind",
        "attempts_used",
        "recovered_word",
        "stage1_recovered_upper",
        "stage1_recovered_bit9",
        "found_lower",
        "stage1_candidates",
        "stage1_calibration_s",
        "stage1_search_s",
        "stage2_candidates",
        "stage2_calibration_s",
        "stage2_search_s",
        "pressure_setup_s",
        "page_discovery_s",
        "measured_total_s",
        "wall_time_s",
        "raw_output",
    ]

    with output_path.open("w", newline="") as fp:
        writer = csv.DictWriter(fp, fieldnames=fieldnames)
        writer.writeheader()

        total = len(trials)
        successes = 0
        for idx, trial in enumerate(trials, start=1):
            secret = trial["secret"]
            row = run_trial(args, env, secret)
            row["trial_index"] = idx
            row["secret_index"] = trial["secret_index"]
            row["repeat_index"] = trial["repeat_index"]
            writer.writerow(row)
            fp.flush()

            if row["success"]:
                successes += 1
                if args.stage1_only:
                    status = (
                        f"ok stage1=0x{(row['stage1_recovered_upper'] | (row['stage1_recovered_bit9'] << 9)):08X} "
                        f"wall={row['wall_time_s']}"
                    )
                else:
                    status = f"ok recovered=0x{row['recovered_word']:08X} wall={row['wall_time_s']}"
            else:
                status = f"fail kind={row['error_kind']}"
            print(f"[{idx}/{total}] secret=0x{secret:08X} {status}", file=sys.stderr, flush=True)

    print(f"completed {successes}/{len(trials)} successes -> {output_path}", file=sys.stderr)


if __name__ == "__main__":
    main()
