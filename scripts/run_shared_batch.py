#!/usr/bin/env python3
"""Shared batch runner for the compression and decompression WKdm oracles.

For each secret, runs both oracle attackers back-to-back on the same secret
so per-stage timings can be compared directly. Emits one CSV row per
(secret, oracle) attempt.
"""

import argparse
import csv
import os
import random
import re
import selectors
import subprocess
import sys
import time
from pathlib import Path


RECOVERED_RE       = re.compile(r"Recovered:\s*(0x[0-9A-Fa-f]+)")
STAGE1_COMPLETE_RE = re.compile(r"Stage 1 complete:\s*upper=(0x[0-9A-Fa-f]+) bit9=(\d+)")
STAGE1_ONLY_RE     = re.compile(r"Stage 1 recovered:\s*upper=(0x[0-9A-Fa-f]+) bit9=(\d+)")
STAGE1_CAL_RE      = re.compile(r"Stage 1 calibration:\s*([0-9.]+)s")
STAGE1_SEARCH_RE   = re.compile(r"Stage 1 search:\s*(\d+)\s*candidates in\s*([0-9.]+)s")
STAGE1_GROUPS_RE   = re.compile(r"Stage 1 complete:.*?\((\d+)\s*groups")
STAGE2_SEARCH_RE   = re.compile(r"Stage 2 search:\s*(\d+)\s*candidates in\s*([0-9.]+)s")
STAGE2_CAL_RE      = re.compile(r"Stage 2 calibration:\s*([0-9.]+)s")
PRESSURE_RE        = re.compile(r"Pressure setup:\s*([0-9.]+)s")
DISCOVERY_RE       = re.compile(r"Page discovery:\s*([0-9.]+)s")
WALL_RE            = re.compile(r"Wall time:\s*([0-9.]+)s")
FOUND_LOWER_RE     = re.compile(r"Found lower=(0x[0-9A-Fa-f]+)")
VICTIM_PAGE_RE     = re.compile(r"VICTIM_PAGE=(0x[0-9A-Fa-f]+)")


FIELDNAMES = [
    "trial_index", "secret_index", "oracle",
    "scan_lo", "scan_hi",
    "secret", "success", "returncode", "error_kind",
    "recovered_word", "stage1_recovered_upper", "stage1_recovered_bit9",
    "found_lower",
    "stage1_groups", "stage1_candidates", "stage1_calibration_s", "stage1_search_s",
    "stage2_candidates", "stage2_calibration_s", "stage2_search_s",
    "pressure_setup_s", "page_discovery_s", "wall_time_s",
    "log_path",
]


def parse_int(raw):
    return int(raw, 0)


def parse_args():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output", required=True, help="CSV output path")
    p.add_argument("--comp-dir",   default="oracles/compression-side-channel")
    p.add_argument("--decomp-dir", default="oracles/decompression-side-channel")
    p.add_argument("--scan-lo", default=None,
                   help="lower upper22 scan bound (hex ok). Required with --secret; ignored with --num-secrets")
    p.add_argument("--scan-hi", default=None,
                   help="upper upper22 scan bound (hex ok). Required with --secret; ignored with --num-secrets")

    p.add_argument("--secret", action="append", default=[],
                   help="explicit secret word (repeatable). Uses --scan-lo/--scan-hi for all trials")
    p.add_argument("--trials-csv", default=None,
                   help="CSV containing secret, scan_lo, and scan_hi columns; "
                        "preserves an existing experiment's targets and windows")
    p.add_argument("--num-secrets", type=int, default=0,
                   help="generate this many uniform-random 32-bit secrets; requires --stage1-guesses")
    p.add_argument("--stage1-guesses", type=int, default=None,
                   help="per-trial Stage 1 scan width in upper22 units; scan range is placed around the sampled secret with a random offset")
    p.add_argument("--seed", type=int, default=20260419)

    p.add_argument("--oracles", default="comp,decomp",
                   help="subset of {comp,decomp}, comma-separated")
    p.add_argument("--order", default="comp-first", choices=["comp-first", "decomp-first"])

    # per-oracle knobs
    p.add_argument("--comp-retries",   type=int, default=None)
    p.add_argument("--comp-margin",    type=int, default=None)
    p.add_argument("--decomp-retries", type=int, default=None)
    p.add_argument("--decomp-margin",  type=int, default=None)
    p.add_argument("--comp-detect-ms", type=int, default=None,
                   help="WKDM_COMP_DETECT_MS for the decomp oracle")

    # shared
    p.add_argument("--pressure-margin-mb",  type=int, default=None)
    p.add_argument("--pressure-window-pct", type=int, default=None)
    p.add_argument("--pressure-workers",    type=int, default=None)

    p.add_argument("--timeout",         type=float, default=900.0,
                   help="per-trial wall timeout in seconds")
    p.add_argument("--startup-timeout", type=float, default=10.0)
    p.add_argument("--page-timeout",    type=float, default=5.0,
                   help="seconds to wait for VICTIM_PAGE= from decomp victim stdout")
    p.add_argument("--socket-path",     default="/tmp/wkdm-disclosure.sock")
    p.add_argument("--logs-dir", default=None,
                   help="directory for per-trial full stdout logs (default: <output-stem>.logs/)")
    p.add_argument("--resume", action="store_true",
                   help="skip (secret, oracle) pairs already present in --output; appends")
    p.add_argument("--stage1-only", action="store_true",
                   help="stop after Stage 1; success means upper-23 matches secret & ~0x1FF")
    p.add_argument("--dry-run", action="store_true",
                   help="print trials but do not run")
    return p.parse_args()


def build_trials(args):
    """Return list of {secret, scan_lo, scan_hi} triples. For explicit secrets
    the scan range is shared; for generated secrets it is per-trial, placed
    around the secret with a random offset within a window of
    --stage1-guesses upper22 units."""
    trials = []

    if args.trials_csv:
        with open(args.trials_csv, newline="") as fp:
            for row_number, row in enumerate(csv.DictReader(fp), start=2):
                try:
                    secret = parse_int(row["secret"])
                    scan_lo = row["scan_lo"].strip()
                    scan_hi = row["scan_hi"].strip()
                except (KeyError, TypeError, ValueError) as exc:
                    raise SystemExit(
                        f"invalid --trials-csv row {row_number}: {exc}"
                    ) from exc
                if not scan_lo or not scan_hi:
                    raise SystemExit(
                        f"invalid --trials-csv row {row_number}: empty scan bound"
                    )
                trials.append({
                    "secret": secret,
                    "scan_lo": scan_lo,
                    "scan_hi": scan_hi,
                })

    if args.secret:
        if args.scan_lo is None or args.scan_hi is None:
            raise SystemExit("--secret requires --scan-lo and --scan-hi")
        for s in args.secret:
            trials.append({
                "secret": parse_int(s),
                "scan_lo": args.scan_lo,
                "scan_hi": args.scan_hi,
            })

    if args.num_secrets > 0:
        if args.stage1_guesses is None or args.stage1_guesses <= 0:
            raise SystemExit("--num-secrets requires --stage1-guesses > 0")
        width = args.stage1_guesses
        max_upper22 = (1 << 22) - 1
        if width > max_upper22 + 1:
            raise SystemExit(f"--stage1-guesses exceeds upper22 space ({max_upper22 + 1})")
        rng = random.Random(args.seed)
        for _ in range(args.num_secrets):
            secret = rng.randrange(1 << 32)
            upper22 = (secret >> 10) & 0x3FFFFF
            offset = rng.randrange(width)
            lo = upper22 - offset
            if lo < 0:
                lo = 0
            hi = lo + width - 1
            if hi > max_upper22:
                hi = max_upper22
                lo = hi - width + 1
            trials.append({
                "secret": secret,
                "scan_lo": f"0x{lo:06X}",
                "scan_hi": f"0x{hi:06X}",
            })

    if not trials:
        raise SystemExit("need --trials-csv, --secret, or --num-secrets > 0")
    return trials


def build_env(args, oracle):
    env = os.environ.copy()
    if oracle == "comp":
        per = {
            "WKDM_ATTACK_RETRIES": args.comp_retries,
            "WKDM_ATTACK_MARGIN":  args.comp_margin,
        }
    else:
        per = {
            "WKDM_ATTACK_RETRIES":  args.decomp_retries,
            "WKDM_ATTACK_MARGIN":   args.decomp_margin,
            "WKDM_COMP_DETECT_MS":  args.comp_detect_ms,
        }
    shared = {
        "WKDM_PRESSURE_MARGIN_MB": args.pressure_margin_mb,
        "WKDM_CHURN_WINDOW_PCT":   args.pressure_window_pct,
        "WKDM_CHURN_WORKERS":      args.pressure_workers,
        "WKDM_STAGE1_ONLY":        1 if args.stage1_only else None,
    }
    for d in (per, shared):
        for k, v in d.items():
            if v is not None:
                env[k] = str(v)
    return env


def wait_for_socket(path, timeout_s):
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if os.path.exists(path):
            return True
        time.sleep(0.05)
    return False


def read_victim_page(proc, timeout_s):
    """Read decomp victim's stdout (binary pipe) until VICTIM_PAGE=0x... appears."""
    sel = selectors.DefaultSelector()
    sel.register(proc.stdout, selectors.EVENT_READ)
    buf = b""
    deadline = time.monotonic() + timeout_s
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None
        events = sel.select(timeout=remaining)
        if not events:
            return None
        try:
            chunk = os.read(proc.stdout.fileno(), 4096)
        except OSError:
            return None
        if not chunk:
            return None
        buf += chunk
        while b"\n" in buf:
            line, _, buf = buf.partition(b"\n")
            m = VICTIM_PAGE_RE.search(line.decode(errors="replace"))
            if m:
                return m.group(1)


def terminate_process(proc):
    if proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=2.0)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=2.0)


def cleanup_socket(path):
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass


def detect_error_kind(output, rc):
    if "could not identify victim page" in output:
        return "discover_fail"
    if "Stage 1 failed" in output:
        return "stage1_fail"
    if "No suitable filler configuration found" in output:
        return "stage2_no_filler"
    if rc == 124:
        return "timeout"
    if rc != 0:
        return "attacker_error"
    if "Recovered:" in output:
        return "wrong_recovery"
    if "Stage 2 exhausted" in output:
        return "stage2_exhausted"
    return "unknown"


def parse_metrics(output):
    m_recovered = RECOVERED_RE.search(output)
    m_stage1    = STAGE1_ONLY_RE.search(output) or STAGE1_COMPLETE_RE.search(output)
    m_cal1      = STAGE1_CAL_RE.search(output)
    m_search1   = STAGE1_SEARCH_RE.search(output)
    m_groups1   = STAGE1_GROUPS_RE.search(output)
    m_search2   = STAGE2_SEARCH_RE.search(output)
    m_cal2      = STAGE2_CAL_RE.search(output)
    m_press     = PRESSURE_RE.search(output)
    m_disc      = DISCOVERY_RE.search(output)
    m_wall      = WALL_RE.search(output)
    m_lower     = FOUND_LOWER_RE.search(output)
    return {
        "recovered_word":         parse_int(m_recovered.group(1)) if m_recovered else "",
        "stage1_recovered_upper": parse_int(m_stage1.group(1))    if m_stage1    else "",
        "stage1_recovered_bit9":  int(m_stage1.group(2))          if m_stage1    else "",
        "stage1_groups":          int(m_groups1.group(1))         if m_groups1   else "",
        "stage1_candidates":      int(m_search1.group(1))         if m_search1   else "",
        "stage1_search_s":        float(m_search1.group(2))       if m_search1   else "",
        "stage1_calibration_s":   float(m_cal1.group(1))          if m_cal1      else "",
        "stage2_candidates":      int(m_search2.group(1))         if m_search2   else "",
        "stage2_search_s":        float(m_search2.group(2))       if m_search2   else "",
        "stage2_calibration_s":   float(m_cal2.group(1))          if m_cal2      else "",
        "pressure_setup_s":       float(m_press.group(1))         if m_press     else "",
        "page_discovery_s":       float(m_disc.group(1))          if m_disc      else "",
        "wall_time_s":            float(m_wall.group(1))          if m_wall      else "",
        "found_lower":            parse_int(m_lower.group(1))     if m_lower     else "",
    }


def run_oracle(args, oracle, secret, scan_lo, scan_hi, log_path):
    base = Path(args.comp_dir if oracle == "comp" else args.decomp_dir)
    victim_bin   = base / "build" / "victim"
    attacker_bin = base / "build" / "attacker"
    if not victim_bin.exists() or not attacker_bin.exists():
        return {
            "oracle": oracle, "secret": secret, "success": 0,
            "returncode": "", "error_kind": "binaries_missing",
            "scan_lo": scan_lo, "scan_hi": scan_hi,
            "log_path": "",
        }

    cleanup_socket(args.socket_path)

    victim = subprocess.Popen(
        [str(victim_bin), hex(secret)],
        stdout=(subprocess.PIPE if oracle == "decomp" else subprocess.DEVNULL),
        stderr=subprocess.DEVNULL,
    )

    page_addr = None
    if oracle == "decomp":
        page_addr = read_victim_page(victim, args.page_timeout)
        if page_addr is None:
            terminate_process(victim)
            cleanup_socket(args.socket_path)
            return {
                "oracle": oracle, "secret": secret, "success": 0,
                "returncode": "", "error_kind": "victim_no_page",
                "scan_lo": scan_lo, "scan_hi": scan_hi,
                "log_path": "",
            }

    if not wait_for_socket(args.socket_path, args.startup_timeout):
        terminate_process(victim)
        cleanup_socket(args.socket_path)
        return {
            "oracle": oracle, "secret": secret, "success": 0,
            "returncode": "", "error_kind": "victim_startup",
            "scan_lo": scan_lo, "scan_hi": scan_hi,
            "log_path": "",
        }

    if oracle == "comp":
        cmd = [str(attacker_bin), str(victim.pid), scan_lo, scan_hi]
    else:
        cmd = [str(attacker_bin), page_addr, scan_lo, scan_hi]

    env = build_env(args, oracle)

    output = ""
    rc = None
    try:
        result = subprocess.run(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, env=env, timeout=args.timeout, check=False,
        )
        rc = result.returncode
        output = result.stdout or ""
    except subprocess.TimeoutExpired as exc:
        rc = 124
        raw = exc.stdout
        if isinstance(raw, bytes):
            output = raw.decode(errors="replace")
        else:
            output = raw or ""
    finally:
        terminate_process(victim)
        cleanup_socket(args.socket_path)

    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_path.write_text(output)

    metrics = parse_metrics(output)
    if args.stage1_only:
        upper = metrics["stage1_recovered_upper"]
        bit9 = metrics["stage1_recovered_bit9"]
        if upper != "" and bit9 != "":
            stage1_prefix = upper | (bit9 << 9)
            success = int(rc == 0 and stage1_prefix == (secret & ~0x1FF))
        else:
            success = 0
    else:
        recovered = metrics["recovered_word"]
        success = int(rc == 0 and recovered != "" and recovered == secret)
    error_kind = "" if success else detect_error_kind(output, rc)

    return {
        "oracle": oracle,
        "scan_lo": scan_lo,
        "scan_hi": scan_hi,
        "secret": secret,
        "success": success,
        "returncode": rc,
        "error_kind": error_kind,
        **metrics,
        "log_path": str(log_path),
    }


def load_done_pairs(path):
    if not path.exists():
        return set()
    done = set()
    with path.open() as fp:
        reader = csv.DictReader(fp)
        for row in reader:
            secret_raw = row.get("secret")
            oracle = row.get("oracle")
            if not secret_raw or not oracle:
                continue
            try:
                done.add((int(secret_raw), oracle))
            except ValueError:
                continue
    return done


def main():
    args = parse_args()
    trials = build_trials(args)

    requested = [o.strip() for o in args.oracles.split(",") if o.strip()]
    for o in requested:
        if o not in ("comp", "decomp"):
            raise SystemExit(f"unknown oracle: {o}")
    first = "comp" if args.order == "comp-first" else "decomp"
    oracles = [o for o in (first, "decomp" if first == "comp" else "comp") if o in requested]

    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    logs_dir = Path(args.logs_dir) if args.logs_dir else output_path.with_suffix(".logs")
    logs_dir.mkdir(parents=True, exist_ok=True)

    done = load_done_pairs(output_path) if args.resume else set()
    file_exists = output_path.exists() and output_path.stat().st_size > 0
    write_header = not (args.resume and file_exists)
    mode = "a" if (args.resume and file_exists) else "w"

    total_trials = len(trials) * len(oracles)
    if args.dry_run:
        print(f"[dry] would run {total_trials} trials: {len(trials)} secrets x {oracles}",
              file=sys.stderr)
        for i, t in enumerate(trials, 1):
            print(f"[dry] secret {i}: 0x{t['secret']:08X} scan={t['scan_lo']}..{t['scan_hi']}",
                  file=sys.stderr)
        return

    with output_path.open(mode, newline="") as fp:
        writer = csv.DictWriter(fp, fieldnames=FIELDNAMES, extrasaction="ignore")
        if write_header:
            writer.writeheader()

        idx = 0
        for secret_index, trial in enumerate(trials, start=1):
            secret = trial["secret"]
            scan_lo = trial["scan_lo"]
            scan_hi = trial["scan_hi"]
            for oracle in oracles:
                idx += 1
                if (secret, oracle) in done:
                    print(f"[{idx}/{total_trials}] skip secret=0x{secret:08X} oracle={oracle} (resume)",
                          file=sys.stderr, flush=True)
                    continue

                log_path = logs_dir / f"t{idx:04d}_s{secret:08x}_{oracle}.log"
                t0 = time.monotonic()
                row = run_oracle(args, oracle, secret, scan_lo, scan_hi, log_path)
                t1 = time.monotonic()
                row["trial_index"] = idx
                row["secret_index"] = secret_index
                writer.writerow(row)
                fp.flush()

                if row.get("success"):
                    rec = row.get("recovered_word")
                    if isinstance(rec, int):
                        rec_str = f"0x{rec:08X}"
                    else:
                        upper = row.get("stage1_recovered_upper")
                        bit9 = row.get("stage1_recovered_bit9")
                        if isinstance(upper, int) and isinstance(bit9, int):
                            rec_str = f"stage1=0x{upper | (bit9 << 9):08X}"
                        else:
                            rec_str = "ok"
                    status = f"ok {rec_str} wall={row.get('wall_time_s', '')} ({t1 - t0:.1f}s host)"
                else:
                    status = f"fail kind={row.get('error_kind', 'unknown')} ({t1 - t0:.1f}s host)"
                print(f"[{idx}/{total_trials}] secret=0x{secret:08X} oracle={oracle} {status}",
                      file=sys.stderr, flush=True)


if __name__ == "__main__":
    main()
