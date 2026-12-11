#!/usr/bin/env python3

# /// script
# requires-python = ">=3.9"
# dependencies = ["numpy>=2.0", "playwright>=1.50"]
# ///

import os
import shutil
import tempfile
import time
from argparse import ArgumentParser, Namespace
from logging import INFO, basicConfig, getLogger
from pathlib import Path
from subprocess import Popen
from urllib.parse import urlparse

import numpy as np
from playwright.sync_api import TimeoutError as PwTimeoutError
from playwright.sync_api import sync_playwright

basicConfig(level=INFO)
LOGGER = getLogger(__name__)

SCRIPT_DIR = Path(__file__).resolve().parent
TRACER = SCRIPT_DIR / "tracer" / "compressor-trace"
DEFAULT_SYSCTLS = SCRIPT_DIR / "tracer" / "core.sysctls"

BUFFER_SAMPLES_DEFAULT = 1_500_000
NAV_TIMEOUT_MS = 30_000
NETIDLE_TIMEOUT_MS = 5_000
POST_LOAD_MS = 2_000


def label_from_url(url: str) -> str:
    parsed = urlparse(url)
    host = parsed.netloc or parsed.path
    return host.removeprefix("www.") or "workload"


def parse_target_line(line: str) -> tuple[str, str]:
    """Parse either 'url' or 'label<TAB>url' input lines."""
    if "\t" in line:
        label, url = line.split("\t", 1)
        label = label.strip()
        url = url.strip()
        if not label or not url:
            raise ValueError(f"invalid target line: {line!r}")
        return label, url

    url = line.strip()
    return label_from_url(url), url


class Tracer:
    """Owns a compressor-trace subprocess and its FIFO control channel."""

    def __init__(self, runtime_dir: Path, margin_mb: int):
        self.runtime_dir = runtime_dir
        runtime_dir.mkdir(parents=True, exist_ok=True)
        self.out_dir = runtime_dir / "out"
        self.cmd_path = runtime_dir / "cmd"
        self.status_path = runtime_dir / "status"

        self.proc = Popen([str(TRACER), str(runtime_dir), str(margin_mb)])

        # Retry open() until tracer has created both FIFOs.
        for _ in range(100):
            try:
                self.status = os.fdopen(os.open(self.status_path, os.O_RDWR), "r")
                self.cmd = os.fdopen(os.open(self.cmd_path, os.O_RDWR), "w")
                break
            except FileNotFoundError:
                time.sleep(0.05)
        else:
            raise RuntimeError("tracer FIFOs never appeared")

    def send(self, line: str) -> str:
        if self.proc.poll() is not None:
            raise RuntimeError(f"tracer died (rc={self.proc.returncode})")
        self.cmd.write(line + "\n")
        self.cmd.flush()
        reply = self.status.readline()
        if not reply:
            raise RuntimeError("tracer closed status FIFO")
        return reply.rstrip("\n")

    def configure(self, sysctl_list: Path, buffer_samples: int) -> str:
        return self.send(f"configure {sysctl_list} {buffer_samples}")

    def start(self) -> str:
        return self.send("start")

    def stop(self) -> str:
        return self.send("stop")

    def quit(self) -> None:
        try:
            self.cmd.write("quit\n")
            self.cmd.flush()
            self.proc.wait(timeout=5)
        except Exception:
            self.proc.kill()
            self.proc.wait()


def clear_trace_bins(out_dir: Path) -> None:
    for path in out_dir.glob("*.bin"):
        path.unlink()


def stop_trace(tr: Tracer) -> str:
    reply = tr.stop()
    if not reply.startswith("samples="):
        raise RuntimeError(f"stop failed: {reply}")
    LOGGER.info("  %s", reply)
    return reply


def load_url(page, args: Namespace, url: str) -> None:
    page.goto(url, timeout=args.nav_timeout_ms, wait_until=args.wait_until)
    try:
        page.wait_for_load_state("networkidle", timeout=args.netidle_timeout_ms)
    except PwTimeoutError:
        pass
    time.sleep(args.post_load_ms / 1000)


def measure_trace(
    tr: Tracer, browser, args: Namespace, label: str, url: str, trace_index: int
) -> None:
    out_path: Path = args.output / f"{label}_{trace_index}.npz"

    if out_path.exists() and out_path.stat().st_size > 0:
        LOGGER.info("Skipping %s trace %d (already exists)", label, trace_index)
        return

    LOGGER.info("Measuring %s -> %s trace %d", url, label, trace_index)
    clear_trace_bins(tr.out_dir)
    context = browser.new_context(ignore_https_errors=True)
    page = context.new_page()

    try:
        reply = tr.start()
        if not reply.startswith("ok"):
            raise RuntimeError(f"start failed: {reply}")

        try:
            load_url(page, args, url)
        except Exception as exc:
            stop_trace(tr)
            clear_trace_bins(tr.out_dir)
            raise RuntimeError(f"page load failed: {exc}") from exc

        stop_trace(tr)

        arrays = {
            p.stem: np.fromfile(p, dtype=np.uint64) for p in tr.out_dir.glob("*.bin")
        }
        if "t_ns" not in arrays:
            raise RuntimeError("tracer produced no t_ns.bin output")
        np.savez_compressed(out_path, label=np.array(label), **arrays)
        clear_trace_bins(tr.out_dir)
    finally:
        context.close()


def relaunch_browser(playwright, browser):
    try:
        browser.close()
    except Exception as exc:
        LOGGER.warning("browser close during recovery failed: %s", exc)
    return playwright.chromium.launch(headless=True)


def parse_args() -> Namespace:
    p = ArgumentParser(description="Fingerprint websites with compressor traces")
    p.add_argument(
        "-f",
        "--file",
        required=True,
        help="Newline-separated websites. Lines may be either 'url' or 'label<TAB>url'.",
    )
    p.add_argument(
        "-n", "--number", type=int, default=5, help="How many traces per site"
    )
    p.add_argument(
        "-o",
        "--output",
        type=Path,
        default=Path("fingerprint_results"),
        help="Directory for per-trace bin files",
    )
    p.add_argument(
        "--buffer-samples",
        type=int,
        default=BUFFER_SAMPLES_DEFAULT,
        help="In-memory sample capacity per sysctl. This caps trace length, "
        "but wall-clock coverage depends on host speed and sysctl cost; "
        "on our current Apple Silicon lab hosts, 1,000,000 samples is roughly 10-15s.",
    )
    p.add_argument("--margin-mb", type=int, default=128, help="Pressure margin in MB")
    p.add_argument(
        "--sysctls",
        type=Path,
        default=DEFAULT_SYSCTLS,
        help="File listing sysctls to sample (one per line)",
    )
    p.add_argument(
        "--wait-until",
        choices=("commit", "domcontentloaded", "load", "networkidle"),
        default=os.environ.get("FINGERPRINT_WAIT_UNTIL", "domcontentloaded"),
        help="Playwright page.goto wait condition.",
    )
    p.add_argument(
        "--nav-timeout-ms",
        type=int,
        default=NAV_TIMEOUT_MS,
        help="Navigation timeout for page.goto.",
    )
    p.add_argument(
        "--netidle-timeout-ms",
        type=int,
        default=NETIDLE_TIMEOUT_MS,
        help="Best-effort networkidle wait timeout after navigation.",
    )
    p.add_argument(
        "--post-load-ms",
        type=int,
        default=POST_LOAD_MS,
        help="Fixed wait after navigation/networkidle before stopping the trace.",
    )
    return p.parse_args()


def main() -> int:
    args = parse_args()
    args.output.mkdir(parents=True, exist_ok=True)

    for path in (TRACER, args.sysctls):
        if not path.exists():
            LOGGER.error("missing: %s", path)
            return 1

    with open(args.file) as f:
        targets = [
            parse_target_line(line.strip())
            for line in f
            if line.strip() and not line.lstrip().startswith("#")
        ]
    if not targets:
        LOGGER.error("no URLs in %s", args.file)
        return 1

    todo = [
        (label, url, i)
        for i in range(args.number)
        for label, url in targets
        if not (p := args.output / f"{label}_{i}.npz").exists()
        or p.stat().st_size == 0
    ]
    total = args.number * len(targets)
    LOGGER.info(
        "%d/%d traces to run (%d already exist)",
        len(todo),
        total,
        total - len(todo),
    )
    if not todo:
        return 0

    runtime_dir = Path(tempfile.mkdtemp(prefix="tracer-"))
    tr = Tracer(runtime_dir, args.margin_mb)
    try:
        reply = tr.configure(args.sysctls.resolve(), args.buffer_samples)
        if not reply.startswith("ok"):
            LOGGER.error("configure failed: %s", reply)
            return 1
        LOGGER.info("tracer ready: %s", reply)

        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True)
            try:
                for trace_index in range(args.number):
                    for label, url in targets:
                        try:
                            measure_trace(tr, browser, args, label, url, trace_index)
                        except RuntimeError as exc:
                            LOGGER.warning(
                                "trace %s #%d failed, continuing: %s",
                                url,
                                trace_index,
                                exc,
                            )
                            browser = relaunch_browser(playwright, browser)
            finally:
                browser.close()
    finally:
        tr.quit()
        shutil.rmtree(runtime_dir, ignore_errors=True)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
