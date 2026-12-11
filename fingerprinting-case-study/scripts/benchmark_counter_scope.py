#!/usr/bin/env python3
"""Determine which VM/compressor sysctls are quantized by sampling their raw values."""

from __future__ import annotations

import argparse
import ctypes
import functools
import json
import math
import statistics
import subprocess
import sys
import time


PREFIXES = (
    "vm.compressor",
    "vm.wk",
    "vm.wks",
    "vm.wkh",
    "vm.page",
    "vm.pages",
)

libc = ctypes.CDLL(None, use_errno=True)
libc.sysctlbyname.argtypes = (
    ctypes.c_char_p,
    ctypes.c_void_p,
    ctypes.POINTER(ctypes.c_size_t),
    ctypes.c_void_p,
    ctypes.c_size_t,
)
libc.sysctlbyname.restype = ctypes.c_int


def numeric_sysctls() -> dict[str, int]:
    output = subprocess.check_output(
        ("/usr/sbin/sysctl", "-aN"), stderr=subprocess.DEVNULL, text=True
    )
    widths = {}
    for name in sorted(set(output.splitlines())):
        if not name.startswith(PREFIXES):
            continue
        size = ctypes.c_size_t()
        if libc.sysctlbyname(name.encode(), None, ctypes.byref(size), None, 0) != 0:
            continue
        if size.value in (4, 8):
            widths[name] = size.value
    return widths


def read_value(name: str, width: int) -> int:
    buffer = (ctypes.c_ubyte * width)()
    size = ctypes.c_size_t(width)
    if libc.sysctlbyname(
        name.encode(), ctypes.byref(buffer), ctypes.byref(size), None, 0
    ) != 0:
        errno = ctypes.get_errno()
        raise OSError(errno, f"sysctlbyname({name})")
    return int.from_bytes(bytes(buffer), byteorder=sys.byteorder, signed=False)


def summarize(values: list[int], width: int) -> dict:
    differences = [right - left for left, right in zip(values, values[1:])]
    nonzero = [difference for difference in differences if difference]
    magnitudes = [abs(difference) for difference in nonzero]
    return {
        "width_bytes": width,
        "samples": len(values),
        "first": values[0],
        "last": values[-1],
        "unique_values": len(set(values)),
        "nonzero_updates": len(nonzero),
        "positive_updates": sum(difference > 0 for difference in nonzero),
        "negative_updates": sum(difference < 0 for difference in nonzero),
        "values_multiple_256_fraction": sum(value % 256 == 0 for value in values) / len(values),
        "unique_low_bytes": len({value % 256 for value in values}),
        "absolute_change_gcd": functools.reduce(math.gcd, magnitudes, 0),
        "smallest_absolute_change": min(magnitudes) if magnitudes else None,
        "median_absolute_change": statistics.median(magnitudes) if magnitudes else None,
        "largest_absolute_change": max(magnitudes) if magnitudes else None,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--interval-ms", type=float, default=20.0)
    parser.add_argument("--idle-seconds", type=float, default=2.0)
    parser.add_argument("--percent-free", type=int, default=20)
    parser.add_argument("--pressure-timeout", type=float, default=12.0)
    parser.add_argument("--recovery-seconds", type=float, default=2.0)
    args = parser.parse_args()

    widths = numeric_sysctls()
    readings = {name: [] for name in widths}
    timestamps = []
    pressure = None
    pressure_started = None
    pressure_ended = None
    started = time.monotonic()
    next_sample = started

    while True:
        now = time.monotonic()
        if pressure is None and now - started >= args.idle_seconds:
            pressure = subprocess.Popen(
                (
                    "/usr/bin/memory_pressure",
                    "-p",
                    str(args.percent_free),
                    "-s",
                    "1",
                    "-y",
                    "2",
                    "-Q",
                ),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            pressure_started = now
        elif pressure is not None and pressure.poll() is None:
            if now - pressure_started >= args.pressure_timeout:
                pressure.terminate()
        elif pressure is not None:
            if pressure_ended is None:
                pressure_ended = now
            elif now - pressure_ended >= args.recovery_seconds:
                break

        timestamps.append(now - started)
        failed = []
        for name, width in widths.items():
            try:
                readings[name].append(read_value(name, width))
            except OSError:
                failed.append(name)
        for name in failed:
            widths.pop(name)
            readings.pop(name)

        next_sample += args.interval_ms / 1000.0
        delay = next_sample - time.monotonic()
        if delay > 0:
            time.sleep(delay)

    if pressure is not None and pressure.poll() is None:
        pressure.terminate()
        pressure.wait(timeout=5)

    intervals = [right - left for left, right in zip(timestamps, timestamps[1:])]
    summaries = {
        name: summarize(readings[name], width)
        for name, width in widths.items()
        if len(set(readings[name])) > 1
    }
    print(
        json.dumps(
            {
                "configuration": vars(args),
                "elapsed_seconds": time.monotonic() - started,
                "sampled_numeric_sysctls": len(widths),
                "changed_sysctls": len(summaries),
                "actual_samples": len(timestamps),
                "actual_interval_ms_median": statistics.median(intervals) * 1000,
                "pressure_exit_code": pressure.returncode if pressure is not None else None,
                "counters": summaries,
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
