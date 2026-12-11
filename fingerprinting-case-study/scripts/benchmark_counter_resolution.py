#!/usr/bin/env python3
"""Measure exported SVP-counter resolution during bounded memory pressure."""

from __future__ import annotations

import argparse
import ctypes
import functools
import json
import math
import statistics
import subprocess
import time
from collections import Counter


COUNTERS = (
    "vm.compressor.svp.nzval_compressions",
    "vm.compressor.svp.nzval_decompressions",
    "vm.compressor.svp.zval_compressions",
    "vm.compressor.svp.zval_decompressions",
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


def read_counter(name: str) -> int:
    value = ctypes.c_uint32()
    size = ctypes.c_size_t(ctypes.sizeof(value))
    result = libc.sysctlbyname(
        name.encode(), ctypes.byref(value), ctypes.byref(size), None, 0
    )
    if result != 0:
        errno = ctypes.get_errno()
        raise OSError(errno, f"sysctlbyname({name})")
    if size.value != ctypes.sizeof(value):
        raise ValueError(f"{name}: expected 4 bytes, received {size.value}")
    return value.value


def summarize(values: list[int]) -> dict:
    if not len(values):
        return {"samples": 0}
    differences = [right - left for left, right in zip(values, values[1:])]
    positive = [difference for difference in differences if difference > 0]
    negative = [difference for difference in differences if difference < 0]
    increment_counts = Counter(positive)
    gcd = functools.reduce(math.gcd, positive, 0)
    return {
        "samples": len(values),
        "first": int(values[0]),
        "last": int(values[-1]),
        "change": int(values[-1]) - int(values[0]),
        "values_multiple_256_fraction": sum(value % 256 == 0 for value in values) / len(values),
        "unique_low_bytes": len({value % 256 for value in values}),
        "zero_update_fraction": (
            sum(difference == 0 for difference in differences) / len(differences)
            if differences
            else 1.0
        ),
        "positive_updates": len(positive),
        "negative_updates": len(negative),
        "positive_increment_gcd": gcd,
        "smallest_positive_increment": min(positive) if positive else None,
        "median_positive_increment": statistics.median(positive) if positive else None,
        "largest_positive_increment": max(positive) if positive else None,
        "most_common_positive_increments": increment_counts.most_common(10),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--interval-ms", type=float, default=2.0)
    parser.add_argument("--idle-seconds", type=float, default=3.0)
    parser.add_argument("--percent-free", type=int, default=20)
    parser.add_argument("--pressure-timeout", type=float, default=20.0)
    parser.add_argument("--recovery-seconds", type=float, default=3.0)
    args = parser.parse_args()

    timestamps = []
    phases = []
    readings = {counter: [] for counter in COUNTERS}
    pressure = None
    pressure_started = None
    pressure_ended = None
    started = time.monotonic()
    next_sample = started

    while True:
        now = time.monotonic()
        elapsed = now - started
        if pressure is None and elapsed >= args.idle_seconds:
            pressure = subprocess.Popen(
                (
                    "/usr/bin/memory_pressure",
                    "-p",
                    str(args.percent_free),
                    "-s",
                    "1",
                    "-y",
                    "3",
                    "-Q",
                ),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            pressure_started = now

        if pressure is None:
            phase = "idle"
        elif pressure.poll() is None:
            phase = "pressure"
            if now - pressure_started >= args.pressure_timeout:
                pressure.terminate()
        else:
            if pressure_ended is None:
                pressure_ended = now
            phase = "recovery"
            if now - pressure_ended >= args.recovery_seconds:
                break

        timestamps.append(elapsed)
        phases.append(phase)
        for counter in COUNTERS:
            readings[counter].append(read_counter(counter))

        next_sample += args.interval_ms / 1000.0
        delay = next_sample - time.monotonic()
        if delay > 0:
            time.sleep(delay)

    if pressure is not None and pressure.poll() is None:
        pressure.terminate()
        pressure.wait(timeout=5)

    intervals = [right - left for left, right in zip(timestamps, timestamps[1:])]
    report = {
        "configuration": vars(args),
        "elapsed_seconds": time.monotonic() - started,
        "actual_samples": len(timestamps),
        "actual_interval_ms_median": statistics.median(intervals) * 1000,
        "pressure_exit_code": pressure.returncode if pressure is not None else None,
        "phases": {},
    }
    for phase in ("idle", "pressure", "recovery"):
        report["phases"][phase] = {
            counter: summarize(
                [value for value, sample_phase in zip(values, phases) if sample_phase == phase]
            )
            for counter, values in readings.items()
        }
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
