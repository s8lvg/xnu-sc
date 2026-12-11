# xnu-sc

Artifacts for "Timer-Free Memory Compressor Side Channels on macOS/XNU".

## Layout

- `reveng/kernel-module/` — kernel-module probe invoking the privileged `wkdmc`/`wkdmd` instructions on Apple Silicon and exposing the raw compressed byte stream and status via `procfs`.
- `reveng/drivers/` — executable drivers that reproduce the Apple-Silicon WKdm differences from the paper (slot hash, PARTIAL split, packet layout, RLE extension, 64-byte rounding).
- `oracles/include/` — shared headers for the user-space WKdm oracles.
- `oracles/compression-side-channel/` — two-stage 32-bit compression oracle, with attribution and measurement loop.
- `oracles/decompression-side-channel/` — cross-UID decompression oracle.
- `oracles/svp-side-channel/` — coarse single-value-page oracle.
- `oracles/wkdm-simulation/` — offline WKdm simulator.
- `scripts/` — batch evaluation runner (`run_shared_batch.py`) and host denoising helper (`denoise.sh`).
- `redis-case-study/` — cross-UID Redis 32-bit value recovery harness and configuration scripts.
- `fingerprinting-case-study/` — global compressor-counter trace collection (`tracer/`) and classification/analysis pipeline.

## Reproducing the paper

Each subdirectory ships its own `Makefile` or Python entry points. Build dependencies and host requirements are documented in the per-subdirectory `README.md` files where present.

The kernel-module probe targets an Apple M1 running Asahi Linux. The user-space oracles and case studies target macOS 26.x on Apple Silicon (Apple M4 and Apple A18 Pro tested).
