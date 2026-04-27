# xnu-sc

Artifacts for "Timer-Free Memory Compressor Side Channels on macOS/XNU".

## Layout

- `reveng/kernel-module/` — kernel-module probe invoking the privileged `wkdmc`/`wkdmd` instructions on Apple Silicon and exposing the raw compressed byte stream and status via `procfs`.
- `reveng/drivers/` — executable drivers that reproduce the Apple-Silicon WKdm differences from the paper (slot hash, PARTIAL split, packet layout, RLE extension, 64-byte rounding).
- `oracles/compression-side-channel/` — two-stage 32-bit compression oracle, with attribution and measurement loop.
- `oracles/decompression-side-channel/` — cross-UID decompression oracle.
- `oracles/svp-side-channel/` — coarse single-value-page oracle.
- `redis-case-study/` — Redis 4-digit PIN recovery harness and configuration scripts.
- `fingerprinting-case-study/` — global compressor-counter trace collection and classification pipeline.

## Reproducing the paper

Each subdirectory ships its own `Makefile` or Python entry points. Build dependencies and host requirements are documented in the per-subdirectory `README.md` files where present.

The kernel-module probe targets an Apple M1 running Asahi Linux. The user-space oracles and case studies target macOS 26.x on Apple Silicon (Apple M4 and Apple A18 Pro tested).
