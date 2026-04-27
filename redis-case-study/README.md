# Redis Case Study — XNU Compression Oracle

End-to-end same-UID side-channel attack against a redis-stack instance on
Apple Silicon (macOS 26+). An unprivileged local process — with no mach,
no task_for_pid, no sudo, and optionally ACL-restricted from the victim's
key — recovers a 32-bit word from the victim's redis value through the
VM compressor's WKdm page-compression ratio.

## How it works

1. **Spray** 146 000 × 192-byte zero-fill SDS keys so the xzone bin-192
   allocator's existing chunks are fully packed (73/73 slots each).
2. **Allocate probe + victim** into the same fresh 16 KB xzone chunk.
   Because every existing chunk was full, alloc forces the xzone to
   activate a new chunk — exactly one previously-zero page becomes
   resident.
3. **Residency-delta discovery**: snapshot `pri_pages_resident` for
   every 4 MB bin-192 magazine before and after the probe allocation.
   The magazine that grew is probe's magazine. Deterministic; no noisy
   differential sampling.
4. **Pressure + oracle**: raise system memory pressure so the probe
   chunk is regularly compressed. `vm.compressor_compressed_bytes`
   deltas (filtered to events where the probe magazine's resident
   count drops) give the per-eviction compressed size.
5. **Stage 1** — recover upper-23 bits of the secret word by sending
   16 bucket-spanning probe candidates per group (via SETRANGE on
   probe's SDS) and measuring whether the victim's secret word hit
   PARTIAL-match encoding. A sweep over 16 candidates with bucket-
   preserving MISS-class dummies identifies the winning slot.
6. **Stage 2** — recover lower 9 bits linearly over the 512 candidates
   that share the recovered upper-23. Match candidate ≡ EXACT hit
   (one chunk less than the PARTIAL baseline). Calibrated twice with
   two different suffixes to dodge the `candidate==secret` collision.

## Build

`make` (requires hiredis: `brew install hiredis`). Produces `build/attacker_redis`.

## Run (two-tenant, no sudo)

```sh
# Start fresh redis (once)
/tmp/redis-stack-install/bin/redis-server --daemonize yes \
  --port 6392 --dir /tmp --pidfile /tmp/redis6392.pid --save "" \
  --enable-debug-command local

# Set up ACL users (privileged, one-time)
scripts/setup_acl.sh 6392

# Run attack (unprivileged, as ACL-restricted `attacker`)
REDIS_PID=$(pgrep -f "redis-server.*6392")
WKDM_ATTACKER_USER=attacker WKDM_ATTACKER_PASS=atkpass \
WKDM_VICTIM_USER=victim    WKDM_VICTIM_PASS=victimpass \
WKDM_PRE_SPRAY=20000 \
./build/attacker_redis 6392 $REDIS_PID 0x00001234 0x04 0x04
```

Args: `<port> <redis_pid> <planted_secret_hex> <scan_upper22_lo> <scan_upper22_hi>`.
Narrow scan range = the attacker knows the secret's upper22 group a priori;
omit for a full scan (all 256 groups, scales linearly).

## Same-redis multi-run

Old runs' keys stay alive (we can't FLUSHALL without deleting the victim).
Use `WKDM_RUN_ID=N` (any integer) to get disjoint key namespaces:

```sh
WKDM_RUN_ID=0 ./build/attacker_redis ... 0x00001234 0x04 0x04
WKDM_RUN_ID=1 ./build/attacker_redis ... 0x0000aa41 0x2a 0x2a
WKDM_RUN_ID=2 ./build/attacker_redis ... 0x0000b842 0x2e 0x2e
```

Each run allocates `probe:N` + `victim:N` + `k:200000*N..` and forces
the xzone to activate a fresh chunk. Residency-delta discovery picks
it up independently per run.

## Layout

- `src/attacker_redis.c` — driver: allocation, pressure, discovery,
  Stage 1/2 orchestration
- `src/attack_stages_redis.c` — Stage 1 sweep narrow-down + Stage 2
  linear scan, find_filler calibration
- `include/attack_redis_oracle.h` — `send_and_measure`,
  `classify_prefix`, `attack_ctx_t`
- `include/solver.h` — DP prefix-bit decomposition
- `lib/wkdm/` — reference WKdm implementation (`WK_NUM_LOW_BITS=9`)
- `scripts/setup_acl.sh` — one-time privileged ACL setup; also disables
  `latency-tracking` (the only Redis default that prevents the oracle
  from working — every command's HDR histogram update inflates the VM
  compressor's per-batch byte count past distinguishability)

## Tunables

- `WKDM_RUN_ID=N` (default 0)
- `WKDM_PRE_SPRAY=N` (default 146000; 20000 works reliably)
- `WKDM_ATTACKER_USER/PASS`, `WKDM_VICTIM_USER/PASS` — two-tenant mode
- `WKDM_DELTA_FLOOR` / `WKDM_DELTA_MAX` — oracle sample bounds
  (default 100 / 1024 B)

See `include/attack_redis_oracle.h` for classifier constants
(`ATTACK_DEFAULT_RETRIES=40`, `ATTACK_CLASSIFY_MARGIN=3`).

## Attacker model

The attack requires only:

- Same-UID as the redis process (standard co-tenant on macOS).
- `proc_pidinfo PROC_PIDREGIONPATHINFO` to enumerate redis's 4 MB
  anon writable regions and read `pri_pages_resident` per region.
- `sysctl vm.compressor_compressed_bytes` for the global compressor
  counter.
- Ability to SET/SETRANGE attacker-owned keys (`probe:*`, `k:*`).
- Ability to create memory pressure (mlock + churn worker threads).

Not required: mach ports, `task_for_pid`, `mach_vm_read`, SIP off,
codesign, or any entitlements. The attacker never reads the
victim's key through any redis command — all leakage is side-channel
through the shared-page compression ratio.
