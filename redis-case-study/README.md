# Redis Case Study — XNU Decompression Oracle

End-to-end cross-UID side-channel attack against a redis-stack instance on
Apple Silicon (macOS 26+). An unprivileged local process, ACL-restricted
from the victim's key, recovers a 32-bit word from the victim's Redis value
through WKdm decompression-size changes in the shared VM compressor.

## How it works

1. **Spray** 146 000 × 192-byte zero-fill SDS keys to shape the xzone
   bin-192 allocator.
2. **Fixed layout**: drain 51 slots, allocate an attacker probe, the victim,
   and a second attacker probe consecutively, then seal the chunk with
   fillers. One of the two probes shares the victim's page.
3. **Pressure + decompression oracle**: fixed-pattern churn pushes the probe
   page through the compressor. Each probe update is followed by a fixed-duration
   compression wait and a fault-in; decreases in
   `vm.compressor_bytes_used` reveal the decompressed size.
4. **Stage 1** — recover upper-23 bits of the secret word by sending
   16 bucket-spanning probe candidates per group (via SETRANGE on
   probe's SDS) and measuring whether the victim's secret word hit
   PARTIAL-match encoding. A sweep over 16 candidates with bucket-
   preserving MISS-class dummies identifies the winning slot.
5. **Stage 2** — recover lower 9 bits linearly over the 512 candidates
   that share the recovered upper-23. Match candidate ≡ EXACT hit
   (one chunk less than the PARTIAL baseline). Calibrated twice with
   two different suffixes to dodge the `candidate==secret` collision.

## Build

`make` (requires hiredis: `brew install hiredis`). Produces `build/attacker_redis`.

## Run (two-tenant, no sudo)

```sh
# Restart Redis as `nobody`, configure ACLs, and run one trial.
scripts/run_batch.sh 1 --restart
```

Binary args: `<port> <secret_hex|string|random> [scan_upper22_lo scan_upper22_hi]`.
Narrow scan range = the attacker knows the secret's upper22 group a priori;
omit for a full scan (all 256 groups, scales linearly).

## Same-redis multi-run

Old runs' keys stay alive (we can't FLUSHALL without deleting the victim).
Use `WKDM_RUN_ID=N` (any integer) to get disjoint key namespaces:

```sh
WKDM_RUN_ID=0 ./build/attacker_redis 6392 0x00001234 0x04 0x04
WKDM_RUN_ID=1 ./build/attacker_redis 6392 0x0000aa41 0x2a 0x2a
WKDM_RUN_ID=2 ./build/attacker_redis 6392 0x0000b842 0x2e 0x2e
```

Each run allocates disjoint probe, victim, drain, and filler namespaces.

## Charset-filtered 4-byte runs

Set `WKDM_SECRET_CHARSET` to restrict Stage 1 and Stage 2 to strings over
that alphabet. A 4-character secret argument is packed directly as the
victim word. Longer string arguments are planted in the victim value and
the driver targets one 4-byte word selected by `WKDM_SECRET_WORD_INDEX`
(default 0). The driver logs the targeted word, whether it is inside the
filter, and whether it hits the Redis SDS-header bucket-0 exclusion.
With the argument `random`, `WKDM_SECRET_LEN` controls the generated
secret length.

For a quick alphanumeric sanity run, choose a secret near the beginning
of the charset and cap the Stage-1 group window:

```sh
WKDM_ATTACKER_USER=attacker WKDM_ATTACKER_PASS=atkpass \
WKDM_VICTIM_USER=victim    WKDM_VICTIM_PASS=victimpass \
WKDM_SECRET_CHARSET=0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz \
WKDM_STAGE1_MAX_GROUPS=1 \
WKDM_STAGE1_EARLY_EXIT=1 \
WKDM_PIN_OTP_FILLER=1 \
./build/attacker_redis 6392 A000
```

The full `[0-9A-Za-z]{4}` filter contains 7688 Stage-1 groups and 124
Stage-2 lower-bit candidates. Omit `WKDM_STAGE1_MAX_GROUPS` only for a
full unknown-search run; it is expected to be much slower than the
numeric OTP mode.

The current calibration is validated for recovering a selected 4-byte
word. Adjacent multi-word recovery from one Redis SDS value is
experimental; appending additional non-zero words can change the
compression context enough to require new Stage-1 calibration.
For bounded charset-window diagnostics, `WKDM_STAGE1_CAL_GROUP_OFFSET`
can calibrate Stage 1 on a neighboring nonmatching group while scanning
the target group selected by `WKDM_STAGE1_GROUP_OFFSET`.
`WKDM_STAGE1_CAL_DUMMY=1` instead calibrates with guaranteed-nomatch
dummy words that preserve the Stage-1 group width and bucket pattern.

## Layout

- `src/attacker_redis.c` — driver: fixed layout, pressure,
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
- `WKDM_PRE_SPRAY=N` (default 146000) — slot budget used to exhaust
  existing free slots in Redis's 224-byte allocation class; smaller values
  are safe only when the heap is known to have fewer free slots
- `WKDM_LAYOUT_PAD=N` (default 16000) — additional fillers before the fixed layout
- `WKDM_EVICT_WAIT_MS=N` (default 2000) — initial compression wait before calibration
- `WKDM_DECOMP_WAIT_MS=N` (default 120) — compression wait after each probe write
- `WKDM_FILL_LAYOUT_AFTER_SEAL=0|1` (default 1) — fill the remaining layout region
- `WKDM_LAYOUT_ONLY=0|1` — stop after constructing the fixed layout
- `WKDM_REDIS_USER=NAME` (default `nobody`) — OS user for Redis in batch runs
- `WKDM_ATTACKER_USER/PASS`, `WKDM_VICTIM_USER/PASS` — two-tenant mode
- `WKDM_SECRET_CHARSET=...` — filtered 4-byte secret alphabet
- `WKDM_SECRET_WORD_INDEX=N` — target word within a longer charset
  secret string (default 0)
- `WKDM_SECRET_LEN=N` — length for `WKDM_SECRET=random` in charset mode
- `WKDM_STAGE1_MAX_GROUPS=N`, `WKDM_STAGE1_GROUP_OFFSET=N` — run a
  bounded window of the filtered Stage-1 group list
- `WKDM_STAGE1_CAL_GROUP_OFFSET=N` — calibrate Stage 1 on a different
  filtered group, useful when the scan window starts at the true group
- `WKDM_STAGE1_CAL_DUMMY=1` — calibrate Stage 1 with guaranteed-nomatch
  dummy words that preserve the candidate bucket pattern
- `WKDM_STAGE1_EARLY_EXIT=1` — stop Stage 1 after the first swept match
  in quick validation runs
- `WKDM_PIN_OTP_FILLER=1` — use the empirically stable Stage-1 filler
  calibration, also useful for charset-filtered sanity runs
- `WKDM_DELTA_FLOOR` / `WKDM_DELTA_MAX` — oracle sample bounds
  (default 100 / 1024 B)

See `include/attack_redis_oracle.h` for classifier constants
(`ATTACK_DEFAULT_RETRIES=40`, `ATTACK_CLASSIFY_MARGIN=3`).

## Attacker model

The attack requires only:

- A local process that can read `vm.compressor_bytes_used`.
- Ability to SET/SETRANGE attacker-owned keys (`probe:*`, `k:*`).
- Ability to create memory pressure (mlock + churn worker threads).

Not required: same UID as Redis, Mach ports, `task_for_pid`,
`mach_vm_read`, SIP off, codesign, or entitlements. The attacker never reads the
victim's key through any redis command — all leakage is side-channel
through the shared-page compression ratio.
