#!/bin/bash
set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
ROOT_DIR=$(cd "$SCRIPT_DIR/.." && pwd)

TRIALS=${WKDM_ROBUST_TRIALS:-3}
PORT=${WKDM_PORT:-6392}
LOG_ROOT=${WKDM_ROBUST_LOG_ROOT:-/tmp/redis_robust_$(date +%Y%m%d_%H%M%S)}
RUN_BATCH=${WKDM_RUN_BATCH:-"$SCRIPT_DIR/run_batch.sh"}
RESTART_REDIS=${WKDM_RESTART_REDIS:-"$SCRIPT_DIR/restart_redis.sh"}
POLLUTE=${WKDM_POLLUTE:-"$SCRIPT_DIR/redis_pollute_heap.py"}
REDIS_CLI=${WKDM_REDIS_CLI:-/tmp/redis-stack-install/bin/redis-cli}

SECRET=${WKDM_SECRET:-random}
COMMON_ENV=(
  WKDM_PORT="$PORT"
  WKDM_SECRET="$SECRET"
  WKDM_NUMERIC_OTP="${WKDM_NUMERIC_OTP:-1}"
  WKDM_TRIAL_TIMEOUT_S="${WKDM_TRIAL_TIMEOUT_S:-1800}"
  WKDM_INTER_TRIAL_CLEANUP_S="${WKDM_INTER_TRIAL_CLEANUP_S:-0}"
  WKDM_PROBE_HIST="${WKDM_PROBE_HIST:-1}"
  WKDM_LAYOUT_ONLY="${WKDM_LAYOUT_ONLY:-0}"
)

mkdir -p "$LOG_ROOT"

log() {
  printf '[robust] %s\n' "$*" | tee -a "$LOG_ROOT/run.log"
}

stop_redis() {
  "$REDIS_CLI" -p "$PORT" SHUTDOWN NOSAVE >/dev/null 2>&1 || true
  pkill -f "redis-server.*${PORT}" >/dev/null 2>&1 || true
}

start_clean_redis() {
  "$RESTART_REDIS" "$PORT" | tee -a "$LOG_ROOT/run.log"
}

run_batch_condition() {
  local name="$1"
  local mode="$2"
  local trials="$3"
  local dir="$LOG_ROOT/$name"
  mkdir -p "$dir"
  log "condition=${name} mode=${mode} trials=${trials}"
  set +e
  env "${COMMON_ENV[@]}" WKDM_BATCH_LOG_ROOT="$dir" "$RUN_BATCH" "$trials" "$mode" \
    > "$dir/run_batch.out" 2>&1
  local rc=$?
  set -e
  cat "$dir/run_batch.out" >> "$LOG_ROOT/run.log"
  log "condition=${name} rc=${rc}"
  return 0
}

run_stateful_loop() {
  local name="$1"
  local trials="$2"
  local do_pollute="$3"
  local dir="$LOG_ROOT/$name"
  mkdir -p "$dir"
  log "condition=${name} stateful-loop trials=${trials} pollute=${do_pollute}"
  start_clean_redis
  rm -f "/tmp/redis_case_study_run_id.counter"
  : > "$dir/summary_all.txt"
  for trial in $(seq 1 "$trials"); do
    if [ "$do_pollute" = "yes" ]; then
      "$POLLUTE" --port "$PORT" \
        --prefix "pollute:${name}:${trial}" \
        --objects "${WKDM_POLLUTE_OBJECTS:-20000}" \
        --delete-frac "${WKDM_POLLUTE_DELETE_FRAC:-0.35}" \
        --seed "$trial" \
        > "$dir/pollute_${trial}.log" 2>&1
    fi
    set +e
    env "${COMMON_ENV[@]}" WKDM_BATCH_LOG_ROOT="$dir/trial_${trial}" "$RUN_BATCH" 1 --stateful \
      > "$dir/run_batch_${trial}.out" 2>&1
    local rc=$?
    set -e
    echo "trial=${trial} rc=${rc}" | tee -a "$dir/summary_all.txt" "$LOG_ROOT/run.log"
    cat "$dir/trial_${trial}"/redis_case_batch_stateful_*/summary.txt >> "$dir/summary_all.txt" 2>/dev/null || true
  done
  log "condition=${name} done"
}

NOISE_PID=""
start_noise() {
  local dir="$1"
  local level="${WKDM_NOISE_LEVEL:-warn}"
  log "starting memory_pressure noise level=${level}"
  memory_pressure -l "$level" -Q > "$dir/noise_memory_pressure.log" 2>&1 &
  NOISE_PID=$!
  sleep "${WKDM_NOISE_WARMUP_S:-10}"
  log "noise_pid=${NOISE_PID}"
}

stop_noise() {
  if [ -n "${NOISE_PID:-}" ]; then
    log "stopping noise pid=${NOISE_PID}"
    kill "$NOISE_PID" >/dev/null 2>&1 || true
    wait "$NOISE_PID" >/dev/null 2>&1 || true
    NOISE_PID=""
    sleep "${WKDM_NOISE_RECOVERY_S:-10}"
  fi
}

trap 'stop_noise; stop_redis' EXIT

log "root=${ROOT_DIR}"
log "log_root=${LOG_ROOT}"
log "trials=${TRIALS} port=${PORT} secret=${SECRET}"

make -C "$ROOT_DIR" clean build/attacker_redis | tee -a "$LOG_ROOT/run.log"

run_batch_condition baseline_restart --restart "$TRIALS"

start_clean_redis
run_batch_condition stateful_clean --stateful "$TRIALS"

mkdir -p "$LOG_ROOT/noise_restart"
start_noise "$LOG_ROOT/noise_restart"
run_batch_condition noise_restart --restart "$TRIALS"
stop_noise

run_stateful_loop polluted_stateful "$TRIALS" yes

mkdir -p "$LOG_ROOT/combined"
start_noise "$LOG_ROOT/combined"
run_stateful_loop combined "$TRIALS" yes
stop_noise

log "done log_root=${LOG_ROOT}"
printf '%s\n' "$LOG_ROOT"
