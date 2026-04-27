#!/bin/bash
set -euo pipefail

usage() {
  cat <<'EOF'
usage: scripts/run_batch.sh <trials> <--restart|--stateful>

Modes:
  --restart   Restart redis and re-run setup_acl.sh before each trial.
  --stateful  Keep redis running, keep all prior keys, and pick a fresh
              WKDM_RUN_ID for each trial.

Useful env overrides:
  WKDM_PORT
  WKDM_SECRET
  WKDM_SCAN_LO
  WKDM_SCAN_HI
  WKDM_PRE_SPRAY
  WKDM_LAYOUT_ATTEMPTS
  WKDM_BATCH_LOG_ROOT
EOF
}

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
ROOT_DIR=$(cd "$SCRIPT_DIR/.." && pwd)

MODE=""
TRIALS=""

while [ $# -gt 0 ]; do
  case "$1" in
    --restart|--stateful)
      MODE="$1"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      if [ -z "$TRIALS" ]; then
        TRIALS="$1"
        shift
      else
        echo "unexpected arg: $1" >&2
        usage >&2
        exit 1
      fi
      ;;
  esac
done

if [ -z "$TRIALS" ] || [ -z "$MODE" ]; then
  usage >&2
  exit 1
fi

case "$TRIALS" in
  ''|*[!0-9]*)
    echo "trials must be a positive integer" >&2
    exit 1
    ;;
esac

if [ "$TRIALS" -le 0 ]; then
  echo "trials must be > 0" >&2
  exit 1
fi

PORT=${WKDM_PORT:-6392}
SECRET=${WKDM_SECRET:-0x00001234}
SCAN_LO=${WKDM_SCAN_LO:-0x04}
SCAN_HI=${WKDM_SCAN_HI:-0x04}

REDIS_SERVER=${WKDM_REDIS_SERVER:-/tmp/redis-stack-install/bin/redis-server}
REDIS_CLI=${WKDM_REDIS_CLI:-/tmp/redis-stack-install/bin/redis-cli}
SETUP_ACL=${WKDM_SETUP_ACL:-"$SCRIPT_DIR/setup_acl.sh"}
ATTACK_BIN=${WKDM_ATTACK_BIN:-"$ROOT_DIR/build/attacker_redis"}
PIDFILE=${WKDM_PIDFILE:-/tmp/redis${PORT}.pid}
REDIS_DIR=${WKDM_REDIS_DIR:-/tmp}
REDIS_LOG=${WKDM_REDIS_LOG:-/tmp/redis${PORT}.log}
RUN_ID_COUNTER=${WKDM_RUN_ID_COUNTER:-/tmp/redis_case_study_run_id.counter}
RUN_ID_STRIDE=${WKDM_RUN_ID_STRIDE:-200000}
MAX_RUN_ID=${WKDM_MAX_RUN_ID:-10737}
LOG_ROOT=${WKDM_BATCH_LOG_ROOT:-/tmp}

ATTACKER_USER=${WKDM_ATTACKER_USER:-attacker}
ATTACKER_PASS=${WKDM_ATTACKER_PASS:-atkpass}
VICTIM_USER=${WKDM_VICTIM_USER:-victim}
VICTIM_PASS=${WKDM_VICTIM_PASS:-victimpass}

PRE_SPRAY=${WKDM_PRE_SPRAY:-146000}
CANDIDATE_PRE_EVICT_TIMEOUT_S=${WKDM_CANDIDATE_PRE_EVICT_TIMEOUT_S:-60}
CAL_RETRIES=${WKDM_CAL_RETRIES:-40}
MEAS_TIMEOUT_MS=${WKDM_MEAS_TIMEOUT_MS:-1000}
STAGE1_RETRIES=${WKDM_STAGE1_RETRIES:-12}
STAGE1_MARGIN=${WKDM_STAGE1_MARGIN:-3}
STAGE1_ATTEMPTS=${WKDM_STAGE1_ATTEMPTS:-6}
STAGE2_RETRIES=${WKDM_STAGE2_RETRIES:-8}
STAGE2_MARGIN=${WKDM_STAGE2_MARGIN:-1}
STAGE2_MAX_CANDIDATES=${WKDM_STAGE2_MAX_CANDIDATES:-128}
STAGE2_EARLY_EXIT=${WKDM_STAGE2_EARLY_EXIT:-0}
LAYOUT_ATTEMPTS=${WKDM_LAYOUT_ATTEMPTS:-1}
TRIAL_TIMEOUT_S=${WKDM_TRIAL_TIMEOUT_S:-0}

if [ "$MODE" = "--restart" ]; then
  DEFAULT_PRE_EVICT_TARGET=4
  DEFAULT_PRE_EVICT_DESIRED=3
else
  DEFAULT_PRE_EVICT_TARGET=3
  DEFAULT_PRE_EVICT_DESIRED=2
fi

PRE_EVICT_TARGET=${WKDM_PRE_EVICT_TARGET:-$DEFAULT_PRE_EVICT_TARGET}
PRE_EVICT_DESIRED=${WKDM_PRE_EVICT_DESIRED:-$DEFAULT_PRE_EVICT_DESIRED}

STAMP=$(date +%Y%m%d_%H%M%S)
MODE_NAME=${MODE#--}
RUN_DIR="${LOG_ROOT}/redis_case_batch_${MODE_NAME}_${STAMP}"
SUMMARY="${RUN_DIR}/summary.txt"

mkdir -p "$RUN_DIR"

require_exe() {
  if [ ! -x "$1" ]; then
    echo "missing executable: $1" >&2
    exit 1
  fi
}

get_redis_pid() {
  pgrep -f "redis-server.*${PORT}" | head -n1 || true
}

wait_for_redis() {
  local tries
  for tries in $(seq 1 60); do
    if "$REDIS_CLI" -p "$PORT" PING >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  return 1
}

stop_redis() {
  local pid=""
  if [ -f "$PIDFILE" ]; then
    pid=$(cat "$PIDFILE" 2>/dev/null || true)
  fi
  if [ -n "$pid" ]; then
    kill "$pid" 2>/dev/null || true
  fi
  pkill -f "redis-server.*${PORT}" 2>/dev/null || true
  for _ in $(seq 1 30); do
    if [ -z "$(get_redis_pid)" ]; then
      rm -f "$PIDFILE"
      return 0
    fi
    sleep 1
  done
  echo "failed to stop redis on port $PORT" >&2
  return 1
}

start_redis() {
  "$REDIS_SERVER" --daemonize yes \
    --port "$PORT" \
    --dir "$REDIS_DIR" \
    --pidfile "$PIDFILE" \
    --logfile "$REDIS_LOG" \
    --save "" \
    --enable-debug-command local
  wait_for_redis
}

restart_redis() {
  stop_redis
  start_redis
  "$SETUP_ACL" "$PORT" >/dev/null
}

ensure_stateful_redis() {
  if ! wait_for_redis; then
    echo "stateful mode requires an already running redis on port $PORT" >&2
    exit 1
  fi
  "$SETUP_ACL" "$PORT" >/dev/null
}

run_id_in_use() {
  local run_id="$1"
  local spray_base=$((run_id * RUN_ID_STRIDE))
  local exists
  exists=$("$REDIS_CLI" -p "$PORT" EXISTS \
    "probe:layout:${run_id}" \
    "victim:layout:${run_id}" \
    "k:${spray_base}" | tail -n1)
  [ "${exists:-0}" -ne 0 ]
}

allocate_stateful_run_id() {
  local candidate
  local tries=0
  if [ -f "$RUN_ID_COUNTER" ]; then
    candidate=$(cat "$RUN_ID_COUNTER" 2>/dev/null || true)
  fi
  candidate=${candidate:-1}
  case "$candidate" in
    ''|*[!0-9]*)
      candidate=1
      ;;
  esac

  while [ "$tries" -le "$MAX_RUN_ID" ]; do
    if [ "$candidate" -le 0 ] || [ "$candidate" -gt "$MAX_RUN_ID" ]; then
      candidate=1
    fi
    if ! run_id_in_use "$candidate"; then
      printf '%s\n' $((candidate + 1)) > "$RUN_ID_COUNTER"
      printf '%s\n' "$candidate"
      return 0
    fi
    candidate=$((candidate + 1))
    tries=$((tries + 1))
  done

  echo "no free WKDM_RUN_ID found in 1..$MAX_RUN_ID" >&2
  return 1
}

parse_metric() {
  local pattern="$1"
  local file="$2"
  grep "$pattern" "$file" | tail -n1 || true
}

require_exe "$REDIS_SERVER"
require_exe "$REDIS_CLI"
require_exe "$SETUP_ACL"

make -C "$ROOT_DIR" build/attacker_redis >/dev/null
require_exe "$ATTACK_BIN"

if [ "$MODE" = "--restart" ]; then
  :
else
  ensure_stateful_redis
fi

{
  echo "mode=${MODE_NAME}"
  echo "trials=${TRIALS}"
  echo "port=${PORT}"
  echo "secret=${SECRET}"
  echo "scan_lo=${SCAN_LO}"
  echo "scan_hi=${SCAN_HI}"
  echo "log_dir=${RUN_DIR}"
  echo "pre_spray=${PRE_SPRAY}"
  echo "layout_attempts=${LAYOUT_ATTEMPTS}"
  echo "cal_retries=${CAL_RETRIES}"
  echo "stage1_attempts=${STAGE1_ATTEMPTS}"
  echo "candidate_pre_evict_timeout_s=${CANDIDATE_PRE_EVICT_TIMEOUT_S}"
  echo "trial_timeout_s=${TRIAL_TIMEOUT_S}"
  echo
} > "$SUMMARY"

pass_count=0

for trial in $(seq 1 "$TRIALS"); do
  if [ "$MODE" = "--restart" ]; then
    restart_redis
    RUN_ID=0
  else
    RUN_ID=$(allocate_stateful_run_id)
  fi

  REDIS_PID=$(get_redis_pid)
  if [ -z "$REDIS_PID" ]; then
    echo "redis is not running on port $PORT" >&2
    exit 1
  fi

  LOG_FILE="${RUN_DIR}/trial_${trial}.log"

  set +e
  env \
    WKDM_ATTACKER_USER="$ATTACKER_USER" \
    WKDM_ATTACKER_PASS="$ATTACKER_PASS" \
    WKDM_VICTIM_USER="$VICTIM_USER" \
    WKDM_VICTIM_PASS="$VICTIM_PASS" \
    WKDM_RUN_ID="$RUN_ID" \
    WKDM_PRE_SPRAY="$PRE_SPRAY" \
    WKDM_PRE_EVICT_TARGET="$PRE_EVICT_TARGET" \
    WKDM_PRE_EVICT_DESIRED="$PRE_EVICT_DESIRED" \
    WKDM_CANDIDATE_PRE_EVICT_TIMEOUT_S="$CANDIDATE_PRE_EVICT_TIMEOUT_S" \
    WKDM_CAL_RETRIES="$CAL_RETRIES" \
    WKDM_MEAS_TIMEOUT_MS="$MEAS_TIMEOUT_MS" \
    WKDM_STAGE1_RETRIES="$STAGE1_RETRIES" \
    WKDM_STAGE1_MARGIN="$STAGE1_MARGIN" \
    WKDM_STAGE1_ATTEMPTS="$STAGE1_ATTEMPTS" \
    WKDM_STAGE2_RETRIES="$STAGE2_RETRIES" \
    WKDM_STAGE2_MARGIN="$STAGE2_MARGIN" \
    WKDM_STAGE2_MAX_CANDIDATES="$STAGE2_MAX_CANDIDATES" \
    WKDM_STAGE2_EARLY_EXIT="$STAGE2_EARLY_EXIT" \
    WKDM_LAYOUT_ATTEMPTS="$LAYOUT_ATTEMPTS" \
    "$ATTACK_BIN" "$PORT" "$REDIS_PID" "$SECRET" "$SCAN_LO" "$SCAN_HI" \
    > "$LOG_FILE" 2>&1 &
  ATTACKER_PID=$!
  if [ "$TRIAL_TIMEOUT_S" -gt 0 ]; then
    ( sleep "$TRIAL_TIMEOUT_S"; if kill -0 "$ATTACKER_PID" 2>/dev/null; then
        echo "[run_batch] trial=${trial} TIMEOUT after ${TRIAL_TIMEOUT_S}s, killing pid=${ATTACKER_PID}" >> "$LOG_FILE"
        kill -TERM "$ATTACKER_PID" 2>/dev/null || true
        sleep 5
        kill -KILL "$ATTACKER_PID" 2>/dev/null || true
      fi ) &
    WATCHDOG_PID=$!
    wait "$ATTACKER_PID"
    RC=$?
    kill "$WATCHDOG_PID" 2>/dev/null || true
    wait "$WATCHDOG_PID" 2>/dev/null || true
  else
    wait "$ATTACKER_PID"
    RC=$?
  fi
  set -e

  PASS=NO
  if grep -q "match: YES \[OK\]" "$LOG_FILE"; then
    PASS=YES
    pass_count=$((pass_count + 1))
  fi

  STAGE1_LINE=$(parse_metric "Stage 1:" "$LOG_FILE")
  STAGE2_LINE=$(parse_metric "Stage 2: recovered=" "$LOG_FILE")
  RANK_LINE=$(parse_metric "selected candidate rank=" "$LOG_FILE")
  DISCOVERY_FAILS=$(grep -c "discovery attempt .* failed" "$LOG_FILE" || true)

  {
    echo "trial=${trial} mode=${MODE_NAME} run_id=${RUN_ID} rc=${RC} pass=${PASS} redis_pid=${REDIS_PID} discovery_failures=${DISCOVERY_FAILS} log=${LOG_FILE}"
    if [ -n "$RANK_LINE" ]; then
      echo "  ${RANK_LINE}"
    fi
    if [ -n "$STAGE1_LINE" ]; then
      echo "  ${STAGE1_LINE}"
    fi
    if [ -n "$STAGE2_LINE" ]; then
      echo "  ${STAGE2_LINE}"
    fi
    echo
  } >> "$SUMMARY"

  echo "[run_batch] trial=${trial}/${TRIALS} mode=${MODE_NAME} run_id=${RUN_ID} rc=${RC} pass=${PASS}"
done

{
  echo "result mode=${MODE_NAME} pass_count=${pass_count} total=${TRIALS} fail_count=$((TRIALS - pass_count))"
  echo "summary=${SUMMARY}"
} >> "$SUMMARY"

echo "[run_batch] mode=${MODE_NAME} pass_count=${pass_count}/${TRIALS}"
echo "[run_batch] summary=${SUMMARY}"

if [ "$pass_count" -eq "$TRIALS" ]; then
  exit 0
fi
exit 1
