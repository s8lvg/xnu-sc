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
  WKDM_LAYOUT_PAD
  WKDM_EVICT_WAIT_MS
  WKDM_DECOMP_WAIT_MS
  WKDM_REDIS_USER
  WKDM_LAYOUT_ONLY
  WKDM_VICTIM_SECRET_OFF
  WKDM_SECRET_LEN
  WKDM_SECRET_WORD_INDEX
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
# WKDM_REDIS_USER runs redis-server as another uid (cross-UID setting).
REDIS_USER=${WKDM_REDIS_USER:-nobody}
REDIS_SUDO=""
REDIS_AS=""
if [ -n "$REDIS_USER" ]; then
  REDIS_SUDO="sudo -n"
  REDIS_AS="sudo -n -u $REDIS_USER"
fi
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
CAL_RETRIES=${WKDM_CAL_RETRIES:-40}
STAGE1_RETRIES=${WKDM_STAGE1_RETRIES:-12}
STAGE1_MARGIN=${WKDM_STAGE1_MARGIN:-3}
STAGE1_ATTEMPTS=${WKDM_STAGE1_ATTEMPTS:-6}
STAGE2_RETRIES=${WKDM_STAGE2_RETRIES:-8}
STAGE2_MARGIN=${WKDM_STAGE2_MARGIN:-1}
STAGE2_MAX_CANDIDATES=${WKDM_STAGE2_MAX_CANDIDATES:-128}
STAGE2_EARLY_EXIT=${WKDM_STAGE2_EARLY_EXIT:-0}
TRIAL_TIMEOUT_S=${WKDM_TRIAL_TIMEOUT_S:-0}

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
    $REDIS_SUDO kill "$pid" 2>/dev/null || true
  fi
  $REDIS_SUDO pkill -f "redis-server.*${PORT}" 2>/dev/null || true
  for _ in $(seq 1 30); do
    if [ -z "$(get_redis_pid)" ]; then
      $REDIS_SUDO rm -f "$PIDFILE"
      return 0
    fi
    sleep 1
  done
  echo "failed to stop redis on port $PORT" >&2
  return 1
}

start_redis() {
  # Files left by a previous owner would block a redis running as another uid.
  $REDIS_SUDO rm -f "$PIDFILE" "$REDIS_LOG"
  $REDIS_AS "$REDIS_SERVER" --daemonize yes \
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
  echo "layout_only=${WKDM_LAYOUT_ONLY:-0}"
  echo "victim_secret_off=${WKDM_VICTIM_SECRET_OFF:-1}"
  echo "secret_len=${WKDM_SECRET_LEN:-}"
  echo "secret_word_index=${WKDM_SECRET_WORD_INDEX:-0}"
  echo "cal_retries=${CAL_RETRIES}"
  echo "stage1_attempts=${STAGE1_ATTEMPTS}"
  echo "trial_timeout_s=${TRIAL_TIMEOUT_S}"
  echo "redis_user=${REDIS_USER:-$(id -un)}"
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
    WKDM_CAL_RETRIES="$CAL_RETRIES" \
    WKDM_STAGE1_RETRIES="$STAGE1_RETRIES" \
    WKDM_STAGE1_MARGIN="$STAGE1_MARGIN" \
    WKDM_STAGE1_ATTEMPTS="$STAGE1_ATTEMPTS" \
    WKDM_STAGE2_RETRIES="$STAGE2_RETRIES" \
    WKDM_STAGE2_MARGIN="$STAGE2_MARGIN" \
    WKDM_STAGE2_MAX_CANDIDATES="$STAGE2_MAX_CANDIDATES" \
	  WKDM_STAGE2_EARLY_EXIT="$STAGE2_EARLY_EXIT" \
	  WKDM_NUMERIC_OTP="${WKDM_NUMERIC_OTP:-0}" \
	  WKDM_VICTIM_SECRET_OFF="${WKDM_VICTIM_SECRET_OFF:-}" \
	  WKDM_OTP_STAGE1_MIN_MATCH_VOTES="${WKDM_OTP_STAGE1_MIN_MATCH_VOTES:-}" \
	  WKDM_SECRET_CHARSET="${WKDM_SECRET_CHARSET:-}" \
	  WKDM_STAGE1_MAX_GROUPS="${WKDM_STAGE1_MAX_GROUPS:-}" \
	  WKDM_STAGE1_GROUP_OFFSET="${WKDM_STAGE1_GROUP_OFFSET:-}" \
	  WKDM_STAGE1_CAL_GROUP_OFFSET="${WKDM_STAGE1_CAL_GROUP_OFFSET:-}" \
	  WKDM_STAGE1_CAL_DUMMY="${WKDM_STAGE1_CAL_DUMMY:-}" \
	  WKDM_STAGE1_EARLY_EXIT="${WKDM_STAGE1_EARLY_EXIT:-}" \
	  WKDM_STAGE1_FILLER_BUCKET="${WKDM_STAGE1_FILLER_BUCKET:-}" \
	  WKDM_SECRET_LEN="${WKDM_SECRET_LEN:-}" \
	  WKDM_SECRET_WORD_INDEX="${WKDM_SECRET_WORD_INDEX:-}" \
	  WKDM_DECOMP_WAIT_MS="${WKDM_DECOMP_WAIT_MS:-120}" \
	  WKDM_COLD_ALLOC_MB="${WKDM_COLD_ALLOC_MB:-768}" \
	    "$ATTACK_BIN" "$PORT" "$SECRET" "$SCAN_LO" "$SCAN_HI" \
	    > "$LOG_FILE" 2>&1 &
  ATTACKER_PID=$!
  if [ "$TRIAL_TIMEOUT_S" -gt 0 ]; then
    ( remaining="$TRIAL_TIMEOUT_S"
      while [ "$remaining" -gt 0 ]; do
        sleep 1
        kill -0 "$ATTACKER_PID" 2>/dev/null || exit 0
        remaining=$((remaining - 1))
      done
      if kill -0 "$ATTACKER_PID" 2>/dev/null; then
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
  if grep -q "match: YES \[OK\]" "$LOG_FILE" ||
     grep -q "layout_only: YES \[OK\]" "$LOG_FILE"; then
    PASS=YES
    pass_count=$((pass_count + 1))
  fi

  STAGE1_LINE=$(parse_metric "Stage 1:" "$LOG_FILE")
  STAGE2_LINE=$(parse_metric "Stage 2: recovered=" "$LOG_FILE")
  RANK_LINE=$(parse_metric "selected candidate rank=" "$LOG_FILE")
  LAYOUT_ONLY_LINE=$(parse_metric "LAYOUT_ONLY PASS" "$LOG_FILE")

  {
    echo "trial=${trial} mode=${MODE_NAME} run_id=${RUN_ID} rc=${RC} pass=${PASS} redis_pid=${REDIS_PID} redis_uid=$(ps -o uid= -p "$REDIS_PID" 2>/dev/null | tr -d ' ') log=${LOG_FILE}"
    if [ -n "$RANK_LINE" ]; then
      echo "  ${RANK_LINE}"
    fi
    if [ -n "$LAYOUT_ONLY_LINE" ]; then
      echo "  ${LAYOUT_ONLY_LINE}"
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

  if [ "${WKDM_INTER_TRIAL_CLEANUP_S:-0}" -gt 0 ] && [ "$trial" -lt "$TRIALS" ]; then
    CLEANUP_S="${WKDM_INTER_TRIAL_CLEANUP_S}"
    RECOVERY_S="${WKDM_INTER_TRIAL_RECOVERY_S:-30}"
    echo "[run_batch] cleanup: memory_pressure -l critical for ${CLEANUP_S}s"
    nohup memory_pressure -l critical > /tmp/wkdm_cleanup.log 2>&1 < /dev/null &
    MP_PID=$!
    sleep "$CLEANUP_S"
    kill "$MP_PID" 2>/dev/null || true
    wait "$MP_PID" 2>/dev/null || true
    sleep "$RECOVERY_S"
    echo "[run_batch] cleanup done"
  fi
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
