#!/bin/bash
# Ground-truth check of the fixed layout under different prior heap states.
# Per rep: fresh redis (as WKDM_REDIS_USER), apply a heap condition, run only
# the fixed layout, then read probe_a/victim/probe SDS addresses via root lldb.
# Usage: scripts/layout_matrix.sh <reps> <condition...>
set -u
SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
ROOT_DIR=$(cd "$SCRIPT_DIR/.." && pwd)
PORT=${WKDM_PORT:-6393}
REDIS_USER=${WKDM_REDIS_USER:-nobody}
SRV=/tmp/redis-stack-install/bin/redis-server
C=/tmp/redis-stack-install/bin/redis-cli
BENCH=/tmp/redis-stack-install/bin/redis-benchmark
OUT=${WKDM_LAYOUT_OUT:-/tmp/redis_decomp_eval/layout_matrix}
REPS=$1; shift
mkdir -p "$OUT"

fresh_redis() {
  sudo -n pkill -9 -f "redis-server.*:$PORT" 2>/dev/null
  while pgrep -f "redis-server.*:$PORT" >/dev/null; do sleep 0.2; done
  sudo -n rm -f /tmp/redis$PORT.pid /tmp/redis$PORT.log
  sudo -n -u "$REDIS_USER" "$SRV" --daemonize yes --port "$PORT" --dir /tmp \
    --pidfile /tmp/redis$PORT.pid --logfile /tmp/redis$PORT.log --save "" \
    --enable-debug-command local
  until "$C" -p "$PORT" PING >/dev/null 2>&1; do sleep 0.2; done
  "$SCRIPT_DIR/setup_acl.sh" "$PORT" >/dev/null
}

pollute() { # objects delete_frac sizes seed
  python3 "$SCRIPT_DIR/redis_pollute_heap.py" --port "$PORT" --prefix "pol:$4" \
    --objects "$1" --delete-frac "$2" --sizes "$3" --seed "$4" >/dev/null
}

layout() { # run the fixed layout only, print the run_id it used
  WKDM_PORT=$PORT WKDM_REDIS_USER=$REDIS_USER WKDM_LAYOUT_ONLY=1 WKDM_NUMERIC_OTP=1 WKDM_SECRET=5704 \
    WKDM_RUN_ID_COUNTER=/tmp/redis_layout_matrix_$PORT.counter \
    WKDM_BATCH_LOG_ROOT="$OUT/batch" "$SCRIPT_DIR/run_batch.sh" 1 --stateful 2>&1 |
    grep -o "run_id=[0-9]*" | head -1 | cut -d= -f2
}

apply_condition() { # name rep
  case "$1" in
    clean|bg_writer|bgw_*|rb_*|mt_*) ;;
    mixed_20k) pollute 20000 0.35 64,96,128,160,192,224,256,320,384,512 "$2" ;;
    mixed_100k) pollute 100000 0.6 64,96,128,160,192,224,256,320,384,512 "$2" ;;
    mixed_300k) pollute 300000 0.5 64,96,128,160,192,224,256,320,384,512 "$2" ;;
    bin224_100k) pollute 100000 0.6 192 "$2" ;;
    bin224_300k) pollute 300000 0.6 192 "$2" ;;
    workload)
      # Prior mixed workload: strings, lists, hashes, sets with random keys and sizes.
      "$BENCH" -p "$PORT" -q -n 200000 -r 100000 -d 192 -t set,lpush,hset,sadd,incr >/dev/null 2>&1
      "$BENCH" -p "$PORT" -q -n 100000 -r 100000 -d 64 -t set,lpush >/dev/null 2>&1
      pollute 50000 0.5 64,96,128,160,192,224,256,320,384,512 "$2" ;;
    prior_attack)
      # A previous full layout already ran in this redis, then most of its keys were deleted.
      layout >/dev/null
      "$C" -p "$PORT" --scan --pattern "k:*" | awk "NR % 3" | xargs -n 500 "$C" -p "$PORT" DEL >/dev/null ;;
    *) echo "unknown condition $1" >&2; return 1 ;;
  esac
}

for cond in "$@"; do
  for rep in $(seq 1 "$REPS"); do
    fresh_redis
    apply_condition "$cond" "$rep" || continue
    bg=""
    if [ "$cond" = bg_writer ]; then
      # Concurrent tenant writing mixed-size values during the layout.
      "$BENCH" -p "$PORT" -q -n 100000000 -r 1000000 -d 192 -c 1 -t set >/dev/null 2>&1 &
      bg=$!
    elif [[ "$cond" == rb_* ]]; then
      # Generic redis-benchmark load running throughout the layout.
      case "$cond" in
        rb_default) rbargs=() ;;
        rb_random) rbargs=(-r 100000) ;;
        rb_d64) rbargs=(-r 100000 -d 64 -t set,get,incr,lpush,rpop,sadd,hset,zadd,mset) ;;
        rb_d512) rbargs=(-r 100000 -d 512 -t set,get,incr,lpush,rpop,sadd,hset,zadd,mset) ;;
      esac
      "$BENCH" -p "$PORT" -q -l "${rbargs[@]}" >/dev/null 2>&1 &
      bg=$!
      sleep 2
    elif [[ "$cond" == mt_* ]]; then
      # memtier_benchmark load running throughout the layout.
      case "$cond" in
        mt_default) mtargs=() ;;
        mt_mixed) mtargs=(--ratio=1:4 --data-size-range=32-1024 --data-size-pattern=R --key-pattern=G:G --key-maximum=100000) ;;
        mt_mixed_1k) mtargs=(--ratio=1:4 --data-size-range=32-1024 --data-size-pattern=R --key-pattern=G:G --key-maximum=100000 --rate-limiting=5) ;;
      esac
      memtier_benchmark -s 127.0.0.1 -p "$PORT" --hide-histogram --test-time=3600 "${mtargs[@]}" >/dev/null 2>&1 &
      bg=$!
      sleep 2
    elif [[ "$cond" == bgw_* ]]; then
      # Rate-limited tenant with random 192 B values, bgw_<writes per second>.
      python3 "$SCRIPT_DIR/redis_bg_writer.py" --port "$PORT" --rate "${cond#bgw_}" >/dev/null 2>&1 &
      bg=$!
      sleep 1
    fi
    rid=$(layout)
    [ -n "$bg" ] && kill "$bg" 2>/dev/null
    if [ -z "$rid" ]; then echo "cond=$cond rep=$rep layout_failed"; continue; fi
    id=$(printf "%06d" "$rid")
    P=$(pgrep -f "redis-server.*:$PORT")
    args=()
    for k in probe:$id:a victim:$id probe:$id; do
      a=$("$C" -p "$PORT" DEBUG OBJECT "$k" | grep -o "at:0x[0-9a-f]*" | cut -c4-)
      args+=(-o "memory read -f x -s 8 -c 1 $(printf "0x%x" $((a + 8)))")
    done
    sudo -n lldb -p "$P" --batch "${args[@]}" 2>/dev/null | grep -E "^0x" | awk '{print $2}' | {
      read a; read v; read p
      a=$((a - 3)); v=$((v - 3)); p=$((p - 3))
      # Dump the victim's page; count slots other than the victim that are not all-zero filler values.
      dump=/tmp/redis_layout_page_$PORT.bin
      sudo -n rm -f "$dump"
      sudo -n lldb -p "$P" --batch -o "memory read --force --binary --outfile $dump --count 16384 $(printf "0x%x" $((v & ~0x3fff)))" >/dev/null 2>&1
      dirty=$(sudo -n python3 -c '
import sys
d = open(sys.argv[1], "rb").read()
vslot = int(sys.argv[2])
print(sum(1 for s in range(73) if s != vslot and any(d[s*224+3 : s*224+3+192])))
' "$dump" $((($v & 0x3fff) / 224)) 2>/dev/null || echo "?")
      pg() { printf "%d" $((($1 & 0x3fff) / 224)); }
      # Objects between two allocations on the same page, "x" if on different pages.
      gap() { if [ $(($1 >> 14)) -eq $(($2 >> 14)) ]; then d=$(($2 - $1)); echo $(( (d < 0 ? -d : d) / 224 - 1 )); else echo x; fi; }
      same_a=no; [ $((a >> 14)) -eq $((v >> 14)) ] && same_a=yes
      same_p=no; [ $((p >> 14)) -eq $((v >> 14)) ] && same_p=yes
      adj=no; [ $((v - a)) -eq 224 ] && [ $((p - v)) -eq 224 ] && adj=yes
      ok=no; { [ $same_a = yes ] || [ $same_p = yes ]; } && ok=yes
      echo "cond=$cond rep=$rep slots=$(pg $a)/$(pg $v)/$(pg $p) adjacent=$adj probe_same=$same_p probe_a_same=$same_a covered=$ok dirty_slots=$dirty gap_a=$(gap $a $v) gap_b=$(gap $v $p)"
    }
  done
done | tee -a "$OUT/results.txt"
sudo -n pkill -9 -f "redis-server.*:$PORT" 2>/dev/null
