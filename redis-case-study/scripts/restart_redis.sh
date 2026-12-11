#!/bin/bash
# Restart redis-stack on the test port. Kills any running instance, starts a
# fresh one with persistence disabled, runs ACL/config setup. No state survives
# a restart (no RDB, no AOF, keys in-memory only), so the xzone allocator and
# keyspace both start clean.
set -u
PORT=${1:-6392}
SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
REDIS_SERVER=${WKDM_REDIS_SERVER:-/tmp/redis-stack-install/bin/redis-server}
REDIS_CLI=${WKDM_REDIS_CLI:-/tmp/redis-stack-install/bin/redis-cli}
PIDFILE=${WKDM_PIDFILE:-/tmp/redis${PORT}.pid}
REDIS_USER=${WKDM_REDIS_USER:-nobody}

echo "[restart_redis] port=$PORT"

sudo -n pkill -9 -f "redis-server.*$PORT" 2>/dev/null || true
for _ in $(seq 1 20); do
  pgrep -f "redis-server.*$PORT" >/dev/null 2>&1 || break
  sleep 0.2
done
sudo -n rm -f "$PIDFILE"

sudo -n -u "$REDIS_USER" "$REDIS_SERVER" --daemonize yes \
  --port "$PORT" --dir /tmp --pidfile "$PIDFILE" --save "" \
  --enable-debug-command local

for _ in $(seq 1 30); do
  "$REDIS_CLI" -p "$PORT" PING >/dev/null 2>&1 && break
  sleep 0.2
done

bash "$SCRIPT_DIR/setup_acl.sh" "$PORT"
NEW_PID=$(pgrep -f "redis-server.*$PORT" | head -1)
echo "[restart_redis] pid=$NEW_PID port=$PORT"
