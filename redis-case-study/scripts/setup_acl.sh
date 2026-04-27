#!/bin/bash
# Privileged one-time redis setup for the two-tenant realistic attack.
# Run once per fresh redis start, BEFORE launching the attacker.
#
# Creates:
#   - victim user (ACL: ~victim:*, +@string +@connection)
#   - attacker user (ACL: ~probe:* ~k:*, +@string +@connection)
#
# Disables `latency-tracking` (admin-only): with it on, every command
# updates the per-command HDR histogram, dirtying pages that the VM
# compressor batches together with our probe page. The attacker has no
# @admin grant and can't issue this CONFIG SET themselves.

set -u
PORT=${1:-6392}
CLI=/tmp/redis-stack-install/bin/redis-cli

echo "[setup_acl] port=$PORT"

# ACL: two tenants. resetkeys wipes any prior key patterns; we then grant
# narrowly-scoped access. +@connection lets both sides issue PING during the
# pre-warm phase without broadening write privileges.
$CLI -p "$PORT" ACL SETUSER victim   on '>victimpass'  resetkeys '~victim:*' '+@string' '+@connection'
$CLI -p "$PORT" ACL SETUSER attacker on '>atkpass'     resetkeys '~probe:*' '~k:*' '+@string' '+@connection'

echo "[setup_acl] done"
