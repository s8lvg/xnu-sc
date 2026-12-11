#!/usr/bin/env bash
# denoise_lab.sh - Quiet a macOS lab machine for compression side-channel experiments.
#
# What it does:
#   1. Disables GUI auto-login (prevents respawn after logout)
#   2. Boots out the GUI user session (kills WindowServer, WallpaperAerials, etc.)
#   3. Kills audiomxd (known to spin at 75%+ CPU on lab62)
#   4. Kills CloudKit daemon (unnecessary background sync)
#   5. Disables Spotlight indexing (prevents mdworker memory churn)
#   6. Waits for load to settle and reports background compression noise
#
# Usage:
#   ssh labXX "bash -s" < scripts/denoise_lab.sh
#   OR copy to the machine and run: sudo bash denoise_lab.sh
#
# Re-enabling auto-login afterwards:
#   sudo defaults write /Library/Preferences/com.apple.loginwindow autoLoginUser guiuser
#   (kcpassword must also be restored if needed)

set -euo pipefail

GUI_UID=${GUI_UID:-506}   # UID of the GUI user (guiuser on lab machines)

echo "[denoise] Step 1: disable GUI auto-login"
if sudo defaults read /Library/Preferences/com.apple.loginwindow autoLoginUser &>/dev/null; then
    sudo defaults delete /Library/Preferences/com.apple.loginwindow autoLoginUser
    sudo rm -f /etc/kcpassword
    echo "[denoise]   auto-login disabled"
else
    echo "[denoise]   auto-login was not set"
fi

echo "[denoise] Step 2: boot out GUI session (uid=$GUI_UID)"
sudo launchctl bootout "gui/$GUI_UID" 2>/dev/null && echo "[denoise]   bootout sent" || echo "[denoise]   bootout failed or session not running"

echo "[denoise] Step 3: kill spinning/noisy daemons"
for proc in audiomxd mdbulkimport; do
    pids=$(pgrep "$proc" 2>/dev/null || true)
    if [ -n "$pids" ]; then
        sudo kill -9 $pids && echo "[denoise]   killed $proc ($pids)"
    fi
done

for proc in "cloudd --system" "SecurityAgent"; do
    pids=$(pgrep -f "$proc" 2>/dev/null || true)
    if [ -n "$pids" ]; then
        sudo kill $pids && echo "[denoise]   killed $proc ($pids)"
    fi
done

echo "[denoise] Step 4: disable Spotlight indexing"
sudo mdutil -a -i off 2>/dev/null | grep -E "disabled|error" || true

echo "[denoise] Step 5: waiting 15s for load to settle..."
sleep 15

echo "[denoise] Current load: $(uptime | awk -F'load averages:' '{print $2}')"

echo "[denoise] Step 6: measuring background compression noise (10 samples, 1s apart)"
prev=""
noise=0
for i in $(seq 10); do
    cb=$(sysctl -n vm.compressor_compressed_bytes)
    if [ -n "$prev" ]; then
        delta=$((cb - prev))
        if [ "$delta" -ne 0 ]; then
            noise=$((noise + 1))
            echo "[denoise]   sample $i: delta=$delta bytes  <-- NOISE"
        else
            echo "[denoise]   sample $i: delta=0"
        fi
    fi
    prev=$cb
    sleep 1
done

if [ "$noise" -eq 0 ]; then
    echo "[denoise] CLEAN: zero background compression noise. Ready for experiments."
else
    echo "[denoise] WARNING: $noise noisy samples observed. Check running processes."
    ps aux | sort -k3 -rn | head -10
fi
