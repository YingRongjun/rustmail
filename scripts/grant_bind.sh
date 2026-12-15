#!/usr/bin/env bash
# grant_bind.sh - give the rustmaild binary CAP_NET_BIND_SERVICE so the
# non-root systemd user service can bind standard TLS ports (465/995/993)
# and the MX port (25).
#
# Needs one of (first available wins):
#   1. docker (user in docker group): runs the host setcap/loader via a container
#   2. passwordless sudo
# Re-run after every rebuild — file capabilities do not survive the binary
# being replaced (the deploy script re-runs it).
set -e
BIN="$(cd "$(dirname "$0")/.." && pwd)/rustmaild"
[ -x "$BIN" ] || { echo "binary not found: $BIN"; exit 1; }

if command -v docker >/dev/null 2>&1 && docker ps >/dev/null 2>&1; then
    # run the HOST's setcap/loader inside a container that bind-mounts /
    docker run --rm -v /:/host \
        -e LD_LIBRARY_PATH=/host/lib/x86_64-linux-gnu:/host/usr/lib/x86_64-linux-gnu \
        --entrypoint /host/lib64/ld-linux-x86-64.so.2 \
        nginx /host/usr/sbin/setcap cap_net_bind_service=+ep \
        "/host$BIN"
elif sudo -n setcap cap_net_bind_service=+ep "$BIN" 2>/dev/null; then
    :
else
    echo "无法自动授权,请手动执行一次:"
    echo "  sudo setcap cap_net_bind_service=+ep $BIN"
    exit 1
fi
getcap "$BIN"