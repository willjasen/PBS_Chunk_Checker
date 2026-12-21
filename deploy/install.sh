#!/usr/bin/env bash
# Install or update the PBS Chunk Checker web service on a Proxmox Backup Server.
#
#   git clone https://github.com/willjasen/PBS_Chunk_Checker /opt/pbs-chunk-checker
#   /opt/pbs-chunk-checker/deploy/install.sh
#
# Re-run after `git pull` to update. The settings file is only created once.
set -euo pipefail

INSTALL_DIR=/opt/pbs-chunk-checker
UNIT=pbs-chunk-checker-web.service
DEFAULTS=/etc/default/pbs-chunk-checker-web
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [[ $EUID -ne 0 ]]; then
    echo "Run as root." >&2
    exit 1
fi
for tool in python3 proxmox-backup-manager proxmox-backup-debug; do
    command -v "$tool" >/dev/null || { echo "Missing $tool — is this a Proxmox Backup Server?" >&2; exit 1; }
done

if [[ "$SRC_DIR" != "$INSTALL_DIR" ]]; then
    mkdir -p "$INSTALL_DIR"
    install -m 0755 "$SRC_DIR/pbs_chunk_checker.py" "$SRC_DIR/pbs_chunk_checker_web.py" "$INSTALL_DIR/"
fi

install -m 0644 "$SRC_DIR/deploy/$UNIT" "/etc/systemd/system/$UNIT"
if [[ ! -f "$DEFAULTS" ]]; then
    install -m 0644 "$SRC_DIR/deploy/pbs-chunk-checker-web.default" "$DEFAULTS"
fi

systemctl daemon-reload
systemctl enable "$UNIT" >/dev/null
systemctl restart "$UNIT"
sleep 1
systemctl --no-pager --lines=5 status "$UNIT" || true

port="$(. "$DEFAULTS"; echo "${PBS_CC_WEB_PORT:-8099}")"
echo
echo "Status page: http://$(hostname -f 2>/dev/null || hostname):${port}/"
