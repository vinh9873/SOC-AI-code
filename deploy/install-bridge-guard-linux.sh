#!/usr/bin/env bash
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo 'Run with sudo' >&2; exit 1; }
here=$(cd "$(dirname "$0")" && pwd)
install -m 755 "$here/ensure-soc-bridge-linux.sh" /usr/local/sbin/soc-ai-ensure-bridge
install -m 644 "$here/soc-ai-bridge-ensure.service" /etc/systemd/system/soc-ai-bridge-ensure.service
install -m 644 "$here/soc-ai-bridge-ensure.timer" /etc/systemd/system/soc-ai-bridge-ensure.timer
systemctl daemon-reload
systemctl enable --now soc-ai-bridge-ensure.timer
systemctl start soc-ai-bridge-ensure.service
printf 'bridge_timer='; systemctl is-active soc-ai-bridge-ensure.timer
