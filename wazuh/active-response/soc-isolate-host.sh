#!/bin/bash
# SOC-AI Layer-1 Endpoint Host Isolation (Wazuh 4.x Active Response)
# Isolates host network via dedicated iptables chains (INPUT, OUTPUT, and DOCKER-USER/FORWARD)
# while strictly preserving loopback and the Wazuh Manager control/telemetry channel (1514/1515/514)
# so that remote revert (unisolate) remains reachable.

set -u

AR_LOG="/var/ossec/logs/active-responses.log"
STATE_FILE="/var/ossec/var/run/soc_isolated.state"
DEFAULT_MANAGER_IP="10.10.40.20"

STDIN_LINE=""
if [ ! -t 0 ]; then
    IFS= read -r -t 2 STDIN_LINE || true
fi

OP="${1:-}"
MANAGER_IP="${2:-}"

if [ -z "$OP" ] && [ -n "$STDIN_LINE" ]; then
    if command -v python3 >/dev/null 2>&1; then
        PARSED=$(STDIN_ENV="$STDIN_LINE" python3 - <<'PY' 2>/dev/null || true
import json, os
raw = os.environ.get("STDIN_ENV", "")
try:
    msg = json.loads(raw)
except Exception:
    msg = {}
cmd = str(msg.get("command") or "")
extra = (msg.get("parameters") or {}).get("extra_args") or []
op = str(extra[0]) if len(extra) >= 1 else ""
mgr = str(extra[1]) if len(extra) >= 2 else ""
if cmd == "delete":
    op = "unisolate"
print(f"{op}|{mgr}")
PY
)
        OP="${PARSED%%|*}"
        MANAGER_IP="${PARSED#*|}"
    else
        if printf '%s' "$STDIN_LINE" | grep -q '"command":"delete"'; then
            OP="unisolate"
        elif printf '%s' "$STDIN_LINE" | grep -q '"unisolate"'; then
            OP="unisolate"
        elif printf '%s' "$STDIN_LINE" | grep -q '"isolate"'; then
            OP="isolate"
        fi
    fi
fi

if [ -z "$MANAGER_IP" ]; then
    MANAGER_IP="$DEFAULT_MANAGER_IP"
fi

# Strict IPv4 validation against command/argument injection
if ! printf '%s' "$MANAGER_IP" | grep -Eq '^[0-9]{1,3}(\.[0-9]{1,3}){3}$'; then
    echo "$(date -Is) soc-isolate-host.sh ERROR invalid_manager_ip=[$MANAGER_IP]" >> "$AR_LOG"
    exit 1
fi

IPT="/usr/sbin/iptables"
if [ ! -x "$IPT" ]; then
    IPT="$(command -v iptables || true)"
fi
if [ -z "$IPT" ]; then
    echo "$(date -Is) soc-isolate-host.sh ERROR iptables_not_found" >> "$AR_LOG"
    exit 1
fi

cleanup_chains() {
    while "$IPT" -D INPUT -j SOC_ISOLATE_IN 2>/dev/null; do :; done
    while "$IPT" -D OUTPUT -j SOC_ISOLATE_OUT 2>/dev/null; do :; done
    while "$IPT" -D DOCKER-USER -j SOC_ISOLATE_FWD 2>/dev/null; do :; done
    while "$IPT" -D FORWARD -j SOC_ISOLATE_FWD 2>/dev/null; do :; done

    for ch in SOC_ISOLATE_IN SOC_ISOLATE_OUT SOC_ISOLATE_FWD; do
        "$IPT" -F "$ch" 2>/dev/null || true
        "$IPT" -X "$ch" 2>/dev/null || true
    done
}

case "$OP" in
    isolate|add)
        cleanup_chains

        "$IPT" -N SOC_ISOLATE_IN
        "$IPT" -A SOC_ISOLATE_IN -i lo -j ACCEPT
        "$IPT" -A SOC_ISOLATE_IN -s "$MANAGER_IP" -p tcp -m multiport --sports 1514,1515,55000 -j ACCEPT
        "$IPT" -A SOC_ISOLATE_IN -s "$MANAGER_IP" -p udp --sport 1514 -j ACCEPT
        "$IPT" -A SOC_ISOLATE_IN -s "$MANAGER_IP" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
        "$IPT" -A SOC_ISOLATE_IN -j DROP

        "$IPT" -N SOC_ISOLATE_OUT
        "$IPT" -A SOC_ISOLATE_OUT -o lo -j ACCEPT
        "$IPT" -A SOC_ISOLATE_OUT -d "$MANAGER_IP" -p tcp -m multiport --dports 1514,1515,514 -j ACCEPT
        "$IPT" -A SOC_ISOLATE_OUT -d "$MANAGER_IP" -p udp -m multiport --dports 1514,514 -j ACCEPT
        "$IPT" -A SOC_ISOLATE_OUT -d "$MANAGER_IP" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
        "$IPT" -A SOC_ISOLATE_OUT -j DROP

        "$IPT" -N SOC_ISOLATE_FWD
        "$IPT" -A SOC_ISOLATE_FWD -s "$MANAGER_IP" -j ACCEPT
        "$IPT" -A SOC_ISOLATE_FWD -d "$MANAGER_IP" -j ACCEPT
        "$IPT" -A SOC_ISOLATE_FWD -j DROP

        "$IPT" -I INPUT 1 -j SOC_ISOLATE_IN
        "$IPT" -I OUTPUT 1 -j SOC_ISOLATE_OUT
        if "$IPT" -L DOCKER-USER -n >/dev/null 2>&1; then
            "$IPT" -I DOCKER-USER 1 -j SOC_ISOLATE_FWD
        else
            "$IPT" -I FORWARD 1 -j SOC_ISOLATE_FWD
        fi

        mkdir -p "$(dirname "$STATE_FILE")" 2>/dev/null || true
        printf 'isolated_at=%s\nmanager_ip=%s\n' "$(date -Is)" "$MANAGER_IP" > "$STATE_FILE"
        echo "$(date -Is) soc-isolate-host.sh ISOLATED manager_ip=$MANAGER_IP" >> "$AR_LOG"
        exit 0
        ;;
    unisolate|delete|revert)
        cleanup_chains
        rm -f "$STATE_FILE" 2>/dev/null || true
        echo "$(date -Is) soc-isolate-host.sh UNISOLATED" >> "$AR_LOG"
        exit 0
        ;;
    *)
        echo "$(date -Is) soc-isolate-host.sh ERROR unsupported_op=[$OP]" >> "$AR_LOG"
        exit 1
        ;;
esac
