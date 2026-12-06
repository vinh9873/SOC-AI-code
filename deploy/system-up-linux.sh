#!/usr/bin/env bash
set -euo pipefail

if [[ ${EUID} -ne 0 ]]; then
  echo 'Run as root (for example, sudo bash deploy/system-up-linux.sh full)' >&2
  exit 1
fi

profile=${1:-pipeline}
if [[ $profile != pipeline && $profile != full ]]; then
  echo 'Profile must be pipeline or full' >&2
  exit 1
fi
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$root"

memory_kib=$(awk '/^MemTotal:/ {print $2}' /proc/meminfo)
if [[ $profile == full && $memory_kib -lt 29360128 ]]; then
  echo 'Full stack requires at least 28 GiB guest RAM; increase VM memory first' >&2
  exit 1
fi

docker version --format '{{.Server.Version}}' >/dev/null
docker compose version >/dev/null
if [[ ! -f .env ]]; then
  python3 deploy/init-env-linux.py --agent-bind-address 10.10.40.20
fi
if [[ ! -f deploy/thehive/config/secret.conf ]]; then
  echo 'TheHive secret is missing; restore matching secrets instead of regenerating' >&2
  exit 1
fi

cat >/etc/sysctl.d/99-soc-ai-search.conf <<'SYSCTL'
vm.max_map_count=262144
SYSCTL
sysctl -p /etc/sysctl.d/99-soc-ai-search.conf

compose=(docker compose --env-file .env --profile "$profile" -f deploy/docker-compose.lab.yml)
if [[ $profile == full && -s /root/soc-ai-credentials/thehive-service-key.txt ]]; then
  compose+=(--profile workflow)
fi
if [[ ${SOC_OFFLINE_IMAGES:-0} == 1 ]]; then
  compose+=(-f deploy/docker-compose.offline.yml)
fi
if [[ $profile == full && -f deploy/cortex-analyzers/analyzers-lab.json ]] &&
   docker image inspect soc-lab/ldap-query:3-ca soc-lab/mispwarninglists:2-lab soc-lab/yara:3-lab >/dev/null 2>&1; then
  compose+=(-f deploy/docker-compose.cortex-analyzers.yml)
fi
if [[ $profile == full && -s /root/soc-ai-credentials/gmail-app-password.txt ]]; then
  compose+=(-f deploy/docker-compose.gmail-smtp.yml)
fi
"${compose[@]}" config --quiet
if [[ $profile == full && ! -f deploy/wazuh/certs/admin.pem ]]; then
  "${compose[@]}" run --rm wazuh-certs-generator
fi
if [[ ${SOC_OFFLINE_IMAGES:-0} == 1 ]]; then
  "${compose[@]}" up -d --pull never
else
  "${compose[@]}" up -d --build
fi
"${compose[@]}" ps
