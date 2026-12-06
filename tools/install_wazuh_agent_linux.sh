#!/usr/bin/env bash
set -euo pipefail
exec > /tmp/wazuh-agent-install.log 2>&1
printf 'time_utc=%s\n' "$(date -u +%FT%TZ)"
printf 'hostname=%s\n' "$(hostname -s)"
if dpkg-query -W -f='${Version}' wazuh-agent 2>/dev/null | grep -qx '4.14.9-1'; then
  echo 'agent_package=already_installed'
else
  export DEBIAN_FRONTEND=noninteractive
  for ((attempt=0; attempt<60; attempt++)); do
    if ! fuser /var/lib/dpkg/lock-frontend /var/lib/apt/lists/lock >/dev/null 2>&1; then break; fi
    sleep 5
  done
  apt-get update -qq
  apt-get install -y -qq curl gnupg ca-certificates
  curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --dearmor --yes -o /usr/share/keyrings/wazuh.gpg
  printf '%s\n' 'deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main' > /etc/apt/sources.list.d/wazuh.list
  apt-get update -qq
  WAZUH_MANAGER=10.10.40.20 \
  WAZUH_REGISTRATION_SERVER=10.10.40.20 \
  WAZUH_AGENT_NAME="$(hostname -s)" \
    apt-get install -y -qq wazuh-agent=4.14.9-1
  apt-mark hold wazuh-agent >/dev/null
fi
systemctl enable --now wazuh-agent
printf 'agent_package='; dpkg-query -W -f='${Version}\n' wazuh-agent
printf 'agent_service='; systemctl is-active wazuh-agent
printf 'manager='; grep -A2 '<server>' /var/ossec/etc/ossec.conf | grep -m1 '<address>' | sed -E 's/.*<address>([^<]+)<.*/\1/'
printf 'registration='; grep -A5 '<enrollment>' /var/ossec/etc/ossec.conf | grep -m1 '<manager_address>' | sed -E 's/.*<manager_address>([^<]+)<.*/\1/' || true
echo 'recent_agent_log:'
tail -n 12 /var/ossec/logs/ossec.log | sed -E 's/(password|key|token)[^[:space:]]*/[redacted]/Ig'
