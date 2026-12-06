#!/usr/bin/env bash
set -euo pipefail

if ! systemctl is-active --quiet docker.service; then
  exit 0
fi
network=soc-ai_default
network_id=$(docker network inspect "$network" --format '{{.Id}}' 2>/dev/null) || exit 0
subnet=$(docker network inspect "$network" --format '{{(index .IPAM.Config 0).Subnet}}')
gateway=$(docker network inspect "$network" --format '{{(index .IPAM.Config 0).Gateway}}')
bridge=$(docker network inspect "$network" --format '{{index .Options "com.docker.network.bridge.name"}}')
if [[ -z $bridge || $bridge == '<no value>' ]]; then
  bridge="br-${network_id:0:12}"
fi
prefix=${subnet##*/}
[[ $gateway =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ && $prefix =~ ^[0-9]+$ ]]
ip link show dev "$bridge" >/dev/null
if ! ip -4 addr show dev "$bridge" | grep -q "inet $gateway/$prefix"; then
  ip -4 addr add "$gateway/$prefix" dev "$bridge"
  logger -t soc-ai-bridge "Restored $gateway/$prefix on $bridge"
fi
