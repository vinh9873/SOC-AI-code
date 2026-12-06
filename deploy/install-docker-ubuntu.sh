#!/usr/bin/env bash
set -euo pipefail

if [[ ${EUID} -ne 0 ]]; then
  echo 'Run as root (for example, sudo bash deploy/install-docker-ubuntu.sh)' >&2
  exit 1
fi
if [[ ! -r /etc/os-release ]]; then
  echo 'Cannot identify the guest operating system' >&2
  exit 1
fi
source /etc/os-release
if [[ ${ID:-} != ubuntu ]]; then
  echo "This installer supports Ubuntu; detected ${ID:-unknown}" >&2
  exit 1
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update
if apt-cache show docker-compose-v2 >/dev/null 2>&1; then
  compose_package=docker-compose-v2
elif apt-cache show docker-compose-plugin >/dev/null 2>&1; then
  compose_package=docker-compose-plugin
else
  echo 'No Docker Compose v2 package in configured apt repositories' >&2
  exit 1
fi
apt-get install -y ca-certificates curl docker.io "$compose_package" python3 unzip
systemctl enable --now docker
docker version --format '{{.Server.Version}}'
docker compose version
