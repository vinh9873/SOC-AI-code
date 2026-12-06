#!/usr/bin/env python3
"""Initialize one Linux SOC deployment without reusing host credentials."""

from __future__ import annotations

import argparse
import os
import secrets
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent


def token() -> str:
    return secrets.token_urlsafe(48)


def password(separator: str) -> str:
    return "Aa9" + separator + secrets.token_urlsafe(36)


def write_private(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
        stream.write(content)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--agent-bind-address", default="127.0.0.1")
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise SystemExit("Run this initializer with sudo so service secrets can be owned securely")

    env_path = ROOT / ".env"
    secret_path = ROOT / "deploy/thehive/config/secret.conf"
    if any(path.exists() for path in (env_path, secret_path)):
        raise SystemExit("Existing deployment secrets found; refusing to overwrite them")

    values = {
        "replace-with-long-random-service-key": token(),
        "replace-with-a-different-long-random-admin-key": token(),
        "replace-with-at-least-32-random-bytes": token(),
        "replace-with-a-different-long-random-salt": token(),
        "replace-with-long-random-shuffle-encryption-secret": token(),
        "replace-with-strong-shuffle-opensearch-password": password("!"),
        "replace-with-strong-shuffle-admin-password": password("!"),
        "replace-with-a-different-long-random-workflow-key": token(),
        "replace-with-absolute-windows-path-to-state-cortex-jobs": str(
            (ROOT / "state/cortex-jobs").resolve()
        ),
        "replace-with-wazuh-api-password": password("."),
    }
    template = (ROOT / ".env.example").read_text(encoding="utf-8")
    for placeholder, value in values.items():
        if placeholder not in template:
            raise SystemExit(f"Missing placeholder: {placeholder}")
        template = template.replace(placeholder, value)
    template = template.replace(
        "WAZUH_AGENT_BIND_ADDRESS=127.0.0.1",
        f"WAZUH_AGENT_BIND_ADDRESS={args.agent_bind_address}",
    )
    template += (
        "\n# Linux Docker Engine socket mounts\n"
        "SOC_DOCKER_SOCKET_HOST_PATH=/var/run/docker.sock\n"
        "SOC_CORTEX_DOCKER_SOCKET_BIND=/var/run/docker.sock:/var/run/docker.sock\n"
    )

    jobs = ROOT / "state/cortex-jobs"
    certs = ROOT / "deploy/wazuh/certs"
    jobs.mkdir(parents=True, exist_ok=True)
    # Cortex 4.1 runs its Java process as UID/GID 1001 inside the container.
    # Jobs are created on this bind mount before analyzer worker containers run.
    os.chown(jobs, 1001, 1001)
    jobs.chmod(0o750)
    certs.mkdir(parents=True, exist_ok=True)
    write_private(env_path, template)
    write_private(secret_path, f'play.http.secret.key="{token()}"\n')
    # The pinned TheHive image runs as UID/GID 1000; keep the key private but
    # readable by that service account through the read-only bind mount.
    os.chown(secret_path, 1000, 1000)
    print("Created Linux deployment secrets and local directories")


if __name__ == "__main__":
    main()
