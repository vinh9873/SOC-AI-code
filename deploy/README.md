# Docker deployment notes

## Image package

From the repository root, run `powershell.exe -NoProfile -ExecutionPolicy Bypass -File deploy/init-env.ps1` once. It creates a random local `.env`, a TheHive Play secret, and required local folders. It refuses to overwrite `.env`. Keep `.env` and `deploy/thehive/config/secret.conf` private and back them up with the corresponding application data.

With Docker Desktop running, run `powershell.exe -NoProfile -ExecutionPolicy Bypass -File deploy/package.ps1`. The script creates `dist/soc-ai-deployment-source.zip`, pulls the full-profile images, builds the SOC API, Grouper and on-call notifier images, and saves all images to `dist/soc-ai-stack-images.tar`. If Docker Engine is unavailable, the source bundle is still created and the script reports that the image archive was not produced. The source archive includes Compose and source/configuration files but excludes generated secrets and local state. On a target host, use `docker load --input dist/soc-ai-stack-images.tar`, extract the source archive, initialize its own `.env`, and run `powershell.exe -NoProfile -ExecutionPolicy Bypass -File deploy/system-up.ps1`.

## Ubuntu SOC-VM-0

The Linux deployment scripts are in the source bundle. The full profile has multiple search databases and needs at least 28 GiB guest RAM; the current SOC-VM-0 lab target is 20 vCPU and 48 GiB RAM. Check free guest disk before transferring the 10 GiB image archive, because `docker load` expands its layers. The scripts do not modify existing `.env` or generated secrets.

After copying and extracting the source archive to `/opt/soc-ai`, run as a sudo-capable account:

```bash
sudo bash /opt/soc-ai/deploy/install-docker-ubuntu.sh
cd /opt/soc-ai
sudo python3 deploy/init-env-linux.py --agent-bind-address 10.10.40.20
sudo docker load --input /path/to/soc-ai-stack-images.tar  # if offline package is available
sudo bash deploy/system-up-linux.sh full
```

For an offline image archive, use `sudo env SOC_OFFLINE_IMAGES=1 bash deploy/system-up-linux.sh full` after `docker load`. This applies `deploy/docker-compose.offline.yml`: it selects the version tags restored by Docker because `docker load` does not restore registry `RepoDigests`. Verify the current archive against `dist/SHA256SUMS.txt` and compare the restored image tags against the Compose image list before using this mode. The online Compose file retains digest pins.

For the smaller API/Kafka/Vector/OpenSearch lab profile, run `sudo bash deploy/system-up-linux.sh pipeline`. The Linux initializer creates separate credentials on the VM and sets Docker socket mounts to `/var/run/docker.sock`. The system-up script applies `vm.max_map_count=262144`, generates Wazuh certificates when needed, starts Compose, and prints container status. Services with loopback bindings require an SSH tunnel or an intentionally configured management proxy for remote access. TheHive requires a license on a new installation; this lab has a user-activated license. The default heuristic LLM provider on a fresh host does not perform real model inference; this lab uses Qwen3 through the Windows host.

## Services

The `full` Compose profile includes:

| Service | Version | Host endpoint |
| --- | --- | --- |
| SOC API | Locally built `0.1.0` | `127.0.0.1:8080` |
| Grouper | Locally built `0.1.0` | Internal Kafka consumer and lab AI triage |
| On-call notifier | Locally built `0.1.0` | Wazuh level 12+ local queue |
| OPA | `1.21.1` | Internal network only |
| Kafka | `3.9.0` (digest pinned) | Internal network only; lab RF=1 topics created on startup |
| Vector | `0.45.0-alpine` | Tails Wazuh manager alerts and synthetic JSONL → ECS, Kafka/DLQ, OpenSearch |
| SOC OpenSearch | `3.2.0` (digest pinned) | Internal lab sink only; no host port is published |
| Wazuh manager/indexer/dashboard | `4.14.9` | Agent ports on loopback; dashboard `127.0.0.1:5601` |
| Shuffle services and OpenSearch | `2.2.1` / `3.2.0` | `127.0.0.1:3001` |
| Cortex and Elasticsearch | `4.1.0` / `8.19.23` | `127.0.0.1:9001` |
| TheHive, Cassandra, and Elasticsearch | `5.8.1` / `4.1.12` / `8.19.23` | `127.0.0.1:9000` |

TheHive and Cortex use separate Elasticsearch instances. The full stack is a one-host lab and uses reduced JVM heaps. It is not performance-certified against the specification's 16 GB target. All registry images are pinned to Linux/amd64 digests; re-resolve these digests for a different CPU architecture.

## First start and access

Run `powershell.exe -NoProfile -ExecutionPolicy Bypass -File deploy/system-up.ps1`. The script generates Wazuh certificates in a separate first step before Compose creates services with individual certificate-file mounts. The Wazuh indexer starts with the upstream sample `admin` / `SecretPassword` credential. A fresh local setup generates a separate random `wazuh-wui` API password and writes its matching dashboard config. Rotate the indexer admin password and update its hash before exposing a host port beyond loopback. The Wazuh dashboard certificate is self-signed.

Shuffle creates the `socadmin` account using the random password stored in the ignored `.env`. Keep that file private. TheHive requires a valid community or commercial license; activate it during initial setup. Cortex's first-login/API setup is also done in its UI.

## Host Docker access

Shuffle's Orborus and Cortex analyzer execution require access to the Docker Engine. The full Windows Compose profile maps `//./pipe/docker_engine` into these services. This allows them to create containers on the host. Use the full profile only on a trusted isolated Docker Desktop host; do not mount this pipe into a public or shared production service. Cortex jobs use a workspace folder and require the matching host path generated into `.env`.

## Integrations still to configure

Packaging the apps does not create the organization's workflows or credentials. The remaining work includes:

- Wazuh agent enrollment and the independent emergency alert route.
- Production Vector sources/parsers and full ECS validation, multi-broker Kafka (RF=3), SASL/mTLS identities and ACLs, and a durable replay/retention design. The lab profile creates `raw.sample`, `ecs.auth`, `alerts.normalized`, `alert.groups`, `soc.records`, and `dlq.vector` with RF=1. Only the sample Wazuh feed currently publishes events; `alert.groups` and `soc.records` are reserved for consumers not yet implemented.
- Shuffle workflows for triage, approval, TheHive case operations, and Cortex enrichment; connect the SOC API at `http://soc-api:8080` from containers on the Compose network.
- TheHive license, initial administrator setup, and reviewed users/roles.
- Cortex-to-TheHive API integration, external reputation-service credentials, and production-grade Yara/MISP feeds. Four lab analyzers are configured and tested separately; see `docs/soc-cortex-analyzers-20261111.md`.
- Production TLS, SSO, secret manager, backups, monitoring, and image digest locks.

The lab DC now presents a verified LDAPS certificate at `dc01.soclabs.local:636`.
The public lab CA is in `deploy/ldap/certs/soc-lab-ldaps-ca.pem`; the SOC VM
trusts it and an authenticated directory lookup has returned the expected user.
This establishes the directory transport, not Shuffle SSO. Shuffle needs an
OIDC/SAML bridge, named approvers and group mapping before approvals can be
enforced. The on-call route is `SOC-Lab-Primary`: it independently queues Wazuh
level 12+ alerts in SQLite. Telegram and Gmail delivery require the real
credentials listed in `.env.example`; set `SOC_NOTIFY_EXTERNAL=true` only after
they are available and a delivery test succeeds. See
`docs/soc-ldap-oncall-response-20261109.md` for tested scope and next steps.
