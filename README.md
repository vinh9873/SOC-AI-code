# SIEM/SOAR AI platform

Implementation scaffold for the SIEM/SOAR platform described in the Vietnamese specification. The security boundary is preserved: triage can call an LLM but cannot execute actions; the executor has no LLM client and rechecks proposal signature, policy, runtime state, and independent rails before acting.

## Current implementation

- Strict Pydantic API contracts and a FastAPI lab service.
- Triage redaction, injection indicators, IOC grounding, deterministic scoring, proposal signing, and OPA policy evaluation.
- Executor signature and expiry checks, fail-safe rails, OPA re-evaluation, idempotency, SQLite state, chained ledger, kill switch, holds, TTL revert, and atomic file blocklist adapter.
- OPA policy and configurable protected-target data.
- Lab Vector pipeline for Wazuh manager and synthetic JSON alerts, ECS/SOC normalization, Kafka topics, OpenSearch indexing, and malformed-event DLQ routing. The Grouper adapter consumes normalized Kafka alerts and calls AI directly only in lab dry-run mode. Detection-as-code, Shuffle workflow contracts, prompt, and operational documentation are included.

All actions are dry-run by default. The `heuristic` LLM provider only returns `needs_human` and is for local demonstrations; it must not be used for operational decisions. The lab configuration does not connect to an organization's firewall, EDR, IAM, or case-management system.

## Build and start the Docker system

Install Docker Desktop with Linux containers enabled and allocate enough memory for the selected services. Initialize local keys once, then build and start the complete one-machine stack:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File deploy/init-env.ps1
make package
make system-up
```

`make package` builds the SOC API and Grouper images, pulls the versioned service images, and writes an image archive plus a source/configuration bundle under `dist/`. The source bundle excludes `.env` and generated secrets. `make system-up` starts the stack with the `full` profile; `make system-down` stops it while preserving named data volumes.

The lab exposes these local endpoints:

- SOC API: `http://127.0.0.1:8080`
- Shuffle: `http://127.0.0.1:3001`
- TheHive: `http://127.0.0.1:9000`
- Cortex: `http://127.0.0.1:9001`
- Wazuh dashboard: `https://127.0.0.1:5601` (uses the generated self-signed certificate)
- Wazuh agent enrollment/events: ports `1515` and `1514`; syslog `514/udp`

Wazuh agent ports bind to `127.0.0.1` by default. Set `WAZUH_AGENT_BIND_ADDRESS` in `.env` to a host interface address only when agents on another machine need to connect. The API, dashboards, and management ports remain loopback-only.

The reduced API/pipeline lab is still available with `make lab-up` after initialization. It starts the API, OPA, one Kafka broker, the topic initializer, Vector, and a separate lab OpenSearch index.

For a local Python run, install Python 3.12 and `pip install -r requirements.txt`, then load `.env` into the shell and set `PYTHONPATH` to `libs;services/platform` on Windows or `libs:services/platform` on Unix. Start OPA with `opa run --server --addr :8181 policy/soc_action.rego policy/data.json`, then run `uvicorn soc_platform.main:app --host 127.0.0.1 --port 8080`.

The service refuses to start when required API keys, signing material, or redaction salt are absent. For a local non-production demonstration, use `SOC_LLM_PROVIDER=heuristic`; for an OpenAI-compatible gateway, configure the URL, key, and model. Keep `SOC_DRY_RUN=true` and never expose the lab stack directly to the internet. Shuffle and Cortex need Docker Engine access to start worker/analyzer containers. The full profile maps the local Docker engine pipe into those services, which grants them significant control over the host and is intended only for this isolated lab.

## Standard commands

Available Docker targets are `make package`, `make system-up`, `make system-down`, `make lab-up`, and `make lab-down`. Other targets are `make lint`, `make test`, `make policy-test`, `make parsers-test`, and `make eval`. Vector tests cover valid and malformed alert routing, and OPA safety tests cover deny, approval, protected-target, and automatic-allow paths. The Python API still needs substantive automated test coverage. `make eval` requires analyst-reviewed JSONL files described in `eval/golden/README.md` and `eval/injection/README.md`. A CI workflow is not included yet.

The full profile packages Wazuh manager/indexer/dashboard, one Kafka broker, Vector, Grouper, a separate SOC OpenSearch, Shuffle with its OpenSearch, Cortex with a separate Elasticsearch, TheHive with its own Cassandra and Elasticsearch, OPA, and the SOC API. TheHive needs a valid community or commercial license before operational use. The Wazuh indexer starts with the official sample admin password; rotate it and apply the matching password hash before exposing any service beyond loopback. Fresh setup generates a separate Wazuh API password. See [Docker deployment notes](deploy/README.md) for setup details and remaining integration work.

## Safety and rollout

`SOC_DRY_RUN=true` is the default. Keep it enabled until the approval gates, shadow period, policy review, protected-target inventory, rollback drill, and audit requirements in `docs/operations.md` have been completed. The sample policy's `approvers` list is empty, which intentionally prevents approval from granting execution until an organization supplies reviewed identities.

The lab also binds `approval.approved_by` to a separate credential in `SOC_APPROVER_API_KEYS` (JSON mapping reviewed identity to a long random key). Only that identity's credential can submit an approved proposal. In production, replace this static mapping with the organization's SSO-backed Shuffle callback and keep the OPA approver list synchronized; a service or admin key alone cannot assert an approver identity.

## Project map

See [docs/architecture.md](docs/architecture.md) for trust boundaries, [docs/operations.md](docs/operations.md) for runbooks and rollout gates, and [docs/integrations.md](docs/integrations.md) for the integration contracts and remaining organization-specific work.
