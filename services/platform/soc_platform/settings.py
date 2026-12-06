"""Fail-closed environment configuration for the lab service."""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from pathlib import Path


def _required(name: str) -> str:
    value = os.getenv(name, "").strip()
    if not value or value.startswith("replace-with-"):
        raise RuntimeError(f"required setting {name} is missing")
    return value


def _bool(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    normalized = value.strip().lower()
    if normalized not in {"true", "false", "1", "0"}:
        raise RuntimeError(f"{name} must be true or false")
    return normalized in {"true", "1"}


@dataclass(frozen=True)
class Settings:
    service_keys: frozenset[str]
    admin_keys: frozenset[str]
    approver_keys: tuple[tuple[str, str], ...]
    signing_key_present: bool
    redaction_salt: str
    llm_provider: str
    llm_base_url: str | None
    llm_api_key: str | None
    llm_model: str | None
    llm_timeout: float
    llm_reasoning_effort: str | None
    db_path: Path
    ledger_jsonl: Path | None
    policy_dir: Path
    opa_url: str | None
    opa_bin: str
    dry_run: bool
    rate_limit_per_hour: int
    default_block_ttl_hours: float
    audit_sample_pct: int
    blocklist_path: Path | None
    kill_file: Path
    auto_proposal_ttl: int
    approval_proposal_ttl: int
    service_version: str
    wazuh_api_url: str | None = None
    wazuh_api_user: str = "wazuh-wui"
    wazuh_api_password: str | None = None
    wazuh_manager_ip: str = "10.10.40.20"
    wazuh_keepalive_max_age_s: int = 45

    @classmethod
    def load(cls) -> "Settings":
        service_keys = frozenset(item.strip() for item in _required("SOC_API_KEYS").split(",") if item.strip())
        admin_keys = frozenset(item.strip() for item in _required("SOC_ADMIN_API_KEYS").split(",") if item.strip())
        if not service_keys or not admin_keys:
            raise RuntimeError("at least one service key and one admin key are required")
        if any(len(key.encode("utf-8")) < 32 or key.startswith("replace-with-") for key in service_keys | admin_keys):
            raise RuntimeError("service and admin API keys must be real values of at least 32 bytes")
        try:
            raw_approvers = json.loads(os.getenv("SOC_APPROVER_API_KEYS", "{}"))
        except json.JSONDecodeError as exc:
            raise RuntimeError("SOC_APPROVER_API_KEYS must be a JSON object") from exc
        if not isinstance(raw_approvers, dict):
            raise RuntimeError("SOC_APPROVER_API_KEYS must be a JSON object")
        approver_keys: list[tuple[str, str]] = []
        identities: set[str] = set()
        for identity, key in raw_approvers.items():
            if not isinstance(identity, str) or re.fullmatch(r"[A-Za-z0-9._@-]{1,128}", identity) is None:
                raise RuntimeError("approver identities must be stable SSO-style identifiers")
            if not isinstance(key, str) or len(key.encode("utf-8")) < 32 or key.startswith("replace-with-"):
                raise RuntimeError("approver credentials must contain at least 32 bytes")
            if identity in identities:
                raise RuntimeError("approver identities must be unique")
            identities.add(identity)
            approver_keys.append((identity, key))
        all_keys = set(service_keys) | set(admin_keys) | {key for _, key in approver_keys}
        if len(all_keys) != len(service_keys) + len(admin_keys) + len(approver_keys):
            raise RuntimeError("service, admin, and approver credentials must be disjoint")
        signing_key = os.getenv("SOC_SIGNING_PRIVATE_KEY") or _required("SOC_SIGNING_KEY")
        if not os.getenv("SOC_SIGNING_PRIVATE_KEY") and len(signing_key.encode("utf-8")) < 32:
            raise RuntimeError("SOC_SIGNING_KEY must contain at least 32 bytes")
        provider = os.getenv("SOC_LLM_PROVIDER", "openai_compat").strip()
        if provider not in {"openai_compat", "heuristic"}:
            raise RuntimeError("SOC_LLM_PROVIDER must be openai_compat or heuristic")
        redaction_salt = _required("SOC_REDACTION_SALT")
        if len(redaction_salt.encode("utf-8")) < 32:
            raise RuntimeError("SOC_REDACTION_SALT must contain at least 32 bytes")
        base_url = os.getenv("SOC_LLM_BASE_URL")
        api_key = os.getenv("SOC_LLM_API_KEY")
        model = os.getenv("SOC_LLM_MODEL")
        if provider == "openai_compat" and not all((base_url, api_key, model)):
            raise RuntimeError("openai_compat requires SOC_LLM_BASE_URL, SOC_LLM_API_KEY, and SOC_LLM_MODEL")
        llm_timeout = float(os.getenv("SOC_LLM_TIMEOUT", "30"))
        llm_reasoning_effort = os.getenv("SOC_LLM_REASONING_EFFORT", "").strip() or None
        if llm_reasoning_effort and llm_reasoning_effort not in {"none", "minimal", "low", "medium", "high"}:
            raise RuntimeError("SOC_LLM_REASONING_EFFORT has an unsupported value")
        rate_limit = int(os.getenv("SOC_RATE_LIMIT_PER_HOUR", "20"))
        block_ttl = float(os.getenv("SOC_DEFAULT_BLOCK_TTL_HOURS", "24"))
        audit_pct = int(os.getenv("SOC_AUDIT_SAMPLE_PCT", "10"))
        if llm_timeout <= 0 or rate_limit < 1 or not 0 < block_ttl <= 24 or not 0 <= audit_pct <= 100:
            raise RuntimeError("LLM timeout, rate limit, TTL, or audit percentage is outside its valid range")
        opa_url = os.getenv("SOC_OPA_URL", "").strip() or None
        blocklist = os.getenv("SOC_BLOCKLIST_PATH", "").strip()
        ledger_file = os.getenv("SOC_LEDGER_JSONL", "").strip()
        wazuh_api_url = os.getenv("SOC_WAZUH_API_URL", "").strip() or None
        wazuh_api_user = os.getenv("SOC_WAZUH_API_USER", "wazuh-wui").strip() or "wazuh-wui"
        wazuh_api_password = (os.getenv("SOC_WAZUH_API_PASSWORD") or os.getenv("WAZUH_API_PASSWORD") or "").strip() or None
        wazuh_manager_ip = os.getenv("SOC_WAZUH_MANAGER_IP", "10.10.40.20").strip() or "10.10.40.20"
        wazuh_keepalive_max_age_s = int(os.getenv("SOC_WAZUH_KEEPALIVE_MAX_AGE_S", "45"))
        return cls(
            service_keys=service_keys,
            admin_keys=admin_keys,
            approver_keys=tuple(approver_keys),
            signing_key_present=True,
            redaction_salt=redaction_salt,
            llm_provider=provider,
            llm_base_url=base_url,
            llm_api_key=api_key,
            llm_model=model,
            llm_timeout=llm_timeout,
            llm_reasoning_effort=llm_reasoning_effort,
            db_path=Path(os.getenv("SOC_DB_PATH", "soc_ai.db")),
            ledger_jsonl=Path(ledger_file) if ledger_file else None,
            policy_dir=Path(os.getenv("SOC_POLICY_DIR", "policy")),
            opa_url=opa_url,
            opa_bin=os.getenv("SOC_OPA_BIN", "opa"),
            dry_run=_bool("SOC_DRY_RUN", True),
            rate_limit_per_hour=rate_limit,
            default_block_ttl_hours=block_ttl,
            audit_sample_pct=audit_pct,
            blocklist_path=Path(blocklist) if blocklist else None,
            kill_file=Path(os.getenv("SOC_KILL_FILE", "/etc/soc/KILL")),
            auto_proposal_ttl=int(os.getenv("SOC_PROPOSAL_TTL_AUTO_S", "1800")),
            approval_proposal_ttl=int(os.getenv("SOC_PROPOSAL_TTL_APPROVAL_S", "86400")),
            service_version=os.getenv("SOC_SERVICE_VERSION", "0.1.0"),
            wazuh_api_url=wazuh_api_url,
            wazuh_api_user=wazuh_api_user,
            wazuh_api_password=wazuh_api_password,
            wazuh_manager_ip=wazuh_manager_ip,
            wazuh_keepalive_max_age_s=wazuh_keepalive_max_age_s,
        )
