"""Strict, versioned models shared across service boundaries."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class Criticality(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    STANDARD = "standard"
    LOW = "low"


class VerdictName(StrEnum):
    TRUE_POSITIVE = "true_positive"
    BENIGN = "benign"
    SUSPICIOUS = "suspicious"
    NEEDS_HUMAN = "needs_human"


class Category(StrEnum):
    BRUTE_FORCE = "brute_force"
    SCANNER_NOISE = "scanner_noise"
    PHISHING = "phishing"
    MALWARE = "malware"
    ACCOUNT_COMPROMISE = "account_compromise"
    POLICY_VIOLATION = "policy_violation"
    LATERAL_MOVEMENT = "lateral_movement"
    DATA_EXFILTRATION = "data_exfiltration"
    OTHER = "other"


class Playbook(StrEnum):
    NONE = "none"
    BRUTE_FORCE_EXTERNAL = "brute_force_external"
    PHISHING_REPORTED = "phishing_reported"
    ENDPOINT_MALWARE = "endpoint_malware"
    ACCOUNT_COMPROMISE = "account_compromise"


class SourceEvent(StrictModel):
    id: str = Field(min_length=1, max_length=128)
    ts: str = Field(min_length=1, max_length=64)
    rule_id: str = Field(min_length=1, max_length=64)
    rule_description: str = Field(default="", max_length=1000)
    severity: int = Field(ge=0, le=15)
    source_ip: str | None = Field(default=None, max_length=64)
    destination_ip: str | None = Field(default=None, max_length=64)
    src_verified: bool = False
    user: str | None = Field(default=None, max_length=256)
    host: str | None = Field(default=None, max_length=256)
    message_id: str | None = Field(default=None, max_length=256)
    action: str | None = Field(default=None, max_length=128)
    outcome: str | None = Field(default=None, max_length=128)
    dataset: str = Field(default="unknown", max_length=128)
    raw: dict[str, Any] = Field(default_factory=dict)

    @field_validator("ts")
    @classmethod
    def require_utc_timestamp(cls, value: str) -> str:
        from datetime import datetime

        normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
        try:
            parsed = datetime.fromisoformat(normalized)
        except ValueError as exc:
            raise ValueError("timestamp must be ISO 8601") from exc
        if parsed.tzinfo is None or parsed.utcoffset() is None or parsed.utcoffset().total_seconds() != 0:
            raise ValueError("timestamp must be UTC")
        return value

    @model_validator(mode="after")
    def bound_raw_payload(self) -> "SourceEvent":
        def visit(value: Any, depth: int = 0) -> int:
            if depth > 12:
                raise ValueError("raw event nesting exceeds limit")
            if isinstance(value, dict):
                if len(value) > 500:
                    raise ValueError("raw event has too many fields")
                return sum(len(str(key)) + visit(item, depth + 1) for key, item in value.items())
            if isinstance(value, list):
                if len(value) > 1000:
                    raise ValueError("raw event array exceeds limit")
                return sum(visit(item, depth + 1) for item in value)
            if isinstance(value, str):
                return len(value)
            return 0

        if visit(self.raw) > 200_000:
            raise ValueError("raw event exceeds 200 KB")
        return self


class AssetContext(StrictModel):
    criticality: Criticality = Criticality.STANDARD
    privileged_account: bool | None = None
    in_maintenance_window: bool = False


class ThreatIntel(StrictModel):
    sources_checked: int = Field(default=0, ge=0, le=1000)
    sources_malicious: int = Field(default=0, ge=0, le=1000)
    max_score: float = Field(default=0, ge=0, le=100)


class AlertGroup(StrictModel):
    group_id: str = Field(min_length=1, max_length=256)
    rule_precision: float | None = Field(default=None, ge=0, le=1)
    corroborating_sources: int = Field(default=1, ge=1, le=1000)
    asset: AssetContext = Field(default_factory=AssetContext)
    ti: ThreatIntel = Field(default_factory=ThreatIntel)
    events: list[SourceEvent] = Field(min_length=1, max_length=500)


class LLMVerdict(StrictModel):
    category: Category
    attack_techniques: list[str] = Field(default_factory=list, max_length=5)
    verdict: VerdictName
    confidence: float = Field(ge=0, le=1)
    rationale: str = Field(max_length=800)
    evidence_ids: list[str] = Field(default_factory=list, max_length=20)
    recommended_playbook: Playbook = Playbook.NONE
    missing_info: list[str] = Field(default_factory=list, max_length=5)

    @field_validator("attack_techniques")
    @classmethod
    def validate_techniques(cls, values: list[str]) -> list[str]:
        import re

        if any(re.fullmatch(r"T\d{4}(?:\.\d{3})?", item) is None for item in values):
            raise ValueError("attack techniques must use the MITRE T####(.###) format")
        return values

    @field_validator("rationale")
    @classmethod
    def validate_rationale(cls, value: str) -> str:
        import re

        sentences = [part for part in re.split(r"(?<=[.!?。])\s+", value.strip()) if part]
        if len(sentences) > 4:
            raise ValueError("rationale must contain at most four sentences")
        return value


class IndicatorContext(StrictModel):
    independent_signals: int = Field(ge=0, le=2000)
    src_verified: bool = False
    ti_sources_malicious: int = Field(ge=0, le=1000)
    corroborated_compromise: bool = True


class AlertContext(StrictModel):
    severity: int = Field(ge=0, le=15)
    injection_suspected: bool


class PolicyDecision(StrictModel):
    result: str = Field(pattern=r"^(allow|approval_required|deny)$")
    level: str = Field(pattern=r"^(L0|L1|L2|L3|unknown)$")
    reasons: list[str]


class ActionProposal(StrictModel):
    schema_version: str = "1"
    action_id: str = Field(min_length=32, max_length=32, pattern=r"^[a-f0-9]{32}$")
    action: str = Field(min_length=1, max_length=64)
    target: str = Field(min_length=1, max_length=512)
    target_type: str = Field(min_length=1, max_length=64)
    group_id: str = Field(min_length=1, max_length=256)
    ttl_hours: float | None = Field(default=None, gt=0, le=24)
    blast_radius: int = Field(ge=1, le=10000)
    created_at: int = Field(ge=0)
    expires_at: int = Field(ge=0)
    verdict: LLMVerdict
    downgraded: bool
    risk_score: int = Field(ge=0, le=100)
    indicator: IndicatorContext
    asset: AssetContext
    alert: AlertContext
    rule_precision: float | None = Field(default=None, ge=0, le=1)


class SignedProposal(StrictModel):
    proposal: ActionProposal
    signature: str = Field(min_length=1, max_length=1024)
    kid: str = Field(min_length=1, max_length=128)


class Approval(StrictModel):
    approved_by: str | None = Field(default=None, max_length=256)
    ticket: str | None = Field(default=None, max_length=256)


class ExecutionRequest(StrictModel):
    proposal: ActionProposal
    signature: str = Field(min_length=1, max_length=1024)
    kid: str = Field(min_length=1, max_length=128)
    approval: Approval = Field(default_factory=Approval)
    dry_run: bool | None = None


class ExecutionResult(StrictModel):
    status: str
    action_id: str
    decision: PolicyDecision | None = None
    detail: dict[str, Any] = Field(default_factory=dict)
    record_seq: int | None = None


class TriageResult(StrictModel):
    group_id: str
    verdict: LLMVerdict
    downgraded: bool
    downgrade_reasons: list[str]
    injection_signals: list[str]
    risk_score: int = Field(ge=0, le=100)
    proposal: SignedProposal | None = None
    decision: PolicyDecision | None = None
    route: str = Field(pattern=r"^(auto_close|auto_action|await_approval|escalate)$")
    audit_sample: bool = False
    model: str
    prompt_version: str
    input_hash: str
