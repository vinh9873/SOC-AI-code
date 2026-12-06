"""Deterministic risk score from the specification's initial weights."""

from __future__ import annotations

from soc_common.models import AlertGroup, LLMVerdict, VerdictName


def risk_score(
    group: AlertGroup,
    verdict: LLMVerdict,
    multi_stage_count: int = 1,
    firewall_blocked_only: bool = False,
) -> int:
    max_severity = max(event.severity for event in group.events)
    severity = 25 * max_severity / 15
    precision = 10 * (group.rule_precision if group.rule_precision is not None else 0.5)
    ti = 20 * min(group.ti.sources_malicious, 3) / 3 + 5 * group.ti.max_score / 100
    corroboration = 15 * min(max(group.corroborating_sources - 1, 0), 2) / 2
    asset = {"critical": 5, "high": 3, "standard": 1, "low": 0}[group.asset.criticality.value]
    verdict_points = {
        VerdictName.TRUE_POSITIVE: 20 * verdict.confidence,
        VerdictName.SUSPICIOUS: 8 * verdict.confidence,
        VerdictName.BENIGN: -30 * verdict.confidence,
        VerdictName.NEEDS_HUMAN: 0,
    }[verdict.verdict]
    stage_bonus = 12 if multi_stage_count >= 2 and verdict.verdict in {VerdictName.TRUE_POSITIVE, VerdictName.SUSPICIOUS} else 0
    # RBA dampening: a single-stage packet already dropped by firewall with no host compromise carries lower immediate risk
    fw_dampen = -12 if (firewall_blocked_only and multi_stage_count <= 1 and verdict.recommended_playbook.value == "none") else 0
    return max(0, min(100, round(severity + precision + ti + corroboration + asset + verdict_points + stage_bonus + fw_dampen)))
