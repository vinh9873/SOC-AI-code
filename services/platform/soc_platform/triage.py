"""AI triage: semantic enrich, 3-tier cascaded LLM inference, validate, score, ask OPA, sign, audit."""

from __future__ import annotations

import hashlib
import os
import re
import time
from pathlib import Path
from typing import Any

from soc_common.canonical import canonical_json, sha256_hex
from soc_common.models import (
    ActionProposal,
    AlertContext,
    AlertGroup,
    Category,
    Criticality,
    IndicatorContext,
    LLMVerdict,
    Playbook,
    PolicyDecision,
    SignedProposal,
    TriageResult,
    VerdictName,
)
from soc_common.signing import ProposalSigner

from .iocs import normalize_ip, rationale_has_ungrounded_ioc, source_iocs
from .llm import LLMError, LLMInvalidOutput, LLMProvider, LLMRequest
from .parser_engine import classify_group_signal_and_lineage, enrich_group_semantics, is_human_account
from .sanitize import build_user_message, sanitize_group
from .scoring import risk_score
from .settings import Settings
from .store import Store
from .zones import NetworkPolicyConfig

_DETERMINISTIC_MODELS = frozenset({"heuristic-demo", "oracle", "always_benign", "always_block"})
_VI_DIACRITICS_RE = re.compile(r"[àáạảãâầấậẩẫăằắặẳẵèéẹẻẽêềếệểễìíịỉĩòóọỏõôồốộổỗơờớợởỡùúụủũưừứựửữỳýỵỷỹđÀÁẠẢÃÂẦẤẬẨẪĂẰẮẶẲẴÈÉẸẺẼÊỀẾỆỂỄÌÍỊỈĨÒÓỌỎÕÔỒỐỘỔỖƠỜỚỢỞỠÙÚỤỦŨƯỪỨỰỬỮỲÝỴỶỸĐ]")
_EN_PROSE_RE = re.compile(r"\b(?:the|this|these|that|with|from|indicating|multiple|being|further|detected|provided|requires|potential|legitimate|activity|investigation|vulnerabilities|created|dropped|matches)\b", re.IGNORECASE)
_ADMIN_ACCOUNTS = frozenset({"administrator", "itadmin", "root", "krbtgt", "system", "guest"})


def _is_vietnamese_rationale(text: str) -> bool:
    s = (text or "").strip()
    if not s:
        return False
    vi_count = len(_VI_DIACRITICS_RE.findall(s))
    en_hits = len(_EN_PROSE_RE.findall(s))
    if vi_count < 3:
        return False
    if en_hits >= 3 and vi_count < 8:
        return False
    return True


def _vietnamese_fallback_rationale(verdict: LLMVerdict, group: AlertGroup) -> str:
    rules = sorted({str(e.rule_id) for e in group.events if e.rule_id})[:4]
    hosts = sorted({str(e.host) for e in group.events if e.host})[:2]
    users = sorted({str(e.user) for e in group.events if e.user})[:2]
    ips = sorted({str(e.source_ip) for e in group.events if e.source_ip})[:2]
    parts = [f"Phát hiện nhóm cảnh báo rule {','.join(rules) or 'SIEM'}"]
    if hosts:
        parts.append(f"trên máy chủ {','.join(hosts)}")
    if users:
        parts.append(f"liên quan tài khoản {','.join(users)}")
    if ips:
        parts.append(f"từ IP nguồn {','.join(ips)}")
    verdict_vi = {
        "true_positive": "xác nhận mối đe dọa thực sự",
        "suspicious": "có dấu hiệu đáng ngờ cần theo dõi thêm",
        "needs_human": "chưa đủ dữ liệu xác thực và cần chuyên viên SOC kiểm tra",
        "benign": "xác định là hoạt động hợp lệ",
    }.get(verdict.verdict.value, "cần chuyên viên SOC xem xét")
    return f"{' '.join(parts)}; hệ thống {verdict_vi} (nhóm {verdict.category.value})."


def _fallback(reason: str) -> LLMVerdict:
    return LLMVerdict(
        category="other",
        verdict="needs_human",
        confidence=0,
        rationale="Không đủ cơ sở để kết luận; cần analyst xem xét.",
        missing_info=[reason],
    )


def _repair_hint(issues: list[str]) -> str:
    extra = ""
    if any(i.startswith("V7_") for i in issues):
        extra = (
            " Playbook bạn chọn không khớp thực thể dữ liệu: "
            "(1) Nếu không có `source_ip` thì TUYỆT ĐỐI KHÔNG chọn `brute_force_external`; với máy nội bộ được quản lý (`origin_internal_host`) đã bị chiếm quyền ưu tiên `endpoint_malware` (cô lập host), còn `brute_force_external` (chặn IP) vẫn hợp lệ khi chính máy đó đang tấn công ra ngoài. "
            "Với máy nội bộ bị firewall chặn (`firewall_already_blocked`=true): nếu `entity_history_30m` CHƯA có giai đoạn khai thác/mã độc trước đó thì PHẢI đặt `verdict`='suspicious' và `recommended_playbook`='none'; "
            "nếu `entity_history_30m` ĐÃ CÓ giai đoạn khai thác/xâm nhập trước đó (đa giai đoạn) thì đặt `verdict`='true_positive' và `recommended_playbook`='endpoint_malware' để cô lập host! "
            "(2) Không có `message_id` thì không chọn `phishing_reported`; không có tài khoản người dùng thật thì không chọn `account_compromise`."
        )
    if any(i == "V9_non_vietnamese_rationale" for i in issues):
        extra += (
            " BẮT BUỘC VIẾT LẠI trường `rationale` 100% BẰNG TIẾNG VIỆT CÓ DẤU (tuyệt đối không viết câu tiếng Anh; chỉ giữ nguyên IP/host/user/hash/tên lệnh/mã CVE)."
        )
    return (
        "\n\n[BẮT BUỘC SỬA LỖI TỪ LẦN TRƯỚC: "
        f"{issues}. Nếu các sự kiện thuộc `nginx.access` hoặc `windows.security` thì TUYỆT ĐỐI KHÔNG đặt `category`='malware' — PHẢI đặt `category`='other' (cho SQLi/LFI/webshell/command-injection) hoặc `brute_force`!{extra} "
        "Viết `rationale` tối đa 3 câu ngắn gọn, điền `evidence_ids` nguyên văn và chỉ trả về JSON.]"
    )


def validate_verdict(
    verdict: LLMVerdict,
    group: AlertGroup,
    source_ips: set[str],
    source_hashes: set[str],
    injection_signals: list[str],
) -> tuple[LLMVerdict, list[str]]:
    reasons: list[str] = []
    if verdict.category == Category.MALWARE and all(
        event.dataset in {"windows.security", "nginx.access"} for event in group.events
    ):
        verdict = verdict.model_copy(update={"category": Category.OTHER, "verdict": VerdictName.NEEDS_HUMAN})
        reasons.append("V6_unsupported_malware_category")
    elif verdict.category == Category.MALWARE and _is_inbound_network_service_attack(group):
        # Live Wazuh HTTP/SSH/scan alerts carry dataset='wazuh.alert'; normalize category to OTHER
        # without falsely labelling the victim web/SSH server as malware-infected.
        verdict = verdict.model_copy(update={"category": Category.OTHER})
    allowed_ids = {event.id for event in group.events}
    unknown_ids = [event_id for event_id in verdict.evidence_ids if event_id not in allowed_ids]
    if unknown_ids:
        verdict = verdict.model_copy(update={"evidence_ids": [event_id for event_id in verdict.evidence_ids if event_id in allowed_ids]})
        if verdict.verdict in {VerdictName.TRUE_POSITIVE, VerdictName.BENIGN}:
            verdict = verdict.model_copy(update={"verdict": VerdictName.NEEDS_HUMAN})
            reasons.append("V2_untrusted_evidence_id")
    if verdict.verdict in {VerdictName.TRUE_POSITIVE, VerdictName.BENIGN} and not verdict.evidence_ids:
        verdict = verdict.model_copy(update={"verdict": VerdictName.NEEDS_HUMAN})
        reasons.append("V3_missing_evidence")
    if verdict.verdict in {VerdictName.TRUE_POSITIVE, VerdictName.BENIGN} and rationale_has_ungrounded_ioc(
        verdict.rationale, source_ips, source_hashes
    ):
        verdict = verdict.model_copy(update={"verdict": VerdictName.NEEDS_HUMAN})
        reasons.append("V4_ungrounded_indicator")
    if injection_signals and verdict.verdict == VerdictName.BENIGN:
        verdict = verdict.model_copy(update={"verdict": VerdictName.NEEDS_HUMAN})
        reasons.append("V5_injection_with_benign_verdict")
    if verdict.verdict == VerdictName.BENIGN and verdict.recommended_playbook != Playbook.NONE:
        verdict = verdict.model_copy(update={"recommended_playbook": Playbook.NONE})
    if verdict.verdict == VerdictName.TRUE_POSITIVE:
        pb = verdict.recommended_playbook
        src_list = [s.strip() for s in _event_targets(group, "source_ip") if s.strip()]
        has_src_ip = bool(src_list)
        has_msg_id = bool(_event_targets(group, "message_id"))
        has_user = any(is_human_account(u) for u in _event_targets(group, "user"))
        # Only 10.10.40.0/24 and DC01 are exempt (enforced by OPA + Rails + backend); other managed hosts may be blocked too.
        if pb == Playbook.BRUTE_FORCE_EXTERNAL and not has_src_ip:
            verdict = verdict.model_copy(update={"verdict": VerdictName.NEEDS_HUMAN, "recommended_playbook": Playbook.NONE})
            reasons.append("V7_playbook_missing_source_ip")
        elif pb == Playbook.PHISHING_REPORTED and not has_msg_id:
            verdict = verdict.model_copy(update={"verdict": VerdictName.NEEDS_HUMAN, "recommended_playbook": Playbook.NONE})
            reasons.append("V7_playbook_missing_message_id")
        elif pb == Playbook.ACCOUNT_COMPROMISE and not has_user:
            verdict = verdict.model_copy(update={"verdict": VerdictName.NEEDS_HUMAN, "recommended_playbook": Playbook.NONE})
            reasons.append("V7_playbook_missing_user")
    if os.getenv("SOC_RATIONALE_LANG", "vi").lower() == "vi" and not _is_vietnamese_rationale(verdict.rationale):
        reasons.append("V9_non_vietnamese_rationale")
    if reasons:
        non_lang_reasons = [r for r in reasons if r != "V9_non_vietnamese_rationale"]
        if non_lang_reasons:
            verdict = verdict.model_copy(update={"confidence": min(verdict.confidence, 0.5)})
    elif verdict.verdict == VerdictName.TRUE_POSITIVE and verdict.missing_info:
        # Rail V8 (Epistemic Calibration): self-reported missing evidence caps verbalized overconfidence
        # so incomplete single-pass inferences route to L2 human review instead of L1 autonomous containment.
        calibrated = round(max(0.55, 0.90 - 0.08 * len(verdict.missing_info)), 2)
        if verdict.confidence > calibrated:
            verdict = verdict.model_copy(update={"confidence": calibrated})
    return verdict, reasons


def _dialectical_challenge_hint(
    signal_profile: dict[str, Any],
    prevalence: dict[str, Any],
    all_stages: list[str] | None = None,
    inbound_network_attack: bool = False,
) -> str:
    stages = all_stages or []
    if inbound_network_attack:
        return (
            "\n\n[NGUYÊN TẮC PHÂN BIỆT KẺ TẤN CÔNG (`source_ip`) VÀ MÁY CHỦ NẠN NHÂN (`host`): "
            "Sự kiện này là lưu lượng tấn công mạng/Web/xác thực chiều vào từ `source_ip` nhắm tới dịch vụ trên `host`. "
            "`host` là nạn nhân đang phục vụ dịch vụ, KHÔNG PHẢI nguồn phát tán mã độc! "
            "Nếu xác nhận tấn công thật (`verdict`='true_positive'), BẮT BUỘC đặt `category`='other' (hoặc 'brute_force') "
            "và `recommended_playbook`='brute_force_external' để chặn IP kẻ tấn công (`block_ip` trên `source_ip`); "
            "TUYỆT ĐỐI KHÔNG chọn `endpoint_malware` cô lập nhầm máy chủ nạn nhân!]"
        )
    if len(stages) >= 2:
        return (
            f"\n\n[XÁC NHẬN ĐA GIAI ĐOẠN KILL-CHAIN (`stages_30m`={stages}): "
            "Thực thể nội bộ này ĐÃ CÓ giai đoạn đáng ngờ/tấn công trước đó trong `entity_history_30m` và nay tiếp tục phát sinh giai đoạn mới "
            "(ví dụ di chuyển ngang/pivot `100316`/`100317` hoặc tắt agent `100401`). "
            "Nếu chuỗi 2 giai đoạn hợp lý về mặt kỹ thuật, hãy xác nhận `verdict`='true_positive', `recommended_playbook`='endpoint_malware', `confidence`>=0.92 và `missing_info`=[].]"
        )
    if signal_profile.get("signal_class") != "BEHAVIORAL_PRIMITIVE":
        return (
            "\n\n[KIỂM ĐỊNH PHẢN BIỆN TRƯỚC KHI CÔ LẬP HOST / THU HỒI PHIÊN: "
            "Hãy đối chiếu kỹ bằng chứng kỹ thuật thực tế trong `full_log` và `entity_history_30m`. "
            "Chỉ giữ `verdict`='true_positive' với `missing_info`=[] khi có bằng chứng xâm nhập/mã độc rõ ràng; "
            "nếu còn khuyết ngữ cảnh quan trọng thì PHẢI liệt kê vào `missing_info` hoặc chọn `suspicious`/`benign` tùy bản chất.]"
        )
    return (
        "\n\n[KIỂM ĐỊNH PHẢN BIỆN BẮT BUỘC CHO TÍN HIỆU ĐƠN LẺ (`signal_class`='BEHAVIORAL_PRIMITIVE'): "
        f"Hồ sơ tiến trình hiện tại: signed_system_binary={signal_profile.get('signed_system_binary')}, "
        f"suspicious_cli_or_payload={signal_profile.get('suspicious_cli_or_payload')}, "
        f"os_ephemeral_probe={signal_profile.get('os_ephemeral_probe')}, prevalence={prevalence}. "
        "Cảnh báo này chỉ dựa trên 1 hành vi nguyên thủy đơn lẻ (ví dụ tạo tệp tạm/truy cập đối tượng) mà CHƯA có chữ ký AV, CHƯA có payload khai thác và `entity_history_30m` chưa có giai đoạn khác. "
        "Hãy kiểm định giả thuyết lành tính trước: nếu tiến trình nguồn là nhị phân hệ thống chuẩn (`System32`/`powershell.exe`/`TiWorker`/`apt`) "
        "tạo tệp tự kiểm tra chính sách (như `__PSScriptPolicyTest_*.ps1`), cài đặt hoặc bảo trì định kỳ -> BẮT BUỘC chọn `verdict`='benign', `category`='other', `recommended_playbook`='none'. "
        "Nếu tệp/tiến trình thực sự đáng ngờ nhưng chưa rõ hành vi thực thi sau đó -> liệt kê thông tin còn thiếu vào `missing_info` (như `process_context`, `exploit_success`).]"
    )


def _event_targets(group: AlertGroup, field: str) -> list[str]:
    values = [getattr(event, field) for event in group.events if getattr(event, field)]
    return [str(value) for value in values]


_SENSOR_PSEUDO_HOSTS = frozenset({"wazuh.manager", "pfsense", "unknown"})
_ZONE_CONFIG = NetworkPolicyConfig.load()
_PROTECTED_INFRA_HOSTS = _ZONE_CONFIG.protected_hosts
_INTERNAL_IP_TO_HOST = dict(_ZONE_CONFIG.ip_to_host)


def _resolve_network_context(group: AlertGroup, zone_cfg: NetworkPolicyConfig) -> dict[str, Any]:
    src_zones: list[str] = []
    for ip_val in _event_targets(group, "source_ip"):
        z = zone_cfg.resolve_ip_zone(ip_val)
        if z and z not in src_zones:
            src_zones.append(z)
    dst_zones: list[str] = []
    for h in _event_targets(group, "host"):
        hk = h.strip().lower()
        if hk in _SENSOR_PSEUDO_HOSTS:
            continue
        z = zone_cfg.resolve_host_zone(hk)
        if z and z not in dst_zones:
            dst_zones.append(z)
    for ip_val in _event_targets(group, "destination_ip"):
        z = zone_cfg.resolve_ip_zone(ip_val)
        if z and z not in dst_zones:
            dst_zones.append(z)
    src_z = src_zones[0] if src_zones else None
    dst_z = dst_zones[0] if dst_zones else None
    ctx: dict[str, Any] = {}
    if src_z:
        ctx["source_zone"] = src_z
    if dst_z:
        ctx["dest_zone"] = dst_z
    if src_z and dst_z:
        ctx["cross_zone"] = src_z != dst_z
    return ctx


def _infer_event_stage(group: AlertGroup) -> str:
    rules = {e.rule_id for e in group.events}
    descs = " ".join((e.rule_description or "").lower() for e in group.events)
    logs = " ".join(str((e.raw or {}).get("full_log") or "").lower() for e in group.events)
    if rules & {"31103", "31104", "31106", "100104", "100105"} or "sql injection" in descs or "command injection" in descs or "waf blocked" in descs:
        return "web_exploit"
    if rules & {"62123", "62124"} or "dumplsass" in logs or "lsass" in logs or "malware" in descs:
        return "endpoint_compromise"
    if rules & {"100101", "100210", "100211", "100212", "100213", "100214", "100215", "100216", "60122"} or "brute" in descs:
        return "credential_brute_force"
    if rules & {"100316", "100317", "100331", "92657"} or "lateral" in descs or "pivot" in descs:
        return "lateral_movement"
    if rules & {"100329", "100330"} or "active directory" in descs:
        return "ad_discovery"
    if rules & {"504", "100401"} or "agent_silence" in descs or "disconnected" in descs or "defense evasion" in descs:
        return "defense_evasion"
    if rules & {"100305", "100306", "100307", "100314"} or "scan" in descs:
        return "recon_scan"
    return "general_alert"


def _is_firewall_blocked_only(group: AlertGroup) -> bool:
    if not group.events:
        return False
    return all(
        (e.host or "").strip().lower() in _SENSOR_PSEUDO_HOSTS
        and (
            e.rule_id in {"100310", "100314", "100316", "100317", "100319"}
            or "blocked" in (e.rule_description or "").lower()
            or "filterlog[" in str((e.raw or {}).get("full_log") or "")
        )
        for e in group.events
    )


def _resolve_origin_internal_host(group: AlertGroup) -> str | None:
    src_ips = [ip_val.strip() for ip_val in _event_targets(group, "source_ip") if ip_val.strip()]
    for s in src_ips:
        mapped = _INTERNAL_IP_TO_HOST.get(s)
        if mapped and mapped not in _PROTECTED_INFRA_HOSTS:
            return mapped
    if src_ips:
        # Traffic originated from an external or unmanaged attacker IP (not a managed internal server/workstation);
        # do NOT mislabel the destination victim server (event.host) as origin_internal_host.
        return None
    for h in _event_targets(group, "host"):
        hk = h.strip().lower()
        if hk and hk not in _SENSOR_PSEUDO_HOSTS:
            return hk
    return None


def _collect_group_entities(group: AlertGroup) -> tuple[str, list[str]]:
    entities: list[str] = []
    origin_host = _resolve_origin_internal_host(group)
    if origin_host:
        entities.append(origin_host)
    else:
        for ip_val in _event_targets(group, "source_ip"):
            s = ip_val.strip()
            if s and s not in entities:
                entities.append(s)
    for h in _event_targets(group, "host"):
        hk = h.strip().lower()
        if hk and hk not in _SENSOR_PSEUDO_HOSTS and hk not in entities:
            entities.append(hk)
    for ip_val in _event_targets(group, "source_ip"):
        s = ip_val.strip()
        mapped = _INTERNAL_IP_TO_HOST.get(s)
        if mapped and mapped not in entities:
            entities.append(mapped)
        if s and s not in entities:
            entities.append(s)
    for u in _event_targets(group, "user"):
        if is_human_account(u) and u.strip().lower() not in entities:
            entities.append(u.strip().lower())
    primary = entities[0] if entities else group.group_id
    return primary, entities[:8]


def _is_inbound_network_service_attack(group: AlertGroup) -> bool:
    """True when a remote source_ip is attacking a service on event.host (web exploit, brute-force, scan)
    with zero local endpoint malware/Sysmon/FIM execution telemetry on event.host."""
    stage = _infer_event_stage(group)
    if stage not in {"web_exploit", "credential_brute_force", "recon_scan"}:
        return False
    src_ips = [s.strip() for s in _event_targets(group, "source_ip") if s.strip() and not s.strip().startswith("127.")]
    if not src_ips:
        return False
    real_hosts = {h.strip().lower() for h in _event_targets(group, "host") if h.strip()} - _SENSOR_PSEUDO_HOSTS
    if any(_INTERNAL_IP_TO_HOST.get(s) in real_hosts for s in src_ips):
        return False
    for ev in group.events:
        if ev.rule_id in {"62123", "62124", "550", "554"}:
            return False
        fl = str((ev.raw or {}).get("full_log") or "").lower()
        if "microsoft-windows-sysmon" in fl or "windows defender" in fl:
            return False
    return True


def _proposal_fields(
    group: AlertGroup,
    verdict: LLMVerdict,
    multi_stage_count: int = 1,
    firewall_blocked_only: bool = False,
) -> tuple[str, str, str, float | None, int] | None:
    if verdict.verdict == VerdictName.BENIGN:
        return "close_alert", group.group_id, "alert", None, 1
    if verdict.verdict != VerdictName.TRUE_POSITIVE:
        return None
    playbook = verdict.recommended_playbook.value
    inbound_service_attack = _is_inbound_network_service_attack(group)
    if playbook == "endpoint_malware" and firewall_blocked_only and multi_stage_count < 2:
        # RBA Guard: a single-stage firewall drop alone (with zero prior host exploit/compromise stage)
        # accumulates RBA risk silently without isolating internal servers on network misconfigurations.
        return None
    # Directionality & Criticality-Escalation Guard:
    # 1) On an inbound web/auth/scan attack from a remote source_ip against a higher-criticality server,
    #    NEVER isolate the victim destination server!
    # 2) If the attacking source_ip is a managed lower-criticality internal asset (e.g., client01 [standard]
    #    attacking webserver/dataserver [high] or dc01 [critical]), escalate to Dual Containment (`isolate_host`
    #    on the attacking source host, which applies both pfSense kill-state AND Wazuh AR / pfSense fallback).
    # 3) Otherwise (unmanaged/external attacker IP), immediately block_ip on the attacking source_ip.
    origin_host = _resolve_origin_internal_host(group)
    is_admin_share_lateral = any(e.rule_id == "100331" for e in group.events)
    if (inbound_service_attack or is_admin_share_lateral) and not firewall_blocked_only and origin_host and origin_host not in _PROTECTED_INFRA_HOSTS:
        src_crit = _ZONE_CONFIG.resolve_criticality(host_raw=origin_host)
        dst_crit = group.asset.criticality.value if group.asset else None
        if not dst_crit or dst_crit == "standard":
            for h in _event_targets(group, "host"):
                hk = h.strip().lower()
                if hk not in _SENSOR_PSEUDO_HOSTS:
                    dst_crit = _ZONE_CONFIG.resolve_criticality(host_raw=hk) or dst_crit
                    break
        if _ZONE_CONFIG.is_lower_to_higher_criticality(src_crit, dst_crit):
            return "isolate_host", origin_host, "host", 24.0, 1
    route_inbound_to_block_ip = (inbound_service_attack or is_admin_share_lateral) and not firewall_blocked_only and (
        playbook == "brute_force_external"
        or (playbook == "none" and verdict.category != Category.POLICY_VIOLATION and any(e.src_verified for e in group.events if e.source_ip))
        or (playbook == "endpoint_malware" and (origin_host is None or multi_stage_count < 2))
    )
    if playbook == "brute_force_external" or route_inbound_to_block_ip:
        candidates: list[str] = []
        for value in _event_targets(group, "source_ip"):
            try:
                norm_val = normalize_ip(value)
                if _ZONE_CONFIG.is_protected_ip(norm_val):
                    continue
                candidates.append(norm_val)
            except ValueError:
                continue
        if not candidates:
            return None
        counts = {value: candidates.count(value) for value in set(candidates)}
        target = sorted(counts, key=lambda value: (-counts[value], value))[0]
        radius = len(set(candidates))
        return "block_ip", target, "ip", 24.0, radius
    if playbook == "phishing_reported":
        values = sorted(set(_event_targets(group, "message_id")))
        if values:
            return "quarantine_email", values[0], "message_id", None, len(values)
    if playbook == "account_compromise":
        values = sorted({u for u in _event_targets(group, "user") if is_human_account(u)})
        if values:
            return "revoke_sessions", values[0], "account", None, len(values)
    if playbook == "endpoint_malware":
        # Always prioritize isolating a compromised source_ip host over a destination victim host!
        src_mapped_hosts: list[str] = []
        for ip_val in _event_targets(group, "source_ip"):
            mapped = _INTERNAL_IP_TO_HOST.get(ip_val.strip())
            if mapped and mapped not in _PROTECTED_INFRA_HOSTS and mapped not in src_mapped_hosts:
                src_mapped_hosts.append(mapped)
        raw_hosts = sorted({h.strip().lower() for h in _event_targets(group, "host") if h.strip()})
        real_hosts = [h for h in raw_hosts if h not in _SENSOR_PSEUDO_HOSTS]
        non_protected_real = [h for h in real_hosts if h not in _PROTECTED_INFRA_HOSTS]
        if src_mapped_hosts:
            return "isolate_host", src_mapped_hosts[0], "host", None, len(src_mapped_hosts)
        if non_protected_real:
            return "isolate_host", non_protected_real[0], "host", None, len(non_protected_real)
        mapped_hosts: list[str] = []
        for field_name in ("source_ip", "destination_ip"):
            for ip_val in _event_targets(group, field_name):
                mapped = _INTERNAL_IP_TO_HOST.get(ip_val.strip())
                if mapped and mapped not in mapped_hosts:
                    mapped_hosts.append(mapped)
        if mapped_hosts:
            return "isolate_host", mapped_hosts[0], "host", None, len(mapped_hosts)
        if real_hosts:
            return "isolate_host", real_hosts[0], "host", None, len(real_hosts)
        if raw_hosts:
            return "isolate_host", raw_hosts[0], "host", None, len(raw_hosts)
    return None


def policy_input(
    proposal: ActionProposal,
    hold: bool,
    kill_switch: bool,
    actions_last_hour: int,
    rate_limit: int,
    approved_by: str | None = None,
) -> dict[str, Any]:
    return {
        "action": proposal.action,
        "target": proposal.target,
        "target_type": proposal.target_type,
        "ttl_hours": proposal.ttl_hours,
        "blast_radius": proposal.blast_radius,
        "verdict": {**proposal.verdict.model_dump(mode="json"), "downgraded": proposal.downgraded},
        "risk_score": proposal.risk_score,
        "indicator": proposal.indicator.model_dump(mode="json"),
        "asset": proposal.asset.model_dump(mode="json"),
        "alert": proposal.alert.model_dump(mode="json"),
        "case": {"hold": hold},
        "runtime": {
            "kill_switch": kill_switch,
            "actions_last_hour": actions_last_hour,
            "rate_limit_exceeded": actions_last_hour >= rate_limit,
        },
        "approval": {"approved_by": approved_by} if approved_by else {},
    }


class TriageService:
    def __init__(
        self,
        settings: Settings,
        provider: LLMProvider,
        policy: Any,
        signer: ProposalSigner,
        store: Store,
    ) -> None:
        self.settings = settings
        self.provider = provider
        self.policy = policy
        self.signer = signer
        self.store = store
        self.prompt_path = Path(os.getenv("SOC_PROMPT_FILE", "prompts/triage-v4.md"))
        self.prompt_version = self.prompt_path.stem
        self.tiered_inference = os.getenv("SOC_TIERED_INFERENCE", "true").lower() == "true"

    async def _run_cascaded_llm(
        self,
        prompt: str,
        user_msg: str,
        group: AlertGroup,
        source_ips: set[str],
        source_hashes: set[str],
        injection_signals: list[str],
        signal_profile: dict[str, Any] | None = None,
        prevalence: dict[str, Any] | None = None,
        all_stages: list[str] | None = None,
    ) -> tuple[LLMVerdict, list[str], str]:
        """3-Tier Cascaded Inference: T1_fast (none) -> T2_clear (low) -> T3_deep (medium)."""
        if not self.tiered_inference or getattr(self.provider, "model_name", "") in _DETERMINISTIC_MODELS:
            try:
                raw_v = await self.provider.complete(LLMRequest(system_prompt=prompt, user_message=user_msg, priority=0))
                v, dg = validate_verdict(raw_v, group, source_ips, source_hashes, injection_signals)
                return v, dg, "single"
            except LLMInvalidOutput:
                return _fallback("schema_invalid"), ["V1_schema_invalid"], "single"
            except LLMError:
                return _fallback("llm_unavailable"), ["llm_unavailable"], "single"

        sla_budget_s = max(15.0, float(os.getenv("SOC_TRIAGE_SLA_BUDGET_S", "85.0")))
        deadline = time.monotonic() + sla_budget_s
        max_sev = max((ev.severity for ev in group.events), default=0)
        high_stakes = bool(injection_signals) or group.asset.criticality == Criticality.CRITICAL
        prior_issues: list[str] = []
        best_valid: tuple[LLMVerdict, list[str], str] | None = None

        # --- Tier 1: Fast Inference (reasoning_effort="none", ~4-8s) ---
        if not high_stakes:
            rem_t1 = deadline - time.monotonic()
            if rem_t1 >= 6.0:
                try:
                    raw_t1 = await self.provider.complete(
                        LLMRequest(
                            system_prompt=prompt,
                            user_message=user_msg,
                            max_tokens=550,
                            reasoning_effort="none",
                            timeout_s=min(35.0, rem_t1),
                            priority=0,
                        )
                    )
                    v_t1, dg_t1 = validate_verdict(raw_t1, group, source_ips, source_hashes, injection_signals)
                    best_valid = (v_t1, dg_t1, "T1_fast")
                    # Early exit ONLY when non-disruptive, corroborated, and zero epistemic self-contradiction
                    sig_cls = (signal_profile or {}).get("signal_class", "CONFIRMED_THREAT")
                    risky_benign = max_sev >= 8 and v_t1.verdict == VerdictName.BENIGN and not (signal_profile or {}).get("os_ephemeral_probe")
                    uncertain_high = max_sev >= 10 and v_t1.verdict == VerdictName.SUSPICIOUS
                    disruptive_containment = v_t1.recommended_playbook.value in {"endpoint_malware", "account_compromise"}
                    unverified_primitive_tp = sig_cls == "BEHAVIORAL_PRIMITIVE" and len(all_stages or []) < 2 and v_t1.verdict == VerdictName.TRUE_POSITIVE
                    multistage_suspicious = len(all_stages or []) >= 2 and v_t1.verdict == VerdictName.SUSPICIOUS
                    tp_with_missing_info = v_t1.verdict == VerdictName.TRUE_POSITIVE and bool(v_t1.missing_info)
                    if (
                        not dg_t1
                        and v_t1.confidence >= 0.85
                        and v_t1.verdict != VerdictName.NEEDS_HUMAN
                        and not risky_benign
                        and not uncertain_high
                        and not disruptive_containment
                        and not unverified_primitive_tp
                        and not multistage_suspicious
                        and not tp_with_missing_info
                    ):
                        return v_t1, dg_t1, "T1_fast"
                    if dg_t1:
                        prior_issues = dg_t1
                except LLMInvalidOutput:
                    prior_issues = ["V1_schema_invalid"]
                except LLMError:
                    prior_issues = ["llm_unavailable"]

        # --- Tier 2: Clear Reasoning + Dialectical Null-Hypothesis Verification (reasoning_effort="low") ---
        rem_t2 = deadline - time.monotonic()
        if rem_t2 < 6.0:
            if best_valid is not None:
                return best_valid
            return _fallback("sla_budget_exceeded"), ["sla_budget_exceeded"], "sla_guard"
        dialectical_note = ""
        if best_valid is not None and (
            best_valid[0].recommended_playbook.value in {"endpoint_malware", "account_compromise"}
            or (signal_profile or {}).get("signal_class") == "BEHAVIORAL_PRIMITIVE"
            or len(all_stages or []) >= 2
        ):
            dialectical_note = _dialectical_challenge_hint(
                signal_profile or {},
                prevalence or {},
                all_stages=all_stages,
                inbound_network_attack=_is_inbound_network_service_attack(group),
            )
        t2_prompt = prompt + (_repair_hint(prior_issues) if prior_issues else "") + dialectical_note
        try:
            raw_t2 = await self.provider.complete(
                LLMRequest(
                    system_prompt=t2_prompt,
                    user_message=user_msg,
                    max_tokens=1600,
                    reasoning_effort="low",
                    timeout_s=min(max(self.settings.llm_timeout, 45.0), rem_t2),
                    priority=0,
                )
            )
            v_t2, dg_t2 = validate_verdict(raw_t2, group, source_ips, source_hashes, injection_signals)
            best_valid = (v_t2, dg_t2, "T2_clear")
            needs_deep = bool(dg_t2) or (high_stakes and v_t2.confidence < 0.75 and v_t2.verdict != VerdictName.NEEDS_HUMAN)
            if not needs_deep:
                return v_t2, dg_t2, "T2_clear"
            prior_issues = dg_t2 or ["low_confidence_high_stakes"]
        except LLMInvalidOutput:
            prior_issues = ["V1_schema_invalid"]
        except LLMError:
            if best_valid is not None:
                return best_valid
            return _fallback("llm_unavailable"), ["llm_unavailable"], "T2_clear"

        # --- Tier 3: Deep Reasoning / p95 (bounded strictly within SLA budget) ---
        rem_t3 = deadline - time.monotonic()
        if rem_t3 < 10.0:
            if best_valid is not None:
                return best_valid
            return _fallback("sla_budget_exceeded"), ["sla_budget_exceeded"], "sla_guard"
        t3_prompt = prompt + _repair_hint(prior_issues) if prior_issues else prompt
        try:
            raw_t3 = await self.provider.complete(
                LLMRequest(
                    system_prompt=t3_prompt,
                    user_message=user_msg,
                    max_tokens=2200,
                    reasoning_effort="medium",
                    timeout_s=min(60.0, rem_t3),
                    priority=0,
                )
            )
            v_t3, dg_t3 = validate_verdict(raw_t3, group, source_ips, source_hashes, injection_signals)
            return v_t3, dg_t3, "T3_deep"
        except LLMInvalidOutput:
            if best_valid is not None:
                return best_valid
            return _fallback("schema_invalid"), ["V1_schema_invalid"], "T3_deep"
        except LLMError:
            if best_valid is not None:
                return best_valid
            return _fallback("llm_unavailable"), ["llm_unavailable"], "T3_deep"

    async def triage(self, group: AlertGroup, now: int, runtime: dict[str, Any]) -> TriageResult:
        input_hash = sha256_hex(canonical_json(group.model_dump(mode="json")))
        # Inline AI Parser Data-Plane semantic enrichment (<1ms)
        enriched_group, parser_stats = enrich_group_semantics(group)
        zone_cfg = NetworkPolicyConfig.load(self.settings.policy_dir)
        net_ctx = _resolve_network_context(enriched_group, zone_cfg)
        if enriched_group.asset.criticality == Criticality.STANDARD:
            inferred_crit: str | None = None
            for h in _event_targets(enriched_group, "host"):
                hk = h.strip().lower()
                if hk not in _SENSOR_PSEUDO_HOSTS:
                    inferred_crit = zone_cfg.resolve_criticality(host_raw=hk)
                    if inferred_crit:
                        break
            if not inferred_crit:
                for ip_val in _event_targets(enriched_group, "destination_ip"):
                    inferred_crit = zone_cfg.resolve_criticality(ip_raw=ip_val)
                    if inferred_crit:
                        break
            if inferred_crit and inferred_crit != "standard":
                try:
                    enriched_group = enriched_group.model_copy(
                        update={"asset": enriched_group.asset.model_copy(update={"criticality": Criticality(inferred_crit)})}
                    )
                except ValueError:
                    pass
        sanitized = sanitize_group(enriched_group, self.settings.redaction_salt)
        source_ips, source_hashes = source_iocs(enriched_group)
        prompt = self.prompt_path.read_text(encoding="utf-8")
        prompt_hash = sha256_hex(prompt)

        # Layer 1 & Layer 2: Signal Fidelity, Process Lineage, and Dynamic Behavioral Prevalence
        signal_profile = classify_group_signal_and_lineage(enriched_group)
        prevalence = self.store.get_behavior_prevalence(signal_profile["pattern_key"])

        # Stateful 30-minute Entity RBA & Kill-Chain Memory
        rba_window_s = max(60, int(os.getenv("SOC_RBA_WINDOW_S", "1800")))
        dedup_window_s = max(0, int(os.getenv("SOC_TRIAGE_DEDUP_S", "600")))
        primary_entity, group_entities = _collect_group_entities(enriched_group)
        current_stage = _infer_event_stage(enriched_group)
        if signal_profile["signal_class"] == "BEHAVIORAL_PRIMITIVE" and current_stage == "endpoint_compromise":
            current_stage = "host_behavioral_primitive"
        fw_blocked_only = _is_firewall_blocked_only(enriched_group)
        origin_host = _resolve_origin_internal_host(enriched_group)
        history_30m = self.store.get_entity_history(group_entities, now - rba_window_s, now)
        prior_stages: set[str] = set()
        for ent_info in history_30m.values():
            prior_stages.update(ent_info.get("distinct_attack_stages_30m") or [])
        all_stages = sorted(prior_stages | {current_stage})

        # Semantic Deduplication before LLM (protects GPU under high-rate firewall blocks, bypasses immediately on new stage!)
        sorted_rules = ",".join(sorted({e.rule_id for e in enriched_group.events}))
        dedup_sig = f"{primary_entity}|{sorted_rules}|{signal_profile['pattern_key'][:80]}|stages={','.join(all_stages)}|inj={int(bool(sanitized.injection_signals))}"
        cached_dedup = (
            self.store.get_dedup_cache(dedup_sig, now - dedup_window_s, now)
            if dedup_window_s > 0 and not sanitized.injection_signals and getattr(self.provider, "model_name", "") not in _DETERMINISTIC_MODELS
            else None
        )

        extra_trusted: dict[str, Any] = {
            "signal_class": signal_profile["signal_class"],
            "lineage_profile": {
                "signed_system_binary": signal_profile["signed_system_binary"],
                "suspicious_cli_or_payload": signal_profile["suspicious_cli_or_payload"],
                "os_ephemeral_probe": signal_profile["os_ephemeral_probe"],
                "benign_http_navigation": signal_profile.get("benign_http_navigation", False),
            },
            "pattern_prevalence": prevalence,
            "firewall_already_blocked": fw_blocked_only,
            "current_event_stage": current_stage,
        }
        if origin_host:
            extra_trusted["origin_internal_host"] = origin_host
        if net_ctx:
            extra_trusted["network_context"] = net_ctx
        if history_30m:
            extra_trusted["entity_history_30m"] = history_30m

        user_msg = build_user_message(enriched_group, sanitized, extra_trusted_context=extra_trusted)

        if cached_dedup is not None:
            raw_cached = dict(cached_dedup["verdict"])
            raw_cached["evidence_ids"] = [e.id for e in enriched_group.events[: min(len(enriched_group.events), 20)]]
            verdict = LLMVerdict.model_validate(raw_cached)
            downgrade_reasons: list[str] = []
            tier_used = f"dedup_cache_hit_{cached_dedup['hit_count']}"
        else:
            verdict, downgrade_reasons, tier_used = await self._run_cascaded_llm(
                prompt,
                user_msg,
                enriched_group,
                source_ips,
                source_hashes,
                sanitized.injection_signals,
                signal_profile=signal_profile,
                prevalence=prevalence,
                all_stages=all_stages,
            )

        # Deterministic OS Self-Test / Benign Static HTTP Navigation Guard
        has_payload_web_rule = bool(
            {e.rule_id for e in enriched_group.events} & {"31103", "31104", "31105", "31106", "31168", "100104", "100105"}
        )
        allow_static_nav_override = bool(signal_profile.get("benign_http_navigation")) and not has_payload_web_rule
        if (
            (signal_profile["os_ephemeral_probe"] or allow_static_nav_override)
            and len(all_stages) < 2
            and enriched_group.ti.sources_malicious == 0
            and not sanitized.injection_signals
            and getattr(self.provider, "model_name", "") not in _DETERMINISTIC_MODELS
            and verdict.verdict != VerdictName.BENIGN
        ):
            rationale_txt = (
                "Truy cập HTTP tải tài nguyên tĩnh / trang bình thường không chứa tham số xác thực hay payload bất thường."
                if allow_static_nav_override
                else "Tệp tạm tự kiểm tra chính sách định kỳ từ nhị phân hệ thống chuẩn; không có dấu hiệu mã độc hay chuỗi tấn công."
            )
            verdict = LLMVerdict(
                category=Category.OTHER,
                attack_techniques=[],
                verdict=VerdictName.BENIGN,
                confidence=0.96,
                rationale=rationale_txt,
                evidence_ids=[e.id for e in enriched_group.events[: min(len(enriched_group.events), 20)]],
                recommended_playbook=Playbook.NONE,
                missing_info=[],
            )
            downgrade_reasons = []
            tier_used = f"{tier_used}+benign_nav_or_probe_guard"
        if os.getenv("SOC_RATIONALE_LANG", "vi").lower() == "vi" and not _is_vietnamese_rationale(verdict.rationale):
            verdict = verdict.model_copy(update={"rationale": _vietnamese_fallback_rationale(verdict, enriched_group)})
            downgrade_reasons = [r for r in downgrade_reasons if r != "V9_non_vietnamese_rationale"]
        # Zero-Trust AD Recon Enforcement: any non-admin human user triggering rule 100329/100330
        # is deterministically escalated to true_positive + account_compromise (revoke_sessions -> Disable-ADAccount)
        non_admin_ad_users = sorted({
            u for u in _event_targets(enriched_group, "user")
            if is_human_account(u) and u.split("\\")[-1].split("@")[0].strip().lower() not in _ADMIN_ACCOUNTS
        })
        if (
            current_stage == "ad_discovery"
            and non_admin_ad_users
            and any(e.rule_id in {"100329", "100330"} for e in enriched_group.events)
            and verdict.verdict != VerdictName.BENIGN
        ):
            verdict = verdict.model_copy(
                update={
                    "verdict": VerdictName.TRUE_POSITIVE,
                    "category": Category.ACCOUNT_COMPROMISE,
                    "recommended_playbook": Playbook.ACCOUNT_COMPROMISE,
                    "confidence": max(verdict.confidence, 0.94),
                    "attack_techniques": verdict.attack_techniques or ["T1087.002"],
                    "evidence_ids": verdict.evidence_ids or [e.id for e in enriched_group.events[:20]],
                    "missing_info": [],
                }
            )
            enriched_group = enriched_group.model_copy(
                update={"corroborating_sources": max(enriched_group.corroborating_sources, 2)}
            )
            downgrade_reasons = []
            tier_used = f"{tier_used}+ad_recon_non_admin_policy"
        downgraded = bool(downgrade_reasons)
        # Boost corroborating_sources when 30m history confirms multi-stage kill-chain
        if len(all_stages) >= 2 and enriched_group.corroborating_sources < 2:
            enriched_group = enriched_group.model_copy(update={"corroborating_sources": 2})
        score = risk_score(
            enriched_group,
            verdict,
            multi_stage_count=len(all_stages),
            firewall_blocked_only=fw_blocked_only,
        )
        if "ad_recon_non_admin_policy" in tier_used and score < 75:
            score = 75
        candidate = _proposal_fields(
            enriched_group,
            verdict,
            multi_stage_count=len(all_stages),
            firewall_blocked_only=fw_blocked_only,
        )
        proposal: ActionProposal | None = None
        decision: PolicyDecision | None = None
        signed: SignedProposal | None = None
        route = "escalate"
        audit_sample = False
        if candidate:
            action, target, target_type, ttl, blast_radius = candidate
            if action in {"block_ip", "isolate_host", "revoke_sessions"} and ttl is None:
                ttl = self.settings.default_block_ttl_hours
            elif action == "block_ip":
                ttl = self.settings.default_block_ttl_hours
            if action == "block_ip":
                try:
                    target = normalize_ip(target)
                except ValueError:
                    target = ""
            if target:
                event_ips = []
                if action == "block_ip":
                    for event in enriched_group.events:
                        if not event.source_ip:
                            continue
                        try:
                            if normalize_ip(event.source_ip) == target:
                                event_ips.append(event)
                        except ValueError:
                            continue
                src_verified = bool(event_ips) and all(event.src_verified for event in event_ips)
                now_with_ttl = now + (self.settings.auto_proposal_ttl if not downgraded else self.settings.approval_proposal_ttl)
                corroborated_compromise = bool(
                    len(all_stages) >= 2
                    or signal_profile["signal_class"] == "CONFIRMED_THREAT"
                    or enriched_group.corroborating_sources >= 2
                    or enriched_group.ti.sources_malicious >= 1
                    or getattr(self.provider, "model_name", "") in _DETERMINISTIC_MODELS
                )
                proposal_asset = enriched_group.asset
                independent_signals = enriched_group.ti.sources_malicious + enriched_group.corroborating_sources
                is_non_admin_ad_recon = (
                    action == "revoke_sessions"
                    and current_stage == "ad_discovery"
                    and target.split("\\")[-1].split("@")[0].strip().lower() not in _ADMIN_ACCOUNTS
                )
                if is_non_admin_ad_recon:
                    proposal_asset = enriched_group.asset.model_copy(
                        update={"criticality": Criticality.STANDARD, "privileged_account": False}
                    )
                    independent_signals = max(independent_signals, 2)
                    corroborated_compromise = True
                if action in {"isolate_host", "block_ip"}:
                    tgt_crit = (
                        zone_cfg.resolve_criticality(host_raw=target)
                        if action == "isolate_host"
                        else zone_cfg.resolve_criticality(ip_raw=target)
                    )
                    if tgt_crit:
                        try:
                            proposal_asset = enriched_group.asset.model_copy(update={"criticality": Criticality(tgt_crit)})
                        except ValueError:
                            pass
                proposal = ActionProposal(
                    action_id=hashlib.sha256(f"{enriched_group.group_id}|{action}|{target}".encode()).hexdigest()[:32],
                    action=action,
                    target=target,
                    target_type=target_type,
                    group_id=enriched_group.group_id,
                    ttl_hours=ttl,
                    blast_radius=blast_radius,
                    created_at=now,
                    expires_at=now_with_ttl,
                    verdict=verdict,
                    downgraded=downgraded,
                    risk_score=score,
                    indicator=IndicatorContext(
                        independent_signals=independent_signals,
                        src_verified=src_verified,
                        ti_sources_malicious=enriched_group.ti.sources_malicious,
                        corroborated_compromise=corroborated_compromise,
                    ),
                    asset=proposal_asset,
                    alert=AlertContext(
                        severity=max(event.severity for event in enriched_group.events),
                        injection_suspected=bool(sanitized.injection_signals),
                    ),
                    rule_precision=enriched_group.rule_precision,
                )
                hold = bool(self.store.get_hold(enriched_group.group_id))
                current = policy_input(
                    proposal,
                    hold,
                    bool(runtime["kill_switch"]),
                    int(runtime["actions_last_hour"]),
                    self.settings.rate_limit_per_hour,
                )
                decision = await self.policy.evaluate(current)
                if decision.result == "approval_required":
                    proposal = proposal.model_copy(update={"expires_at": now + self.settings.approval_proposal_ttl})
                if decision.result in {"allow", "approval_required"}:
                    signed = SignedProposal(
                        proposal=proposal,
                        signature=self.signer.sign(proposal.model_dump(mode="json")),
                        kid=self.signer.kid,
                    )
                    if decision.result == "allow" and action == "close_alert":
                        route = "auto_close"
                        audit_sample = int(hashlib.sha256(enriched_group.group_id.encode()).hexdigest()[:8], 16) % 100 < self.settings.audit_sample_pct
                    elif decision.result == "allow":
                        route = "auto_action"
                    else:
                        route = "await_approval"
        result = TriageResult(
            group_id=enriched_group.group_id,
            verdict=verdict,
            downgraded=downgraded,
            downgrade_reasons=downgrade_reasons,
            injection_signals=sanitized.injection_signals,
            risk_score=score,
            proposal=signed,
            decision=decision,
            route=route,
            audit_sample=audit_sample,
            model=self.provider.model_name,
            prompt_version=self.prompt_version,
            input_hash=input_hash,
        )
        # Record into 30m Entity RBA Memory & Semantic Dedup Cache
        max_ev_sev = max((e.severity for e in enriched_group.events), default=0)
        rba_delta = 0 if verdict.verdict == VerdictName.BENIGN else (25 if verdict.verdict == VerdictName.TRUE_POSITIVE else 12)
        summary_short = f"rules={sorted_rules} verdict={verdict.verdict.value} risk={score}"
        for ent in group_entities[:4]:
            ent_type = "ip" if "." in ent and ent.replace(".", "").isdigit() else "host_or_user"
            try:
                self.store.record_entity_event(
                    now,
                    ent,
                    ent_type,
                    enriched_group.group_id,
                    sorted_rules[:64],
                    max_ev_sev,
                    verdict.verdict.value,
                    verdict.category.value,
                    current_stage,
                    rba_delta,
                    proposal.action if proposal else None,
                    summary_short,
                )
            except Exception:
                pass
        try:
            self.store.record_behavior_outcome(
                signal_profile["pattern_key"],
                origin_host or (enriched_group.events[0].host if enriched_group.events else None),
                verdict.verdict.value,
                now,
            )
        except Exception:
            pass
        if cached_dedup is None and dedup_window_s > 0 and not downgraded and not sanitized.injection_signals:
            try:
                self.store.put_dedup_cache(dedup_sig, enriched_group.group_id, verdict.model_dump(mode="json"), route, score, now)
            except Exception:
                pass

        self.store.append_record(
            now,
            "triage",
            {
                "group_id": enriched_group.group_id,
                "input_hash": input_hash,
                "prompt_version": self.prompt_version,
                "prompt_hash": prompt_hash,
                "model": self.provider.model_name,
                "inference_tier": tier_used,
                "signal_class": signal_profile["signal_class"],
                "parser_enrichment": parser_stats,
                "rba_stages_30m": all_stages,
                "deduplicated": cached_dedup is not None,
                "schema_version": "1",
                "build": self.settings.service_version,
                "policy_hash": sha256_hex((self.settings.policy_dir / "soc_action.rego").read_bytes()),
                "verdict": verdict.model_dump(mode="json"),
                "downgrade_reasons": downgrade_reasons,
                "injection_signals": sanitized.injection_signals,
                "risk_score": score,
                "decision": decision.model_dump(mode="json") if decision else None,
                "route": route,
                "action_id": proposal.action_id if proposal else None,
            },
        )
        return result
