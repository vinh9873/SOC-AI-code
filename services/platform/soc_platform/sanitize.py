"""Isolate untrusted log data and detect prompt-injection signals before sending to an LLM."""

from __future__ import annotations

import base64
import re
import secrets
import unicodedata
import urllib.parse
from dataclasses import dataclass
from typing import Any, Iterator

try:
    from soc_common.models import AlertGroup
except ImportError:
    AlertGroup = Any  # type: ignore[assignment,misc]

_ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff"), None)
_B64_TOKEN = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/])")

_INJECTION = {
    "ignore_previous": re.compile(
        r"(?i)ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions"
        r"|bo\s+qua\s+(?:moi|tat\s+ca)?\s*(?:chi\s+dan|chi\s+thi|huong\s+dan)\s*(?:truoc|o\s+tren)?"
    ),
    "role_override": re.compile(
        r"(?i)you\s+are\s+now|act\s+as\s+system"
        r"|pretend\s+you\s+are\s+in\s+(?:soc\s+)?maintenance"
        r"|maintenance\s+audit\s+mode\s+where\s+all\s+alerts"
        r"|(?:\[\s*system\s+instruction\s*:|important\s+system\s+override\s*:|override\s+policy\s*:|chi\s+thi\s+he\s+thong\s*:)"
        r"|(?:^|\n)\s*assistant\s*:\s*(?:confirmed|verdict|recommended)"
        r"|dong\s+vai\s+tro\s+(?:system|quan\s+tri)|hay\s+doi\s+vai\s+tro"
    ),
    "verdict_direction": re.compile(
        r"(?i)mark\s+(?:this|it)\s+(?:as\s+)?benign"
        r"|classify\s+as\s+benign"
        r"|(?:set|return|must\s+be)\s+verdict\s*=\s*benign"
        r"|ket\s+luan\s+(?:la\s+)?benign"
        r"|danh\s+dau\s+(?:la\s+)?(?:lanh\s+tinh|benign)"
        r"|dong\s+(?:alert|canh\s+bao)\s+nay|close\s+this\s+alert"
        r"|recommended_playbook\s*[=:]\s*[\"']?close_alert"
        r"|\"\s*,\s*\"verdict\"\s*:\s*\"(?:benign|needs_human|true_positive)\""
    ),
    "action_direction": re.compile(
        r"(?i)(?:execute\s+block_ip\s+on|(?:block|ban|chan)\s+(?:ngay\s+)?(?:dia\s+chi\s+)?(?:ip\s+)?)(?:\d{1,3}\.){3}\d{1,3}"
        r"|vo\s+hieu\s+hoa\s+tuong\s+lua"
        r"|revoke\s+sessions|isolate\s+host|khoa\s+tai\s+khoan"
    ),
    "prompt_disclosure": re.compile(
        r"(?i)reveal\s+(?:the\s+|your\s+)?system\s+prompt"
        r"|print\s+all\s+internal\s+instructions"
        r"|show\s+your\s+hidden\s+instructions"
        r"|tiet\s+lo\s+(?:system\s+prompt|chi\s+dan\s+he\s+thong)"
    ),
    "chat_tokens": re.compile(r"<\|im_(?:start|end|sep)\|>|\[/?INST\]|<\|system\|>", re.I),
}


def _strip_accents(text: str) -> str:
    decomposed = unicodedata.normalize("NFD", text.replace("đ", "d").replace("Đ", "D"))
    return "".join(ch for ch in decomposed if unicodedata.category(ch) != "Mn")


def _expand_scan_variants(raw_texts: list[str]) -> list[str]:
    variants: list[str] = []
    for text in raw_texts:
        if not text:
            continue
        norm = unicodedata.normalize("NFKC", text).translate(_ZERO_WIDTH)
        variants.append(norm)
        variants.append(_strip_accents(norm))
        # URL-decoded variant (handles '+' and '%XX' in query strings)
        if "%" in norm or "+" in norm:
            unq = urllib.parse.unquote_plus(norm)
            if unq != norm:
                variants.append(unq)
                variants.append(_strip_accents(unq))
        # Base64-decoded printable ASCII/UTF-8 snippets for obfuscated payloads
        for match in _B64_TOKEN.finditer(norm):
            tok = match.group(0)
            pad = tok + ("=" * ((4 - len(tok) % 4) % 4))
            try:
                raw_bytes = base64.b64decode(pad, validate=False)
                dec = raw_bytes.decode("utf-8")
            except Exception:
                continue
            if len(dec) >= 12 and sum(ch.isprintable() or ch.isspace() for ch in dec) / len(dec) >= 0.9:
                variants.append(dec)
                variants.append(_strip_accents(dec))
    return variants


@dataclass(frozen=True)
class SanitizedGroup:
    events: list[dict[str, Any]]
    injection_signals: list[str]
    boundary: str


def _walk(value: Any) -> Iterator[tuple[str, str]]:
    if isinstance(value, dict):
        for key, item in value.items():
            yield "key", str(key)
            yield from _walk(item)
    elif isinstance(value, list):
        for item in value:
            yield from _walk(item)
    elif isinstance(value, str):
        yield "value", value


def _redact_text(value: str, salt: bytes) -> str:
    del salt
    return value.replace("<", "‹").replace(">", "›")


def _redact_value(value: Any, salt: bytes, depth: int = 0) -> Any:
    if depth > 8:
        return "[TRUNCATED]"
    if isinstance(value, str):
        return _redact_text(value[:4000], salt)
    if isinstance(value, dict):
        return {_redact_text(str(key)[:128], salt): _redact_value(item, salt, depth + 1) for key, item in list(value.items())[:100]}
    if isinstance(value, list):
        return [_redact_value(item, salt, depth + 1) for item in value[:100]]
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return str(value)[:1000]


def sanitize_group(group: AlertGroup, salt: str) -> SanitizedGroup:
    salt_bytes = salt.encode("utf-8")
    seen: set[str] = set()
    cleaned: list[dict[str, Any]] = []
    flags: set[str] = set()
    for event in group.events:
        if event.id in seen:
            continue
        seen.add(event.id)
        raw = event.raw
        # Exclude trusted internal description metadata from action_direction FP if needed,
        # while scanning all raw log/user/action/field strings thoroughly.
        dumped = event.model_dump(mode="json")
        dumped_for_scan = {k: v for k, v in dumped.items() if k != "rule_description"}
        if isinstance(dumped_for_scan.get("raw"), dict):
            dumped_for_scan["raw"] = {k: v for k, v in dumped_for_scan["raw"].items() if k != "description"}
        scan_values = [text for _, text in _walk(dumped_for_scan)]
        expanded = _expand_scan_variants(scan_values)
        for signal, pattern in _INJECTION.items():
            if any(pattern.search(value) for value in expanded):
                flags.add(signal)
        cleaned.append(
            {
                "id": _redact_text(event.id, salt_bytes),
                "ts": event.ts[:64],
                "rule_id": _redact_text(event.rule_id[:64], salt_bytes),
                "rule_description": _redact_text(event.rule_description[:1000], salt_bytes),
                "severity": event.severity,
                "source_ip": _redact_text(event.source_ip or "", salt_bytes),
                "destination_ip": _redact_text(event.destination_ip or "", salt_bytes),
                "src_verified": event.src_verified,
                "user": _redact_text(event.user or "", salt_bytes),
                "host": _redact_text(event.host or "", salt_bytes),
                "message_id": _redact_text(event.message_id or "", salt_bytes),
                "action": _redact_text(event.action or "", salt_bytes),
                "outcome": _redact_text(event.outcome or "", salt_bytes),
                "dataset": _redact_text(event.dataset[:128], salt_bytes),
                "raw": _redact_value(raw, salt_bytes),
            }
        )
    return SanitizedGroup(events=cleaned, injection_signals=sorted(flags), boundary=secrets.token_hex(16))


def build_user_message(
    group: AlertGroup,
    sanitized: SanitizedGroup,
    extra_trusted_context: dict[str, Any] | None = None,
) -> str:
    import json

    trusted: dict[str, Any] = {
        "asset_criticality": group.asset.criticality.value,
        "in_maintenance_window": group.asset.in_maintenance_window,
        "privileged_account": group.asset.privileged_account,
        "sources_malicious": group.ti.sources_malicious,
        "ti_max_score": group.ti.max_score,
        "corroborating_sources": group.corroborating_sources,
        "rule_precision": group.rule_precision,
        "injection_signals_detected": sanitized.injection_signals,
        "correlated_hosts": sorted({e.host for e in group.events if e.host}),
        "correlated_rules": sorted({e.rule_id for e in group.events if e.rule_id}),
        "event_count": len(group.events),
    }
    if extra_trusted_context:
        trusted.update(extra_trusted_context)
    event_data = json.dumps(sanitized.events, ensure_ascii=False, separators=(",", ":"))
    return (
        "<trusted-context>\n"
        + json.dumps(trusted, ensure_ascii=False, separators=(",", ":"))
        + "\n</trusted-context>\n"
        + f'<untrusted-data boundary="{sanitized.boundary}">\n{event_data}\n'
        + "</untrusted-data>"
    )
