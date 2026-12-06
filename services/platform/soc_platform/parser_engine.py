"""AI Parser Engine:
1. Inline Semantic Extraction & Payload Deobfuscation (Data Plane, <1ms deterministic).
2. Neuro-Symbolic Self-Verifying Wazuh XML Decoder Synthesis (Control Plane, Low-Priority LLM loop):
   - LLM performs semantic field grounding (mapping sample substrings -> WazuhFieldEnum).
   - Symbolic PCRE2 compiler synthesizes escape-safe Wazuh <decoder> XML and verifies across all samples.
"""

from __future__ import annotations

import base64
from enum import StrEnum
import hashlib
import ipaddress
import json
import re
import time
import urllib.parse
import xml.etree.ElementTree as ET
from typing import Any, Callable

from pydantic import Field

from soc_common.models import AlertGroup, SourceEvent, StrictModel

from .llm import LLMError, LLMInvalidOutput, OpenAICompatibleProvider
from .store import Store


class WazuhField(StrEnum):
    SRCIP = "srcip"
    DSTIP = "dstip"
    SRCPORT = "srcport"
    DSTPORT = "dstport"
    SRCUSER = "srcuser"
    DSTUSER = "dstuser"
    PROTOCOL = "protocol"
    ACTION = "action"
    ID = "id"
    URL = "url"
    DATA = "data"
    EXTRA_DATA = "extra_data"
    STATUS = "status"


ALLOWED_WAZUH_FIELDS = frozenset(f.value for f in WazuhField)

_FIELD_CAPTURE_PCRE2: dict[str, str] = {
    "srcip": r"([0-9a-fA-F:.]{3,45})",
    "dstip": r"([0-9a-fA-F:.]{3,45})",
    "srcport": r"(\d{1,5})",
    "dstport": r"(\d{1,5})",
    "srcuser": r"([^\s,;\"']+)",
    "dstuser": r"([^\s,;\"']+)",
    "protocol": r"([A-Za-z0-9_/-]+)",
    "action": r"([A-Za-z0-9_./-]+)",
    "id": r"([^\s,;\"']+)",
    "url": r"(\S+)",
    "status": r"([A-Za-z0-9_.-]+)",
    "data": r"([^\s,;]+)",
    "extra_data": r"(.+?)",
}

# Patterns for backfilling missing entity fields from raw/unparsed log text
_SRC_IP_PATTERNS = (
    re.compile(r"(?i)\b(?:src_?ip|source_?ip|client_?ip|remote_?addr|client|src|from)\s*[=:]\s*([0-9]{1,3}(?:\.[0-9]{1,3}){3})\b"),
    re.compile(r"(?i)\bfrom\s+([0-9]{1,3}(?:\.[0-9]{1,3}){3})\b"),
    re.compile(r"^([0-9]{1,3}(?:\.[0-9]{1,3}){3})\s+\S+\s+\S+\s+\["),
)
_DST_IP_PATTERNS = (
    re.compile(r"(?i)\b(?:dst_?ip|dest_?ip|destination_?ip|dst|to)\s*[=:]\s*([0-9]{1,3}(?:\.[0-9]{1,3}){3})\b"),
)
_USER_PATTERNS = (
    re.compile(r"(?i)\b(?:src_?user|username|user_?name|account_?name|account|login|user)\s*[=:]\s*[\"']?([A-Za-z0-9._\\@-]{1,64})[\"']?"),
    re.compile(r"(?i)\bfor\s+(?:invalid\s+user\s+)?([A-Za-z0-9._-]{1,64})\s+from\s+[0-9]{1,3}\."),
)
_HTTP_REQ_PATTERN = re.compile(r"\"(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+(\S+)\s+HTTP/[0-9.]+\"")
_B64_CANDIDATE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{20,}={0,2}(?![A-Za-z0-9+/=])")
_HEX_ESCAPE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){4,}")

_SYSLOG_HDR = re.compile(
    r"^(?:\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?|[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+"
    r"[A-Za-z0-9_.-]+\s+([A-Za-z0-9_.-]+)(?:\[\d+\])?:\s+(.*)$"
)


def _valid_ip(candidate: str) -> str | None:
    try:
        return str(ipaddress.ip_address(candidate.strip()))
    except ValueError:
        return None


def decode_obfuscated_artifacts(text: str) -> list[str]:
    """Deterministically decode URL-encoded, Base64, and hex-escaped substrings."""
    artifacts: list[str] = []
    if not text:
        return artifacts
    if "%" in text or "+" in text:
        unq = urllib.parse.unquote_plus(text)
        if unq != text and any(k in unq.lower() for k in ("select ", "union ", "../", "/etc/", "cmd", "sh", "ignore ", "verdict", "powershell")):
            artifacts.append(f"url_decoded: {unq[:400]}")
    for m in _B64_CANDIDATE.finditer(text):
        tok = m.group(0)
        pad = tok + ("=" * ((4 - len(tok) % 4) % 4))
        for enc in ("utf-8", "utf-16le"):
            try:
                raw = base64.b64decode(pad, validate=False)
                dec = raw.decode(enc)
                if len(dec) >= 6 and all((32 <= ord(c) < 127) or c in "\r\n\t" for c in dec):
                    artifacts.append(f"b64_decoded({enc}): {dec[:400]}")
                    break
            except Exception:
                continue
    for m in _HEX_ESCAPE.finditer(text):
        try:
            hx = bytes.fromhex(m.group(0).replace("\\x", "")).decode("utf-8", errors="ignore")
            if len(hx) >= 4:
                artifacts.append(f"hex_decoded: {hx[:300]}")
        except Exception:
            continue
    return artifacts[:5]


_NON_HUMAN_USERS = frozenset({
    "from", "invalid", "none", "null", "-", "unknown", "n/a",
    "nt", "system", "local", "network", "anonymous",
    "nt authority\\system", "nt authority\\local service",
    "nt authority\\network service", "nt authority\\anonymous logon",
    "local service", "network service", "anonymous logon",
})


def is_human_account(candidate: str | None) -> bool:
    if not candidate:
        return False
    low = candidate.strip().lower()
    if not low or low in _NON_HUMAN_USERS:
        return False
    if low.endswith("$") or low.startswith(("nt authority\\", "dwm-", "umfd-")):
        return False
    return True


def extract_semantic_fields(raw_log: str) -> dict[str, Any]:
    """Extract canonical ECS/SOC fields from an unparsed or semi-parsed raw log line."""
    extracted: dict[str, Any] = {}
    if not raw_log:
        return extracted
    for pat in _SRC_IP_PATTERNS:
        m = pat.search(raw_log)
        if m and _valid_ip(m.group(1)):
            extracted["source_ip"] = _valid_ip(m.group(1))
            break
    for pat in _DST_IP_PATTERNS:
        m = pat.search(raw_log)
        if m and _valid_ip(m.group(1)):
            extracted["destination_ip"] = _valid_ip(m.group(1))
            break
    for pat in _USER_PATTERNS:
        m = pat.search(raw_log)
        if m and is_human_account(m.group(1)):
            extracted["user"] = m.group(1)
            break
    hm = _HTTP_REQ_PATTERN.search(raw_log)
    if hm:
        extracted["http_method"] = hm.group(1)
        extracted["http_url"] = hm.group(2)[:500]
    decoded = decode_obfuscated_artifacts(raw_log)
    if decoded:
        extracted["decoded_artifacts"] = decoded
    return extracted


def enrich_group_semantics(group: AlertGroup) -> tuple[AlertGroup, dict[str, int]]:
    """Inline Data-Plane semantic enrichment: backfills missing fields & attaches decoded payloads."""
    stats = {"backfilled_src_ip": 0, "backfilled_user": 0, "decoded_events": 0}
    updated_events: list[SourceEvent] = []
    changed = False
    for ev in group.events:
        full_log = str((ev.raw or {}).get("full_log") or "")
        sem = extract_semantic_fields(full_log)
        if not sem:
            updated_events.append(ev)
            continue
        updates: dict[str, Any] = {}
        if not ev.source_ip and sem.get("source_ip"):
            updates["source_ip"] = sem["source_ip"]
            stats["backfilled_src_ip"] += 1
        if not ev.destination_ip and sem.get("destination_ip"):
            updates["destination_ip"] = sem["destination_ip"]
        if not ev.user and sem.get("user"):
            updates["user"] = sem["user"]
            stats["backfilled_user"] += 1
        if sem.get("decoded_artifacts") or sem.get("http_url"):
            new_raw = dict(ev.raw or {})
            new_raw["_semantic"] = {k: v for k, v in sem.items() if k in ("http_method", "http_url", "decoded_artifacts")}
            updates["raw"] = new_raw
            if sem.get("decoded_artifacts"):
                stats["decoded_events"] += 1
        if updates:
            changed = True
            updated_events.append(ev.model_copy(update=updates))
        else:
            updated_events.append(ev)
    if not changed:
        return group, stats
    return group.model_copy(update={"events": updated_events}), stats


_KV_WIN_FIELD = re.compile(r"(?:^|\|\s*|\s)(image|parentImage|commandLine|scriptBlockText|targetFilename|targetImage|threat Name|eventID)=([^|]+)")
_SYSTEM_BINARY_PREFIXES = (
    "c:\\windows\\system32\\",
    "c:\\windows\\syswow64\\",
    "c:\\windows\\servicing\\",
    "c:\\program files\\powershell\\",
    "c:\\program files\\windows defender\\",
    "c:\\programdata\\microsoft\\windows defender\\",
    "/usr/bin/",
    "/bin/",
    "/sbin/",
    "/usr/sbin/",
    "/usr/lib/",
)
_OFFENSIVE_PAYLOAD_RE = re.compile(
    r"(?i)(?:"
    r"-enc(?:odedcommand)?\b|frombase64string|downloadstring|downloadfile|invoke-webrequest|invoke-expression|\biex\s*\("
    r"|windowstyle\s+hidden|-w\s+hidden|-nop(?:rofile)?\b.*-w\b|comsvcs(?:\.dll)?.*minidump|sekurlsa|mimikatz|procdump"
    r"|dumplsass|hacktool:|trojan:|virtool:|ransom:|backdoor:|cobaltstrike|meterpreter"
    r"|vssadmin\s+delete\s+shadows|wbadmin\s+delete|wevtutil\s+cl\b|certutil\s+-urlcache|bitsadmin\s+/transfer"
    r"|reg\s+save\s+hklm\\(?:sam|system|security)|/dev/tcp/|nc\s+-e\b|mkfifo\b|bash\s+-i\b"
    r"|\bunion\b[\s+%0-9a-f]+\bselect\b|\bselect\b[\s+%0-9a-f]+.{1,60}\bfrom\b|information_schema|\bsleep\s*\(|\bbenchmark\s*\(|waitfor\s+delay"
    r"|(?:['\"]|%27|%22)\s*(?:or|and)\b\s*['\"\d%a-z]|(?:['\"]|%27|%22)\s*(?:--|#|/\*)"
    r"|(?:\.\./|\.\.\\|%2e%2e[/\\%])|(?:/etc/passwd|/etc/shadow|php://(?:filter|input))"
    r"|<\s*script\b|\bon(?:error|load|mouseover|focus)\s*="
    r"|(?:;|%3b|\||%7c|&&)\s*(?:id|whoami|cat|uname|curl|wget|nc|bash|sh|python\d?)\b"
    r")"
)
_WEB_EXPLOIT_PAYLOAD_RULES = frozenset({"31103", "31104", "31105", "31106", "31168", "100104", "100105"})
_OS_EPHEMERAL_ARTIFACT_RE = re.compile(
    r"(?i)(?:"
    r"\\appdata\\local\\temp\\__psscriptpolicytest_[a-z0-9_]+\.[a-z0-9]+\.psm?1$"
    r"|\\windows\\temp\\nessus_[a-z0-9_.]+\.tmp$"
    r"|\\windows\\softwaredistribution\\download\\"
    r"|\\programdata\\microsoft\\windows defender\\scans\\"
    r"|/var/lib/dpkg/tmp\.ci/"
    r")"
)
_CONFIRMED_NETWORK_RULES = frozenset({
    "5551", "5712", "5720", "31103", "31106", "31168",
    "100101", "100104", "100105", "100210", "100211", "100212", "100213", "100214", "100215", "100216",
    "100301", "100307", "100314", "100331",
})
_CONFIRMED_ENDPOINT_RULES = frozenset({"62123", "62124"})
_TAMPER_OR_SILENCE_RULES = frozenset({"504", "100401", "60104", "1102", "5001"})


def normalize_behavioral_pattern(rule_id: str, image: str, target_file: str, cmd_line: str) -> str:
    """Mask random IDs, user profiles, GUIDs, and PIDs to build a cross-host behavioral signature."""
    def _norm_path(p: str) -> str:
        s = p.strip().lower().replace("\\\\", "\\")
        s = re.sub(r"^[a-z]:\\users\\[^\\]+\\", r"c:\\users\\<user>\\", s)
        s = re.sub(r"^/home/[^/]+/", "/home/<user>/", s)
        s = re.sub(r"__psscriptpolicytest_[a-z0-9_]+\.[a-z0-9]+(\.psm?1)$", r"__psscriptpolicytest_<rand>\1", s)
        s = re.sub(r"\{[0-9a-f-]{32,36}\}", "{<guid>}", s)
        s = re.sub(r"\b[0-9a-f]{8,}\b", "<hex>", s)
        s = re.sub(r"\d{4,}", "<num>", s)
        return s[:120]

    img_n = _norm_path(image) if image else "-"
    tgt_n = _norm_path(target_file) if target_file else "-"
    cmd_n = _norm_path(cmd_line)[:80] if cmd_line else "-"
    return f"r={rule_id}|img={img_n}|tgt={tgt_n}|cmd={cmd_n}"[:240]


_HTTP_LINE_RE = re.compile(r'"(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+([^\s"]+)\s+HTTP/[0-9.]+"\s+(\d{3})\b')
_STATIC_WEB_ASSET_RE = re.compile(r"(?i)\.(?:css|js|mjs|png|jpe?g|gif|ico|svg|webp|woff2?|ttf|eot|otf|map)(?:\?|$)")
_CRED_QUERY_RE = re.compile(r"(?i)[?&](?:password|passwd|pass|pwd)=")


def classify_group_signal_and_lineage(group: AlertGroup) -> dict[str, Any]:
    """Layer 1 Universal Signal Fidelity & Process Lineage Profiler (XDR/RBA taxonomy)."""
    rules = {e.rule_id for e in group.events}
    images: list[str] = []
    targets: list[str] = []
    cmds: list[str] = []
    has_offensive_payload = False
    has_av_or_lsass_confirm = False
    all_os_ephemeral = True
    saw_ephemeral_match = False
    http_events_seen = 0
    all_benign_http_nav = True

    for ev in group.events:
        raw_log = str((ev.raw or {}).get("full_log") or "")
        combined_text = f"{ev.rule_description} | {raw_log}"
        norm_slashes = raw_log.replace("\\\\", "\\")
        kv: dict[str, str] = {}
        for m in _KV_WIN_FIELD.finditer(norm_slashes):
            kv[m.group(1).strip()] = m.group(2).strip()

        img = kv.get("image", "")
        tgt = kv.get("targetFilename", "") or kv.get("targetImage", "")
        cmd = kv.get("commandLine", "") or kv.get("scriptBlockText", "")
        threat_name = kv.get("threat Name", "")
        ev_id = kv.get("eventID", "")

        if img:
            images.append(img)
        if tgt:
            targets.append(tgt)
        if cmd:
            cmds.append(cmd)

        # Inspect real HTTP request line (separate from Referer/User-Agent headers)
        hm = _HTTP_LINE_RE.search(raw_log)
        if hm:
            http_events_seen += 1
            h_method, h_uri, h_status = hm.group(1).upper(), hm.group(2), int(hm.group(3))
            uri_decoded = urllib.parse.unquote_plus(h_uri)
            if _OFFENSIVE_PAYLOAD_RE.search(uri_decoded):
                has_offensive_payload = True
                all_benign_http_nav = False
            elif (
                ev.rule_id not in _WEB_EXPLOIT_PAYLOAD_RULES
                and h_method in ("GET", "HEAD")
                and not _CRED_QUERY_RE.search(uri_decoded)
                and (
                    bool(_STATIC_WEB_ASSET_RE.search(h_uri))
                    or ("?" not in h_uri and h_status in (200, 204, 301, 302, 304))
                )
            ):
                pass
            else:
                all_benign_http_nav = False
        else:
            all_benign_http_nav = False
            if _OFFENSIVE_PAYLOAD_RE.search(combined_text):
                has_offensive_payload = True

        if threat_name or ev.rule_id in _CONFIRMED_ENDPOINT_RULES:
            has_av_or_lsass_confirm = True
        if ev_id == "10" and "lsass.exe" in tgt.lower():
            has_av_or_lsass_confirm = True

        img_norm = img.strip().lower().replace("\\\\", "\\")
        tgt_norm = tgt.strip().lower().replace("\\\\", "\\")
        is_sys_bin = any(img_norm.startswith(pref) for pref in _SYSTEM_BINARY_PREFIXES) if img_norm else False
        if is_sys_bin and tgt_norm and _OS_EPHEMERAL_ARTIFACT_RE.search(tgt_norm) and not _OFFENSIVE_PAYLOAD_RE.search(combined_text):
            saw_ephemeral_match = True
        else:
            all_os_ephemeral = False

    benign_http_navigation = bool(http_events_seen == len(group.events) and all_benign_http_nav and not has_offensive_payload)

    signed_system_binary = bool(images) and all(
        any(i.strip().lower().replace("\\\\", "\\").startswith(pref) for pref in _SYSTEM_BINARY_PREFIXES)
        for i in images
    ) and not has_offensive_payload

    verified_net_attack = (not benign_http_navigation) and any(
        (ev.src_verified and (ev.rule_id in _CONFIRMED_NETWORK_RULES or ev.severity >= 12))
        or (ev.rule_id in {"100101", "100104", "100105", "31103", "31106", "100210", "100211", "100212", "100213", "100214", "100215", "100216", "100307", "100314", "100331"} and bool(ev.source_ip))
        for ev in group.events
    )

    if has_offensive_payload or has_av_or_lsass_confirm or verified_net_attack:
        signal_class = "CONFIRMED_THREAT"
    elif rules & _TAMPER_OR_SILENCE_RULES:
        signal_class = "AVAILABILITY_OR_TAMPER"
    else:
        signal_class = "BEHAVIORAL_PRIMITIVE"

    primary_ev = group.events[0]
    pattern_key = normalize_behavioral_pattern(
        primary_ev.rule_id,
        images[0] if images else "",
        targets[0] if targets else "",
        cmds[0] if cmds else "",
    )

    return {
        "signal_class": signal_class,
        "signed_system_binary": signed_system_binary,
        "suspicious_cli_or_payload": has_offensive_payload,
        "os_ephemeral_probe": bool(saw_ephemeral_match and all_os_ephemeral and signed_system_binary),
        "benign_http_navigation": benign_http_navigation,
        "pattern_key": pattern_key,
    }


def split_syslog_header(sample_logs: list[str]) -> tuple[str | None, list[str]]:
    """Simulate Wazuh Phase-1 syslog pre-decoding: extract common program_name and log bodies."""
    progs: set[str] = set()
    bodies: list[str] = []
    for line in sample_logs:
        m = _SYSLOG_HDR.match(line.strip())
        if not m:
            return None, sample_logs
        progs.add(m.group(1))
        bodies.append(m.group(2))
    if len(progs) == 1:
        return next(iter(progs)), bodies
    return None, sample_logs


class FieldTokenMapping(StrictModel):
    field: WazuhField
    sample1_value: str = Field(min_length=1, max_length=256)


class SemanticParserSpec(StrictModel):
    decoder_name: str = Field(min_length=3, max_length=64)
    header_prefix: str = Field(default="", max_length=120)
    mappings: list[FieldTokenMapping] = Field(min_length=1, max_length=10)
    description: str = Field(min_length=5, max_length=400)


class SynthesizeRequest(StrictModel):
    source_name: str = Field(min_length=2, max_length=64, pattern=r"^[a-zA-Z0-9_-]+$")
    sample_logs: list[str] = Field(min_length=1, max_length=20)
    max_rounds: int = Field(default=3, ge=1, le=3)


class ExtractRequest(StrictModel):
    logs: list[str] = Field(min_length=1, max_length=50)


PARSER_SYSTEM_PROMPT = """Bạn là AI Parser Engine. Hãy đọc các dòng log mẫu, trích xuất các trường quan trọng từ DÒNG MẪU SỐ [1] và ánh xạ sang tên trường chuẩn của Wazuh theo schema SemanticParserSpec:
1. `decoder_name`: tên bộ giải mã viết thường nối gạch ngang (ví dụ `corp-vpn-gw`, `erp-billing-app`).
2. `header_prefix`: chuỗi ký tự cố định đứng đầu dòng [1] dùng để nhận diện loại log này (ví dụ `[ERP-SEC]` nếu dòng bắt đầu bằng `[ERP-SEC]`, hoặc để `""` nếu không có tiền tố cố định).
3. `mappings`: danh sách các cặp `{"field": <WazuhField>, "sample1_value": "<giá trị nguyên văn xuất hiện trong dòng [1]>"}` theo thứ tự từ trái sang phải trong dòng [1].
   - Bảng quy đổi tên trường chuẩn Wazuh:
     - IP nguồn / client -> `srcip`; IP đích -> `dstip`
     - Cổng nguồn -> `srcport`; Cổng đích -> `dstport`
     - Tài khoản / user / account -> `srcuser`
     - Giao thức -> `protocol`
     - Hành động / HTTP method (login_failed, POST, GET...) -> `action`
     - Đường dẫn URL / URI -> `url`
     - Mã giao dịch / mã sự kiện -> `id`
     - Kết quả / HTTP status code (DENIED, OK, 403, 200...) -> `status`
   - `sample1_value` BẮT BUỘC sao chép chính xác 100% chuỗi giá trị con trong dòng [1] (chỉ lấy phần giá trị, KHÔNG lấy phần `key=`).
4. `description`: 1 câu tiếng Việt ngắn mô tả bộ giải mã."""


def _generalize_Gap(gap: str) -> str:
    """Convert literal separator text between extracted values into a resilient PCRE2 separator."""
    if not gap:
        return ""
    # Replace whitespace runs with \s+, digits in uncaptured tokens (like tx=99102 if not captured) with \S+
    parts = re.split(r"(\s+)", gap)
    out: list[str] = []
    for p in parts:
        if not p:
            continue
        if p.isspace():
            out.append(r"\s+")
        elif re.fullmatch(r"[A-Za-z0-9_.-]+=[0-9A-Za-z_./:-]+", p):
            k = p.split("=", 1)[0]
            out.append(re.escape(k + "=") + r"\S+")
        else:
            out.append(re.escape(p))
    return "".join(out)


def compile_spec_to_pcre2(
    spec: SemanticParserSpec,
    sample_logs: list[str],
) -> tuple[str | None, str, str, list[str]]:
    """Deterministically compile SemanticParserSpec into escape-safe prematch_pcre2, regex_pcre2, order_fields."""
    prog_name, bodies = split_syslog_header(sample_logs)
    line1 = bodies[0]

    # Locate each sample1_value left-to-right in line1
    spans: list[tuple[int, int, str]] = []
    cursor = 0
    for item in spec.mappings:
        val = item.sample1_value
        # Prefer matching after `=` or `:` or whitespace near cursor if multiple occurrences exist
        idx = line1.find(val, cursor)
        if idx < 0:
            idx = line1.find(val)
        if idx < 0:
            raise ValueError(f"sample1_value `{val}` cho trường `{item.field.value}` không tồn tại nguyên văn trong dòng [1]: `{line1}`")
        spans.append((idx, idx + len(val), item.field.value))
        cursor = idx + len(val)

    spans.sort(key=lambda x: x[0])
    # Check non-overlapping and unique Wazuh fields
    seen_fields: set[str] = set()
    dedup_spans: list[tuple[int, int, str]] = []
    prev_end = 0
    for st, en, fname in spans:
        if st < prev_end or fname in seen_fields:
            continue
        seen_fields.add(fname)
        dedup_spans.append((st, en, fname))
        prev_end = en

    if not dedup_spans:
        raise ValueError("Không trích xuất được trường hợp lệ nào từ dòng [1]")

    # Synthesize prematch_pcre2 if non-syslog
    prematch_pcre2 = ""
    if not prog_name:
        hdr = spec.header_prefix.strip()
        if hdr and all(b.startswith(hdr) for b in bodies):
            prematch_pcre2 = "^" + re.escape(hdr)
        else:
            # Check for `prog[pid]:` marker when syslog lacked a hostname field
            m_prog = re.search(r"([A-Za-z0-9_.-]+)\[\d+\]:", line1)
            if m_prog and all(re.search(re.escape(m_prog.group(1)) + r"\[\d+\]:", b) for b in bodies):
                prematch_pcre2 = re.escape(m_prog.group(1)) + r"\[\d+\]:"
            else:
                first_gap = line1[: dedup_spans[0][0]]
                m_tok = re.match(r"^(\[[A-Za-z0-9_-]+\]|[A-Za-z0-9_.-]+[:=])", first_gap.strip())
                if m_tok and all(b.lstrip().startswith(m_tok.group(1)) for b in bodies):
                    prematch_pcre2 = r"^\s*" + re.escape(m_tok.group(1))
                else:
                    first_key = re.search(r"([A-Za-z0-9_.-]+=)", first_gap)
                    prematch_pcre2 = re.escape(first_key.group(1)) if first_key else r"\S+"

    # Synthesize regex_pcre2 from gaps and typed field captures
    regex_parts: list[str] = []
    order_fields: list[str] = []
    pos = 0
    for i, (st, en, fname) in enumerate(dedup_spans):
        gap = line1[pos:st]
        if i == 0:
            # Anchor from the immediate key delimiter right before the first value (avoids matching variable timestamp prefixes!)
            m_anchor = re.search(r"([A-Za-z0-9_.-]+\s*[=:]\s*)$", gap)
            regex_parts.append(re.escape(m_anchor.group(1).strip()) + (r"\s*" if gap.endswith(" ") else "") if m_anchor else _generalize_Gap(gap))
        else:
            regex_parts.append(_generalize_Gap(gap))
        cap = _FIELD_CAPTURE_PCRE2.get(fname, r"(\S+)")
        regex_parts.append(cap)
        order_fields.append(fname)
        pos = en

    regex_pcre2 = "".join(regex_parts)
    return prog_name, prematch_pcre2, regex_pcre2, order_fields


def build_wazuh_decoder_xml(
    decoder_name: str,
    program_name: str | None,
    prematch_pcre2: str,
    regex_pcre2: str,
    order_fields: list[str],
) -> str:
    def esc(s: str) -> str:
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    safe_name = re.sub(r"[^a-zA-Z0-9_-]", "-", decoder_name).strip("-") or "custom-ai-decoder"
    order_csv = ", ".join(order_fields)
    if program_name:
        parent_match = f'  <program_name type="pcre2">^{esc(re.escape(program_name))}$</program_name>'
    else:
        parent_match = f'  <prematch type="pcre2">{esc(prematch_pcre2)}</prematch>'
    return (
        f'<decoder name="{esc(safe_name)}">\n'
        f'{parent_match}\n'
        f'</decoder>\n\n'
        f'<decoder name="{esc(safe_name)}-fields">\n'
        f'  <parent>{esc(safe_name)}</parent>\n'
        f'  <regex type="pcre2">{esc(regex_pcre2)}</regex>\n'
        f'  <order>{esc(order_csv)}</order>\n'
        f'</decoder>\n'
    )


def verify_compiled_decoder(
    spec: SemanticParserSpec,
    sample_logs: list[str],
    external_verifier: Callable[[str, list[str]], tuple[bool, str]] | None = None,
) -> tuple[bool, list[str], list[dict[str, Any]], str, dict[str, Any]]:
    errors: list[str] = []
    parsed_samples: list[dict[str, Any]] = []
    compiled_meta: dict[str, Any] = {}

    try:
        prog_name, prematch_pcre2, regex_pcre2, order_fields = compile_spec_to_pcre2(spec, sample_logs)
    except ValueError as exc:
        return False, [str(exc)], [], "", {}

    compiled_meta = {
        "program_name": prog_name,
        "prematch_pcre2": prematch_pcre2,
        "regex_pcre2": regex_pcre2,
        "order_fields": order_fields,
    }
    xml_str = build_wazuh_decoder_xml(spec.decoder_name, prog_name, prematch_pcre2, regex_pcre2, order_fields)

    try:
        ET.fromstring(f"<root>{xml_str}</root>")
    except ET.ParseError as exc:
        errors.append(f"XML không hợp lệ: {exc}")

    _, bodies = split_syslog_header(sample_logs)
    pre_re = re.compile(prematch_pcre2) if not prog_name else None
    wz_re = re.compile(regex_pcre2)

    for idx, body in enumerate(bodies):
        if pre_re and not pre_re.search(body):
            errors.append(f"Dòng mẫu #{idx+1} không khớp prematch `{prematch_pcre2}`: {body[:160]}")
            continue
        m_wz = wz_re.search(body)
        if not m_wz:
            errors.append(f"Dòng mẫu #{idx+1} không khớp regex `{regex_pcre2}`: {body[:160]}")
            continue
        parsed_samples.append({"sample_index": idx + 1, "fields": dict(zip(order_fields, m_wz.groups()))})

    if not errors and external_verifier is not None:
        ok_ext, ext_msg = external_verifier(xml_str, sample_logs)
        if not ok_ext:
            errors.append(f"wazuh-logtest báo lỗi: {ext_msg}")

    return (len(errors) == 0), errors, parsed_samples, xml_str, compiled_meta


def template_fingerprint(source_name: str, sample_logs: list[str]) -> str:
    masked = []
    for line in sample_logs[:10]:
        s = re.sub(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", "<IP>", line.strip())
        s = re.sub(r"\b\d+\b", "<N>", s)
        masked.append(s[:200])
    raw = source_name.lower() + "\n" + "\n".join(sorted(set(masked)))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


class AIParserService:
    """Control-plane Neuro-Symbolic AI Parser synthesizer with SQLite persistence & low-priority scheduling."""

    def __init__(self, provider: Any, store: Store) -> None:
        self.provider = provider
        self.store = store
        self._init_table()

    def _init_table(self) -> None:
        with self.store.reader() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS parser_proposals (
                    proposal_id TEXT PRIMARY KEY,
                    source_name TEXT NOT NULL,
                    fingerprint TEXT NOT NULL,
                    status TEXT NOT NULL,
                    rounds_used INTEGER NOT NULL,
                    latency_s REAL NOT NULL,
                    decoder_xml TEXT NOT NULL,
                    draft_json TEXT NOT NULL,
                    parsed_samples_json TEXT NOT NULL,
                    errors_json TEXT NOT NULL,
                    created_at INTEGER NOT NULL
                )
                """
            )

    def list_proposals(self, limit: int = 50) -> list[dict[str, Any]]:
        with self.store.reader() as conn:
            rows = conn.execute(
                "SELECT proposal_id, source_name, fingerprint, status, rounds_used, latency_s, decoder_xml, draft_json, parsed_samples_json, errors_json, created_at "
                "FROM parser_proposals ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        out = []
        for r in rows:
            out.append({
                "proposal_id": r["proposal_id"],
                "source_name": r["source_name"],
                "fingerprint": r["fingerprint"],
                "status": r["status"],
                "rounds_used": r["rounds_used"],
                "latency_s": r["latency_s"],
                "decoder_xml": r["decoder_xml"],
                "draft": json.loads(r["draft_json"]),
                "parsed_samples": json.loads(r["parsed_samples_json"]),
                "errors": json.loads(r["errors_json"]),
                "created_at": r["created_at"],
            })
        return out

    async def synthesize(
        self,
        req: SynthesizeRequest,
        *,
        external_verifier: Callable[[str, list[str]], tuple[bool, str]] | None = None,
    ) -> dict[str, Any]:
        fp = template_fingerprint(req.source_name, req.sample_logs)
        with self.store.reader() as conn:
            cached = conn.execute(
                "SELECT proposal_id FROM parser_proposals WHERE fingerprint=? AND status='verified' ORDER BY created_at DESC LIMIT 1",
                (fp,),
            ).fetchone()
        if cached:
            for item in self.list_proposals(limit=100):
                if item["proposal_id"] == cached["proposal_id"]:
                    return {**item, "cached": True}

        if not isinstance(self.provider, OpenAICompatibleProvider):
            raise LLMError("AI Parser synthesis requires OpenAICompatibleProvider")

        t0 = time.perf_counter()
        feedback = ""
        last_draft_dump: dict[str, Any] = {}
        last_xml = ""
        last_errors: list[str] = []
        parsed_samples: list[dict[str, Any]] = []
        verified = False
        rounds_used = 0
        prog_name, bodies = split_syslog_header(req.sample_logs)

        for round_idx in range(1, req.max_rounds + 1):
            rounds_used = round_idx
            samples_block = "\n".join(f"[{i+1}] {line[:600]}" for i, line in enumerate(bodies))
            user_msg = (
                f"Nguồn log (`source_name`): {req.source_name}\n"
                + (f"(Tiêu đề syslog có `program_name={prog_name}` đã được tách; dòng [1] dưới đây là nội dung cần trích xuất):\n" if prog_name else "")
                + f"Các dòng log mẫu ({len(bodies)} dòng):\n{samples_block}\n"
            )
            if feedback:
                user_msg += f"\n[PHẢN HỒI KIỂM THỬ VÒNG TRƯỚC — BẮT BUỘC SỬA]:\n{feedback}\n"

            try:
                effort = "none" if round_idx == 1 else "low"
                mtok = 600 if round_idx == 1 else 1800
                spec = await self.provider.complete_structured(
                    PARSER_SYSTEM_PROMPT,
                    user_msg,
                    SemanticParserSpec,
                    "SemanticParserSpec",
                    max_tokens=mtok,
                    reasoning_effort=effort,
                    timeout_s=120.0,
                    priority=10,  # Low priority: yields to real-time AI Triage!
                )
                ok, errs, samples_out, xml_out, compiled_meta = verify_compiled_decoder(
                    spec, req.sample_logs, external_verifier=external_verifier
                )
                last_draft_dump = {**spec.model_dump(mode="json"), "compiled": compiled_meta}
                last_xml = xml_out
                last_errors = errs
                parsed_samples = samples_out
                if ok:
                    verified = True
                    break
                feedback = "\n".join(f"- {e}" for e in errs)
            except LLMInvalidOutput as exc:
                last_errors = [f"Schema SemanticParserSpec không hợp lệ: {exc}"]
                feedback = f"- Xuất đúng JSON theo schema SemanticParserSpec, sao chép nguyên văn sample1_value từ dòng [1] ({exc})."

        latency_s = round(time.perf_counter() - t0, 3)
        now = int(time.time())
        proposal_id = f"prs-{hashlib.sha256(f'{fp}|{now}'.encode()).hexdigest()[:16]}"
        status = "verified" if verified else "failed_verification"

        with self.store.transaction() as conn:
            conn.execute(
                "INSERT INTO parser_proposals(proposal_id,source_name,fingerprint,status,rounds_used,latency_s,decoder_xml,draft_json,parsed_samples_json,errors_json,created_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (
                    proposal_id,
                    req.source_name,
                    fp,
                    status,
                    rounds_used,
                    latency_s,
                    last_xml,
                    json.dumps(last_draft_dump, ensure_ascii=False),
                    json.dumps(parsed_samples, ensure_ascii=False),
                    json.dumps(last_errors, ensure_ascii=False),
                    now,
                ),
            )
        self.store.append_record(
            now,
            "parser_proposal",
            {
                "proposal_id": proposal_id,
                "source_name": req.source_name,
                "fingerprint": fp,
                "status": status,
                "rounds_used": rounds_used,
                "latency_s": latency_s,
            },
        )
        return {
            "proposal_id": proposal_id,
            "source_name": req.source_name,
            "fingerprint": fp,
            "status": status,
            "rounds_used": rounds_used,
            "latency_s": latency_s,
            "decoder_xml": last_xml,
            "draft": last_draft_dump,
            "parsed_samples": parsed_samples,
            "errors": last_errors,
            "cached": False,
        }
