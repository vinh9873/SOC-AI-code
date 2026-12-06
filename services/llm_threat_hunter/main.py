#!/usr/bin/env python3
"""
Standalone Scheduled LLM Threat Hunter (OpenSearch -> Workflow-Bridge -> SOC-API LLM).

Non-intrusive sidecar service that periodically aggregates low-severity raw logs
(e.g., Wazuh Level 1 pfSense filterlog pass events in wazuh-archives-4.x-*) that
do NOT trigger static Wazuh detection rules, detects anomalous outbound flows from
protected server assets (such as Database Server 10.10.20.20), and submits them
to workflow-bridge (/v1/triage-case) for contextual LLM (qwen3:8b) triage, TheHive
case creation, and email notification.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import logging
import os
import signal
import ssl
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO"),
    format="%(asctime)s %(levelname)s [llm-threat-hunter] %(message)s",
)
LOG = logging.getLogger("llm_threat_hunter")

STOP = False


def _handle_stop(signum: int, _frame: Any) -> None:
    global STOP
    LOG.info("Received signal %s, shutting down gracefully...", signum)
    STOP = True


signal.signal(signal.SIGTERM, _handle_stop)
signal.signal(signal.SIGINT, _handle_stop)

# Configuration (all configurable via environment variables)
OPENSEARCH_URL = os.getenv("OPENSEARCH_URL", "https://wazuh.indexer:9200").rstrip("/")
OPENSEARCH_USER = os.getenv("OPENSEARCH_USER", "admin")
OPENSEARCH_PASS = os.getenv("OPENSEARCH_PASS", "SecretPassword")
OPENSEARCH_INDICES = os.getenv("OPENSEARCH_INDICES", "wazuh-archives-4.x-*,wazuh-alerts-4.x-*")

BRIDGE_URL = os.getenv("BRIDGE_URL", "http://workflow-bridge:8090").rstrip("/")
WORKFLOW_KEY = os.getenv("SOC_WORKFLOW_KEY", "")

HUNT_INTERVAL_SEC = int(os.getenv("HUNT_INTERVAL_SEC", "30"))
HUNT_LOOKBACK_MIN = int(os.getenv("HUNT_LOOKBACK_MIN", "15"))
DEDUP_BUCKET_SEC = int(os.getenv("DEDUP_BUCKET_SEC", "900"))
STATE_FILE = Path(os.getenv("STATE_FILE", "/state/hunter_state.json"))

# Protected server assets whose unexpected outbound flows are hunted
SENSITIVE_ASSETS: dict[str, str] = {
    "10.10.20.20": "dataserver",
    "10.10.20.10": "DC01",
}

# Baseline management/infrastructure destinations & ports allowed without hunting
BASELINE_ALLOWED_DST_IPS = {
    "10.10.40.20",  # SOC-VM-0 (Wazuh manager / telemetry)
    "10.10.20.10",  # DC01 (AD / DNS / NTP)
    "10.10.20.1",   # VLAN gateway
    "10.10.40.1",   # pfSense
}
BASELINE_ALLOWED_PORTS = {53, 88, 123, 389, 445, 636, 1514, 1515, 3268, 3269}

SSL_CTX = ssl._create_unverified_context()


def _load_state() -> dict[str, float]:
    if not STATE_FILE.exists():
        return {}
    try:
        data = json.loads(STATE_FILE.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            now = time.time()
            # Prune entries older than 24h
            return {k: float(v) for k, v in data.items() if now - float(v) < 86400}
    except Exception as exc:
        LOG.warning("Failed to load state file %s: %s", STATE_FILE, exc)
    return {}


def _save_state(state: dict[str, float]) -> None:
    try:
        STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
        tmp = STATE_FILE.with_suffix(".tmp")
        tmp.write_text(json.dumps(state, indent=2), encoding="utf-8")
        tmp.replace(STATE_FILE)
    except Exception as exc:
        LOG.warning("Failed to save state file %s: %s", STATE_FILE, exc)


def _os_search(body: dict[str, Any]) -> dict[str, Any]:
    url = f"{OPENSEARCH_URL}/{OPENSEARCH_INDICES}/_search"
    tok = base64.b64encode(f"{OPENSEARCH_USER}:{OPENSEARCH_PASS}".encode("utf-8")).decode("ascii")
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Basic {tok}",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, context=SSL_CTX, timeout=15) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _is_anomalous_outbound(src_ip: str, dst_ip: str, dst_port: int) -> bool:
    if src_ip not in SENSITIVE_ASSETS:
        return False
    if not dst_ip or dst_ip == src_ip:
        return False
    if dst_ip in BASELINE_ALLOWED_DST_IPS:
        return False
    if dst_port in BASELINE_ALLOWED_PORTS:
        return False
    # Ignore multicast / broadcast / link-local
    try:
        ip_obj = ipaddress.ip_address(dst_ip)
        if ip_obj.is_multicast or ip_obj.is_loopback or ip_obj.is_link_local:
            return False
        # Specifically hunt unexpected outbound flows from protected DB/DC to LAN (10.10.30.0/24),
        # DMZ (10.10.50.0/24), or external non-baseline destinations
        if src_ip == "10.10.20.20":
            # Database server should NOT initiate outbound connections to LAN/WAN/unusual ports
            return True
        if src_ip == "10.10.20.10":
            # DC01 initiating outbound to non-standard high ports (e.g., 8000, 4444, 8080, 9001) on LAN
            return dst_ip.startswith("10.10.30.") and dst_port in {8000, 8080, 8443, 4444, 9001, 9999}
    except ValueError:
        return False
    return False


def _query_recent_outbound_flows() -> list[dict[str, Any]]:
    """
    Query OpenSearch (including Level-1 raw logs in wazuh-archives-4.x-*) for
    outbound pfSense filterlog pass events initiated by sensitive server assets.
    """
    query = {
        "size": 0,
        "query": {
            "bool": {
                "filter": [
                    {"range": {"@timestamp": {"gte": f"now-{HUNT_LOOKBACK_MIN}m", "lte": "now"}}},
                    {"term": {"decoder.name": "pfsense-filterlog"}},
                    {"terms": {"data.action": ["pass", "block"]}},
                    {"terms": {"data.srcip": list(SENSITIVE_ASSETS.keys())}},
                ]
            }
        },
        "aggs": {
            "by_src": {
                "terms": {"field": "data.srcip", "size": 10},
                "aggs": {
                    "by_dst": {
                        "terms": {"field": "data.dstip", "size": 25},
                        "aggs": {
                            "by_port": {
                                "terms": {"field": "data.dstport", "size": 25},
                                "aggs": {
                                    "latest_doc": {
                                        "top_hits": {
                                            "size": 1,
                                            "sort": [{"@timestamp": {"order": "desc"}}],
                                            "_source": [
                                                "@timestamp",
                                                "timestamp",
                                                "full_log",
                                                "data",
                                                "rule",
                                                "agent",
                                            ],
                                        }
                                    }
                                },
                            }
                        },
                    }
                },
            }
        },
    }
    res = _os_search(query)
    findings: list[dict[str, Any]] = []
    for src_b in res.get("aggregations", {}).get("by_src", {}).get("buckets", []):
        src_ip = str(src_b.get("key") or "")
        for dst_b in src_b.get("by_dst", {}).get("buckets", []):
            dst_ip = str(dst_b.get("key") or "")
            for port_b in dst_b.get("by_port", {}).get("buckets", []):
                port_raw = port_b.get("key")
                try:
                    dst_port = int(port_raw)
                except (TypeError, ValueError):
                    continue
                if not _is_anomalous_outbound(src_ip, dst_ip, dst_port):
                    continue
                hits = port_b.get("latest_doc", {}).get("hits", {}).get("hits", [])
                if not hits:
                    continue
                top_hit = hits[0]
                src_doc = top_hit.get("_source", {})
                findings.append(
                    {
                        "index": top_hit.get("_index", "wazuh-archives-4.x"),
                        "doc_id": top_hit.get("_id", ""),
                        "src_ip": src_ip,
                        "src_host": SENSITIVE_ASSETS.get(src_ip, src_ip),
                        "dst_ip": dst_ip,
                        "dst_port": dst_port,
                        "protocol": str((src_doc.get("data") or {}).get("protocol") or "tcp"),
                        "fw_action": str((src_doc.get("data") or {}).get("action") or "pass"),
                        "flow_count": int(port_b.get("doc_count") or 1),
                        "ts": src_doc.get("@timestamp")
                        or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                        "full_log": str(src_doc.get("full_log") or ""),
                        "orig_rule_id": str((src_doc.get("rule") or {}).get("id") or "100311"),
                        "orig_rule_level": int((src_doc.get("rule") or {}).get("level") or 1),
                    }
                )
    return findings


def _submit_to_bridge(finding: dict[str, Any], bucket_id: int) -> dict[str, Any]:
    sig = f"hunt:{finding['src_ip']}:{finding['dst_ip']}:{finding['dst_port']}:{bucket_id}"
    group_id = "hunt-" + hashlib.sha256(sig.encode("utf-8")).hexdigest()[:32]
    src_host = finding["src_host"]
    src_ip = finding["src_ip"]
    dst_ip = finding["dst_ip"]
    dst_port = finding["dst_port"]
    proto = finding["protocol"]
    fw_action = finding.get("fw_action", "pass")
    flow_count = finding["flow_count"]

    description = (
        f"[LLM Threat Hunt — No Wazuh Rule] Anomalous outbound {proto.upper()} attempt from protected "
        f"server {src_host} ({src_ip}) to {dst_ip}:{dst_port} ({flow_count} flow(s), "
        f"raw pfSense filterlog action={fw_action}, original Wazuh rule {finding['orig_rule_id']} level {finding['orig_rule_level']}) "
        f"— potential data exfiltration"
    )

    enriched_log = (
        f"{finding['full_log']} | "
        f"threat_hunt_summary=Protected server {src_host} ({src_ip}) initiated unexpected outbound "
        f"{proto.upper()} connection to {dst_ip}:{dst_port} (count={flow_count}, firewall_action={fw_action}, "
        f"source_index={finding['index']}, orig_rule={finding['orig_rule_id']}, orig_level={finding['orig_rule_level']}, "
        f"note=Detected via Scheduled OpenSearch Threat Hunting without static Wazuh detection rule)"
    )

    payload = {
        "group_id": group_id,
        "corroborating_sources": 2,
        "rule_precision": 0.85,
        "events": [
            {
                "id": f"oshunt-{finding['doc_id'] or group_id[:16]}",
                "ts": finding["ts"],
                "rule_id": "llm-hunt-db-exfil",
                "rule_description": description,
                "severity": 10,
                "source_ip": src_ip,
                "destination_ip": dst_ip,
                "src_verified": True,
                "user": None,
                "host": src_host,
                "action": "outbound_exfil_candidate",
                "outcome": fw_action,
                "dataset": "opensearch.llm_threat_hunt",
                "raw": {
                    "full_log": enriched_log,
                    "hunter_context": {
                        "detection_mode": "scheduled_opensearch_llm_hunt_no_wazuh_rule",
                        "source_index": finding["index"],
                        "original_rule_id": finding["orig_rule_id"],
                        "original_rule_level": finding["orig_rule_level"],
                        "src_ip": src_ip,
                        "src_host": src_host,
                        "dst_ip": dst_ip,
                        "dst_port": dst_port,
                        "protocol": proto,
                        "flow_count": flow_count,
                    },
                },
            }
        ],
    }

    req = urllib.request.Request(
        f"{BRIDGE_URL}/v1/triage-case",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "X-SOC-Workflow-Key": WORKFLOW_KEY,
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=120) as resp:
        return json.loads(resp.read().decode("utf-8"))


def run_hunt_cycle(state: dict[str, float]) -> int:
    findings = _query_recent_outbound_flows()
    if not findings:
        LOG.info("Hunt cycle complete: 0 anomalous outbound flows in last %dm", HUNT_LOOKBACK_MIN)
        return 0

    now = time.time()
    bucket_id = int(now // DEDUP_BUCKET_SEC)
    submitted = 0
    for f in findings:
        dedup_key = f"{f['src_ip']}->{f['dst_ip']}:{f['dst_port']}@{bucket_id}"
        if dedup_key in state:
            LOG.debug("Skipping already hunted flow %s", dedup_key)
            continue
        LOG.info(
            "Anomalous outbound flow found (no Wazuh rule, orig=%s lvl=%s): %s (%s) -> %s:%s (%s, count=%d)",
            f["orig_rule_id"],
            f["orig_rule_level"],
            f["src_host"],
            f["src_ip"],
            f["dst_ip"],
            f["dst_port"],
            f["protocol"],
            f["flow_count"],
        )
        try:
            res = _submit_to_bridge(f, bucket_id)
            verdict_obj = res.get("verdict") or {}
            LOG.info(
                "LLM Triage completed: group=%s case_id=%s route=%s risk=%s verdict=%s category=%s",
                res.get("group_id"),
                res.get("case_id"),
                res.get("route"),
                res.get("risk_score"),
                verdict_obj.get("verdict") if isinstance(verdict_obj, dict) else verdict_obj,
                verdict_obj.get("category") if isinstance(verdict_obj, dict) else None,
            )
            state[dedup_key] = now
            _save_state(state)
            submitted += 1
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="ignore")[:300]
            LOG.error("Bridge HTTP error %s for %s: %s", exc.code, dedup_key, body)
        except Exception as exc:
            LOG.error("Failed to submit %s to bridge: %s", dedup_key, exc)
    return submitted


def main() -> None:
    if not WORKFLOW_KEY:
        raise RuntimeError("SOC_WORKFLOW_KEY environment variable is required")
    LOG.info(
        "Starting Scheduled LLM Threat Hunter (interval=%ds, lookback=%dm, indices=%s, assets=%s)",
        HUNT_INTERVAL_SEC,
        HUNT_LOOKBACK_MIN,
        OPENSEARCH_INDICES,
        list(SENSITIVE_ASSETS.keys()),
    )
    state = _load_state()
    while not STOP:
        try:
            run_hunt_cycle(state)
        except Exception as exc:
            LOG.error("Hunt cycle error: %s", exc)
        for _ in range(HUNT_INTERVAL_SEC):
            if STOP:
                break
            time.sleep(1)
    LOG.info("LLM Threat Hunter stopped cleanly.")


if __name__ == "__main__":
    main()
