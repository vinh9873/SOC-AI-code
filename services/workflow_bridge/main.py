"""Small authenticated adapter between Shuffle workers and lab services.

The worker bridge can reach this container through the host's docker0 address.
TheHive, Cortex, and SOC credentials remain inside this container, never in Shuffle nodes.
"""

from __future__ import annotations

import base64
import copy
import hmac
import hashlib
import http.cookiejar
import ipaddress
import json
import logging
import os
import re
import socket
import sqlite3
import ssl
import threading
import time
import urllib.error
import urllib.request
import urllib.parse
import secrets
from http import cookies
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Iterator

from oncall.main import send_gmail_smtp, send_workflow_email
from ldap3 import Connection, Server, Tls
try:
    from ldap3 import SUBTREE
except ImportError:
    SUBTREE = "SUBTREE"

try:
    from workflow_bridge.ui import DASHBOARD_HTML
except ImportError:
    try:
        from .ui import DASHBOARD_HTML
    except ImportError:
        DASHBOARD_HTML = ""


MAX_BODY = 1024 * 1024
DB_PATH = Path(os.environ.get("SOC_WORKFLOW_DB", "/state/workflows.db"))
DB_LOCK = threading.RLock()
LOG = logging.getLogger("workflow_bridge")

_IGNORED_USERS = frozenset({
    "", "-", "unknown", "none", "null", "system", "local service",
    "network service", "anonymous logon", "root", "daemon", "www-data",
})
_PRIVILEGED_AD_GROUPS = ("domain admins", "enterprise admins", "schema admins", "administrators")


def required(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise RuntimeError(f"missing {name}")
    return value


def call_json_any(url: str, body: dict[str, Any] | None, headers: dict[str, str], timeout: int = 100) -> Any:
    data = json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode() if body is not None else None
    request = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json", **headers},
                                     method="POST" if body is not None else "GET")
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.load(response)


def call_json(url: str, body: dict[str, Any] | None, headers: dict[str, str], timeout: int = 100) -> dict[str, Any]:
    result = call_json_any(url, body, headers, timeout=timeout)
    if not isinstance(result, dict):
        raise ValueError("expected JSON object")
    return result


@contextmanager
def database() -> Iterator[sqlite3.Connection]:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(DB_PATH, timeout=20)
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA synchronous=NORMAL")
    db.execute("PRAGMA temp_store=MEMORY")
    db.execute("CREATE TABLE IF NOT EXISTS cases (event_id TEXT PRIMARY KEY, case_id TEXT NOT NULL, route TEXT NOT NULL)")
    db.execute("CREATE TABLE IF NOT EXISTS notices (event_id TEXT PRIMARY KEY)")
    db.execute("CREATE TABLE IF NOT EXISTS approvals (group_id TEXT PRIMARY KEY, action_id TEXT NOT NULL, token_hash TEXT NOT NULL, approved_by TEXT NOT NULL, decision TEXT NOT NULL, expires_at INTEGER NOT NULL, consumed INTEGER NOT NULL DEFAULT 0)")
    db.execute("CREATE TABLE IF NOT EXISTS outcomes (kind TEXT NOT NULL, event_id TEXT NOT NULL, status TEXT NOT NULL, detail TEXT NOT NULL, completed_at INTEGER NOT NULL, PRIMARY KEY(kind,event_id))")
    db.execute("CREATE INDEX IF NOT EXISTS idx_outcomes_kind_completed ON outcomes(kind, completed_at DESC)")
    db.execute("CREATE TABLE IF NOT EXISTS pending_actions (group_id TEXT PRIMARY KEY, signed TEXT NOT NULL, case_id TEXT NOT NULL, notified INTEGER NOT NULL DEFAULT 0)")
    db.execute("CREATE TABLE IF NOT EXISTS case_tasks (group_id TEXT PRIMARY KEY, task_id TEXT NOT NULL)")
    db.execute("CREATE TABLE IF NOT EXISTS case_comments (group_id TEXT NOT NULL, phase TEXT NOT NULL, comment_id TEXT NOT NULL, PRIMARY KEY(group_id,phase))")
    db.execute("CREATE TABLE IF NOT EXISTS enrichments (group_id TEXT PRIMARY KEY, jobs TEXT NOT NULL, enriched_at INTEGER NOT NULL)")
    db.execute("CREATE TABLE IF NOT EXISTS ioc_cache (obs_key TEXT PRIMARY KEY, jobs_json TEXT NOT NULL, cached_at INTEGER NOT NULL)")
    db.execute("CREATE TABLE IF NOT EXISTS case_observables (group_id TEXT NOT NULL, obs_key TEXT NOT NULL, observable_id TEXT NOT NULL, PRIMARY KEY(group_id,obs_key))")
    db.execute("CREATE TABLE IF NOT EXISTS thehive_case_observables (case_id TEXT NOT NULL, obs_key TEXT NOT NULL, observable_id TEXT NOT NULL, PRIMARY KEY(case_id,obs_key))")
    db.execute("CREATE TABLE IF NOT EXISTS case_context (group_id TEXT PRIMARY KEY, context TEXT NOT NULL, saved_at INTEGER NOT NULL)")
    db.execute("CREATE TABLE IF NOT EXISTS case_meta_cache (case_id TEXT PRIMARY KEY, title TEXT, host TEXT, rule_id TEXT, status TEXT, severity INTEGER, tags TEXT, description TEXT, updated_at INTEGER NOT NULL)")
    db.execute("CREATE TABLE IF NOT EXISTS email_campaigns (campaign_bucket TEXT NOT NULL, actor TEXT NOT NULL, seen_at INTEGER NOT NULL, PRIMARY KEY(campaign_bucket, actor))")
    db.execute("CREATE TABLE IF NOT EXISTS active_incidents (entity_key TEXT PRIMARY KEY, case_id TEXT NOT NULL, max_risk INTEGER NOT NULL DEFAULT 0, rules_json TEXT NOT NULL DEFAULT '[]', hit_count INTEGER NOT NULL DEFAULT 1, emailed_rule_count INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL)")
    db.execute("CREATE TABLE IF NOT EXISTS ui_sessions (session_hash TEXT PRIMARY KEY, identity TEXT NOT NULL, display_name TEXT NOT NULL, role TEXT NOT NULL, csrf_token TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL)")
    db.commit()
    try:
        with db:
            yield db
    finally:
        db.close()


def complete(kind: str, event_id: str, status: str, detail: dict[str, Any]) -> None:
    with DB_LOCK, database() as db:
        db.execute("INSERT INTO outcomes(kind,event_id,status,detail,completed_at) VALUES(?,?,?,?,?) "
                   "ON CONFLICT(kind,event_id) DO UPDATE SET status=excluded.status,detail=excluded.detail,completed_at=excluded.completed_at",
                   (kind,event_id,status,json.dumps(detail,separators=(",", ":")),int(time.time())))
        db.commit()


def outcome(kind: str, event_id: str) -> dict[str, Any] | None:
    if not DB_PATH.exists():
        return None
    try:
        conn = sqlite3.connect(f"file:{DB_PATH.as_posix()}?mode=ro", uri=True, timeout=5)
        try:
            row = conn.execute(
                "SELECT status,detail,completed_at FROM outcomes WHERE kind=? AND event_id=?",
                (kind, event_id),
            ).fetchone()
        finally:
            conn.close()
    except sqlite3.OperationalError:
        with DB_LOCK, database() as db:
            row = db.execute(
                "SELECT status,detail,completed_at FROM outcomes WHERE kind=? AND event_id=?",
                (kind, event_id),
            ).fetchone()
    return {"status": row[0], "detail": json.loads(row[1]), "completed_at": row[2]} if row else None


def _cortex_session() -> tuple[urllib.request.OpenerDirector, dict[str, str], str] | None:
    cortex_url = os.environ.get("SOC_CORTEX_URL", "").strip().rstrip("/")
    if not cortex_url:
        return None
    auth_path = Path(os.environ.get("SOC_CORTEX_AUTH_FILE", "/run/secrets/cortex-org-admin"))
    if not auth_path.exists():
        return None
    kv: dict[str, str] = {}
    for line in auth_path.read_text(encoding="utf-8").splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            k, v = line.split("=", 1)
            kv[k.strip()] = v.strip()
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    headers: dict[str, str] = {"Accept": "application/json"}
    if kv.get("api_key"):
        headers["Authorization"] = "Bearer " + kv["api_key"]
        return opener, headers, cortex_url
    username = kv.get("username", "")
    password = kv.get("password", "")
    if not username or not password:
        return None
    opener.open(cortex_url + "/", timeout=8).read()
    xsrf = next((c.value for c in jar if "XSRF" in c.name.upper()), "")
    if xsrf:
        headers["X-CORTEX-XSRF-TOKEN"] = xsrf
        headers["X-XSRF-TOKEN"] = xsrf
    login_req = urllib.request.Request(
        cortex_url + "/api/login",
        data=json.dumps({"user": username, "password": password}).encode("utf-8"),
        headers={"Content-Type": "application/json", **headers},
        method="POST",
    )
    opener.open(login_req, timeout=8).read()
    xsrf = next((c.value for c in jar if "XSRF" in c.name.upper()), xsrf)
    if xsrf:
        headers["X-CORTEX-XSRF-TOKEN"] = xsrf
        headers["X-XSRF-TOKEN"] = xsrf
    return opener, headers, cortex_url


def _extract_observables(events: list[Any]) -> list[tuple[str, str]]:
    seen: set[tuple[str, str]] = set()
    observables: list[tuple[str, str]] = []
    for item in events:
        if not isinstance(item, dict):
            continue
        for field in ("source_ip", "destination_ip"):
            val = item.get(field)
            if isinstance(val, str) and val.strip():
                try:
                    ip_norm = str(ipaddress.ip_address(val.strip()))
                    pair = ("ip", ip_norm)
                    if pair not in seen:
                        seen.add(pair)
                        observables.append(pair)
                except ValueError:
                    pass
        user = item.get("user")
        if isinstance(user, str) and user.strip():
            clean_user = user.strip().split("\\")[-1].split("@")[0].strip()
            if clean_user.lower() not in _IGNORED_USERS and not clean_user.endswith("$"):
                pair = ("username", clean_user)
                if pair not in seen:
                    seen.add(pair)
                    observables.append(pair)
        raw = item.get("raw")
        if isinstance(raw, dict):
            for hfield in ("sha256", "sha1", "md5", "hash"):
                hval = raw.get(hfield)
                if isinstance(hval, str) and len(hval.strip()) in (32, 40, 64):
                    pair = ("hash", hval.strip().lower())
                    if pair not in seen:
                        seen.add(pair)
                        observables.append(pair)
    return observables[:6]


def _is_privileged_ldap(full_report: Any) -> bool:
    if not isinstance(full_report, dict):
        return False
    raw_text = json.dumps(full_report, ensure_ascii=False).lower()
    return any(group in raw_text for group in _PRIVILEGED_AD_GROUPS)


def _ldap_reachable() -> bool:
    host = os.environ.get("SOC_LDAP_HOST", "").strip()
    if not host:
        return False
    try:
        with socket.create_connection((host, 636), timeout=1.5):
            return True
    except OSError:
        return False


_CORTEX_ANALYZERS_CACHE: tuple[float, list[dict[str, Any]]] = (0.0, [])
_CORTEX_CACHE_LOCK = threading.Lock()


def run_cortex_enrichment(group_id: str, events: list[Any]) -> list[dict[str, Any]]:
    global _CORTEX_ANALYZERS_CACHE
    with DB_LOCK, database() as db:
        cached = db.execute("SELECT jobs FROM enrichments WHERE group_id=?", (group_id,)).fetchone()
    if cached:
        try:
            loaded = json.loads(cached[0])
            if isinstance(loaded, list):
                return loaded
        except ValueError:
            pass
    observables = _extract_observables(events)
    if not observables:
        return []

    ioc_ttl = max(60, int(os.environ.get("SOC_IOC_CACHE_TTL_S", "3600")))
    now_ts = int(time.time())
    obs_keys = [f"{dt}:{dv}" for dt, dv in observables]
    cached_by_obs: dict[str, list[dict[str, Any]]] = {}
    with DB_LOCK, database() as db:
        placeholders = ",".join("?" for _ in obs_keys)
        for okey, j_str, c_at in db.execute(
            f"SELECT obs_key, jobs_json, cached_at FROM ioc_cache WHERE obs_key IN ({placeholders})",
            obs_keys,
        ).fetchall():
            if (now_ts - int(c_at or 0)) <= ioc_ttl:
                try:
                    parsed_jobs = json.loads(j_str)
                    if isinstance(parsed_jobs, list):
                        cached_by_obs[str(okey)] = parsed_jobs
                except ValueError:
                    pass

    uncached = [(dt, dv) for dt, dv in observables if f"{dt}:{dv}" not in cached_by_obs]
    fresh_by_obs: dict[str, list[dict[str, Any]]] = {}

    if uncached:
        try:
            session = _cortex_session()
        except Exception as exc:
            LOG.warning("cortex_session_unavailable group_id=%s type=%s", group_id, type(exc).__name__)
            session = None
        if session is not None:
            opener, headers, cortex_url = session
            analyzers: list[dict[str, Any]] = []
            with _CORTEX_CACHE_LOCK:
                if (time.monotonic() - _CORTEX_ANALYZERS_CACHE[0]) < 300.0 and _CORTEX_ANALYZERS_CACHE[1]:
                    analyzers = _CORTEX_ANALYZERS_CACHE[1]
            if not analyzers:
                try:
                    req = urllib.request.Request(cortex_url + "/api/analyzer", headers=headers, method="GET")
                    with opener.open(req, timeout=6) as resp:
                        raw_analyzers = json.loads(resp.read().decode("utf-8"))
                    if isinstance(raw_analyzers, list):
                        analyzers = [a for a in raw_analyzers if isinstance(a, dict)]
                        with _CORTEX_CACHE_LOCK:
                            _CORTEX_ANALYZERS_CACHE = (time.monotonic(), analyzers)
                except Exception as exc:
                    LOG.warning("cortex_list_analyzers_failed group_id=%s type=%s", group_id, type(exc).__name__)

            overall_deadline = time.monotonic() + 10.0

            def _enrich_one_obs(pair: tuple[str, str]) -> tuple[str, list[dict[str, Any]]]:
                data_type, data_val = pair
                okey = f"{data_type}:{data_val}"
                obs_jobs: list[dict[str, Any]] = []
                matched = []
                for analyzer in analyzers:
                    dtypes = analyzer.get("dataTypeList") or []
                    aname = str(analyzer.get("name") or "")
                    if data_type in dtypes:
                        if data_type in ("ip", "hash") and "MISPWarningLists" in aname:
                            matched.append(analyzer)
                        elif data_type == "username" and "Ldap_Query" in aname:
                            matched.append(analyzer)
                for analyzer in matched:
                    aid = str(analyzer.get("id") or "")
                    aname = str(analyzer.get("name") or "unknown")
                    if not aid:
                        continue
                    if "Ldap_Query" in aname and not _ldap_reachable():
                        obs_jobs.append({
                            "job_id": "skipped-ldap-offline",
                            "analyzer": aname,
                            "data_type": data_type,
                            "data": data_val,
                            "status": "Skipped",
                            "taxonomies": [{"level": "info", "namespace": "LDAP", "predicate": "Status", "value": "DC_Offline"}],
                            "privileged_account": False,
                        })
                        continue
                    try:
                        local_sess = _cortex_session()
                        if local_sess is None:
                            continue
                        loc_opener, loc_headers, _ = local_sess
                        run_body = json.dumps({
                            "data": data_val,
                            "dataType": data_type,
                            "tlp": 2,
                            "pap": 2,
                            "message": f"SOC WF-01 enrichment for {group_id}",
                        }).encode("utf-8")
                        run_req = urllib.request.Request(
                            f"{cortex_url}/api/analyzer/{urllib.parse.quote(aid, safe='')}/run",
                            data=run_body,
                            headers={"Content-Type": "application/json", **loc_headers},
                            method="POST",
                        )
                        with loc_opener.open(run_req, timeout=6) as resp:
                            job_obj = json.loads(resp.read().decode("utf-8"))
                        job_id = str(job_obj.get("id") or "")
                        if not job_id:
                            continue
                        status = "InProgress"
                        taxonomies: list[dict[str, Any]] = []
                        privileged_ad = False
                        while time.monotonic() < overall_deadline:
                            time.sleep(0.4)
                            rep_req = urllib.request.Request(
                                f"{cortex_url}/api/job/{urllib.parse.quote(job_id, safe='')}/report",
                                headers=loc_headers,
                                method="GET",
                            )
                            with loc_opener.open(rep_req, timeout=5) as r_rep:
                                rep = json.loads(r_rep.read().decode("utf-8"))
                            status = str(rep.get("status") or "InProgress")
                            if status in ("Success", "Failure"):
                                report_body = rep.get("report") if isinstance(rep.get("report"), dict) else {}
                                summary = report_body.get("summary") if isinstance(report_body.get("summary"), dict) else {}
                                raw_tax = summary.get("taxonomies")
                                if isinstance(raw_tax, list):
                                    taxonomies = [
                                        {
                                            "level": str(t.get("level") or "info"),
                                            "namespace": str(t.get("namespace") or "Cortex"),
                                            "predicate": str(t.get("predicate") or aname),
                                            "value": str(t.get("value") or ""),
                                        }
                                        for t in raw_tax if isinstance(t, dict)
                                    ]
                                if "Ldap_Query" in aname and status == "Success":
                                    privileged_ad = _is_privileged_ldap(report_body.get("full"))
                                break
                        obs_jobs.append({
                            "job_id": job_id,
                            "analyzer": aname,
                            "data_type": data_type,
                            "data": data_val,
                            "status": status,
                            "taxonomies": taxonomies,
                            "privileged_account": privileged_ad,
                        })
                    except Exception as exc:
                        LOG.warning("cortex_job_failed group_id=%s analyzer=%s type=%s", group_id, aname, type(exc).__name__)
                        obs_jobs.append({
                            "job_id": "",
                            "analyzer": aname,
                            "data_type": data_type,
                            "data": data_val,
                            "status": "Error",
                            "taxonomies": [],
                            "privileged_account": False,
                        })
                return okey, obs_jobs

            if analyzers:
                with ThreadPoolExecutor(max_workers=min(4, len(uncached))) as pool:
                    for okey, obs_jobs in pool.map(_enrich_one_obs, uncached):
                        if obs_jobs:
                            fresh_by_obs[okey] = obs_jobs

    jobs: list[dict[str, Any]] = []
    for dt, dv in observables:
        okey = f"{dt}:{dv}"
        if okey in cached_by_obs:
            jobs.extend(cached_by_obs[okey])
        elif okey in fresh_by_obs:
            jobs.extend(fresh_by_obs[okey])

    if jobs or fresh_by_obs:
        save_ts = int(time.time())
        with DB_LOCK, database() as db:
            for okey, obs_jobs in fresh_by_obs.items():
                if any(j.get("status") in ("Success", "Skipped") for j in obs_jobs):
                    db.execute(
                        "INSERT INTO ioc_cache(obs_key,jobs_json,cached_at) VALUES(?,?,?) "
                        "ON CONFLICT(obs_key) DO UPDATE SET jobs_json=excluded.jobs_json,cached_at=excluded.cached_at",
                        (okey, json.dumps(obs_jobs, separators=(",", ":")), save_ts),
                    )
            db.execute("DELETE FROM ioc_cache WHERE cached_at < ?", (save_ts - 86400,))
            if jobs:
                db.execute(
                    "INSERT INTO enrichments(group_id,jobs,enriched_at) VALUES(?,?,?) "
                    "ON CONFLICT(group_id) DO UPDATE SET jobs=excluded.jobs,enriched_at=excluded.enriched_at",
                    (group_id, json.dumps(jobs, separators=(",", ":")), save_ts),
                )
            db.commit()
    return jobs


def _apply_enrichment_to_group(payload: dict[str, Any], jobs: list[dict[str, Any]]) -> dict[str, Any]:
    if not jobs:
        return payload
    enriched = copy.deepcopy(payload)
    ti = enriched.get("ti") if isinstance(enriched.get("ti"), dict) else {}
    asset = enriched.get("asset") if isinstance(enriched.get("asset"), dict) else {}
    ok_jobs = [j for j in jobs if j.get("status") == "Success"]
    if ok_jobs:
        ti["sources_checked"] = max(int(ti.get("sources_checked") or 0), len(ok_jobs))
        malicious_count = sum(
            1 for j in ok_jobs
            if "MISPWarningLists" not in str(j.get("analyzer") or "")
            and any(isinstance(t, dict) and str(t.get("level") or "").lower() == "malicious" for t in (j.get("taxonomies") or []))
        )
        if malicious_count > 0:
            ti["sources_malicious"] = max(int(ti.get("sources_malicious") or 0), malicious_count)
        enriched["ti"] = ti
    if any(j.get("privileged_account") is True for j in ok_jobs) and asset.get("privileged_account") is None:
        asset["privileged_account"] = True
        enriched["asset"] = asset
    # Guard: MISP warninglist matches (e.g. RFC1918) are advisory only and never suppress or auto-close alerts.
    events = enriched.get("events")
    if isinstance(events, list) and events and isinstance(events[0], dict):
        raw = events[0].get("raw") if isinstance(events[0].get("raw"), dict) else {}
        raw["cortex_enrichment"] = [
            {
                "job_id": j.get("job_id"),
                "analyzer": j.get("analyzer"),
                "data_type": j.get("data_type"),
                "data": j.get("data"),
                "status": j.get("status"),
                "taxonomies": j.get("taxonomies", []),
            }
            for j in jobs
        ]
        events[0]["raw"] = raw
    return enriched


def enrich_case(payload: dict[str, Any]) -> dict[str, Any]:
    group_id = payload.get("group_id")
    events = payload.get("events")
    if not isinstance(group_id, str) or not 1 <= len(group_id) <= 256 or not isinstance(events, list) or not events:
        raise ValueError("invalid AlertGroup")
    jobs = run_cortex_enrichment(group_id, events)
    enriched = _apply_enrichment_to_group(payload, jobs)
    complete("enrich", group_id, "complete", {"group_id": group_id, "cortex_jobs": jobs})
    return enriched


_INTERNAL_IP_TO_ASSET = {
    "10.10.50.10": "webserver",
    "10.10.30.50": "client01",
    "10.10.20.20": "dataserver",
    "10.10.20.10": "dc01",
    "10.10.10.10": "itadmin-pc",
}
_ASSET_TO_INTERNAL_IP = {v.lower(): k for k, v in _INTERNAL_IP_TO_ASSET.items()}
_PSEUDO_SENSOR_HOSTS = frozenset({"pfsense", "wazuh.manager", "unknown", ""})
_DHCP_CACHE: dict[str, tuple[float, str | None]] = {}
_DHCP_CACHE_TTL_S = 300.0


def _resolve_incident_entity(events: list[Any], signed_proposal: Any = None) -> tuple[str, str]:
    """Return (entity_key, display_subject_host) so multi-sensor events merge onto the real asset/attacker."""
    if isinstance(signed_proposal, dict) and isinstance(signed_proposal.get("proposal"), dict):
        prop = signed_proposal["proposal"]
        tgt = str(prop.get("target") or "").strip().lower()
        act = str(prop.get("action") or "").strip().lower()
        if act == "isolate_host" and tgt:
            return f"host:{tgt}", tgt
        if act == "block_ip" and tgt:
            mapped = _INTERNAL_IP_TO_ASSET.get(tgt) or _lookup_dhcp_host(tgt)
            if mapped:
                return f"host:{mapped}", mapped
            return f"ip:{tgt}", tgt
    for item in events:
        if not isinstance(item, dict):
            continue
        sip = str(item.get("source_ip") or "").strip()
        mapped = _INTERNAL_IP_TO_ASSET.get(sip) or (_lookup_dhcp_host(sip) if sip.startswith("10.10.") else None)
        if mapped and mapped != "dc01":
            return f"host:{mapped}", mapped
    for item in events:
        if not isinstance(item, dict):
            continue
        h = str(item.get("host") or "").strip().lower()
        if h and h not in _PSEUDO_SENSOR_HOSTS:
            return f"host:{h}", h
    for item in events:
        if not isinstance(item, dict):
            continue
        sip = str(item.get("source_ip") or "").strip()
        if sip:
            return f"ip:{sip}", sip
    first_h = str((events[0] if events and isinstance(events[0], dict) else {}).get("host") or "unknown").strip().lower()
    return f"sensor:{first_h}", first_h or "unknown"


def case_for_entity_incident(
    group_id: str,
    entity_key: str,
    title: str,
    description: str,
    severity: int,
    route: str,
    rule_id: str,
    risk_score: int,
) -> tuple[str, dict[str, Any]]:
    """Active Incident Merging (Cortex XSIAM / Sentinel style): reuse open case per entity within merge window."""
    merge_sec = max(0, int(os.environ.get("SOC_INCIDENT_MERGE_SEC", "3600")))
    now = int(time.time())
    merged_comment: tuple[str, str] | None = None
    merged_result: tuple[str, dict[str, Any]] | None = None
    with DB_LOCK, database() as db:
        existing_grp = db.execute("SELECT case_id FROM cases WHERE event_id=?", (group_id,)).fetchone()
        if existing_grp:
            return str(existing_grp[0]), {"merged": False, "new_rule": False, "risk_jump": 0, "hit_count": 1, "rules": [rule_id]}
        active = (
            db.execute(
                "SELECT case_id, max_risk, rules_json, hit_count, emailed_rule_count, updated_at "
                "FROM active_incidents WHERE entity_key=?",
                (entity_key,),
            ).fetchone()
            if merge_sec > 0
            else None
        )
        if active and (now - int(active[5])) <= merge_sec:
            case_id = str(active[0])
            prev_risk = int(active[1] or 0)
            try:
                rules_seen = list(json.loads(active[2] or "[]"))
            except Exception:
                rules_seen = []
            is_new_rule = rule_id not in rules_seen
            if is_new_rule:
                rules_seen.append(rule_id)
            new_hits = int(active[3] or 1) + 1
            new_max_risk = max(prev_risk, int(risk_score or 0))
            db.execute("INSERT OR IGNORE INTO cases(event_id,case_id,route) VALUES(?,?,?)", (group_id, case_id, route))
            db.execute(
                "UPDATE active_incidents SET max_risk=?, rules_json=?, hit_count=?, updated_at=? WHERE entity_key=?",
                (new_max_risk, json.dumps(rules_seen), new_hits, now, entity_key),
            )
            db.commit()
            meta = {
                "merged": True,
                "new_rule": is_new_rule,
                "risk_jump": int(risk_score or 0) - prev_risk,
                "hit_count": new_hits,
                "rules": rules_seen,
            }
            if is_new_rule or new_hits in (5, 25, 100):
                merged_comment = (
                    case_id,
                    f"[Merged Incident Update #{new_hits}] Entity={entity_key} | Rule={rule_id} | Risk={risk_score} | Route={route} | Correlated Rules={', '.join(rules_seen)}",
                )
            merged_result = (case_id, meta)

    if merged_result is not None:
        if merged_comment is not None:
            try:
                case_comment(group_id, merged_comment[0], "merged_update", merged_comment[1])
            except Exception:
                pass
        return merged_result

    case_id = case_for(group_id, title, description, severity, route)
    if merge_sec > 0:
        with DB_LOCK, database() as db:
            db.execute(
                "INSERT INTO active_incidents(entity_key,case_id,max_risk,rules_json,hit_count,emailed_rule_count,updated_at) "
                "VALUES(?,?,?,?,1,1,?) ON CONFLICT(entity_key) DO UPDATE SET "
                "case_id=excluded.case_id,max_risk=excluded.max_risk,rules_json=excluded.rules_json,hit_count=1,emailed_rule_count=1,updated_at=excluded.updated_at",
                (entity_key, case_id, int(risk_score or 0), json.dumps([rule_id]), now),
            )
            db.commit()
    return case_id, {"merged": False, "new_rule": True, "risk_jump": int(risk_score or 0), "hit_count": 1, "rules": [rule_id]}


def case_for(event_id: str, title: str, description: str, severity: int, route: str) -> str:
    with DB_LOCK, database() as db:
        row = db.execute("SELECT case_id FROM cases WHERE event_id=?", (event_id,)).fetchone()
        if row:
            return str(row[0])
    key = Path(required("SOC_THEHIVE_KEY_FILE")).read_text(encoding="utf-8").strip()
    if not key:
        raise RuntimeError("TheHive key empty")
    title_trim = title[:512]
    desc_trim = description[:4000]
    sev_clamped = max(1, min(4, severity))
    tags = ["soc-ai", "shuffle", "lab-validation"]
    # CRITICAL: Never hold DB_LOCK during network I/O to TheHive!
    result = call_json(
        required("SOC_THEHIVE_URL").rstrip("/") + "/api/v1/case",
        {"title": title_trim, "description": desc_trim, "severity": sev_clamped, "tlp": 2, "pap": 2, "tags": tags},
        {"Authorization": "Bearer " + key},
        timeout=20,
    )
    case_id = str(result.get("_id") or "")
    if not case_id:
        raise ValueError("TheHive case ID absent")
    host, rule_id = _parse_host_rule(title_trim, desc_trim)
    now = int(time.time())
    with DB_LOCK, database() as db:
        existing = db.execute("SELECT case_id FROM cases WHERE event_id=?", (event_id,)).fetchone()
        if existing:
            return str(existing[0])
        db.execute("INSERT INTO cases(event_id,case_id,route) VALUES(?,?,?)", (event_id, case_id, route))
        db.execute(
            "INSERT INTO case_meta_cache(case_id,title,host,rule_id,status,severity,tags,description,updated_at) "
            "VALUES(?,?,?,?,?,?,?,?,?) "
            "ON CONFLICT(case_id) DO UPDATE SET title=excluded.title,host=excluded.host,rule_id=excluded.rule_id,"
            "status=excluded.status,severity=excluded.severity,tags=excluded.tags,description=excluded.description,updated_at=excluded.updated_at",
            (case_id, title_trim, host, rule_id, "New", sev_clamped, json.dumps(tags), desc_trim, now),
        )
        db.commit()
    return case_id


def thehive_post(path: str, body: dict[str, Any]) -> dict[str, Any]:
    key = Path(required("SOC_THEHIVE_KEY_FILE")).read_text(encoding="utf-8").strip()
    if not key:
        raise RuntimeError("TheHive key empty")
    return call_json(required("SOC_THEHIVE_URL").rstrip("/") + path, body,
                     {"Authorization":"Bearer " + key})


def thehive_post_any(path: str, body: dict[str, Any]) -> Any:
    key = Path(required("SOC_THEHIVE_KEY_FILE")).read_text(encoding="utf-8").strip()
    if not key:
        raise RuntimeError("TheHive key empty")
    return call_json_any(required("SOC_THEHIVE_URL").rstrip("/") + path, body,
                         {"Authorization": "Bearer " + key})


_VALID_THEHIVE_OBS_TYPES = {"ip", "hash", "domain", "url", "mail", "fqdn", "filename", "hostname", "uri_path", "other"}


def _extract_thehive_observables(events: list[Any], host_fallback: str = "") -> list[tuple[str, str, list[str]]]:
    """Extract rich observables (ip, hostname/fqdn, username, hash, url/uri_path, filename) directly from events."""
    seen: set[tuple[str, str]] = set()
    results: list[tuple[str, str, list[str]]] = []

    def _add(dtype: str, val: str, extra_tags: list[str] | None = None) -> None:
        v = (val or "").strip()
        if not v or len(v) > 512:
            return
        th_type = dtype if dtype in _VALID_THEHIVE_OBS_TYPES else "other"
        key = (th_type, v.lower() if th_type in ("ip", "hash", "hostname", "fqdn", "domain") else v)
        if key in seen:
            return
        seen.add(key)
        results.append((th_type, v, extra_tags or []))

    def _add_ip(val: Any, role_tag: str) -> None:
        if not isinstance(val, str) or not val.strip():
            return
        try:
            ip_norm = str(ipaddress.ip_address(val.strip()))
            _add("ip", ip_norm, [role_tag])
        except ValueError:
            pass

    def _add_host(val: Any) -> None:
        if not isinstance(val, str):
            return
        hv = val.strip()
        if not hv or hv.lower() in _PSEUDO_SENSOR_HOSTS or hv.lower() in {"unknown", "none", "localhost", "-"}:
            return
        try:
            ipaddress.ip_address(hv)
            _add("ip", hv, ["role:host_ip"])
            return
        except ValueError:
            pass
        _add("fqdn" if "." in hv else "hostname", hv, ["role:host"])

    for item in events[:20]:
        if not isinstance(item, dict):
            continue
        _add_ip(item.get("source_ip"), "role:source_ip")
        _add_ip(item.get("destination_ip"), "role:destination_ip")
        _add_host(item.get("host"))
        user = item.get("user")
        if isinstance(user, str) and user.strip():
            clean_user = user.strip().split("\\")[-1].split("@")[0].strip()
            if clean_user and clean_user.lower() not in _IGNORED_USERS and not clean_user.endswith("$"):
                _add("other", clean_user, ["type:username"])
        proc = item.get("process")
        if isinstance(proc, str) and proc.strip() and proc.strip() not in {"-", "unknown"}:
            _add("filename", proc.strip(), ["type:process"])
        raw = item.get("raw")
        if isinstance(raw, dict):
            corr = raw.get("soc_correlated_source")
            if isinstance(corr, dict):
                _add_ip(corr.get("ip"), "role:correlated_source_ip")
                _add_host(corr.get("host"))
            for hfield in ("sha256", "sha1", "md5", "hash"):
                hval = raw.get(hfield)
                if isinstance(hval, str) and len(hval.strip()) in (32, 40, 64):
                    _add("hash", hval.strip().lower(), [f"hash:{hfield}"])
            data = raw.get("data") if isinstance(raw.get("data"), dict) else {}
            url_val = raw.get("url") or data.get("url")
            if isinstance(url_val, str) and url_val.strip():
                uv = url_val.strip()
                if uv.startswith(("http://", "https://")):
                    _add("url", uv, ["type:web_request"])
                elif uv.startswith("/"):
                    _add("uri_path", uv, ["type:web_request"])
            syscheck = raw.get("syscheck") if isinstance(raw.get("syscheck"), dict) else {}
            if isinstance(syscheck.get("path"), str) and syscheck["path"].strip():
                _add("filename", syscheck["path"].strip(), ["type:fim_path"])
            full_log = str(raw.get("full_log") or "")
            if full_log:
                for m in re.findall(r"\b[a-fA-F0-9]{64}\b", full_log)[:2]:
                    _add("hash", m.lower(), ["hash:sha256"])

    if host_fallback:
        _add_host(host_fallback)
    return results[:12]


def _create_thehive_observable_once(
    group_id: str, case_id: str, th_type: str, dval: str, tags: list[str], message: str, ioc: bool = False
) -> None:
    obs_key = f"{th_type}:{dval.lower() if th_type in ('ip', 'hash', 'hostname', 'fqdn', 'domain') else dval}"
    with DB_LOCK, database() as db:
        exists_case = db.execute(
            "SELECT 1 FROM thehive_case_observables WHERE case_id=? AND obs_key=?", (case_id, obs_key)
        ).fetchone()
    if exists_case or not dval:
        return
    try:
        res = thehive_post_any(
            "/api/v1/case/" + urllib.parse.quote(case_id, safe="") + "/observable",
            {
                "dataType": th_type,
                "data": dval,
                "tlp": 2,
                "pap": 2,
                "ioc": ioc,
                "sighted": True,
                "tags": tags[:10],
                "message": message[:1000],
            },
        )
        first_obs = res[0] if isinstance(res, list) and res else (res if isinstance(res, dict) else {})
        obs_id = str(first_obs.get("_id") or "created")
        with DB_LOCK, database() as db:
            db.execute(
                "INSERT OR IGNORE INTO thehive_case_observables(case_id,obs_key,observable_id) VALUES(?,?,?)",
                (case_id, obs_key, obs_id),
            )
            db.execute(
                "INSERT OR IGNORE INTO case_observables(group_id,obs_key,observable_id) VALUES(?,?,?)",
                (group_id, obs_key, obs_id),
            )
            db.commit()
    except Exception as exc:
        LOG.warning(
            "thehive_observable_attach_failed group_id=%s case_id=%s obs=%s type=%s err=%s",
            group_id, case_id, obs_key, type(exc).__name__, str(exc)[:200],
        )


def attach_event_observables(group_id: str, case_id: str, events: list[Any], rule_id: str, host: str) -> None:
    if not case_id:
        return
    extracted = _extract_thehive_observables(events, host_fallback=host)
    for th_type, dval, extra_tags in extracted:
        tags = ["soc-ai", f"rule:{rule_id}"] + extra_tags
        is_ioc = th_type in ("ip", "hash", "url", "domain")
        msg = f"Extracted from SOC-AI group {group_id} (rule={rule_id}, host={host})"
        _create_thehive_observable_once(group_id, case_id, th_type, dval, tags, msg, ioc=is_ioc)


def attach_initial_evidence_comment(
    group_id: str, case_id: str, result: dict[str, Any], events: list[Any], route: str, execution: dict[str, Any] | None
) -> None:
    if not case_id:
        return
    verdict = result.get("verdict") if isinstance(result.get("verdict"), dict) else {}
    v_label = verdict.get("verdict") or "unknown"
    v_conf = verdict.get("confidence")
    v_cat = verdict.get("category") or "unknown"
    v_rat = str(verdict.get("rationale") or "").strip()
    risk_score = result.get("risk_score")
    lines = [
        f"[SOC-AI Triage & Evidence] Group: {group_id}",
        f"- Verdict: {v_label} | Category: {v_cat} | Confidence: {v_conf} | Risk: {risk_score} | Route: {route}",
    ]
    if execution:
        lines.append(
            f"- SOAR Action: {execution.get('action')} -> {execution.get('target')} (status={execution.get('status')}, id={execution.get('action_id')})"
        )
    if v_rat:
        lines.append(f"- LLM Rationale: {v_rat[:800]}")
    ev_lines: list[str] = []
    for ev in events[:3]:
        if not isinstance(ev, dict):
            continue
        ev_id = ev.get("id") or ev.get("event_id") or "ev"
        ev_ts = ev.get("ts") or ev.get("timestamp") or ""
        ev_rule = ev.get("rule_id") or ""
        _, full_log = _extract_event_payload_and_log(ev)
        if full_log:
            ev_lines.append(f"  [{ev_id} | {ev_ts} | rule={ev_rule}] {full_log[:600]}")
    if ev_lines:
        lines.append("- Representative Evidence Logs:")
        lines.extend(ev_lines)
    try:
        case_comment(group_id, case_id, "initial_evidence", "\n".join(lines))
    except Exception as exc:
        LOG.warning("thehive_initial_comment_failed group_id=%s case_id=%s type=%s err=%s",
                    group_id, case_id, type(exc).__name__, str(exc)[:200])


def attach_cortex_to_case(group_id: str, case_id: str, jobs: list[dict[str, Any]]) -> None:
    if not jobs or not case_id:
        return
    lines = [f"Cortex Automated Enrichment (WF-01) for group {group_id}:"]
    for job in jobs:
        aname = str(job.get("analyzer") or "unknown")
        dtype = str(job.get("data_type") or "other")
        dval = str(job.get("data") or "")
        status = str(job.get("status") or "unknown")
        jid = str(job.get("job_id") or "n/a")
        tax = job.get("taxonomies") if isinstance(job.get("taxonomies"), list) else []
        tax_str = ", ".join(f"{t.get('namespace')}:{t.get('predicate')}=\"{t.get('value')}\" ({t.get('level')})" for t in tax if isinstance(t, dict)) or "none"
        lines.append(f"- [{status}] {aname} on {dtype} '{dval}' (job: {jid}) -> taxonomies: {tax_str}")
        th_type = dtype if dtype in _VALID_THEHIVE_OBS_TYPES else "other"
        tags = ["soc-ai", "wf-01-cortex", f"analyzer:{aname}", f"status:{status}"]
        for t in tax:
            if isinstance(t, dict) and t.get("predicate") and t.get("value"):
                tags.append(f"{t.get('namespace', 'Cortex')}:{t.get('predicate')}={t.get('value')}"[:128])
        _create_thehive_observable_once(
            group_id,
            case_id,
            th_type,
            dval,
            tags,
            f"Cortex {aname} job {jid} ({status}): {tax_str}",
            ioc=(th_type in ("ip", "hash", "url", "domain")),
        )
    try:
        case_comment(group_id, case_id, "cortex_enrichment", "\n".join(lines))
    except Exception as exc:
        LOG.warning("thehive_cortex_comment_failed group_id=%s type=%s", group_id, type(exc).__name__)


def approval_task(group_id: str, case_id: str, proposal: dict[str, Any]) -> str:
    with DB_LOCK, database() as db:
        row = db.execute("SELECT task_id FROM case_tasks WHERE group_id=?",(group_id,)).fetchone()
    if row:
        return str(row[0])
    result = thehive_post("/api/v1/case/" + urllib.parse.quote(case_id,safe="") + "/task", {
        "title":"Review proposed SOC response", "group":"SOC approval", "mandatory":True,
        "description":f"Group: {group_id}\nAction: {proposal.get('action')}\n"
                      f"Target: {proposal.get('target')}\nAction ID: {proposal.get('action_id')}\n"
                      "Verify evidence and approve or reject through the LDAPS workflow.",
    })
    task_id = str(result.get("_id") or "")
    if not task_id:
        raise ValueError("TheHive approval task ID absent")
    with DB_LOCK, database() as db:
        db.execute("INSERT OR IGNORE INTO case_tasks(group_id,task_id) VALUES(?,?)",(group_id,task_id))
        db.commit()
    return task_id


def case_comment(group_id: str, case_id: str, phase: str, message: str) -> None:
    with DB_LOCK, database() as db:
        if db.execute("SELECT 1 FROM case_comments WHERE group_id=? AND phase=?",(group_id,phase)).fetchone():
            return
    result = thehive_post("/api/v1/case/" + urllib.parse.quote(case_id,safe="") + "/comment",
                          {"message":message[:4000],"external":False})
    comment_id = str(result.get("_id") or "")
    if not comment_id:
        raise ValueError("TheHive comment ID absent")
    with DB_LOCK, database() as db:
        db.execute("INSERT OR IGNORE INTO case_comments(group_id,phase,comment_id) VALUES(?,?,?)",
                   (group_id,phase,comment_id))
        db.commit()


def _save_case_context(group_id: str, payload: dict[str, Any]) -> None:
    events = payload.get("events") if isinstance(payload.get("events"), list) else []
    compact_events: list[dict[str, Any]] = []
    for ev in events[:10]:
        if not isinstance(ev, dict):
            continue
        raw_val = ev.get("raw")
        full_log_str = ""
        if isinstance(raw_val, dict):
            full_log_str = str(raw_val.get("full_log") or "")[:1500]
            raw_str = json.dumps(raw_val, ensure_ascii=False)[:2000]
        elif raw_val is not None:
            raw_str = str(raw_val)[:2000]
        else:
            raw_str = ""
        if not full_log_str and isinstance(ev.get("full_log"), str):
            full_log_str = ev["full_log"][:1500]
        compact_events.append({
            "event_id": ev.get("id") or ev.get("event_id"),
            "timestamp": ev.get("ts") or ev.get("timestamp"),
            "host": ev.get("host"),
            "rule_id": ev.get("rule_id"),
            "rule_description": ev.get("rule_description") or ev.get("description"),
            "severity": ev.get("severity"),
            "source_ip": ev.get("source_ip"),
            "destination_ip": ev.get("destination_ip"),
            "user": ev.get("user"),
            "process": ev.get("process"),
            "category": ev.get("category"),
            "full_log": full_log_str,
            "raw_preview": raw_str,
        })
    first = compact_events[0] if compact_events else {}
    ctx = {
        "host": first.get("host"),
        "rule_id": first.get("rule_id"),
        "rule_description": first.get("rule_description"),
        "severity": first.get("severity"),
        "source_ip": first.get("source_ip"),
        "destination_ip": first.get("destination_ip"),
        "user": first.get("user"),
        "event_count": len(events),
        "events": compact_events,
        "asset": payload.get("asset") if isinstance(payload.get("asset"), dict) else {},
        "ti": payload.get("ti") if isinstance(payload.get("ti"), dict) else {},
    }
    try:
        with DB_LOCK, database() as db:
            db.execute(
                "INSERT INTO case_context(group_id,context,saved_at) VALUES(?,?,?) "
                "ON CONFLICT(group_id) DO UPDATE SET context=excluded.context,saved_at=excluded.saved_at",
                (group_id, json.dumps(ctx, ensure_ascii=False, separators=(",", ":")), int(time.time())),
            )
            db.commit()
    except Exception as exc:
        LOG.warning("save_case_context_failed group_id=%s type=%s", group_id, type(exc).__name__)


def _extract_event_payload_and_log(ev: dict[str, Any]) -> tuple[str, str]:
    raw_val = ev.get("raw")
    full_log = ""
    if isinstance(ev.get("full_log"), str) and ev["full_log"].strip():
        full_log = ev["full_log"].strip()
    elif isinstance(raw_val, dict) and isinstance(raw_val.get("full_log"), str):
        full_log = raw_val["full_log"].strip()
    elif isinstance(ev.get("raw_preview"), str) and ev["raw_preview"].strip():
        try:
            parsed_raw = json.loads(ev["raw_preview"])
            if isinstance(parsed_raw, dict) and isinstance(parsed_raw.get("full_log"), str):
                full_log = parsed_raw["full_log"].strip()
            else:
                full_log = ev["raw_preview"].strip()
        except Exception:
            full_log = ev["raw_preview"].strip()
    elif isinstance(raw_val, dict) and raw_val:
        full_log = json.dumps(raw_val, ensure_ascii=False)

    # Extract concise payload / command / request snippet
    payload_snip = ""
    http_m = re.search(r'"((?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+[^"\r\n]{1,420})"', full_log)
    if http_m:
        req_line = http_m.group(1).strip()
        decoded = urllib.parse.unquote_plus(urllib.parse.unquote_plus(req_line))
        payload_snip = f"{req_line}  [decoded: {decoded}]" if decoded != req_line else req_line
    elif isinstance(raw_val, dict):
        for k in ("command_line", "commandLine", "command", "script_block", "url", "http_url", "query"):
            if isinstance(raw_val.get(k), str) and raw_val[k].strip():
                v = raw_val[k].strip()
                dec = urllib.parse.unquote_plus(v)
                payload_snip = f"{v}  [decoded: {dec}]" if dec != v else v
                break
    if not payload_snip:
        if "filterlog[" in full_log:
            parts = full_log.split("filterlog[", 1)[1].split(":", 1)[-1].strip().split(",")
            if len(parts) >= 21:
                proto = parts[16].upper()
                src_ip, dst_ip = parts[18], parts[19]
                sp, dp = parts[20], (parts[21] if len(parts) > 21 else "?")
                act = parts[6] if len(parts) > 6 else "block"
                payload_snip = f"pfSense {act} {proto} {src_ip}:{sp} -> {dst_ip}:{dp}"
        if not payload_snip and full_log:
            stripped = re.sub(r"^(?:[A-Z][a-z]{2}\s+\d+\s+\d+:\d+:\d+|\d{4}-\d{2}-\d{2}T\S+)\s+\S+\s+", "", full_log)
            payload_snip = stripped[:420]
        if not payload_snip:
            desc = str(ev.get("rule_description") or ev.get("description") or "").strip()
            src = str(ev.get("source_ip") or "").strip()
            dst = str(ev.get("destination_ip") or "").strip()
            flow = f" ({src} -> {dst})" if src or dst else ""
            payload_snip = (desc + flow).strip() or "N/A"

    eid = str(ev.get("id") or ev.get("event_id") or "ev")[:48]
    ts = str(ev.get("ts") or ev.get("timestamp") or "")[:32]
    rid = str(ev.get("rule_id") or "?")[:32]
    log_line = full_log[:650] if full_log else str(ev.get("rule_description") or "N/A")[:400]
    formatted_log = f"[{eid} | {ts} | rule={rid}] {log_line}"
    return payload_snip[:480], formatted_log


def _format_group_evidence_block(
    group_id: str | None,
    events: list[Any] | None = None,
    verdict_obj: Any = None,
) -> str:
    ev_list: list[dict[str, Any]] = [e for e in (events or []) if isinstance(e, dict)]
    if not ev_list and group_id:
        try:
            with DB_LOCK, database() as db:
                row = db.execute("SELECT context FROM case_context WHERE group_id=?", (group_id,)).fetchone()
            if row and row[0]:
                ctx = json.loads(row[0])
                if isinstance(ctx, dict) and isinstance(ctx.get("events"), list):
                    ev_list = [e for e in ctx["events"] if isinstance(e, dict)]
        except Exception:
            ev_list = []

    if not ev_list:
        return "\nPayload:\nN/A\n\nEvidence Log:\nN/A\n"

    # Prioritize events cited in verdict.evidence_ids when present
    wanted_ids: set[str] = set()
    if isinstance(verdict_obj, dict) and isinstance(verdict_obj.get("evidence_ids"), list):
        wanted_ids = {str(x) for x in verdict_obj["evidence_ids"] if x}

    prioritized = [
        e for e in ev_list
        if str(e.get("id") or e.get("event_id") or "") in wanted_ids
    ]
    selected = (prioritized + [e for e in ev_list if e not in prioritized])[:3]

    payloads: list[str] = []
    log_lines: list[str] = []
    for item in selected:
        p_snip, l_line = _extract_event_payload_and_log(item)
        if p_snip and p_snip not in payloads:
            payloads.append(p_snip)
        log_lines.append(l_line)

    payload_text = "\n".join(f"- {p}" for p in payloads[:3]) if len(payloads) > 1 else (payloads[0] if payloads else "N/A")
    logs_text = "\n".join(log_lines)
    return f"\nPayload:\n{payload_text}\n\nEvidence Log:\n{logs_text}\n"


def _is_true_security_incident(
    route: str,
    verdict_str: str | None,
    risk_score: int | float | None,
    action: str | None = None,
) -> bool:
    v_norm = str(verdict_str or "").strip().lower()
    act_norm = str(action or "").strip().lower()
    risk = float(risk_score) if isinstance(risk_score, (int, float)) else 0.0
    if v_norm == "benign" or act_norm == "close_alert":
        return False
    if route == "auto_action":
        # execute() already sends the single SOAR execution notification email.
        return False
    if route == "await_approval":
        return v_norm in ("true_positive", "malicious", "suspicious") or risk >= 50.0
    if route == "escalate":
        if v_norm in ("true_positive", "malicious", "suspicious") and risk >= 35.0:
            return True
        if risk >= 60.0:
            return True
        return False
    return False


def _claim_email_cooldown(db: sqlite3.Connection, sig_key: str) -> bool:
    cooldown_sec = int(os.environ.get("SOC_EMAIL_COOLDOWN_SEC", "0"))
    if cooldown_sec <= 0:
        return True
    bucket = int(time.time()) // cooldown_sec
    cd_id = f"cd:{sig_key}:{bucket}"[:250]
    if db.execute("SELECT 1 FROM notices WHERE event_id=?", (cd_id,)).fetchone() is not None:
        return False
    db.execute("INSERT OR IGNORE INTO notices(event_id) VALUES(?)", (cd_id,))
    return True


def _evaluate_campaign_email(
    db: sqlite3.Connection,
    campaign_key: str,
    actor: str | None,
) -> tuple[str, list[str]]:
    """IP-Rotation Aware Cooldown (disabled when SOC_EMAIL_COOLDOWN_SEC <= 0)."""
    cooldown_sec = int(os.environ.get("SOC_EMAIL_COOLDOWN_SEC", "0"))
    act = (str(actor or "").strip() or "unknown")[:128]
    if cooldown_sec <= 0:
        return "send_normal", [act]
    max_distinct = max(1, int(os.environ.get("SOC_EMAIL_MAX_DISTINCT_IPS", "3")))
    now = int(time.time())
    bucket = now // cooldown_sec
    cb = f"{campaign_key}:{bucket}"[:220]
    if db.execute("SELECT 1 FROM email_campaigns WHERE campaign_bucket=? AND actor=?", (cb, act)).fetchone() is not None:
        rows = db.execute("SELECT actor FROM email_campaigns WHERE campaign_bucket=? ORDER BY seen_at ASC", (cb,)).fetchall()
        return "suppress", [r[0] for r in rows]
    db.execute("INSERT INTO email_campaigns(campaign_bucket, actor, seen_at) VALUES(?,?,?)", (cb, act, now))
    rows = db.execute("SELECT actor FROM email_campaigns WHERE campaign_bucket=? ORDER BY seen_at ASC", (cb,)).fetchall()
    actors = [r[0] for r in rows]
    cnt = len(actors)
    if cnt <= max_distinct:
        return "send_normal", actors
    if cnt == max_distinct + 1:
        return "send_rotation_summary", actors
    return "suppress", actors


def _clean_ip(val: Any) -> str | None:
    ip_val = str(val or "").strip()
    if ip_val.startswith("::ffff:"):
        ip_val = ip_val[7:]
    if not ip_val or ip_val in {"-", "::1", "127.0.0.1", "0.0.0.0"}:
        return None
    try:
        return str(ipaddress.ip_address(ip_val))
    except ValueError:
        return None


def _query_log_stores(query_dict: dict[str, Any], timeout: float = 3.5) -> list[dict[str, Any]]:
    """Query local OpenSearch (soc-raw-*) first, falling back to Wazuh Indexer (wazuh-archives-*)."""
    query_body = json.dumps(query_dict).encode("utf-8")
    endpoints: list[tuple[str, dict[str, str]]] = [
        (os.environ.get("SOC_OPENSEARCH_URL", "http://soc-opensearch:9200").rstrip("/") + "/soc-raw-*/_search", {"Content-Type": "application/json"}),
    ]
    wz_url = os.environ.get("SOC_WAZUH_INDEXER_URL", "https://wazuh.indexer:9200").rstrip("/")
    wz_user = os.environ.get("SOC_WAZUH_INDEXER_USER", "admin")
    wz_pass = os.environ.get("SOC_WAZUH_INDEXER_PASS", "SecretPassword")
    if wz_url:
        tok = base64.b64encode(f"{wz_user}:{wz_pass}".encode("utf-8")).decode("ascii")
        endpoints.append((wz_url + "/wazuh-archives-*/_search", {"Content-Type": "application/json", "Authorization": f"Basic {tok}"}))
    ctx = ssl._create_unverified_context()
    for url, headers in endpoints:
        try:
            req = urllib.request.Request(url, data=query_body, headers=headers, method="POST")
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                data = json.loads(resp.read().decode("utf-8", "replace"))
            hits = ((data.get("hits") or {}).get("hits") or [])
            if hits:
                return hits
        except Exception:
            continue
    return []


def _lookup_dhcp_host(ip_val: str) -> str | None:
    """Resolve dynamic internal IP -> hostname via pfSense dhcpd (DHCPACK) logs with 5-minute TTL cache."""
    clean = _clean_ip(ip_val)
    if not clean:
        return None
    if clean in _INTERNAL_IP_TO_ASSET:
        return _INTERNAL_IP_TO_ASSET[clean]
    now = time.monotonic()
    cached = _DHCP_CACHE.get(clean)
    if cached and (now - cached[0]) < _DHCP_CACHE_TTL_S:
        return cached[1]
    hits = _query_log_stores({
        "size": 5,
        "sort": [{"@timestamp": {"order": "desc"}}],
        "query": {
            "bool": {
                "must": [
                    {"match_phrase": {"full_log": "DHCPACK"}},
                    {"match_phrase": {"full_log": clean}},
                ]
            }
        },
        "_source": ["full_log", "event.original"],
    }, timeout=2.5)
    resolved: str | None = None
    pat = re.compile(rf"DHCPACK\s+(?:on|to)\s+{re.escape(clean)}\s+(?:to|from)\s+([0-9a-fA-F:]+)(?:\s+\(([^)]+)\))?")
    for hit in hits:
        src = hit.get("_source") or {}
        text = str(src.get("full_log") or ((src.get("event") or {}).get("original") if isinstance(src.get("event"), dict) else "") or "")
        m = pat.search(text)
        if m:
            mac, host = m.group(1), (m.group(2) or "").strip()
            resolved = host.lower() if host else f"dhcp-{mac.replace(':', '')}"
            break
    _DHCP_CACHE[clean] = (now, resolved)
    return resolved


def _resolve_host_for_ip(ip_val: str | None, fallback_ws: str | None = None) -> str | None:
    clean = _clean_ip(ip_val)
    if clean:
        mapped = _INTERNAL_IP_TO_ASSET.get(clean) or _lookup_dhcp_host(clean)
        if mapped:
            return mapped
    ws = str(fallback_ws or "").strip()
    if ws and ws not in {"-", "localhost"}:
        return ws.lower()
    return None


def _lookup_ad_logon_source(logon_id: str) -> tuple[str | None, str | None]:
    """Correlate Windows SubjectLogonId / Sysmon LogonId -> EventID 4624 targetLogonId to find source IP & workstation."""
    lid = str(logon_id or "").strip()
    if not lid or lid.lower() in {"0x0", "0x3e7", "0x3e4", "0x3e5", "-"}:
        return None, None
    hits = _query_log_stores({
        "size": 5,
        "sort": [{"@timestamp": {"order": "desc"}}],
        "query": {
            "bool": {
                "must": [
                    {"match_phrase": {"data.win.system.eventID": "4624"}},
                    {"match_phrase": {"data.win.eventdata.targetLogonId": lid}},
                ]
            }
        },
        "_source": ["data.win.eventdata.ipAddress", "data.win.eventdata.workstationName", "data.win.eventdata.logonType"],
    })
    for hit in hits:
        src = hit.get("_source") or {}
        ed = (((src.get("data") or {}).get("win") or {}).get("eventdata") or {})
        ip_val = _clean_ip(ed.get("ipAddress"))
        ws_val = str(ed.get("workstationName") or "").strip()
        if ip_val:
            return ip_val, _resolve_host_for_ip(ip_val, ws_val)
    return None, None


def _lookup_windows_auth_failure_source(username: str) -> tuple[str | None, str | None]:
    """Correlate Windows EventID 4625 (missing IP) -> EventID 4768/4771 (Kerberos) or 4776 (NTLM)."""
    uname = str(username or "").strip().split("\\")[-1].split("@")[0].strip()
    if not uname or uname.lower() in _IGNORED_USERS or uname.endswith("$"):
        return None, None
    hits = _query_log_stores({
        "size": 8,
        "sort": [{"@timestamp": {"order": "desc"}}],
        "query": {
            "bool": {
                "must": [
                    {"terms": {"data.win.system.eventID.keyword": ["4768", "4771", "4776"]}},
                    {"match_phrase": {"data.win.eventdata.targetUserName": uname}},
                ]
            }
        },
        "_source": [
            "data.win.system.eventID",
            "data.win.eventdata.ipAddress",
            "data.win.eventdata.workstation",
            "data.win.eventdata.workstationName",
        ],
    })
    ws_fallback: str | None = None
    for hit in hits:
        src = hit.get("_source") or {}
        ed = (((src.get("data") or {}).get("win") or {}).get("eventdata") or {})
        ip_val = _clean_ip(ed.get("ipAddress"))
        ws_val = str(ed.get("workstation") or ed.get("workstationName") or "").strip()
        if ip_val:
            return ip_val, _resolve_host_for_ip(ip_val, ws_val)
        if ws_val and ws_val != "-" and not ws_fallback:
            ws_fallback = ws_val.lower()
    if ws_fallback:
        return _ASSET_TO_INTERNAL_IP.get(ws_fallback), ws_fallback
    return None, None


def _lookup_sysmon_process_source(process_guid: str) -> tuple[str | None, str | None, str | None, str | None]:
    """Correlate Sysmon ProcessGuid -> EventID 1 (LogonId -> 4624) and EventID 3 (Network Connection).
    Returns (remote_operator_ip, remote_operator_host, net_peer_ip, method).
    """
    pguid = str(process_guid or "").strip()
    if not pguid or pguid == "-":
        return None, None, None, None
    # 1) Try Sysmon EventID 1 to get logonId -> EventID 4624
    hits_e1 = _query_log_stores({
        "size": 3,
        "sort": [{"@timestamp": {"order": "desc"}}],
        "query": {
            "bool": {
                "must": [
                    {"match_phrase": {"data.win.system.eventID": "1"}},
                    {"match_phrase": {"data.win.eventdata.processGuid": pguid}},
                ]
            }
        },
        "_source": ["data.win.eventdata.logonId", "data.win.eventdata.parentProcessGuid"],
    })
    for hit in hits_e1:
        ed = ((((hit.get("_source") or {}).get("data") or {}).get("win") or {}).get("eventdata") or {})
        lid = str(ed.get("logonId") or "").strip()
        if lid:
            sip, shost = _lookup_ad_logon_source(lid)
            if sip:
                return sip, shost, None, "sysmon_e1_logonid_4624"
    # 2) Try Sysmon EventID 3 (Network Connection) for the same processGuid
    hits_e3 = _query_log_stores({
        "size": 5,
        "sort": [{"@timestamp": {"order": "desc"}}],
        "query": {
            "bool": {
                "must": [
                    {"match_phrase": {"data.win.system.eventID": "3"}},
                    {"match_phrase": {"data.win.eventdata.processGuid": pguid}},
                ]
            }
        },
        "_source": [
            "data.win.eventdata.sourceIp",
            "data.win.eventdata.destinationIp",
            "data.win.eventdata.initiated",
        ],
    })
    for hit in hits_e3:
        ed = ((((hit.get("_source") or {}).get("data") or {}).get("win") or {}).get("eventdata") or {})
        initiated = str(ed.get("initiated") or "").strip().lower()
        sip = _clean_ip(ed.get("sourceIp"))
        dip = _clean_ip(ed.get("destinationIp"))
        if initiated == "false" and sip:
            return sip, _resolve_host_for_ip(sip), dip, "sysmon_e3_inbound"
        if dip:
            return None, None, dip, "sysmon_e3_outbound"
    return None, None, None, None


def _lookup_linux_sshd_source(host: str, username: str) -> tuple[str | None, str | None]:
    """Correlate Linux local/auditd/sudo/FIM alert missing source_ip -> recent sshd Accepted session on same host."""
    h = str(host or "").strip()
    if not h or h.lower() in _PSEUDO_SENSOR_HOSTS:
        return None, None
    must_clauses: list[dict[str, Any]] = [
        {"match_phrase": {"agent.name": h}},
        {"match_phrase": {"full_log": "Accepted"}},
    ]
    uname = str(username or "").strip()
    if uname and uname.lower() not in _IGNORED_USERS:
        must_clauses.append({"match_phrase": {"full_log": f"for {uname}"}})
    hits = _query_log_stores({
        "size": 5,
        "sort": [{"@timestamp": {"order": "desc"}}],
        "query": {"bool": {"must": must_clauses}},
        "_source": ["data.srcip", "source.ip", "full_log"],
    })
    for hit in hits:
        src = hit.get("_source") or {}
        ip_val = _clean_ip(((src.get("data") or {}).get("srcip")) or ((src.get("source") or {}).get("ip")))
        if not ip_val:
            m = re.search(r"from\s+(\d{1,3}(?:\.\d{1,3}){3})\s+port", str(src.get("full_log") or ""))
            if m:
                ip_val = _clean_ip(m.group(1))
        if ip_val:
            return ip_val, _resolve_host_for_ip(ip_val)
    return None, None


def _correlate_ad_logon_source(group: dict[str, Any]) -> dict[str, Any]:
    """Multi-source log correlation engine:
    1) Any Windows event with subjectLogonId/logonId missing source_ip -> EventID 4624
    2) Windows 4625 (60122/100214/100215) missing source_ip -> workstationName + EventID 4768/4771/4776
    3) Sysmon events with processGuid missing source_ip -> EventID 1 (logonId->4624) + EventID 3 (Network)
    4) Linux auditd/sudo/FIM missing source_ip -> sshd Accepted session
    5) Pseudo-sensor host (pfsense/wazuh.manager) & 100401 -> Asset Inventory + pfSense dhcpd lease resolution
    """
    events = group.get("events")
    if not isinstance(events, list):
        return group
    lid_cache: dict[str, tuple[str | None, str | None]] = {}
    auth_cache: dict[str, tuple[str | None, str | None]] = {}
    pguid_cache: dict[str, tuple[str | None, str | None, str | None, str | None]] = {}
    ssh_cache: dict[tuple[str, str], tuple[str | None, str | None]] = {}
    updated = False
    new_events: list[Any] = []

    for ev in events:
        if not isinstance(ev, dict):
            new_events.append(ev)
            continue
        rid = str(ev.get("rule_id") or "")
        host = str(ev.get("host") or "").strip()
        host_lc = host.lower()
        raw = ev.get("raw") if isinstance(ev.get("raw"), dict) else {}
        full_log = str(raw.get("full_log") or "")
        data = raw.get("data") if isinstance(raw.get("data"), dict) else {}
        win = data.get("win") if isinstance(data.get("win"), dict) else {}
        win_sys = win.get("system") if isinstance(win.get("system"), dict) else {}
        win_ed = win.get("eventdata") if isinstance(win.get("eventdata"), dict) else {}
        win_eid = str(win_sys.get("eventID") or "")

        cur_sip = _clean_ip(ev.get("source_ip"))
        cur_dip = _clean_ip(ev.get("destination_ip"))
        corr_ip: str | None = None
        corr_host: str | None = None
        corr_dest_ip: str | None = None
        corr_dest_host: str | None = None
        corr_method: str | None = None
        corr_ref: str | None = None

        # Strategy 5A: Pseudo-sensor host (pfsense / wazuh.manager) -> map IP to real host (static inventory + DHCP)
        if host_lc in _PSEUDO_SENSOR_HOSTS:
            if cur_sip:
                mapped_src = _resolve_host_for_ip(cur_sip)
                if mapped_src:
                    corr_host = mapped_src
                    corr_method = "inventory_or_dhcp_source_ip"
            if cur_dip:
                mapped_dst = _resolve_host_for_ip(cur_dip)
                if mapped_dst:
                    corr_dest_host = mapped_dst
                    corr_method = corr_method or "inventory_or_dhcp_dest_ip"

        # Strategy 5B: Agent disconnect (504 / 100401) -> attach asset management IP metadata
        elif rid in {"504", "100401"} and not cur_sip:
            mgmt_ip = _ASSET_TO_INTERNAL_IP.get(host_lc)
            if mgmt_ip:
                corr_host = host_lc
                corr_ref = mgmt_ip
                corr_method = "inventory_agent_mgmt_ip"

        # Strategies 1-4: Missing source_ip on real endpoint alerts
        if not cur_sip and host_lc not in _PSEUDO_SENSOR_HOSTS and rid not in {"504", "100401"}:
            # Strategy 1: Any Windows event carrying subjectLogonId or logonId -> EventID 4624
            lid = str(win_ed.get("subjectLogonId") or win_ed.get("logonId") or "").strip()
            if not lid and full_log:
                m = re.search(r"(?:subjectLogonId|logonId)=(0x[0-9a-fA-F]+)", full_log)
                if m:
                    lid = m.group(1)
            if lid and lid.lower() not in {"0x0", "0x3e7", "0x3e4", "0x3e5", "-"}:
                if lid not in lid_cache:
                    lid_cache[lid] = _lookup_ad_logon_source(lid)
                sip, shost = lid_cache[lid]
                if sip:
                    corr_ip, corr_host, corr_method, corr_ref = sip, shost, "event4624_targetLogonId", lid

            # Strategy 2: Windows Logon Failure (4625 / 60122 / 100214 / 100215) -> workstationName + 4768/4771/4776
            if not corr_ip and (win_eid == "4625" or rid in {"60122", "100214", "100215"}):
                ws_direct = str(win_ed.get("workstationName") or win_ed.get("workstation") or "").strip()
                if ws_direct and ws_direct != "-":
                    corr_host = ws_direct.lower()
                    corr_ip = _ASSET_TO_INTERNAL_IP.get(corr_host)
                    corr_method = "event4625_workstationName"
                if not corr_ip:
                    tuser = str(win_ed.get("targetUserName") or ev.get("user") or "").strip()
                    if tuser:
                        if tuser not in auth_cache:
                            auth_cache[tuser] = _lookup_windows_auth_failure_source(tuser)
                        sip, shost = auth_cache[tuser]
                        if sip or shost:
                            corr_ip = sip
                            corr_host = shost or corr_host
                            corr_method = "event4768_4776_auth_correlation"
                            corr_ref = tuser

            # Strategy 3: Sysmon ProcessGuid -> EventID 1 (logonId->4624) + EventID 3 (Network Connection)
            if not corr_ip:
                pguid = str(win_ed.get("processGuid") or win_ed.get("parentProcessGuid") or "").strip()
                if not pguid and full_log:
                    m = re.search(r"(?:processGuid|parentProcessGuid)=(\{[0-9a-fA-F-]+\})", full_log)
                    if m:
                        pguid = m.group(1)
                if pguid and pguid != "-":
                    if pguid not in pguid_cache:
                        pguid_cache[pguid] = _lookup_sysmon_process_source(pguid)
                    sip, shost, peer_ip, smethod = pguid_cache[pguid]
                    if sip:
                        corr_ip, corr_host, corr_method, corr_ref = sip, shost, smethod, pguid
                    if peer_ip and not cur_dip:
                        corr_dest_ip = peer_ip
                        corr_dest_host = _resolve_host_for_ip(peer_ip)
                        corr_method = corr_method or smethod
                        corr_ref = corr_ref or pguid

            # Strategy 4: Linux local/auditd/sudo/FIM alert -> recent sshd Accepted session on same host
            is_linux_host = host_lc in {"webserver", "dataserver"} or bool(data.get("audit")) or "sudo" in full_log.lower() or rid in {"550", "554"}
            if not corr_ip and is_linux_host and not win_eid:
                luser = str(ev.get("user") or data.get("srcuser") or data.get("dstuser") or "").strip()
                if luser or rid in {"550", "554"}:
                    ckey = (host_lc, luser)
                    if ckey not in ssh_cache:
                        ssh_cache[ckey] = _lookup_linux_sshd_source(host, luser)
                    sip, shost = ssh_cache[ckey]
                    if sip:
                        corr_ip, corr_host, corr_method, corr_ref = sip, shost, "linux_sshd_session_correlation", luser or host_lc

        if corr_ip or corr_host or corr_dest_ip or corr_dest_host:
            ev = dict(ev)
            if corr_ip and not cur_sip:
                ev["source_ip"] = corr_ip
                ev["src_verified"] = True
            if corr_dest_ip and not cur_dip:
                ev["destination_ip"] = corr_dest_ip
            raw_copy = dict(raw)
            tags: list[str] = []
            if corr_ip:
                tags.append(f"correlatedSourceIP={corr_ip}")
            if corr_host:
                tags.append(f"correlatedSourceHost={corr_host}")
            if corr_dest_ip:
                tags.append(f"correlatedDestIP={corr_dest_ip}")
            if corr_dest_host:
                tags.append(f"correlatedDestHost={corr_dest_host}")
            if full_log and tags and "correlatedSource" not in full_log and "correlatedDest" not in full_log:
                raw_copy["full_log"] = full_log + " | " + " | ".join(tags)
            raw_copy["soc_correlated_source"] = {
                "ip": corr_ip or cur_sip,
                "host": corr_host,
                "dest_ip": corr_dest_ip or cur_dip,
                "dest_host": corr_dest_host,
                "ref": corr_ref,
                "method": corr_method,
            }
            ev["raw"] = raw_copy
            updated = True
        new_events.append(ev)

    if not updated:
        return group
    out = dict(group)
    out["events"] = new_events
    return out


def triage_case(payload: dict[str, Any]) -> dict[str, Any]:
    group_id = payload.get("group_id")
    events = payload.get("events")
    if not isinstance(group_id, str) or not 1 <= len(group_id) <= 256 or not isinstance(events, list) or not events:
        raise ValueError("invalid AlertGroup")
    _save_case_context(group_id, payload)
    prior = outcome("triage", group_id)
    if prior:
        return prior["detail"]
    cortex_jobs = run_cortex_enrichment(group_id, events)
    triage_payload = _apply_enrichment_to_group(payload, cortex_jobs)
    triage_payload = _correlate_ad_logon_source(triage_payload)
    if triage_payload is not payload:
        _save_case_context(group_id, triage_payload)
        events = triage_payload.get("events") or events
    result = call_json(required("SOC_API_URL").rstrip("/") + "/v1/triage", triage_payload,
                       {"X-API-Key": required("SOC_API_KEYS").split(",")[0]})
    if result.get("group_id") != group_id:
        raise ValueError("triage group mismatch")
    route = str(result.get("route") or "")
    case_id = None
    execution = None
    signed = result.get("proposal")
    operating_mode = os.environ.get("SOC_OPERATING_MODE", "enterprise").strip().lower()
    entity_key, subject_entity = _resolve_incident_entity(events, signed)
    merge_meta: dict[str, Any] = {"merged": False, "new_rule": True, "risk_jump": 0, "hit_count": 1, "rules": []}
    if route == "auto_action":
        if not isinstance(signed, dict):
            raise ValueError("auto_action missing signed proposal")
        execution = execute({**signed, "approval": {}})
    if route != "auto_close":
        first = events[0] if isinstance(events[0], dict) else {}
        raw_host = str(first.get("host") or "unknown")[:128]
        host = subject_entity if raw_host.lower() in _PSEUDO_SENSOR_HOSTS and not subject_entity.replace(".", "").isdigit() else raw_host
        rule = str(first.get("rule_id") or "unknown")[:64]
        severity = int(first.get("severity") or 0)
        verdict = result.get("verdict") if isinstance(result.get("verdict"), dict) else {}
        risk_int = int(result.get("risk_score") or 0)
        # Enterprise RBA filter: do NOT open TheHive cases for low-risk single-stage firewall blocks with no action
        is_passive_fw_block = (
            operating_mode == "enterprise"
            and route == "escalate"
            and raw_host.lower() in _PSEUDO_SENSOR_HOSTS
            and execution is None
            and risk_int < 65
            and str(verdict.get("verdict") or "") != "true_positive"
        )
        if not is_passive_fw_block:
            description = (
                f"Entity: {entity_key}\nSOC group: {group_id}\nHost/Sensor: {host} (sensor={raw_host})\nRule: {rule}\n"
                f"Risk: {risk_int}\nRoute: {route}\n"
                f"AI verdict: {verdict.get('verdict')}\nModel: {result.get('model')}\n"
                f"Action status: {execution.get('status') if execution else 'pending' if route == 'await_approval' else 'none'}"
            )
            case_id, merge_meta = case_for_entity_incident(
                group_id,
                entity_key,
                f"[SOC-Lab] Incident on {subject_entity} (initial rule {rule})",
                description,
                4 if severity >= 12 else 3 if severity >= 8 else 2,
                route,
                rule,
                risk_int,
            )
            if case_id:
                attach_event_observables(group_id, case_id, events, rule, host)
                if not merge_meta.get("merged"):
                    attach_initial_evidence_comment(group_id, case_id, result, events, route, execution)
            if cortex_jobs and case_id and not merge_meta.get("merged"):
                attach_cortex_to_case(group_id, case_id, cortex_jobs)
    if route == "await_approval":
        if not isinstance(signed, dict) or not isinstance(signed.get("proposal"), dict) or not case_id:
            raise ValueError("approval route missing signed proposal or case")
        proposal = signed["proposal"]
        approval_task(group_id,case_id,proposal)
        with DB_LOCK, database() as db:
            db.execute("INSERT OR IGNORE INTO pending_actions(group_id,signed,case_id) VALUES(?,?,?)",
                       (group_id,json.dumps(signed,separators=(",", ":")),case_id))
            db.commit()
            pending = db.execute("SELECT notified FROM pending_actions WHERE group_id=?",(group_id,)).fetchone()
        if pending and not pending[0]:
            verdict_val = result.get("verdict")
            llm_verdict_str = verdict_val.get("verdict") if isinstance(verdict_val, dict) else (verdict_val if verdict_val else "Null")
            llm_rationale = verdict_val.get("rationale", "") if isinstance(verdict_val, dict) else ""
            should_mail = _is_true_security_incident(
                "await_approval", llm_verdict_str, result.get("risk_score"), str(proposal.get("action") or "")
            )
            mail_mode = "suppress"
            campaign_actors: list[str] = []
            if should_mail:
                actor_ip = str(proposal.get("target") or first.get("source_ip") or "unknown")
                with DB_LOCK, database() as db:
                    mail_mode, campaign_actors = _evaluate_campaign_email(
                        db, f"appr:{host}:{rule}:{proposal.get('action')}", actor_ip
                    )
                    db.commit()
            if mail_mode in ("send_normal", "send_rotation_summary"):
                subj = (
                    f"[SOC-Lab] ⚠️ IP-ROTATION ATTACK ({len(campaign_actors)}+ IPs): Approval required for {proposal.get('action')} on {host} (Rule {rule})"
                    if mail_mode == "send_rotation_summary"
                    else f"[SOC-Lab] Approval required: {proposal.get('action')} {proposal.get('target')} (Rule {rule} on {host})"
                )
                rot_note = (
                    f"\n⚠️ IP-ROTATION CAMPAIGN DETECTED: {len(campaign_actors)} distinct targets/IPs on ({host}, Rule {rule}) in current 15m window: {', '.join(campaign_actors)}\n"
                    "Further individual emails for this (host, rule) are muted for the remainder of the 15m window; inspect all pending actions at http://10.10.40.20:8090/\n"
                    if mail_mode == "send_rotation_summary"
                    else (f"\nCampaign IPs seen in current 15m window ({len(campaign_actors)}): {', '.join(campaign_actors)}\n" if len(campaign_actors) > 1 else "")
                )
                ev_block = _format_group_evidence_block(group_id, events=events, verdict_obj=verdict_val)
                send_workflow_email(
                    subj,
                    f"TheHive case: {case_id}\nGroup: {group_id}\nHost: {host}\nRule: {rule}\n"
                    f"Risk Score: {result.get('risk_score')}\n"
                    f"Action: {proposal.get('action')}\n"
                    f"Target: {proposal.get('target')}\nAction ID: {proposal.get('action_id')}\n"
                    f"Proposal expires at Unix time: {proposal.get('expires_at')}\n"
                    f"LLM Verdict: {llm_verdict_str}\n"
                    f"LLM Rationale: {llm_rationale}\n"
                    f"{ev_block}"
                    f"{rot_note}"
                    "Review evidence in TheHive and use the LDAPS approval procedure. "
                    "No response action will occur without an authorized approver."
                )
            with DB_LOCK, database() as db:
                db.execute("UPDATE pending_actions SET notified=1 WHERE group_id=?",(group_id,))
                db.commit()
    elif route != "auto_close" and os.environ.get("SOC_GMAIL_SENDER"):
        notice_id = f"triage:{group_id}"
        verdict_val = result.get("verdict")
        llm_verdict_str = verdict_val.get("verdict") if isinstance(verdict_val, dict) else (verdict_val if verdict_val else "Null")
        llm_rationale = verdict_val.get("rationale", "") if isinstance(verdict_val, dict) else ""
        risk_val = int(result.get("risk_score") or 0)
        raw_sensor = str(first.get("host") or "").strip().lower()
        # 4-Tier Enterprise Notification Filter:
        # 1) Never spam human inbox with passive single-stage firewall drops (Action Status: none on pfsense)
        # 2) Never re-email merged repeat hits of an open incident UNLESS a new attack rule/stage appeared or risk jumped >= 15!
        suppress_passive_fw = (
            operating_mode == "enterprise"
            and route == "escalate"
            and raw_sensor in _PSEUDO_SENSOR_HOSTS
            and execution is None
            and len(merge_meta.get("rules") or []) <= 1
            and risk_val < 70
        )
        suppress_merged_repeat = (
            operating_mode == "enterprise"
            and bool(merge_meta.get("merged"))
            and not bool(merge_meta.get("new_rule"))
            and int(merge_meta.get("risk_jump") or 0) < 15
        )
        if (
            case_id
            and not suppress_passive_fw
            and not suppress_merged_repeat
            and _is_true_security_incident(route, llm_verdict_str, risk_val, None)
        ):
            actor_ip = str(first.get("source_ip") or first.get("user") or subject_entity)
            mail_mode = "suppress"
            campaign_actors = []
            with DB_LOCK, database() as db:
                already = db.execute("SELECT 1 FROM notices WHERE event_id=?", (notice_id,)).fetchone() is not None
                if not already:
                    db.execute("INSERT OR IGNORE INTO notices(event_id) VALUES(?)", (notice_id,))
                    mail_mode, campaign_actors = _evaluate_campaign_email(db, f"esc:{entity_key}:{rule}", actor_ip)
                db.commit()
            if mail_mode in ("send_normal", "send_rotation_summary"):
                is_escalated_chain = bool(merge_meta.get("merged")) and len(merge_meta.get("rules") or []) >= 2
                subj = (
                    f"[SOC-Lab] ⚠️ IP-ROTATION ATTACK ({len(campaign_actors)}+ sources): Rule {rule} on {host} ({llm_verdict_str})"
                    if mail_mode == "send_rotation_summary"
                    else (
                        f"[SOC-Lab] 🔥 Multi-Stage Incident Escalated (risk={risk_val}, rules={'+'.join(merge_meta.get('rules', []))}): {subject_entity}"
                        if is_escalated_chain
                        else f"[SOC-Lab] Security Incident ({llm_verdict_str}, risk={risk_val}): Rule {rule} on {host}"
                    )
                )
                rot_note = (
                    f"\n⚠️ IP-ROTATION CAMPAIGN DETECTED: {len(campaign_actors)} distinct sources on ({host}, Rule {rule}) in current 15m window: {', '.join(campaign_actors)}\n"
                    "Further individual emails for this (host, rule) are muted for the remainder of the 15m window; view all cases at http://10.10.40.20:8090/\n"
                    if mail_mode == "send_rotation_summary"
                    else (f"\nCampaign sources in current 15m window ({len(campaign_actors)}): {', '.join(campaign_actors)}\n" if len(campaign_actors) > 1 else "")
                )
                ev_block = _format_group_evidence_block(group_id, events=events, verdict_obj=verdict_val)
                send_workflow_email(
                    subj,
                    f"TheHive case: {case_id}\nGroup: {group_id}\nHost: {host}\nRule: {rule}\n"
                    f"Source/Actor: {actor_ip}\n"
                    f"Risk Score: {result.get('risk_score')}\nRoute: {route}\n"
                    f"LLM Verdict: {llm_verdict_str}\n"
                    f"LLM Rationale: {llm_rationale}\n"
                    f"Action Status: {execution.get('status') if execution else 'none'}\n"
                    f"{ev_block}"
                    f"{rot_note}"
                )
    response = {"group_id": group_id, "route": route, "case_id": case_id,
            "risk_score": result.get("risk_score"), "model": result.get("model"),
            "proposal": signed, "verdict": result.get("verdict"), "execution": execution}
    if cortex_jobs:
        response["cortex_jobs"] = cortex_jobs
    complete("triage", group_id, "complete", response)
    return response


def execute(payload: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(payload.get("proposal"), dict) or not isinstance(payload.get("signature"), str):
        raise ValueError("signed proposal required")
    if not isinstance(payload.get("approval", {}), dict):
        raise ValueError("approval invalid")
    identity = payload.get("approval", {}).get("approved_by")
    key = required("SOC_API_KEYS").split(",")[0]
    if identity is not None:
        group_id = payload["proposal"].get("group_id")
        with DB_LOCK, database() as db:
            row = db.execute("SELECT action_id,approved_by,decision,consumed,expires_at FROM approvals WHERE group_id=?", (group_id,)).fetchone()
        if not row or row[0] != payload["proposal"].get("action_id") or row[1] != identity or row[2] != "approved" or row[3] != 1 or int(row[4]) < int(time.time()):
            raise ValueError("reviewed approval required")
        keys = json.loads(required("SOC_APPROVER_API_KEYS"))
        key = keys[identity]
    res = call_json(required("SOC_API_URL").rstrip("/") + "/v1/actions/execute", payload,
                    {"X-API-Key": key})
    if os.environ.get("SOC_GMAIL_SENDER") and res.get("status") not in ("duplicate",):
        prop = payload["proposal"]
        act_id = str(prop.get("action_id") or "")
        op_mode = os.environ.get("SOC_OPERATING_MODE", "enterprise").strip().lower()
        dedup_bucket = int(time.time()) // 300
        grp_id_str = str(prop.get("group_id") or "")
        ctx_rule = "any"
        if grp_id_str:
            try:
                with DB_LOCK, database() as db:
                    crow = db.execute("SELECT context FROM case_context WHERE group_id=?", (grp_id_str,)).fetchone()
                if crow and crow[0]:
                    ctx_rule = str(json.loads(crow[0]).get("rule_id") or "any")[:32]
            except Exception:
                ctx_rule = "any"
        # In enterprise mode, deduplicate burst execution emails per (action, target, rule_id, status) over 5m
        # so distinct scenarios (e.g. SQLi 31106 -> SSH C1 100210) always notify immediately while floods stay muted.
        notice_id = (
            f"exec_ent:{prop.get('action')}:{prop.get('target')}:{ctx_rule}:{res.get('status')}:{dedup_bucket}"
            if op_mode == "enterprise"
            else f"exec:{act_id}:{res.get('status')}"
        )
        try:
            mail_mode = "suppress"
            campaign_actors: list[str] = []
            with DB_LOCK, database() as db:
                already = db.execute("SELECT 1 FROM notices WHERE event_id=?", (notice_id,)).fetchone() is not None
                if not already:
                    db.execute("INSERT OR IGNORE INTO notices(event_id) VALUES(?)", (notice_id,))
                    mail_mode, campaign_actors = _evaluate_campaign_email(
                        db, f"exec:{prop.get('action')}:{res.get('status')}", str(prop.get("target") or act_id)
                    )
                db.commit()
            if mail_mode in ("send_normal", "send_rotation_summary"):
                v_obj = prop.get("verdict")
                llm_v = v_obj.get("verdict") if isinstance(v_obj, dict) else (v_obj if v_obj else "Null")
                llm_rat = v_obj.get("rationale", "") if isinstance(v_obj, dict) else ""
                subj = (
                    f"[SOC-Lab] ⚠️ IP-ROTATION SOAR {res.get('status')}: {prop.get('action')} ({len(campaign_actors)}+ targets in 15m)"
                    if mail_mode == "send_rotation_summary"
                    else f"[SOC-Lab] SOAR Action {res.get('status')}: {prop.get('action')} {prop.get('target')}"
                )
                rot_note = (
                    f"\n⚠️ IP-ROTATION AUTO-RESPONSE: {len(campaign_actors)} distinct targets processed in current 15m window: {', '.join(campaign_actors)}\n"
                    "Further individual execution emails are muted for 15m while SOAR continues blocking every new attacker IP.\n"
                    if mail_mode == "send_rotation_summary"
                    else ""
                )
                ev_block = _format_group_evidence_block(str(prop.get("group_id") or ""), events=None, verdict_obj=v_obj)
                send_workflow_email(
                    subj,
                    f"SOAR Response Execution Notification\n"
                    f"Action ID: {act_id}\nGroup: {prop.get('group_id')}\n"
                    f"Action: {prop.get('action')}\nTarget: {prop.get('target')}\n"
                    f"Status: {res.get('status')}\n"
                    f"LLM Verdict: {llm_v}\n"
                    f"LLM Rationale: {llm_rat}\n"
                    f"Detail: {json.dumps(res.get('detail') or {}, ensure_ascii=False)}\n"
                    f"{ev_block}"
                    f"{rot_note}"
                )
        except Exception as exc:
            LOG.warning("execute_email_failed action_id=%s type=%s", act_id, type(exc).__name__)
    return res


def issue_approval_token(payload: dict[str, Any]) -> dict[str, Any]:
    group_id = payload.get("group_id")
    username = payload.get("username")
    password = payload.get("password")
    decision = payload.get("decision")
    action_id = payload.get("action_id")
    if not all(isinstance(x, str) and x for x in (group_id, username, password)) or not isinstance(action_id,str) or len(action_id)!=32 or decision not in ("approved", "rejected"):
        raise ValueError("approval fields invalid")
    identity = username.split("\\")[-1].split("@")[0].lower() + "@soclabs.local"
    if identity not in json.loads(required("SOC_APPROVER_API_KEYS")):
        raise ValueError("approver not allowed")
    with DB_LOCK, database() as db:
        pending = db.execute("SELECT signed FROM pending_actions WHERE group_id=?", (group_id,)).fetchone()
    if not pending:
        raise ValueError("pending action not found")
    signed = json.loads(pending[0])
    proposal = signed.get("proposal") if isinstance(signed,dict) else None
    if not isinstance(proposal,dict) or proposal.get("action_id") != action_id or int(proposal.get("expires_at",0)) <= int(time.time()):
        raise ValueError("pending action mismatch or expired")
    tls = Tls(validate=ssl.CERT_REQUIRED, ca_certs_file=required("SOC_LDAP_CA_FILE"))
    server = Server(required("SOC_LDAP_HOST"), port=636, use_ssl=True, tls=tls, connect_timeout=8)
    connection = Connection(server, user=identity, password=password, auto_bind=False, receive_timeout=8)
    try:
        if not connection.bind():
            raise ValueError("LDAP authentication failed")
    finally:
        connection.unbind()
    token = secrets.token_urlsafe(32)
    digest = hashlib.sha256(token.encode()).hexdigest()
    with DB_LOCK, database() as db:
        db.execute("INSERT INTO approvals(group_id,action_id,token_hash,approved_by,decision,expires_at,consumed) VALUES(?,?,?,?,?,?,0) "
                   "ON CONFLICT(group_id) DO UPDATE SET action_id=excluded.action_id,token_hash=excluded.token_hash,approved_by=excluded.approved_by,decision=excluded.decision,expires_at=excluded.expires_at,consumed=0",
                   (group_id,action_id,digest,identity,decision,int(time.time())+600))
        db.commit()
    return {"group_id":group_id,"approval_token":token,"expires_in_seconds":600}


def finalize_approval(payload: dict[str, Any]) -> dict[str, Any]:
    group_id = payload.get("group_id")
    token = payload.get("approval_token")
    if not isinstance(group_id,str) or not isinstance(token,str):
        raise ValueError("approval token required")
    digest = hashlib.sha256(token.encode()).hexdigest()
    with DB_LOCK, database() as db:
        row = db.execute("SELECT token_hash,approved_by,decision,expires_at,consumed,action_id FROM approvals WHERE group_id=?",(group_id,)).fetchone()
        if not row or row[4] or int(row[3])<int(time.time()) or not hmac.compare_digest(row[0],digest):
            raise ValueError("approval token invalid or expired")
        db.execute("UPDATE approvals SET consumed=1,token_hash='' WHERE group_id=?",(group_id,))
        db.commit()
    return resume_approval(group_id)


def resume_approval(group_id: str) -> dict[str, Any]:
    prior = outcome("approval",group_id)
    if prior:
        return prior["detail"]
    with DB_LOCK, database() as db:
        row = db.execute("SELECT action_id,approved_by,decision,expires_at,consumed FROM approvals WHERE group_id=?",
                         (group_id,)).fetchone()
        pending = db.execute("SELECT signed,case_id FROM pending_actions WHERE group_id=?",(group_id,)).fetchone()
    if not row or not pending or row[4] != 1:
        raise ValueError("approved action not ready")
    execution = None
    if row[2] == "approved":
        if int(row[3]) < int(time.time()):
            raise ValueError("approval expired before execution")
        signed = json.loads(pending[0])
        execution = execute({**signed,"approval":{"approved_by":row[1],"ticket":pending[1]}})
    status = execution.get("status") if execution else "rejected_by_user"
    case_comment(group_id,pending[1],"approval_result",
                 f"SOC response review: {row[2]} by {row[1]}. Action {row[0]} status: {status}.")
    response = {"group_id":group_id,"decision":row[2],"approved_by":row[1],"action_id":row[0],
                "case_id":pending[1],"execution":execution}
    complete("approval",group_id,"complete" if status in {"executed","dry_run","duplicate","rejected_by_user"} else "needs_attention",response)
    return response


def retry_approvals() -> None:
    while True:
        try:
            with DB_LOCK, database() as db:
                rows = db.execute("SELECT a.group_id FROM approvals a JOIN pending_actions p ON p.group_id=a.group_id "
                                  "LEFT JOIN outcomes o ON o.kind='approval' AND o.event_id=a.group_id "
                                  "WHERE a.consumed=1 AND a.expires_at>=? AND o.event_id IS NULL LIMIT 20",
                                  (int(time.time()),)).fetchall()
            for (group_id,) in rows:
                try:
                    resume_approval(group_id)
                except Exception as exc:
                    LOG.warning("approval_retry_failed group_id=%s type=%s",group_id,type(exc).__name__)
        except Exception as exc:
            LOG.error("approval_recovery_failed type=%s",type(exc).__name__)
        time.sleep(30)


def critical(payload: dict[str, Any]) -> dict[str, Any]:
    event_id = str(payload.get("id") or "")
    level = payload.get("level")
    if not event_id or not isinstance(level, int) or level < 12:
        raise ValueError("critical alert requires id and level >= 12")
    prior = outcome("critical",event_id)
    if prior:
        return prior["detail"]
    # Dead-Man's-Switch guard: when enterprise AI Triage pipeline is active, do NOT create raw un-triaged cases/emails
    op_mode = os.environ.get("SOC_OPERATING_MODE", "enterprise").strip().lower()
    if op_mode == "enterprise" and not payload.get("deadman_failover"):
        response = {"event_id": event_id, "case_id": None, "notified": False, "suppressed": "handled_by_ai_triage_pipeline"}
        complete("critical", event_id, "complete", response)
        return response
    host = str(payload.get("agent") or "unknown")[:128]
    rule = str(payload.get("rule_id") or "unknown")[:64]
    case_id = case_for("critical:" + event_id, f"[SOC-Lab CRITICAL] {rule} on {host}",
                       f"Critical Wazuh alert {event_id}\nLevel: {level}\nHost: {host}\n"
                       f"Rule: {rule}\nDescription: {str(payload.get('description') or '')[:300]}", 4, "critical")
    with DB_LOCK, database() as db:
        sent = db.execute("SELECT 1 FROM notices WHERE event_id=?", (event_id,)).fetchone() is not None
        cooldown_ok = (not sent) and _claim_email_cooldown(db, f"crit:{host}:{rule}")
        if not sent:
            db.execute("INSERT INTO notices(event_id) VALUES(?)", (event_id,))
            db.commit()
    if cooldown_ok:
        send_gmail_smtp(payload)
    response = {"event_id": event_id, "case_id": case_id, "notified": True}
    complete("critical",event_id,"complete",response)
    return response


def _thehive_api(method: str, path: str, body: dict[str, Any] | None = None, timeout: int = 10) -> Any:
    base = os.environ.get("SOC_THEHIVE_URL", "").strip().rstrip("/")
    key_file = os.environ.get("SOC_THEHIVE_KEY_FILE", "").strip()
    if not base or not key_file or not Path(key_file).exists():
        return None
    key = Path(key_file).read_text(encoding="utf-8").strip()
    if not key:
        return None
    data = json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode("utf-8") if body is not None else None
    headers = {"Authorization": "Bearer " + key, "Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(base + path, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8")
        return json.loads(raw) if raw.strip() else {}


def _parse_host_rule(title: str, description: str) -> tuple[str, str]:
    host = ""
    rule_id = ""
    for line in (description or "").splitlines():
        low = line.strip().lower()
        if low.startswith("host:") and not host:
            host = line.split(":", 1)[1].strip()
        elif low.startswith("rule:") and not rule_id:
            rule_id = line.split(":", 1)[1].strip()
    if (not host or not rule_id) and title and " on " in title:
        # Format: "[SOC-Lab] 92201 on DC01"
        left, right = title.rsplit(" on ", 1)
        if not host:
            host = right.strip()
        if not rule_id:
            parts = left.strip().split()
            if parts:
                rule_id = parts[-1].strip()
    return host, rule_id


_THEHIVE_SYNC_EVENT = threading.Event()
_LAST_THEHIVE_SYNC_TS = 0.0
_CASE_DETAIL_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
_CASE_DETAIL_LOCK = threading.Lock()


def _refresh_thehive_meta_once() -> None:
    global _LAST_THEHIVE_SYNC_TS
    now = int(time.time())
    try:
        items = _thehive_api(
            "POST",
            "/api/v1/query",
            {"query": [{"_name": "listCase"}, {"_name": "sort", "_fields": [{"_createdAt": "desc"}]}, {"_name": "page", "from": 0, "to": 200}]},
            timeout=8,
        )
        if isinstance(items, list) and items:
            rows_to_upsert: list[tuple[Any, ...]] = []
            for obj in items:
                if not isinstance(obj, dict):
                    continue
                cid = str(obj.get("_id") or "")
                if not cid:
                    continue
                title = str(obj.get("title") or "")
                desc = str(obj.get("description") or "")
                host, rule_id = _parse_host_rule(title, desc)
                status = str(obj.get("status") or "New")
                sev = int(obj.get("severity") or 0)
                tags = obj.get("tags") if isinstance(obj.get("tags"), list) else []
                rows_to_upsert.append((cid, title, host, rule_id, status, sev, json.dumps(tags), desc, now))
            if rows_to_upsert:
                with DB_LOCK, database() as db:
                    db.executemany(
                        "INSERT INTO case_meta_cache(case_id,title,host,rule_id,status,severity,tags,description,updated_at) "
                        "VALUES(?,?,?,?,?,?,?,?,?) "
                        "ON CONFLICT(case_id) DO UPDATE SET title=excluded.title,host=excluded.host,rule_id=excluded.rule_id,"
                        "status=excluded.status,severity=excluded.severity,tags=excluded.tags,description=excluded.description,updated_at=excluded.updated_at",
                        rows_to_upsert,
                    )
                    db.commit()
        _LAST_THEHIVE_SYNC_TS = time.monotonic()
    except Exception as exc:
        LOG.warning("thehive_meta_sync_failed type=%s", type(exc).__name__)


def _thehive_meta_sync_worker() -> None:
    while True:
        _THEHIVE_SYNC_EVENT.wait(timeout=60.0)
        _THEHIVE_SYNC_EVENT.clear()
        if (time.monotonic() - _LAST_THEHIVE_SYNC_TS) < 15.0:
            continue
        _refresh_thehive_meta_once()


def _sync_thehive_meta(case_ids: list[str]) -> dict[str, dict[str, Any]]:
    wanted = sorted({c for c in case_ids if isinstance(c, str) and c})
    if not wanted:
        return {}
    now = int(time.time())
    placeholders = ",".join("?" for _ in wanted)
    with DB_LOCK, database() as db:
        rows = db.execute(
            f"SELECT case_id, title, host, rule_id, status, severity, tags, description, updated_at "
            f"FROM case_meta_cache WHERE case_id IN ({placeholders})",
            wanted,
        ).fetchall()
    cached: dict[str, dict[str, Any]] = {}
    for cid, title, host, rule_id, status, sev, tags_s, desc, upd in rows:
        try:
            tags = json.loads(tags_s) if tags_s else []
        except ValueError:
            tags = []
        cached[cid] = {
            "case_id": cid,
            "title": title or "",
            "host": host or "",
            "rule_id": rule_id or "",
            "status": status or "New",
            "severity": int(sev or 0),
            "tags": tags,
            "description": desc or "",
            "updated_at": int(upd or 0),
        }
    stale_or_missing = any(cid not in cached or (now - cached[cid]["updated_at"]) > 300 for cid in wanted)
    if stale_or_missing and (time.monotonic() - _LAST_THEHIVE_SYNC_TS) >= 20.0:
        _THEHIVE_SYNC_EVENT.set()
    return cached


def _invalidate_case_detail_cache(case_id: str | None) -> None:
    if not case_id:
        return
    with _CASE_DETAIL_LOCK:
        _CASE_DETAIL_CACHE.pop(case_id, None)


def _fetch_thehive_case_full(case_id: str, force_refresh: bool = False) -> dict[str, Any]:
    if not case_id:
        return {"available": False, "case": None, "observables": [], "comments": [], "tasks": []}
    if not force_refresh:
        with _CASE_DETAIL_LOCK:
            hit = _CASE_DETAIL_CACHE.get(case_id)
            if hit and (time.monotonic() - hit[0]) <= 15.0:
                return hit[1]
    try:
        q_cid = urllib.parse.quote(case_id, safe="")
        with ThreadPoolExecutor(max_workers=4) as pool:
            f_case = pool.submit(_thehive_api, "GET", "/api/v1/case/" + q_cid, None, 5)
            f_obs = pool.submit(
                _thehive_api, "POST", "/api/v1/query",
                {"query": [{"_name": "getCase", "idOrName": case_id}, {"_name": "observables"}]}, 5,
            )
            f_com = pool.submit(
                _thehive_api, "POST", "/api/v1/query",
                {"query": [{"_name": "getCase", "idOrName": case_id}, {"_name": "comments"}]}, 5,
            )
            f_tsk = pool.submit(
                _thehive_api, "POST", "/api/v1/query",
                {"query": [{"_name": "getCase", "idOrName": case_id}, {"_name": "tasks"}]}, 5,
            )
            case_obj = f_case.result(timeout=6)
            if not isinstance(case_obj, dict):
                return {"available": False, "case": None, "observables": [], "comments": [], "tasks": []}
            try:
                observables = f_obs.result(timeout=6)
            except Exception:
                observables = []
            try:
                comments = f_com.result(timeout=6)
            except Exception:
                comments = []
            try:
                tasks = f_tsk.result(timeout=6)
            except Exception:
                tasks = []

        # Update cache with fresh case metadata
        title = str(case_obj.get("title") or "")
        desc = str(case_obj.get("description") or "")
        host, rule_id = _parse_host_rule(title, desc)
        tags = case_obj.get("tags") if isinstance(case_obj.get("tags"), list) else []
        with DB_LOCK, database() as db:
            db.execute(
                "INSERT INTO case_meta_cache(case_id,title,host,rule_id,status,severity,tags,description,updated_at) "
                "VALUES(?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(case_id) DO UPDATE SET title=excluded.title,host=excluded.host,rule_id=excluded.rule_id,"
                "status=excluded.status,severity=excluded.severity,tags=excluded.tags,description=excluded.description,updated_at=excluded.updated_at",
                (case_id, title, host, rule_id, str(case_obj.get("status") or "New"), int(case_obj.get("severity") or 0), json.dumps(tags), desc, int(time.time())),
            )
            db.commit()
        payload = {
            "available": True,
            "case": {
                "_id": case_obj.get("_id"),
                "number": case_obj.get("number"),
                "title": title,
                "description": desc,
                "status": case_obj.get("status"),
                "stage": case_obj.get("stage"),
                "severity": case_obj.get("severity"),
                "severityLabel": case_obj.get("severityLabel"),
                "tlpLabel": case_obj.get("tlpLabel"),
                "papLabel": case_obj.get("papLabel"),
                "tags": tags,
                "impactStatus": case_obj.get("impactStatus"),
                "summary": case_obj.get("summary"),
                "createdAt": case_obj.get("_createdAt"),
                "updatedAt": case_obj.get("_updatedAt"),
                "host": host,
                "rule_id": rule_id,
            },
            "observables": [
                {
                    "id": o.get("_id"),
                    "dataType": o.get("dataType"),
                    "data": o.get("data"),
                    "ioc": o.get("ioc"),
                    "sighted": o.get("sighted"),
                    "tags": o.get("tags") or [],
                    "message": o.get("message") or "",
                }
                for o in (observables if isinstance(observables, list) else []) if isinstance(o, dict)
            ],
            "comments": [
                {
                    "id": c.get("_id"),
                    "createdBy": c.get("createdBy"),
                    "createdAt": c.get("createdAt"),
                    "message": c.get("message") or "",
                }
                for c in (comments if isinstance(comments, list) else []) if isinstance(c, dict)
            ],
            "tasks": [
                {
                    "id": t.get("_id"),
                    "title": t.get("title"),
                    "group": t.get("group"),
                    "status": t.get("status"),
                    "mandatory": t.get("mandatory"),
                    "description": t.get("description") or "",
                }
                for t in (tasks if isinstance(tasks, list) else []) if isinstance(t, dict)
            ],
        }
        with _CASE_DETAIL_LOCK:
            _CASE_DETAIL_CACHE[case_id] = (time.monotonic(), payload)
            if len(_CASE_DETAIL_CACHE) > 128:
                oldest = min(_CASE_DETAIL_CACHE, key=lambda k: _CASE_DETAIL_CACHE[k][0])
                _CASE_DETAIL_CACHE.pop(oldest, None)
        return payload
    except Exception as exc:
        LOG.warning("thehive_case_full_failed case_id=%s type=%s", case_id, type(exc).__name__)
        return {"available": False, "case": None, "observables": [], "comments": [], "tasks": []}


def list_ui_cases() -> dict[str, Any]:
    now = int(time.time())
    thehive_url = os.environ.get("SOC_THEHIVE_PUBLIC_URL", "http://10.10.40.20:9000").strip().rstrip("/")
    approvers: list[str] = []
    raw_keys = os.environ.get("SOC_APPROVER_API_KEYS", "").strip()
    if raw_keys:
        try:
            parsed = json.loads(raw_keys)
            if isinstance(parsed, dict):
                approvers = sorted(str(k) for k in parsed.keys())
        except ValueError:
            pass

    with DB_LOCK, database() as db:
        total_triage = int(db.execute("SELECT COUNT(*) FROM outcomes WHERE kind='triage'").fetchone()[0])
        triage_rows = db.execute(
            "SELECT event_id, detail, completed_at FROM outcomes "
            "WHERE kind='triage' AND (detail LIKE '%needs_human%' OR detail LIKE '%need_human%') "
            "ORDER BY completed_at DESC LIMIT 200"
        ).fetchall()
        pending_rows = db.execute(
            "SELECT group_id, signed, case_id, notified FROM pending_actions LIMIT 200"
        ).fetchall()
        pending_gids = [str(r[0]) for r in pending_rows if r[0]]
        if pending_gids:
            ph_p = ",".join("?" for _ in pending_gids)
            for pgid, pdet, pcomp in db.execute(
                f"SELECT event_id, detail, completed_at FROM outcomes WHERE kind='triage' AND event_id IN ({ph_p})",
                pending_gids,
            ).fetchall():
                triage_rows.append((pgid, pdet, pcomp))

        needed_gids = sorted({str(r[0]) for r in triage_rows if r[0]} | set(pending_gids))
        approval_outcomes: dict[str, Any] = {}
        approval_rows: dict[str, dict[str, Any]] = {}
        enrich_rows: dict[str, Any] = {}
        context_rows: dict[str, Any] = {}
        if needed_gids:
            ph = ",".join("?" for _ in needed_gids)
            approval_outcomes = {
                row[0]: json.loads(row[1])
                for row in db.execute(
                    f"SELECT event_id, detail FROM outcomes WHERE kind='approval' AND event_id IN ({ph})",
                    needed_gids,
                ).fetchall()
            }
            approval_rows = {
                row[0]: {
                    "action_id": row[1],
                    "approved_by": row[2],
                    "decision": row[3],
                    "expires_at": int(row[4]),
                    "consumed": int(row[5]),
                }
                for row in db.execute(
                    f"SELECT group_id, action_id, approved_by, decision, expires_at, consumed FROM approvals WHERE group_id IN ({ph})",
                    needed_gids,
                ).fetchall()
            }
            enrich_rows = {
                row[0]: json.loads(row[1])
                for row in db.execute(
                    f"SELECT group_id, jobs FROM enrichments WHERE group_id IN ({ph})",
                    needed_gids,
                ).fetchall()
            }
            context_rows = {
                row[0]: json.loads(row[1])
                for row in db.execute(
                    f"SELECT group_id, context FROM case_context WHERE group_id IN ({ph})",
                    needed_gids,
                ).fetchall()
            }

    # Collect case IDs to enrich from local metadata cache (non-blocking!)
    all_case_ids: list[str] = [str(r[2]) for r in pending_rows if r[2]]
    triage_map: dict[str, tuple[dict[str, Any], int]] = {}
    raw_needs_human: list[tuple[str, dict[str, Any], int, dict[str, Any], str]] = []
    seen_nh: set[str] = set()
    for gid, det_str, completed_at in triage_rows:
        try:
            det = json.loads(det_str)
        except ValueError:
            continue
        triage_map[gid] = (det, int(completed_at))
        v_obj = det.get("verdict") if isinstance(det.get("verdict"), dict) else {}
        v_str = str(v_obj.get("verdict") or (det.get("verdict") if isinstance(det.get("verdict"), str) else "")).lower()
        if v_str in ("needs_human", "need_human") and gid not in seen_nh and len(raw_needs_human) < 200:
            seen_nh.add(gid)
            if det.get("case_id"):
                all_case_ids.append(str(det.get("case_id")))
            raw_needs_human.append((gid, det, int(completed_at), v_obj, v_str))

    meta_map = _sync_thehive_meta(all_case_ids)

    needs_human_list: list[dict[str, Any]] = []
    for gid, det, completed_at, v_obj, v_str in raw_needs_human:
        cid = det.get("case_id") or ""
        meta = meta_map.get(cid, {})
        ctx = context_rows.get(gid, {})
        needs_human_list.append({
            "group_id": gid,
            "case_id": cid or None,
            "title": meta.get("title") or (f"[SOC-Lab] {ctx.get('rule_id')} on {ctx.get('host')}" if ctx.get("rule_id") else ""),
            "host": ctx.get("host") or meta.get("host") or "",
            "rule_id": ctx.get("rule_id") or meta.get("rule_id") or "",
            "rule_description": ctx.get("rule_description") or "",
            "severity": ctx.get("severity") or meta.get("severity") or 0,
            "source_ip": ctx.get("source_ip") or "",
            "user": ctx.get("user") or "",
            "event_count": ctx.get("event_count") or 0,
            "thehive_status": meta.get("status") or "New",
            "route": det.get("route"),
            "risk_score": det.get("risk_score"),
            "verdict": v_str,
            "confidence": v_obj.get("confidence"),
            "category": v_obj.get("category"),
            "attack_techniques": v_obj.get("attack_techniques") or [],
            "recommended_playbook": v_obj.get("recommended_playbook") or "none",
            "missing_info": v_obj.get("missing_info") or [],
            "evidence_ids": v_obj.get("evidence_ids") or [],
            "rationale": v_obj.get("rationale") or "",
            "model": det.get("model"),
            "completed_at": completed_at,
            "cortex_jobs": det.get("cortex_jobs") or enrich_rows.get(gid) or [],
        })

    await_approval_list: list[dict[str, Any]] = []
    pending_active = 0
    pending_expired = 0
    pending_decided = 0
    for gid, signed_str, case_id, _notified in pending_rows:
        try:
            signed = json.loads(signed_str)
        except ValueError:
            signed = {}
        prop = signed.get("proposal") if isinstance(signed.get("proposal"), dict) else {}
        expires_at = int(prop.get("expires_at") or 0)
        appr = approval_rows.get(gid)
        appr_out = approval_outcomes.get(gid)
        triage_entry = triage_map.get(gid)
        triage_det = triage_entry[0] if triage_entry else {}
        completed_at = triage_entry[1] if triage_entry else 0
        v_obj = triage_det.get("verdict") if isinstance(triage_det.get("verdict"), dict) else {}
        if not v_obj and isinstance(prop.get("verdict"), dict):
            v_obj = prop["verdict"]
        v_str = str(v_obj.get("verdict") or "")
        meta = meta_map.get(case_id or "", {})
        ctx = context_rows.get(gid, {})

        execution_status = None
        approved_by = None
        if appr and appr.get("consumed") == 1:
            decision = appr.get("decision")
            approved_by = appr.get("approved_by")
            approval_status = "approved" if decision == "approved" else "rejected"
            pending_decided += 1
            if isinstance(appr_out, dict):
                exec_obj = appr_out.get("execution")
                execution_status = exec_obj.get("status") if isinstance(exec_obj, dict) else "rejected_by_user"
        elif expires_at and expires_at <= now:
            approval_status = "expired"
            pending_expired += 1
        else:
            approval_status = "pending"
            pending_active += 1

        alert_meta = prop.get("alert") if isinstance(prop.get("alert"), dict) else {}
        await_approval_list.append({
            "group_id": gid,
            "case_id": case_id,
            "title": meta.get("title") or (f"[SOC-Lab] {ctx.get('rule_id')} on {ctx.get('host')}" if ctx.get("rule_id") else ""),
            "host": ctx.get("host") or meta.get("host") or "",
            "rule_id": ctx.get("rule_id") or meta.get("rule_id") or "",
            "rule_description": ctx.get("rule_description") or "",
            "severity": ctx.get("severity") or alert_meta.get("severity") or meta.get("severity") or 0,
            "source_ip": ctx.get("source_ip") or (prop.get("target") if prop.get("target_type") == "ip" else ""),
            "user": ctx.get("user") or "",
            "thehive_status": meta.get("status") or "New",
            "action": prop.get("action"),
            "target": prop.get("target"),
            "target_type": prop.get("target_type"),
            "action_id": prop.get("action_id"),
            "blast_radius": prop.get("blast_radius"),
            "ttl_hours": prop.get("ttl_hours"),
            "expires_at": expires_at,
            "approval_status": approval_status,
            "approved_by": approved_by,
            "execution_status": execution_status,
            "risk_score": triage_det.get("risk_score") if triage_det.get("risk_score") is not None else prop.get("risk_score"),
            "verdict": v_str,
            "confidence": v_obj.get("confidence"),
            "category": v_obj.get("category"),
            "attack_techniques": v_obj.get("attack_techniques") or [],
            "recommended_playbook": v_obj.get("recommended_playbook") or "none",
            "missing_info": v_obj.get("missing_info") or [],
            "rationale": v_obj.get("rationale") or "",
            "model": triage_det.get("model"),
            "completed_at": completed_at,
            "cortex_jobs": triage_det.get("cortex_jobs") or enrich_rows.get(gid) or [],
        })

    status_rank = {"pending": 0, "approved": 1, "rejected": 2, "expired": 3}
    await_approval_list.sort(
        key=lambda x: (status_rank.get(x["approval_status"], 9), -(x["completed_at"] or x["expires_at"] or 0))
    )

    return {
        "summary": {
            "pending_active": pending_active,
            "pending_decided": pending_decided,
            "pending_expired": pending_expired,
            "needs_human": len(needs_human_list),
            "total_triage": total_triage,
            "approvers": approvers,
            "server_time": now,
            "thehive_url": thehive_url,
        },
        "await_approval": await_approval_list,
        "needs_human": needs_human_list,
    }


def get_ui_case_detail(group_id: str) -> dict[str, Any]:
    if not group_id or len(group_id) > 256:
        raise ValueError("invalid group_id")
    now = int(time.time())
    with DB_LOCK, database() as db:
        triage_row = db.execute(
            "SELECT status, detail, completed_at FROM outcomes WHERE kind='triage' AND event_id=?", (group_id,)
        ).fetchone()
        appr_out_row = db.execute(
            "SELECT status, detail, completed_at FROM outcomes WHERE kind='approval' AND event_id=?", (group_id,)
        ).fetchone()
        pending_row = db.execute(
            "SELECT signed, case_id, notified FROM pending_actions WHERE group_id=?", (group_id,)
        ).fetchone()
        appr_row = db.execute(
            "SELECT action_id, approved_by, decision, expires_at, consumed FROM approvals WHERE group_id=?", (group_id,)
        ).fetchone()
        enrich_row = db.execute(
            "SELECT jobs, enriched_at FROM enrichments WHERE group_id=?", (group_id,)
        ).fetchone()
        ctx_row = db.execute(
            "SELECT context, saved_at FROM case_context WHERE group_id=?", (group_id,)
        ).fetchone()
        case_row = db.execute(
            "SELECT case_id, route FROM cases WHERE event_id=?", (group_id,)
        ).fetchone()

    triage_det = json.loads(triage_row[1]) if triage_row else {}
    triage_at = int(triage_row[2]) if triage_row else 0
    appr_out = json.loads(appr_out_row[1]) if appr_out_row else None
    signed = json.loads(pending_row[0]) if pending_row else (triage_det.get("proposal") if isinstance(triage_det.get("proposal"), dict) else None)
    prop = signed.get("proposal") if isinstance(signed, dict) and isinstance(signed.get("proposal"), dict) else None
    case_id = (
        (pending_row[1] if pending_row else None)
        or triage_det.get("case_id")
        or (case_row[0] if case_row else None)
        or ""
    )
    cortex_jobs = (
        (json.loads(enrich_row[0]) if enrich_row else None)
        or triage_det.get("cortex_jobs")
        or []
    )
    event_ctx = json.loads(ctx_row[0]) if ctx_row else None
    thehive_full = _fetch_thehive_case_full(case_id) if case_id else {"available": False, "case": None, "observables": [], "comments": [], "tasks": []}

    approval_status = None
    approved_by = None
    execution = appr_out.get("execution") if isinstance(appr_out, dict) else triage_det.get("execution")
    if pending_row:
        expires_at = int((prop or {}).get("expires_at") or 0)
        if appr_row and int(appr_row[4]) == 1:
            approval_status = "approved" if appr_row[2] == "approved" else "rejected"
            approved_by = appr_row[1]
        elif expires_at and expires_at <= now:
            approval_status = "expired"
        else:
            approval_status = "pending"

    v_obj = triage_det.get("verdict") if isinstance(triage_det.get("verdict"), dict) else {}
    if not v_obj and isinstance((prop or {}).get("verdict"), dict):
        v_obj = prop["verdict"]

    th_case = thehive_full.get("case") or {}
    return {
        "group_id": group_id,
        "case_id": case_id or None,
        "route": triage_det.get("route") or (case_row[1] if case_row else ""),
        "risk_score": triage_det.get("risk_score") if triage_det.get("risk_score") is not None else (prop or {}).get("risk_score"),
        "model": triage_det.get("model"),
        "completed_at": triage_at,
        "server_time": now,
        "host": (event_ctx or {}).get("host") or th_case.get("host") or "",
        "rule_id": (event_ctx or {}).get("rule_id") or th_case.get("rule_id") or "",
        "rule_description": (event_ctx or {}).get("rule_description") or "",
        "severity": (event_ctx or {}).get("severity") or ((prop or {}).get("alert") or {}).get("severity") or th_case.get("severity") or 0,
        "verdict": v_obj,
        "proposal": prop,
        "approval_status": approval_status,
        "approved_by": approved_by,
        "execution": execution,
        "event_context": event_ctx,
        "cortex_jobs": cortex_jobs,
        "thehive": thehive_full,
    }


def ui_add_case_note(payload: dict[str, Any], session_user: dict[str, Any] | None = None) -> dict[str, Any]:
    case_id = str(payload.get("case_id") or "").strip()
    note = str(payload.get("note") or "").strip()
    if session_user:
        analyst = f"{session_user.get('display_name') or session_user['identity']} ({session_user['identity']})"[:100]
    else:
        analyst = str(payload.get("analyst") or "SOC Analyst").strip()[:80]
    resolution = str(payload.get("resolution") or "").strip()
    if not case_id:
        raise ValueError("case_id required")
    if not note and not resolution:
        raise ValueError("note or resolution required")
    result: dict[str, Any] = {"case_id": case_id, "comment_added": False, "status_updated": False}
    if note:
        msg = f"[SOC Portal - {analyst}] {note}"[:4000]
        _thehive_api("POST", "/api/v1/case/" + urllib.parse.quote(case_id, safe="") + "/comment", {"message": msg, "external": False})
        result["comment_added"] = True
    if resolution in ("InProgress", "TruePositive", "FalsePositive", "Indeterminate"):
        if resolution == "InProgress":
            patch = {"status": "InProgress"}
        else:
            patch = {
                "status": "Resolved",
                "impactStatus": "WithImpact" if resolution == "TruePositive" else "NoImpact",
                "summary": (note or f"Closed as {resolution} by {analyst} via SOC Portal")[:1000],
            }
        _thehive_api("PATCH", "/api/v1/case/" + urllib.parse.quote(case_id, safe=""), patch)
        result["status_updated"] = True
        result["new_status"] = patch["status"]
        # Refresh cache immediately
        _invalidate_case_detail_cache(case_id)
        _fetch_thehive_case_full(case_id, force_refresh=True)
    else:
        _invalidate_case_detail_cache(case_id)
    return result


def purge_ui_backlog() -> dict[str, Any]:
    """Purge all pending/backlog await_approval rows and needs_human triage outcomes."""
    with DB_LOCK, database() as db:
        pending_gids = [str(r[0]) for r in db.execute("SELECT group_id FROM pending_actions").fetchall()]
        nh_gids: list[str] = []
        for gid, det_s in db.execute(
            "SELECT event_id, detail FROM outcomes WHERE kind='triage' AND (detail LIKE '%needs_human%' OR detail LIKE '%need_human%')"
        ).fetchall():
            try:
                det = json.loads(det_s)
                v_obj = det.get("verdict") if isinstance(det.get("verdict"), dict) else {}
                v_str = str(v_obj.get("verdict") or (det.get("verdict") if isinstance(det.get("verdict"), str) else "")).lower()
                if v_str in ("needs_human", "need_human"):
                    nh_gids.append(str(gid))
            except ValueError:
                continue
        del_pending = db.execute("DELETE FROM pending_actions").rowcount
        del_approvals = db.execute("DELETE FROM approvals").rowcount
        del_appr_out = db.execute("DELETE FROM outcomes WHERE kind='approval'").rowcount
        del_nh = 0
        for chunk_start in range(0, len(nh_gids), 200):
            chunk = nh_gids[chunk_start:chunk_start + 200]
            ph = ",".join("?" for _ in chunk)
            del_nh += db.execute(
                f"DELETE FROM outcomes WHERE kind='triage' AND event_id IN ({ph})",
                chunk,
            ).rowcount
        all_purged_gids = sorted(set(pending_gids) | set(nh_gids))
        for chunk_start in range(0, len(all_purged_gids), 200):
            chunk = all_purged_gids[chunk_start:chunk_start + 200]
            ph = ",".join("?" for _ in chunk)
            db.execute(f"DELETE FROM case_context WHERE group_id IN ({ph})", chunk)
            db.execute(f"DELETE FROM enrichments WHERE group_id IN ({ph})", chunk)
            db.execute(f"DELETE FROM case_tasks WHERE group_id IN ({ph})", chunk)
        db.commit()
    with _CASE_DETAIL_LOCK:
        _CASE_DETAIL_CACHE.clear()
    return {
        "purged_pending_actions": del_pending,
        "purged_approvals": del_approvals,
        "purged_approval_outcomes": del_appr_out,
        "purged_needs_human_outcomes": del_nh,
    }


_UI_SESSION_COOKIE = "soc_ui_session"
_UI_SESSION_TTL_S = max(900, int(os.environ.get("SOC_UI_SESSION_TTL_S", "28800")))
_LOGIN_FAILURES: dict[str, list[float]] = {}
_LOGIN_LOCK = threading.Lock()
_UI_ADMIN_AD_GROUPS = ("domain admins", "enterprise admins", "schema admins", "administrators", "soc admins")


def _check_login_rate_limit(client_key: str) -> None:
    now = time.monotonic()
    with _LOGIN_LOCK:
        recent = [t for t in _LOGIN_FAILURES.get(client_key, []) if (now - t) < 300.0]
        if recent:
            _LOGIN_FAILURES[client_key] = recent
        else:
            _LOGIN_FAILURES.pop(client_key, None)
        if len(recent) >= 5 and (now - recent[-1]) < 60.0:
            raise PermissionError("rate_limited")


def _record_login_failure(client_key: str) -> None:
    now = time.monotonic()
    with _LOGIN_LOCK:
        arr = [t for t in _LOGIN_FAILURES.get(client_key, []) if (now - t) < 300.0]
        arr.append(now)
        _LOGIN_FAILURES[client_key] = arr[-10:]


def _clear_login_failures(client_key: str) -> None:
    with _LOGIN_LOCK:
        _LOGIN_FAILURES.pop(client_key, None)


def _ldap_escape_filter(val: str) -> str:
    return (
        val.replace("\\", r"\5c")
        .replace("*", r"\2a")
        .replace("(", r"\28")
        .replace(")", r"\29")
        .replace("\x00", r"\00")
    )


def ui_login(payload: dict[str, Any], client_ip: str = "") -> tuple[dict[str, Any], str]:
    username = payload.get("username")
    password = payload.get("password")
    if not isinstance(username, str) or not isinstance(password, str) or not username.strip() or not password:
        raise ValueError("credentials required")
    sam = username.strip().split("\\")[-1].split("@")[0].strip().lower()
    if not sam or re.fullmatch(r"[a-z0-9._-]{1,64}", sam) is None:
        raise ValueError("invalid username")
    rate_key = f"{client_ip}:{sam}"
    _check_login_rate_limit(rate_key)

    domain = os.environ.get("SOC_LDAP_DOMAIN", "soclabs.local").strip().lower()
    identity = f"{sam}@{domain}"
    explicit_admins = {
        x.strip().lower()
        for x in os.environ.get("SOC_UI_ADMIN_USERS", "").split(",")
        if x.strip()
    }

    tls = Tls(validate=ssl.CERT_REQUIRED, ca_certs_file=required("SOC_LDAP_CA_FILE"))
    server = Server(required("SOC_LDAP_HOST"), port=636, use_ssl=True, tls=tls, connect_timeout=8)
    connection = Connection(server, user=identity, password=password, auto_bind=False, receive_timeout=8)
    display_name = sam
    matched_role = ""
    try:
        if not connection.bind():
            _record_login_failure(rate_key)
            raise ValueError("LDAP authentication failed")
        base_dn = ",".join(f"DC={part}" for part in domain.split(".") if part)
        connection.search(
            base_dn,
            f"(sAMAccountName={_ldap_escape_filter(sam)})",
            SUBTREE,
            attributes=["cn", "displayName", "memberOf"],
        )
        groups_raw: list[str] = []
        if connection.entries:
            entry = connection.entries[0]
            dn_val = entry["displayName"].value if "displayName" in entry else None
            cn_val = entry["cn"].value if "cn" in entry else None
            if isinstance(dn_val, str) and dn_val.strip():
                display_name = dn_val.strip()
            elif isinstance(cn_val, str) and cn_val.strip():
                display_name = cn_val.strip()
            if "memberOf" in entry:
                groups_raw = [str(g) for g in entry.memberOf.values]
        low_groups = " | ".join(groups_raw).lower()
        for grp in _UI_ADMIN_AD_GROUPS:
            if f"cn={grp}," in low_groups or f"cn={grp} " in low_groups:
                matched_role = grp.title()
                break
        if not matched_role and identity in explicit_admins:
            matched_role = "SOC Admin"
    finally:
        try:
            connection.unbind()
        except Exception:
            pass

    if not matched_role:
        _record_login_failure(rate_key)
        raise PermissionError("not_admin")

    approver_keys = json.loads(required("SOC_APPROVER_API_KEYS"))
    if identity not in approver_keys:
        raise PermissionError("admin_not_in_approver_keys")

    _clear_login_failures(rate_key)
    raw_token = secrets.token_urlsafe(32)
    sess_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    csrf_token = secrets.token_urlsafe(24)
    now = int(time.time())
    expires_at = now + _UI_SESSION_TTL_S
    with DB_LOCK, database() as db:
        db.execute("DELETE FROM ui_sessions WHERE expires_at <= ?", (now,))
        db.execute(
            "INSERT INTO ui_sessions(session_hash, identity, display_name, role, csrf_token, created_at, expires_at) "
            "VALUES(?,?,?,?,?,?,?)",
            (sess_hash, identity, display_name[:120], matched_role[:64], csrf_token, now, expires_at),
        )
        db.commit()
    user_info = {
        "identity": identity,
        "display_name": display_name,
        "role": matched_role,
        "expires_at": expires_at,
    }
    return {"authenticated": True, "user": user_info, "csrf_token": csrf_token}, raw_token


def get_ui_session(cookie_header: str | None) -> dict[str, Any] | None:
    if not cookie_header:
        return None
    jar = cookies.SimpleCookie()
    try:
        jar.load(cookie_header)
    except cookies.CookieError:
        return None
    morsel = jar.get(_UI_SESSION_COOKIE)
    if morsel is None or not morsel.value:
        return None
    raw_token = morsel.value.strip()
    if not 20 <= len(raw_token) <= 128:
        return None
    sess_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    now = int(time.time())
    with DB_LOCK, database() as db:
        row = db.execute(
            "SELECT identity, display_name, role, csrf_token, expires_at FROM ui_sessions WHERE session_hash=?",
            (sess_hash,),
        ).fetchone()
    if not row or int(row[4]) <= now:
        return None
    return {
        "session_hash": sess_hash,
        "identity": str(row[0]),
        "display_name": str(row[1]),
        "role": str(row[2]),
        "csrf_token": str(row[3]),
        "expires_at": int(row[4]),
    }


def revoke_ui_session(cookie_header: str | None) -> None:
    sess = get_ui_session(cookie_header)
    if not sess:
        return
    with DB_LOCK, database() as db:
        db.execute("DELETE FROM ui_sessions WHERE session_hash=?", (sess["session_hash"],))
        db.commit()


def ui_decide(payload: dict[str, Any], session_user: dict[str, Any] | None = None) -> dict[str, Any]:
    if session_user is not None:
        group_id = payload.get("group_id")
        decision = payload.get("decision")
        action_id = payload.get("action_id")
        if (
            not isinstance(group_id, str)
            or not group_id
            or not isinstance(action_id, str)
            or len(action_id) != 32
            or decision not in ("approved", "rejected")
        ):
            raise ValueError("approval fields invalid")
        identity = session_user["identity"]
        if identity not in json.loads(required("SOC_APPROVER_API_KEYS")):
            raise ValueError("approver not allowed")
        with DB_LOCK, database() as db:
            pending = db.execute("SELECT signed FROM pending_actions WHERE group_id=?", (group_id,)).fetchone()
        if not pending:
            raise ValueError("pending action not found")
        signed = json.loads(pending[0])
        proposal = signed.get("proposal") if isinstance(signed, dict) else None
        if (
            not isinstance(proposal, dict)
            or proposal.get("action_id") != action_id
            or int(proposal.get("expires_at", 0)) <= int(time.time())
        ):
            raise ValueError("pending action mismatch or expired")
        # Optional step-up password check if supplied in payload
        pw = payload.get("password")
        if isinstance(pw, str) and pw:
            tls = Tls(validate=ssl.CERT_REQUIRED, ca_certs_file=required("SOC_LDAP_CA_FILE"))
            server = Server(required("SOC_LDAP_HOST"), port=636, use_ssl=True, tls=tls, connect_timeout=8)
            conn = Connection(server, user=identity, password=pw, auto_bind=False, receive_timeout=8)
            try:
                if not conn.bind():
                    raise ValueError("LDAP authentication failed")
            finally:
                conn.unbind()
        token = secrets.token_urlsafe(32)
        digest = hashlib.sha256(token.encode()).hexdigest()
        with DB_LOCK, database() as db:
            db.execute(
                "INSERT INTO approvals(group_id,action_id,token_hash,approved_by,decision,expires_at,consumed) VALUES(?,?,?,?,?,?,0) "
                "ON CONFLICT(group_id) DO UPDATE SET action_id=excluded.action_id,token_hash=excluded.token_hash,"
                "approved_by=excluded.approved_by,decision=excluded.decision,expires_at=excluded.expires_at,consumed=0",
                (group_id, action_id, digest, identity, decision, int(time.time()) + 600),
            )
            db.commit()
        return finalize_approval({"group_id": group_id, "approval_token": token})

    token_res = issue_approval_token(payload)
    return finalize_approval({
        "group_id": token_res["group_id"],
        "approval_token": token_res["approval_token"],
    })


def list_ui_actions() -> dict[str, Any]:
    api_url = os.environ.get("SOC_API_URL", "http://soc-api:8080").rstrip("/")
    svc_key = required("SOC_API_KEYS").split(",")[0].strip()
    req = urllib.request.Request(
        f"{api_url}/v1/actions?limit=150",
        headers={"X-API-Key": svc_key},
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        data = json.loads(resp.read().decode("utf-8", "replace"))
    raw_actions = data.get("actions") if isinstance(data, dict) else []
    if not isinstance(raw_actions, list):
        raw_actions = []
    normalized: list[dict[str, Any]] = []
    active_cnt = 0
    reverted_cnt = 0
    for item in raw_actions:
        if not isinstance(item, dict):
            continue
        detail = item.get("detail")
        if isinstance(detail, str):
            try:
                detail = json.loads(detail)
            except Exception:
                pass
        st = str(item.get("status") or "")
        act = str(item.get("action") or "")
        revertable = st == "executed" and act in {"block_ip", "isolate_host", "revoke_sessions", "quarantine_email"}
        if st == "executed":
            active_cnt += 1
        elif st == "reverted":
            reverted_cnt += 1
        normalized.append({
            "action_id": item.get("action_id"),
            "action": act,
            "target": item.get("target"),
            "target_type": item.get("target_type"),
            "group_id": item.get("group_id"),
            "level": item.get("level"),
            "status": st,
            "executed_at": item.get("executed_at"),
            "expires_at": item.get("expires_at"),
            "reverted_at": item.get("reverted_at"),
            "detail": detail,
            "revertable": revertable,
        })
    return {
        "actions": normalized,
        "summary": {
            "active_executed": active_cnt,
            "reverted": reverted_cnt,
            "total": len(normalized),
            "server_time": int(data.get("server_time") or time.time()),
        },
    }


def ui_revert_action(payload: dict[str, Any], session_user: dict[str, Any]) -> dict[str, Any]:
    action_id = payload.get("action_id")
    reason = str(payload.get("reason") or "manual_ui_revert").strip()[:200] or "manual_ui_revert"
    if not isinstance(action_id, str) or not action_id.strip() or len(action_id) > 64:
        raise ValueError("invalid action_id")
    identity = session_user["identity"]
    approver_map = json.loads(required("SOC_APPROVER_API_KEYS"))
    if identity not in approver_map:
        raise ValueError("approver not allowed")
    approver_key = str(approver_map[identity]).strip()
    api_url = os.environ.get("SOC_API_URL", "http://soc-api:8080").rstrip("/")
    qs = urllib.parse.urlencode({"reason": reason})
    req = urllib.request.Request(
        f"{api_url}/v1/actions/{urllib.parse.quote(action_id.strip(), safe='')}/revert?{qs}",
        data=b"{}",
        headers={"X-API-Key": approver_key, "Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        result = json.loads(resp.read().decode("utf-8", "replace"))
    # Clear email cooldown notice for this target so future incidents notify cleanly
    target_val = str((result.get("detail") or {}).get("target") or "").strip()
    if target_val:
        with DB_LOCK, database() as db:
            db.execute("DELETE FROM notices WHERE event_id LIKE ?", (f"%:{target_val}:%",))
            db.commit()
    return result


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        # Request paths and headers may contain evidence or credentials.
        pass

    def respond(self, status: int, body: dict[str, Any], extra_headers: dict[str, str] | None = None) -> None:
        encoded = json.dumps(body, separators=(",", ":")).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        if extra_headers:
            for hk, hv in extra_headers.items():
                self.send_header(hk, hv)
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def _require_ui_admin(self, check_csrf: bool = False) -> dict[str, Any] | None:
        sess = get_ui_session(self.headers.get("Cookie"))
        if sess is None:
            self.respond(401, {"error": "unauthorized", "message": "Vui lòng đăng nhập bằng tài khoản Quản trị viên để tiếp tục."})
            return None
        if check_csrf:
            supplied_csrf = self.headers.get("X-SOC-CSRF", "")
            if not supplied_csrf or not hmac.compare_digest(supplied_csrf, sess["csrf_token"]):
                self.respond(403, {"error": "csrf_invalid", "message": "Phiên xác thực không hợp lệ (CSRF). Vui lòng tải lại trang."})
                return None
        return sess

    def respond_html(self, status: int, html: str) -> None:
        encoded = html.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def do_GET(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        if path in ("/", "/ui"):
            self.respond_html(200, DASHBOARD_HTML)
        elif path == "/api/ui/me":
            sess = get_ui_session(self.headers.get("Cookie"))
            if sess is None:
                self.respond(401, {"authenticated": False})
            else:
                self.respond(200, {
                    "authenticated": True,
                    "user": {
                        "identity": sess["identity"],
                        "display_name": sess["display_name"],
                        "role": sess["role"],
                        "expires_at": sess["expires_at"],
                    },
                    "csrf_token": sess["csrf_token"],
                })
        elif path == "/api/ui/cases":
            if self._require_ui_admin() is None:
                return
            self.respond(200, list_ui_cases())
        elif path == "/api/ui/actions":
            if self._require_ui_admin() is None:
                return
            try:
                self.respond(200, list_ui_actions())
            except Exception as exc:
                self.respond(502, {"error": type(exc).__name__, "message": "Không tải được danh sách hành động đã thực thi."})
        elif path == "/api/ui/case-detail":
            if self._require_ui_admin() is None:
                return
            query = urllib.parse.parse_qs(parsed.query)
            gid = query.get("group_id", [""])[0]
            try:
                self.respond(200, get_ui_case_detail(gid))
            except ValueError as exc:
                self.respond(400, {"error": "invalid_request", "message": str(exc)})
            except Exception as exc:
                self.respond(502, {"error": type(exc).__name__, "message": "Không tải được chi tiết case."})
        elif self.path == "/healthz":
            self.respond(200, {"status": "ok"})
        elif self.path.startswith("/v1/outcomes?"):
            supplied = self.headers.get("X-SOC-Workflow-Key", "")
            if not hmac.compare_digest(supplied, required("SOC_WORKFLOW_KEY")):
                self.respond(401, {"error": "unauthorized"})
                return
            query = urllib.parse.parse_qs(parsed.query)
            kind, event_id = query.get("kind",[""])[0], query.get("id",[""])[0]
            if kind not in {"triage","critical","approval","enrich"} or not 1 <= len(event_id) <= 256:
                self.respond(400, {"error": "invalid_query"})
                return
            row = outcome(kind,event_id)
            self.respond(200,{"status":row["status"],"completed_at":row["completed_at"]}) if row else self.respond(404,{"status":"pending"})
        else:
            self.respond(404, {"error": "not_found"})

    def do_POST(self) -> None:
        if self.path == "/api/ui/login":
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 < length <= 4096:
                    raise ValueError("request size invalid")
                payload = json.loads(self.rfile.read(length))
                if not isinstance(payload, dict):
                    raise ValueError("JSON object required")
                client_ip = self.client_address[0] if self.client_address else ""
                body, raw_token = ui_login(payload, client_ip=client_ip)
                cookie_val = f"{_UI_SESSION_COOKIE}={raw_token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={_UI_SESSION_TTL_S}"
                self.respond(200, body, extra_headers={"Set-Cookie": cookie_val})
            except PermissionError as exc:
                code = str(exc)
                if code == "rate_limited":
                    self.respond(429, {"error": "rate_limited", "message": "Quá nhiều lần đăng nhập sai. Vui lòng thử lại sau 60 giây."})
                elif code == "admin_not_in_approver_keys":
                    self.respond(403, {"error": "forbidden", "message": "Tài khoản quản trị chưa được cấp khóa phê duyệt trong SOC_APPROVER_API_KEYS."})
                else:
                    self.respond(403, {"error": "forbidden", "message": "Từ chối truy cập: Chỉ tài khoản Quản trị viên (Domain Admins / Administrators) mới được phép đăng nhập."})
            except ValueError as exc:
                msg = str(exc)
                friendly = {
                    "LDAP authentication failed": "Sai tên tài khoản hoặc mật khẩu Active Directory (LDAPS).",
                    "credentials required": "Vui lòng nhập đầy đủ tài khoản quản trị và mật khẩu.",
                    "invalid username": "Định dạng tên tài khoản không hợp lệ.",
                }.get(msg, msg)
                self.respond(401, {"error": "auth_failed", "message": friendly})
            except Exception as exc:
                self.respond(502, {
                    "error": "ldap_unavailable",
                    "message": f"Không thể kết nối máy chủ Active Directory LDAPS ({type(exc).__name__}). Hãy kiểm tra máy DC01.",
                })
            return
        if self.path == "/api/ui/logout":
            sess = self._require_ui_admin(check_csrf=True)
            if sess is None:
                return
            revoke_ui_session(self.headers.get("Cookie"))
            clear_cookie = f"{_UI_SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"
            self.respond(200, {"logged_out": True}, extra_headers={"Set-Cookie": clear_cookie})
            return
        if self.path == "/api/ui/case-note":
            sess = self._require_ui_admin(check_csrf=True)
            if sess is None:
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 < length <= 8192:
                    raise ValueError("request size invalid")
                payload = json.loads(self.rfile.read(length))
                if not isinstance(payload, dict):
                    raise ValueError("JSON object required")
                self.respond(200, ui_add_case_note(payload, session_user=sess))
            except ValueError as exc:
                self.respond(400, {"error": "invalid_request", "message": str(exc)})
            except Exception as exc:
                self.respond(502, {"error": "thehive_error", "message": f"Không cập nhật được TheHive ({type(exc).__name__})."})
            return
        if self.path == "/api/ui/revert-action":
            sess = self._require_ui_admin(check_csrf=True)
            if sess is None:
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 < length <= 4096:
                    raise ValueError("request size invalid")
                payload = json.loads(self.rfile.read(length))
                if not isinstance(payload, dict):
                    raise ValueError("JSON object required")
                self.respond(200, ui_revert_action(payload, session_user=sess))
            except ValueError as exc:
                self.respond(400, {"error": "invalid_request", "message": str(exc)})
            except urllib.error.HTTPError as exc:
                err_body = exc.read().decode("utf-8", "replace")[:300]
                self.respond(exc.code, {"error": "revert_failed", "message": f"Không thể gỡ bỏ hành động (HTTP {exc.code}): {err_body}"})
            except Exception as exc:
                self.respond(502, {"error": type(exc).__name__, "message": f"Không thể gỡ bỏ hành động ({type(exc).__name__})."})
            return
        if self.path == "/api/ui/decide":
            sess = self._require_ui_admin(check_csrf=True)
            if sess is None:
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 < length <= 4096:
                    raise ValueError("request size invalid")
                payload = json.loads(self.rfile.read(length))
                if not isinstance(payload, dict):
                    raise ValueError("JSON object required")
                self.respond(200, ui_decide(payload, session_user=sess))
            except ValueError as exc:
                msg = str(exc)
                friendly = {
                    "approver not allowed": "Tài khoản không nằm trong danh sách Approvers được phép.",
                    "LDAP authentication failed": "Sai tài khoản hoặc mật khẩu Active Directory (LDAPS).",
                    "pending action not found": "Không tìm thấy đề xuất chờ phê duyệt cho Group ID này.",
                    "pending action mismatch or expired": "Action ID không khớp hoặc đề xuất đã hết hạn.",
                    "approval fields invalid": "Thiếu thông tin bắt buộc (Group ID, Action ID, quyết định).",
                }.get(msg, msg)
                self.respond(400, {"error": "approval_denied", "message": friendly})
            except Exception as exc:
                self.respond(502, {
                    "error": "approval_unavailable",
                    "message": f"Không thể thực thi hành động ({type(exc).__name__}).",
                })
            return
        if self.path == "/v1/approval-token":
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 < length <= 4096:
                    raise ValueError("request size invalid")
                payload = json.loads(self.rfile.read(length))
                self.respond(200, issue_approval_token(payload))
            except ValueError:
                self.respond(400, {"error": "approval_denied"})
            except Exception:
                self.respond(502, {"error": "approval_unavailable"})
            return
        supplied = self.headers.get("X-SOC-Workflow-Key", "")
        if not hmac.compare_digest(supplied, required("SOC_WORKFLOW_KEY")):
            self.respond(401, {"error": "unauthorized"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= MAX_BODY:
                raise ValueError("request size invalid")
            payload = json.loads(self.rfile.read(length))
            if not isinstance(payload, dict):
                raise ValueError("JSON object required")
            routes = {"/v1/enrich": enrich_case, "/v1/triage-case": triage_case,
                      "/v1/approval": finalize_approval, "/v1/execute": execute, "/v1/critical": critical,
                      "/v1/purge-backlog": lambda _: purge_ui_backlog()}
            if self.path not in routes:
                self.respond(404, {"error": "not_found"})
                return
            self.respond(200, routes[self.path](payload))
        except ValueError:
            self.respond(400, {"error": "invalid_request"})
        except urllib.error.HTTPError as exc:
            self.respond(502, {"error": "upstream_http", "status": exc.code})
        except Exception as exc:
            self.respond(502, {"error": type(exc).__name__})


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO,format="%(asctime)s %(levelname)s %(message)s")
    required("SOC_WORKFLOW_KEY")
    required("SOC_API_KEYS")
    required("SOC_THEHIVE_KEY_FILE")
    threading.Thread(target=retry_approvals,daemon=True).start()
    threading.Thread(target=_thehive_meta_sync_worker,daemon=True).start()
    _THEHIVE_SYNC_EVENT.set()
    with ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("SOC_BRIDGE_PORT", "8090"))), Handler) as server:
        server.serve_forever()
