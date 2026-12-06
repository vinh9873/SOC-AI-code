"""Queue critical Wazuh alerts, forward to Shuffle, and verify completion.

The direct Telegram/Gmail path remains optional. The Shuffle path reads the
Wazuh alert file, records the execution ID, and retries until bridge completion.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import re
import sqlite3
import smtplib
import ssl
import time
import urllib.parse
import urllib.error
import urllib.request
from email.message import EmailMessage
from pathlib import Path
from typing import Any


LOG = logging.getLogger("soc_oncall")
TELEGRAM_API = "https://api.telegram.org"
GMAIL_TOKEN_API = "https://oauth2.googleapis.com/token"
GMAIL_API = "https://gmail.googleapis.com/gmail/v1/users/me/messages/send"


def required(name: str) -> str:
    value = os.getenv(name, "").strip()
    if not value:
        raise RuntimeError(f"missing {name}")
    return value


def open_db(path: Path) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path)
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA temp_store=MEMORY")
    db.execute("PRAGMA busy_timeout=5000")
    db.execute("CREATE TABLE IF NOT EXISTS cursor (id INTEGER PRIMARY KEY CHECK(id=1), inode INTEGER, offset INTEGER)")
    db.execute("""CREATE TABLE IF NOT EXISTS alerts (
        id TEXT PRIMARY KEY, payload TEXT NOT NULL, telegram_sent INTEGER NOT NULL DEFAULT 0,
        gmail_sent INTEGER NOT NULL DEFAULT 0, attempts INTEGER NOT NULL DEFAULT 0,
        next_attempt INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL
    )""")
    columns = {row[1] for row in db.execute("PRAGMA table_info(alerts)")}
    if "shuffle_sent" not in columns:
        db.execute("ALTER TABLE alerts ADD COLUMN shuffle_sent INTEGER NOT NULL DEFAULT 0")
        # Enable the new output from this point forward. Historical queued
        # alerts were collected while external delivery was disabled.
        db.execute("UPDATE alerts SET shuffle_sent=1")
    if "shuffle_execution_id" not in columns:
        db.execute("ALTER TABLE alerts ADD COLUMN shuffle_execution_id TEXT")
    if "shuffle_accepted_at" not in columns:
        db.execute("ALTER TABLE alerts ADD COLUMN shuffle_accepted_at INTEGER")
    db.commit()
    return db


def _extract_payload_snippet(full_log: str, data: dict[str, Any], win_ev: dict[str, Any]) -> str:
    # 1. HTTP request line in access logs
    http_m = re.search(r'"((?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+[^"\r\n]{1,450})"', full_log)
    if http_m:
        req_line = http_m.group(1).strip()
        decoded = urllib.parse.unquote_plus(urllib.parse.unquote_plus(req_line))
        return f"{req_line}  [decoded: {decoded}]"[:500] if decoded != req_line else req_line[:500]
    # 2. Explicit URL / command / Windows CommandLine / ScriptBlockText
    for candidate in (
        win_ev.get("commandLine"),
        win_ev.get("scriptBlockText"),
        win_ev.get("parentCommandLine"),
        win_ev.get("image"),
        data.get("command"),
        data.get("url"),
    ):
        if isinstance(candidate, str) and candidate.strip():
            raw_c = candidate.strip()
            dec_c = urllib.parse.unquote_plus(raw_c)
            proto = str(data.get("protocol") or "").strip()
            prefix = f"{proto} " if proto and candidate is data.get("url") else ""
            return (f"{prefix}{raw_c}  [decoded: {dec_c}]" if dec_c != raw_c else f"{prefix}{raw_c}")[:500]
    # 3. pfSense filterlog CSV summary (proto, src:sport -> dst:dport, flags)
    if "filterlog[" in full_log:
        proto = str(data.get("protocol") or "ip").upper()
        src = f"{data.get('srcip', '?')}:{data.get('srcport', '?')}"
        dst = f"{data.get('dstip', '?')}:{data.get('dstport', '?')}"
        act = str(data.get("action") or "block")
        return f"pfSense {act} {proto} {src} -> {dst}"[:500]
    # 4. Suricata signature + flow
    sur = data.get("suricata") if isinstance(data.get("suricata"), dict) else {}
    if sur.get("signature"):
        return f"Suricata SID:{sur.get('sid', '?')} {sur.get('signature')} ({data.get('srcip', '?')} -> {data.get('dstip', '?')})"[:500]
    # 5. Fallback to full_log body after syslog header or compact data JSON
    if full_log.strip():
        stripped = re.sub(r"^[A-Z][a-z]{2}\s+\d+\s+\d+:\d+:\d+\s+\S+\s+", "", full_log.strip())
        return stripped[:400]
    if data:
        return json.dumps(data, ensure_ascii=False)[:400]
    return "N/A (no payload field in event)"


def summarize(item: dict[str, Any], raw: bytes) -> tuple[str, dict[str, Any]] | None:
    rule = item.get("rule") if isinstance(item.get("rule"), dict) else {}
    level = rule.get("level")
    if not isinstance(level, int) or isinstance(level, bool) or level < 12:
        return None
    event_id = str(item.get("id") or hashlib.sha256(raw).hexdigest())[:128]
    agent = item.get("agent") if isinstance(item.get("agent"), dict) else {}
    data = item.get("data") if isinstance(item.get("data"), dict) else {}
    win_ev = ((data.get("win") or {}).get("eventdata") or {}) if isinstance(data.get("win"), dict) else {}
    srcip = str(data.get("srcip") or win_ev.get("ipAddress") or "")[:64]
    dstip = str(data.get("dstip") or agent.get("ip") or "")[:64]
    dstport = str(data.get("dstport") or "")[:16]
    url = str(data.get("url") or "")[:200]
    location = str(item.get("location") or "")[:128]
    full_log = str(item.get("full_log") or "").strip()[:900]
    if not full_log and data:
        full_log = json.dumps(data, ensure_ascii=False)[:900]
    payload_extract = _extract_payload_snippet(full_log, data, win_ev if isinstance(win_ev, dict) else {})
    summary = {
        "id": event_id,
        "timestamp": str(item.get("timestamp") or "")[:64],
        "level": level,
        "rule_id": str(rule.get("id") or "")[:64],
        "description": str(rule.get("description") or "")[:300],
        "agent": str(agent.get("name") or "unknown")[:128],
        "location": location,
        "srcip": srcip,
        "dst": f"{dstip}:{dstport}" if dstip and dstport else dstip,
        "url": url,
        "payload_extract": payload_extract,
        "full_log": full_log,
    }
    return event_id, summary


def ingest(db: sqlite3.Connection, source: Path, replay_from_start: bool = False) -> int:
    if not source.exists():
        return 0
    stat = source.stat()
    row = db.execute("SELECT inode, offset FROM cursor WHERE id=1").fetchone()
    if row is None:
        offset = 0 if replay_from_start else stat.st_size
        with db:
            db.execute("INSERT INTO cursor(id,inode,offset) VALUES(1,?,?)", (stat.st_ino, offset))
        LOG.info("cursor_initialized offset=%d replay=%s", offset, replay_from_start)
        if offset == stat.st_size:
            return 0
    else:
        offset = row[1] if row[0] == stat.st_ino and row[1] <= stat.st_size else 0
    added = 0
    with source.open("rb") as stream:
        stream.seek(offset)
        while True:
            raw = stream.readline()
            if not raw or not raw.endswith(b"\n"):
                break
            position = stream.tell()
            try:
                item = json.loads(raw)
                result = summarize(item, raw) if isinstance(item, dict) else None
            except (ValueError, UnicodeDecodeError):
                result = None
                LOG.warning("malformed_wazuh_alert position=%d", offset)
            with db:
                if result:
                    event_id, summary = result
                    before = db.total_changes
                    db.execute("INSERT OR IGNORE INTO alerts(id,payload,created_at) VALUES(?,?,?)",
                               (event_id, json.dumps(summary, ensure_ascii=False), int(time.time())))
                    added += db.total_changes - before
                db.execute("INSERT INTO cursor(id,inode,offset) VALUES(1,?,?) "
                           "ON CONFLICT(id) DO UPDATE SET inode=excluded.inode,offset=excluded.offset",
                           (stat.st_ino, position))
            offset = position
    return added


def notice(payload: dict[str, Any]) -> str:
    verdict = payload.get("llm_verdict") or payload.get("verdict")
    verdict_str = (
        verdict.get("verdict")
        if isinstance(verdict, dict)
        else (verdict if verdict else "Pending AI Triage (Raw SIEM Pager)")
    )
    extra_lines: list[str] = []
    if payload.get("location"):
        extra_lines.append(f"Log Source: {payload['location']}")
    if payload.get("srcip"):
        extra_lines.append(f"Source IP: {payload['srcip']}")
    if payload.get("dst"):
        extra_lines.append(f"Destination: {payload['dst']}")
    if payload.get("url"):
        extra_lines.append(f"URL: {payload['url']}")
    extra_block = ("\n".join(extra_lines) + "\n") if extra_lines else ""
    payload_snip = str(payload.get("payload_extract") or payload.get("url") or "N/A (no payload field in event)")[:500]
    ev_log = str(payload.get("full_log") or payload.get("description") or "N/A")[:900]
    return (f"[SOC-Lab CRITICAL] Level {payload['level']} | rule {payload['rule_id']}\n"
            f"Alert: {payload['id']}\nTime: {payload['timestamp']}\n"
            f"Agent: {payload['agent']}\n{extra_block}"
            f"Description: {payload['description']}\n"
            f"LLM Verdict: {verdict_str}\n\n"
            f"Payload:\n{payload_snip}\n\n"
            f"Evidence Log:\n[{payload['id']} | {payload['timestamp']} | rule={payload['rule_id']}] {ev_log}\n\n"
            "Review in Wazuh/TheHive. No automatic containment is implied.")[:4800]


def request_json(url: str, data: bytes, headers: dict[str, str] | None = None) -> dict[str, Any]:
    request = urllib.request.Request(url, data=data, headers=headers or {}, method="POST")
    with urllib.request.urlopen(request, timeout=15) as response:
        result = json.load(response)
        if response.status < 200 or response.status >= 300 or not isinstance(result, dict):
            raise RuntimeError("notification HTTP response invalid")
        return result


def send_telegram(payload: dict[str, Any]) -> None:
    token = required("SOC_TELEGRAM_BOT_TOKEN")
    chat_id = required("SOC_TELEGRAM_CHAT_ID")
    data = json.dumps({"chat_id": chat_id, "text": notice(payload)}, ensure_ascii=False).encode()
    result = request_json(f"{TELEGRAM_API}/bot{token}/sendMessage", data,
                          {"Content-Type": "application/json"})
    if result.get("ok") is not True:
        raise RuntimeError("Telegram rejected notification")


def send_gmail(payload: dict[str, Any]) -> None:
    if os.getenv("SOC_GMAIL_MODE", "oauth").lower() == "smtp":
        send_gmail_smtp(payload)
        return
    values = urllib.parse.urlencode({
        "client_id": required("SOC_GMAIL_CLIENT_ID"),
        "client_secret": required("SOC_GMAIL_CLIENT_SECRET"),
        "refresh_token": required("SOC_GMAIL_REFRESH_TOKEN"),
        "grant_type": "refresh_token",
    }).encode()
    token = request_json(GMAIL_TOKEN_API, values,
                         {"Content-Type": "application/x-www-form-urlencoded"}).get("access_token")
    if not isinstance(token, str) or not token:
        raise RuntimeError("Gmail token response missing access token")
    sender = required("SOC_GMAIL_SENDER")
    recipient = required("SOC_GMAIL_RECIPIENT")
    if "@" not in sender or "@" not in recipient or "\n" in sender + recipient:
        raise RuntimeError("Gmail sender or recipient invalid")
    message = EmailMessage()
    message["From"] = sender
    message["To"] = recipient
    message["Subject"] = f"[SOC-Lab] Critical Wazuh alert {payload['id']}"
    message.set_content(notice(payload))
    raw = base64.urlsafe_b64encode(message.as_bytes()).decode().rstrip("=")
    result = request_json(GMAIL_API, json.dumps({"raw": raw}).encode(),
                          {"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    if not result.get("id"):
        raise RuntimeError("Gmail send response missing message ID")


def send_gmail_smtp(payload: dict[str, Any]) -> None:
    send_workflow_email(f"[SOC-Lab] Critical Wazuh alert {payload['id']}", notice(payload))


def send_workflow_email(subject: str, body: str) -> None:
    sender = required("SOC_GMAIL_SENDER")
    recipient = required("SOC_GMAIL_RECIPIENT")
    if "@" not in sender or "@" not in recipient or "\n" in sender + recipient:
        raise RuntimeError("Gmail sender or recipient invalid")
    secret_file = Path(required("SOC_GMAIL_APP_PASSWORD_FILE"))
    password = secret_file.read_text(encoding="utf-8").strip().replace(" ", "")
    if not password:
        raise RuntimeError("Gmail app password missing")
    message = EmailMessage()
    message["From"] = sender
    message["To"] = recipient
    message["Subject"] = subject[:250]
    message.set_content(body[:5000])
    with smtplib.SMTP_SSL("smtp.gmail.com", 465, context=ssl.create_default_context(), timeout=15) as server:
        server.login(sender, password)
        server.send_message(message)


def forward_shuffle(db: sqlite3.Connection) -> int:
    url = os.getenv("SOC_CRITICAL_SHUFFLE_WEBHOOK", "").strip()
    if not url:
        return 0
    key = required("SOC_CRITICAL_SHUFFLE_KEY")
    outcome_url = required("SOC_CRITICAL_OUTCOME_URL")
    outcome_key = required("SOC_CRITICAL_OUTCOME_KEY")
    rows = db.execute("SELECT id,payload,attempts,shuffle_execution_id,shuffle_accepted_at FROM alerts WHERE shuffle_sent=0 AND next_attempt<=? "
                      "ORDER BY created_at LIMIT 20", (int(time.time()),)).fetchall()
    for event_id, encoded, attempts, execution_id, accepted_at in rows:
        try:
            if execution_id:
                query = urllib.parse.urlencode({"kind":"critical","id":event_id})
                request = urllib.request.Request(outcome_url + "?" + query,
                    headers={"X-SOC-Workflow-Key":outcome_key})
                try:
                    with urllib.request.urlopen(request,timeout=10) as response:
                        result = json.load(response)
                except urllib.error.HTTPError as exc:
                    if exc.code != 404:
                        raise
                    result = None
                if result and result.get("status") == "complete":
                    with db:
                        db.execute("UPDATE alerts SET shuffle_sent=1 WHERE id=?",(event_id,))
                    LOG.info("critical_alert_shuffle_completed id=%s execution=%s",event_id,execution_id)
                    continue
                if accepted_at and int(time.time())-accepted_at < 180:
                    continue
                delay = min(3600, 30 * 2 ** min(attempts, 7))
                with db:
                    db.execute("UPDATE alerts SET shuffle_execution_id=NULL,shuffle_accepted_at=NULL,"
                               "attempts=attempts+1,next_attempt=? WHERE id=?",(int(time.time())+delay,event_id))
                LOG.warning("critical_alert_shuffle_timeout id=%s execution=%s",event_id,execution_id)
                continue
            result = request_json(url, encoded.encode(), {
                "Content-Type": "application/json", "X-SOC-Webhook-Key": key,
            })
            if result.get("success") is not True or not result.get("execution_id"):
                raise RuntimeError("Shuffle did not accept critical alert")
            with db:
                db.execute("UPDATE alerts SET shuffle_execution_id=?,shuffle_accepted_at=? WHERE id=?",
                           (result["execution_id"],int(time.time()),event_id))
            LOG.info("critical_alert_shuffle_accepted id=%s", event_id)
        except Exception as exc:
            delay = min(3600, 30 * 2 ** min(attempts, 7))
            with db:
                db.execute("UPDATE alerts SET attempts=attempts+1,next_attempt=? WHERE id=?",
                           (int(time.time()) + delay, event_id))
            LOG.error("critical_alert_shuffle_failed id=%s type=%s", event_id, type(exc).__name__)
    return len(rows)


def deliver(db: sqlite3.Connection, external: bool, channels: frozenset[str] = frozenset({"telegram", "gmail"})) -> int:
    if not external:
        return 0
    if not channels or not channels <= {"telegram", "gmail"}:
        raise RuntimeError("invalid notification channels")
    pending = " OR ".join(f"{channel}_sent=0" for channel in sorted(channels))
    rows = db.execute("SELECT id,payload,telegram_sent,gmail_sent,attempts FROM alerts "
                      f"WHERE ({pending}) AND next_attempt<=? "
                      "ORDER BY created_at LIMIT 20", (int(time.time()),)).fetchall()
    for event_id, encoded, tg_sent, gmail_sent, attempts in rows:
        payload = json.loads(encoded)
        try:
            if "telegram" in channels and not tg_sent:
                send_telegram(payload)
                with db:
                    db.execute("UPDATE alerts SET telegram_sent=1 WHERE id=?", (event_id,))
            if "gmail" in channels and not gmail_sent:
                send_gmail(payload)
                with db:
                    db.execute("UPDATE alerts SET gmail_sent=1 WHERE id=?", (event_id,))
            LOG.info("critical_alert_delivered id=%s", event_id)
        except Exception as exc:
            delay = min(3600, 30 * 2 ** min(attempts, 7))
            with db:
                db.execute("UPDATE alerts SET attempts=attempts+1,next_attempt=? WHERE id=?",
                           (int(time.time()) + delay, event_id))
            LOG.error("critical_alert_delivery_failed id=%s type=%s", event_id, type(exc).__name__)
    return len(rows)


def _check_ai_pipeline_healthy() -> bool:
    """Ping soc-api /healthz to determine whether primary AI Triage pipeline is alive."""
    health_url = os.getenv("SOC_AI_HEALTH_URL", "http://soc-api:8080/healthz").strip()
    if not health_url:
        return False
    try:
        req = urllib.request.Request(health_url, method="GET")
        with urllib.request.urlopen(req, timeout=3) as resp:
            if resp.status != 200:
                return False
            data = json.loads(resp.read().decode("utf-8", "replace"))
            return isinstance(data, dict) and data.get("status") == "ok"
    except Exception:
        return False


def fast_forward_cursor(db: sqlite3.Connection, source: Path) -> int:
    """Advance file cursor to EOF without queueing raw alerts while AI pipeline is healthy."""
    if not source.exists():
        return 0
    stat = source.stat()
    row = db.execute("SELECT inode, offset FROM cursor WHERE id=1").fetchone()
    prev = row[1] if row and row[0] == stat.st_ino and row[1] <= stat.st_size else 0
    delta = max(0, stat.st_size - prev)
    if delta > 0 or row is None:
        with db:
            db.execute(
                "INSERT INTO cursor(id,inode,offset) VALUES(1,?,?) "
                "ON CONFLICT(id) DO UPDATE SET inode=excluded.inode,offset=excluded.offset",
                (stat.st_ino, stat.st_size),
            )
    return delta


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    external = os.getenv("SOC_NOTIFY_EXTERNAL", "false").lower() == "true"
    deadman_mode = os.getenv("SOC_ONCALL_DEADMAN_ONLY", "true").lower() == "true"
    deadman_grace_s = max(15, int(os.getenv("SOC_DEADMAN_THRESHOLD_SEC", "120")))
    channels = frozenset(item.strip().lower() for item in os.getenv("SOC_ONCALL_CHANNELS", "telegram,gmail").split(",") if item.strip())
    if external:
        if not channels or not channels <= {"telegram", "gmail"}:
            raise RuntimeError("invalid notification channels")
        if "telegram" in channels:
            for name in ("SOC_TELEGRAM_BOT_TOKEN", "SOC_TELEGRAM_CHAT_ID"):
                required(name)
        if "gmail" in channels:
            names = ["SOC_GMAIL_SENDER", "SOC_GMAIL_RECIPIENT"]
            if os.getenv("SOC_GMAIL_MODE", "oauth").lower() == "smtp":
                names.append("SOC_GMAIL_APP_PASSWORD_FILE")
            else:
                names.extend(("SOC_GMAIL_CLIENT_ID", "SOC_GMAIL_CLIENT_SECRET", "SOC_GMAIL_REFRESH_TOKEN"))
            for name in names:
                required(name)
    source = Path(os.getenv("SOC_WAZUH_ALERT_FILE", "/var/ossec/logs/alerts/alerts.json"))
    if os.getenv("SOC_CRITICAL_SHUFFLE_WEBHOOK", "").strip():
        required("SOC_CRITICAL_OUTCOME_URL")
        required("SOC_CRITICAL_OUTCOME_KEY")
    db = open_db(Path(os.getenv("SOC_ONCALL_DB_PATH", "/state/oncall.db")))
    LOG.info(
        "oncall_started alias=%s external=%s deadman_only=%s grace_s=%d",
        os.getenv("SOC_ONCALL_ALIAS", "SOC-Lab-Primary"),
        external,
        deadman_mode,
        deadman_grace_s,
    )
    unhealthy_since: float | None = None
    last_health_check = 0.0
    ai_healthy = True
    try:
        while True:
            now_mono = time.monotonic()
            if deadman_mode and (now_mono - last_health_check >= 15.0 or last_health_check == 0.0):
                last_health_check = now_mono
                if _check_ai_pipeline_healthy():
                    if unhealthy_since is not None:
                        LOG.info("ai_pipeline_recovered_deadman_disarmed")
                    unhealthy_since = None
                    ai_healthy = True
                else:
                    if unhealthy_since is None:
                        unhealthy_since = now_mono
                        LOG.warning("ai_pipeline_unreachable_timer_started")
                    ai_healthy = (now_mono - unhealthy_since) < deadman_grace_s

            if deadman_mode and ai_healthy:
                advanced = fast_forward_cursor(db, source)
                if advanced > 0:
                    LOG.info("deadman_standby_cursor_advanced bytes=%d", advanced)
            else:
                added = ingest(db, source, os.getenv("SOC_ONCALL_REPLAY_FROM_START", "false").lower() == "true")
                if added:
                    LOG.warning("deadman_failover_active_queued count=%d", added)
                forward_shuffle(db)
                deliver(db, external, channels)
            time.sleep(2)
    finally:
        db.close()


if __name__ == "__main__":
    main()
