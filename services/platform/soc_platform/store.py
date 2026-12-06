"""SQLite state and append-only, hash-chained decision ledger."""

from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from soc_common.canonical import canonical_json, sha256_hex

ZERO_HASH = "0" * 64


class LedgerUnavailable(RuntimeError):
    pass


class Store:
    def __init__(self, db_path: Path, ledger_jsonl: Path | None = None) -> None:
        self.db_path = db_path
        self.ledger_jsonl = ledger_jsonl
        self._lock = threading.RLock()
        self._in_memory = str(db_path) == ":memory:"
        self._dsn = f"file:soc-platform-{id(self)}?mode=memory&cache=shared" if self._in_memory else str(db_path)
        self._keeper = sqlite3.connect(self._dsn, uri=True, isolation_level=None) if self._in_memory else None
        if not self._in_memory:
            db_path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    def connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._dsn, timeout=10, isolation_level=None, uri=self._in_memory)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=10000")
        if not self._in_memory:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute("PRAGMA temp_store=MEMORY")
        return conn

    @contextmanager
    def reader(self) -> Iterator[sqlite3.Connection]:
        conn = self.connect()
        try:
            yield conn
        finally:
            conn.close()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            conn = self.connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

    def _initialize(self) -> None:
        with self.reader() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS holds (
                    group_id TEXT PRIMARY KEY, by_user TEXT, reason TEXT, ts INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS actions (
                    action_id TEXT PRIMARY KEY, action TEXT NOT NULL, target TEXT NOT NULL,
                    target_type TEXT NOT NULL, group_id TEXT NOT NULL, level TEXT NOT NULL,
                    status TEXT NOT NULL, executed_at INTEGER, expires_at INTEGER,
                    reverted_at INTEGER, detail TEXT NOT NULL DEFAULT '{}', attempts INTEGER NOT NULL DEFAULT 0,
                    last_revert_attempt INTEGER
                );
                CREATE INDEX IF NOT EXISTS actions_status_expiry ON actions(status, expires_at);
                CREATE INDEX IF NOT EXISTS actions_executed_at ON actions(executed_at);
                CREATE TABLE IF NOT EXISTS records (
                    seq INTEGER PRIMARY KEY, ts INTEGER NOT NULL, kind TEXT NOT NULL,
                    payload TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS entity_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts INTEGER NOT NULL,
                    entity TEXT NOT NULL,
                    entity_type TEXT NOT NULL,
                    group_id TEXT NOT NULL,
                    rule_id TEXT NOT NULL,
                    severity INTEGER NOT NULL,
                    verdict TEXT NOT NULL,
                    category TEXT NOT NULL,
                    stage TEXT NOT NULL,
                    risk_delta INTEGER NOT NULL,
                    action_taken TEXT,
                    summary TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_entity_events_lookup ON entity_events(entity, ts);
                CREATE TABLE IF NOT EXISTS triage_dedup_cache (
                    sig_key TEXT PRIMARY KEY,
                    group_id TEXT NOT NULL,
                    verdict_json TEXT NOT NULL,
                    route TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    hit_count INTEGER NOT NULL DEFAULT 1,
                    first_ts INTEGER NOT NULL,
                    last_ts INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS behavior_baseline (
                    pattern_key TEXT PRIMARY KEY,
                    hosts_json TEXT NOT NULL DEFAULT '[]',
                    total_hits INTEGER NOT NULL DEFAULT 0,
                    benign_hits INTEGER NOT NULL DEFAULT 0,
                    tp_hits INTEGER NOT NULL DEFAULT 0,
                    first_ts INTEGER NOT NULL,
                    last_ts INTEGER NOT NULL
                );
                """
            )
            conn.execute("INSERT OR IGNORE INTO kv(key,value) VALUES('kill_switch','false')")

    def append_record(self, ts: int, kind: str, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            try:
                with self.transaction() as conn:
                    row = conn.execute("SELECT seq, hash FROM records ORDER BY seq DESC LIMIT 1").fetchone()
                    seq = 1 if row is None else int(row["seq"]) + 1
                    prev_hash = ZERO_HASH if row is None else str(row["hash"])
                    record_core = {"seq": seq, "ts": ts, "kind": kind, "payload": payload}
                    digest = sha256_hex(prev_hash + canonical_json(record_core).decode("utf-8"))
                    payload_text = canonical_json(payload).decode("utf-8")
                    conn.execute(
                        "INSERT INTO records(seq,ts,kind,payload,prev_hash,hash) VALUES(?,?,?,?,?,?)",
                        (seq, ts, kind, payload_text, prev_hash, digest),
                    )
                    record = {**record_core, "prev_hash": prev_hash, "hash": digest}
                if self.ledger_jsonl:
                    self.ledger_jsonl.parent.mkdir(parents=True, exist_ok=True)
                    with self.ledger_jsonl.open("a", encoding="utf-8") as stream:
                        stream.write(canonical_json(record).decode("utf-8") + "\n")
                return record
            except Exception as exc:
                raise LedgerUnavailable("ledger write failed") from exc

    def verify_ledger(self) -> dict[str, Any]:
        expected_prev = ZERO_HASH
        expected_seq = 1
        try:
            with self.reader() as conn:
                rows = conn.execute("SELECT seq,ts,kind,payload,prev_hash,hash FROM records ORDER BY seq").fetchall()
            for row in rows:
                payload = json.loads(row["payload"])
                core = {"seq": row["seq"], "ts": row["ts"], "kind": row["kind"], "payload": payload}
                actual = sha256_hex(expected_prev + canonical_json(core).decode("utf-8"))
                if row["seq"] != expected_seq or row["prev_hash"] != expected_prev or row["hash"] != actual:
                    return {"ok": False, "first_bad_seq": row["seq"]}
                expected_prev = actual
                expected_seq += 1
            return {"ok": True, "records": expected_seq - 1, "head": expected_prev}
        except Exception:
            return {"ok": False, "first_bad_seq": expected_seq, "error": "ledger_read_failed"}

    def get_action(self, action_id: str) -> dict[str, Any] | None:
        with self.reader() as conn:
            row = conn.execute("SELECT * FROM actions WHERE action_id=?", (action_id,)).fetchone()
        return dict(row) if row else None

    def list_actions(self, limit: int = 100) -> list[dict[str, Any]]:
        capped = max(1, min(int(limit), 500))
        with self.reader() as conn:
            rows = conn.execute(
                "SELECT * FROM actions ORDER BY COALESCE(executed_at, 0) DESC, rowid DESC LIMIT ?",
                (capped,),
            ).fetchall()
        return [dict(row) for row in rows]

    def get_hold(self, group_id: str) -> dict[str, Any] | None:
        with self.reader() as conn:
            row = conn.execute("SELECT * FROM holds WHERE group_id=?", (group_id,)).fetchone()
        return dict(row) if row else None

    def actions_last_hour(self, now: int) -> int:
        with self.reader() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS n FROM actions WHERE status IN ('executed','dry_run','reverted') AND executed_at>=?",
                (now - 3600,),
            ).fetchone()
        return int(row["n"])

    def record_entity_event(
        self,
        ts: int,
        entity: str,
        entity_type: str,
        group_id: str,
        rule_id: str,
        severity: int,
        verdict: str,
        category: str,
        stage: str,
        risk_delta: int,
        action_taken: str | None,
        summary: str,
    ) -> None:
        ent = entity.strip().lower()
        if not ent:
            return
        with self.transaction() as conn:
            conn.execute(
                "INSERT INTO entity_events(ts,entity,entity_type,group_id,rule_id,severity,verdict,category,stage,risk_delta,action_taken,summary) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                (ts, ent[:128], entity_type[:32], group_id[:128], rule_id[:64], int(severity), verdict[:32], category[:32], stage[:64], int(risk_delta), action_taken, summary[:300]),
            )
            # Prune records older than 24h opportunistically
            conn.execute("DELETE FROM entity_events WHERE ts < ?", (ts - 86400,))

    def get_entity_history(self, entities: list[str], since_ts: int, now: int) -> dict[str, Any]:
        norm_ents = sorted({e.strip().lower() for e in entities if isinstance(e, str) and e.strip()})
        if not norm_ents:
            return {}
        placeholders = ",".join("?" for _ in norm_ents)
        with self.reader() as conn:
            rows = conn.execute(
                f"SELECT ts,entity,entity_type,rule_id,severity,verdict,category,stage,risk_delta,action_taken,summary "
                f"FROM entity_events WHERE entity IN ({placeholders}) AND ts >= ? ORDER BY ts DESC LIMIT 60",
                (*norm_ents, since_ts),
            ).fetchall()
            act_rows = conn.execute(
                f"SELECT action,target,status,executed_at,expires_at FROM actions "
                f"WHERE lower(target) IN ({placeholders}) AND status IN ('pending','executed') "
                f"AND (expires_at IS NULL OR expires_at > ?) ORDER BY executed_at DESC",
                (*norm_ents, now),
            ).fetchall()
        out: dict[str, Any] = {}
        for ent in norm_ents:
            ent_rows = [r for r in rows if r["entity"] == ent]
            ent_acts = [
                {"action": r["action"], "status": r["status"], "executed_at": r["executed_at"]}
                for r in act_rows if str(r["target"]).strip().lower() == ent
            ]
            if not ent_rows and not ent_acts:
                continue
            stages = sorted({str(r["stage"]) for r in ent_rows if r["stage"] and r["verdict"] != "benign"})
            rba_sum = sum(max(0, int(r["risk_delta"])) for r in ent_rows if r["verdict"] != "benign")
            seen_rules: set[tuple[str, str]] = set()
            timeline: list[dict[str, Any]] = []
            for r in ent_rows:
                rk = (str(r["rule_id"]), str(r["stage"]))
                if rk in seen_rules and len(timeline) >= 3:
                    continue
                seen_rules.add(rk)
                timeline.append({
                    "ago_s": max(0, now - int(r["ts"])),
                    "rule_id": r["rule_id"],
                    "severity": r["severity"],
                    "verdict": r["verdict"],
                    "stage": r["stage"],
                    "action": r["action_taken"],
                    "summary": r["summary"],
                })
                if len(timeline) >= 6:
                    break
            out[ent] = {
                "events_30m": len(ent_rows),
                "cumulative_rba_30m": min(100, rba_sum),
                "distinct_attack_stages_30m": stages,
                "active_containment": ent_acts[:3],
                "recent_timeline": timeline,
            }
        return out

    def get_dedup_cache(self, sig_key: str, since_ts: int, now: int) -> dict[str, Any] | None:
        with self.transaction() as conn:
            row = conn.execute(
                "SELECT group_id, verdict_json, route, risk_score, hit_count, first_ts, last_ts "
                "FROM triage_dedup_cache WHERE sig_key=? AND last_ts >= ?",
                (sig_key, since_ts),
            ).fetchone()
            if not row:
                return None
            new_hits = int(row["hit_count"]) + 1
            conn.execute(
                "UPDATE triage_dedup_cache SET hit_count=?, last_ts=? WHERE sig_key=?",
                (new_hits, now, sig_key),
            )
            return {
                "origin_group_id": row["group_id"],
                "verdict": json.loads(row["verdict_json"]),
                "route": row["route"],
                "risk_score": int(row["risk_score"]),
                "hit_count": new_hits,
                "first_ts": int(row["first_ts"]),
            }

    def put_dedup_cache(self, sig_key: str, group_id: str, verdict_dict: dict[str, Any], route: str, risk_score: int, now: int) -> None:
        with self.transaction() as conn:
            conn.execute(
                "INSERT INTO triage_dedup_cache(sig_key,group_id,verdict_json,route,risk_score,hit_count,first_ts,last_ts) "
                "VALUES(?,?,?,?,?,1,?,?) "
                "ON CONFLICT(sig_key) DO UPDATE SET group_id=excluded.group_id,verdict_json=excluded.verdict_json,"
                "route=excluded.route,risk_score=excluded.risk_score,hit_count=1,first_ts=excluded.first_ts,last_ts=excluded.last_ts",
                (sig_key[:240], group_id[:128], json.dumps(verdict_dict, ensure_ascii=False, separators=(",", ":")), route[:32], int(risk_score), now, now),
            )
            conn.execute("DELETE FROM triage_dedup_cache WHERE last_ts < ?", (now - 86400,))

    def get_behavior_prevalence(self, pattern_key: str) -> dict[str, Any]:
        pkey = pattern_key.strip()[:240]
        if not pkey:
            return {"seen_before": False, "host_count": 0, "total_hits": 0, "benign_ratio": 0.0}
        with self.reader() as conn:
            row = conn.execute(
                "SELECT hosts_json, total_hits, benign_hits, tp_hits FROM behavior_baseline WHERE pattern_key=?",
                (pkey,),
            ).fetchone()
        if not row:
            return {"seen_before": False, "host_count": 0, "total_hits": 0, "benign_ratio": 0.0}
        try:
            hosts = list(json.loads(row["hosts_json"] or "[]"))
        except Exception:
            hosts = []
        total = max(1, int(row["total_hits"] or 0))
        benign = int(row["benign_hits"] or 0)
        return {
            "seen_before": True,
            "host_count": len(hosts),
            "total_hits": int(row["total_hits"] or 0),
            "benign_ratio": round(benign / total, 2),
            "tp_hits": int(row["tp_hits"] or 0),
        }

    def record_behavior_outcome(self, pattern_key: str, host: str | None, verdict: str, now: int) -> None:
        pkey = pattern_key.strip()[:240]
        if not pkey:
            return
        h_clean = (host or "").strip().lower()[:64]
        is_benign = 1 if verdict == "benign" else 0
        is_tp = 1 if verdict == "true_positive" else 0
        with self.transaction() as conn:
            row = conn.execute(
                "SELECT hosts_json, total_hits, benign_hits, tp_hits FROM behavior_baseline WHERE pattern_key=?",
                (pkey,),
            ).fetchone()
            if not row:
                hosts = [h_clean] if h_clean else []
                conn.execute(
                    "INSERT INTO behavior_baseline(pattern_key, hosts_json, total_hits, benign_hits, tp_hits, first_ts, last_ts) "
                    "VALUES(?,?,1,?,?,?,?)",
                    (pkey, json.dumps(hosts), is_benign, is_tp, now, now),
                )
            else:
                try:
                    hosts = list(json.loads(row["hosts_json"] or "[]"))
                except Exception:
                    hosts = []
                if h_clean and h_clean not in hosts and len(hosts) < 32:
                    hosts.append(h_clean)
                conn.execute(
                    "UPDATE behavior_baseline SET hosts_json=?, total_hits=?, benign_hits=?, tp_hits=?, last_ts=? WHERE pattern_key=?",
                    (json.dumps(hosts), int(row["total_hits"] or 0) + 1, int(row["benign_hits"] or 0) + is_benign, int(row["tp_hits"] or 0) + is_tp, now, pkey),
                )
            conn.execute("DELETE FROM behavior_baseline WHERE last_ts < ?", (now - 7 * 86400,))
