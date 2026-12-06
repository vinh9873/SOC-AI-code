"""Policy-checked, idempotent action executor with TTL rollback."""

from __future__ import annotations

import json
from typing import Any

from soc_common.models import ActionProposal, Approval, ExecutionResult
from soc_common.signing import ProposalVerifier

from .backends import ActionBackend
from .rails import Rails
from .settings import Settings
from .store import Store


def _policy_input(
    proposal: ActionProposal,
    approval: Approval,
    hold: bool,
    kill_switch: bool,
    actions_last_hour: int,
    settings: Settings,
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
            "rate_limit_exceeded": actions_last_hour >= settings.rate_limit_per_hour,
        },
        "approval": approval.model_dump(mode="json", exclude_none=True),
    }


class Executor:
    def __init__(
        self,
        settings: Settings,
        verifier: ProposalVerifier,
        policy: Any,
        store: Store,
        rails: Rails,
        backend: ActionBackend,
    ) -> None:
        self.settings = settings
        self.verifier = verifier
        self.policy = policy
        self.store = store
        self.rails = rails
        self.backend = backend

    def kill_switch_on(self) -> bool:
        try:
            with self.store.reader() as conn:
                row = conn.execute("SELECT value FROM kv WHERE key='kill_switch'").fetchone()
            db_on = row is None or row["value"] != "false"
        except Exception:
            return True
        try:
            self.settings.kill_file.stat()
            file_on = True
        except FileNotFoundError:
            file_on = False
        except OSError:
            return True
        return db_on or file_on

    def runtime_context(self, group_id: str, now: int) -> dict[str, Any]:
        return {
            "kill_switch": self.kill_switch_on(),
            "actions_last_hour": self.store.actions_last_hour(now),
            "case_hold": bool(self.store.get_hold(group_id)),
        }

    def _record(self, now: int, kind: str, payload: dict[str, Any]) -> int:
        return int(self.store.append_record(now, kind, payload)["seq"])

    async def execute(self, request: Any, now: int) -> ExecutionResult:
        proposal: ActionProposal = request.proposal
        action_id = proposal.action_id
        signed_value = proposal.model_dump(mode="json")
        lifetime = proposal.expires_at - proposal.created_at
        if (
            not self.verifier.verify(signed_value, request.signature, request.kid)
            or proposal.expires_at <= now
            or proposal.created_at > now + 60
            or lifetime <= 0
            or lifetime > self.settings.approval_proposal_ttl
        ):
            seq = self._record(now, "action_rejected", {"action_id": action_id, "reason": "signature_invalid_or_expired"})
            return ExecutionResult(status="rejected", action_id=action_id, detail={"reason": "signature_invalid_or_expired"}, record_seq=seq)
        rail_reasons = self.rails.check(proposal)
        if rail_reasons:
            seq = self._record(now, "action_denied", {"action_id": action_id, "reasons": rail_reasons})
            return ExecutionResult(status="denied", action_id=action_id, detail={"reasons": rail_reasons}, record_seq=seq)
        runtime = self.runtime_context(proposal.group_id, now)
        policy_payload = _policy_input(
            proposal,
            request.approval,
            bool(runtime["case_hold"]),
            bool(runtime["kill_switch"]),
            int(runtime["actions_last_hour"]),
            self.settings,
        )
        decision = await self.policy.evaluate(policy_payload)
        if decision.result == "deny":
            seq = self._record(now, "action_denied", {"action_id": action_id, "decision": decision.model_dump(mode="json")})
            return ExecutionResult(status="denied", action_id=action_id, decision=decision, record_seq=seq)
        if decision.result == "approval_required":
            seq = self._record(now, "action_denied", {"action_id": action_id, "decision": decision.model_dump(mode="json")})
            return ExecutionResult(status="approval_required", action_id=action_id, decision=decision, record_seq=seq)

        approved = bool(request.approval.approved_by) and decision.result == "allow"
        max_lifetime = self.settings.approval_proposal_ttl if approved else self.settings.auto_proposal_ttl
        if proposal.expires_at - proposal.created_at > max_lifetime:
            seq = self._record(now, "action_rejected", {"action_id": action_id, "reason": "proposal_ttl_too_long"})
            return ExecutionResult(status="rejected", action_id=action_id, decision=decision, detail={"reason": "proposal_ttl_too_long"}, record_seq=seq)

        if not self._claim_action(proposal, decision.level, now):
            return ExecutionResult(status="duplicate", action_id=action_id, decision=decision, detail={"reason": "already_active"})
        self._record(
            now,
            "action_pending",
            {"action_id": action_id, "action": proposal.action, "target": proposal.target, "decision": decision.model_dump(mode="json")},
        )
        dry_run = self.settings.dry_run if request.dry_run is None else (self.settings.dry_run or request.dry_run)
        if dry_run:
            with self.store.transaction() as conn:
                conn.execute("UPDATE actions SET status='dry_run', executed_at=?, detail=? WHERE action_id=?", (now, "{}", action_id))
            seq = self._record(now, "action_executed", {"action_id": action_id, "status": "dry_run", "decision": decision.model_dump(mode="json")})
            return ExecutionResult(status="dry_run", action_id=action_id, decision=decision, detail={"dry_run": True}, record_seq=seq)
        try:
            detail = self.backend.apply(proposal.action, proposal.target, proposal.ttl_hours)
        except Exception:
            with self.store.transaction() as conn:
                conn.execute("UPDATE actions SET status='failed', detail=? WHERE action_id=?", (json.dumps({"reason": "backend_failed"}), action_id))
            seq = self._record(now, "action_failed", {"action_id": action_id, "reason": "backend_failed"})
            return ExecutionResult(status="failed", action_id=action_id, decision=decision, detail={"reason": "backend_failed"}, record_seq=seq)
        expires_at = now + int(proposal.ttl_hours * 3600) if proposal.ttl_hours is not None else None
        with self.store.transaction() as conn:
            conn.execute(
                "UPDATE actions SET status='executed', executed_at=?, expires_at=?, detail=? WHERE action_id=?",
                (now, expires_at, json.dumps(detail, separators=(",", ":")), action_id),
            )
        seq = self._record(
            now,
            "action_executed",
            {"action_id": action_id, "action": proposal.action, "target": proposal.target, "expires_at": expires_at, "decision": decision.model_dump(mode="json"), "approval": request.approval.model_dump(mode="json", exclude_none=True)},
        )
        return ExecutionResult(status="executed", action_id=action_id, decision=decision, detail={**detail, "expires_at": expires_at}, record_seq=seq)

    def _is_target_actively_enforced(self, action: str, target: str) -> bool:
        if action == "block_ip":
            if self.settings.blocklist_path is None or not self.settings.blocklist_path.exists():
                return False
            entries = {line.strip() for line in self.settings.blocklist_path.read_text(encoding="utf-8").splitlines() if line.strip()}
            return target in entries
        if action == "isolate_host":
            if self.settings.blocklist_path is None:
                return False
            iso_file = self.settings.blocklist_path.parent / "isolated_hosts.json"
            if not iso_file.exists():
                return False
            try:
                data = json.loads(iso_file.read_text(encoding="utf-8"))
                return target.strip().lower() in {str(k).strip().lower() for k in data.keys()}
            except Exception:
                return False
        if action == "revoke_sessions":
            if self.settings.blocklist_path is None:
                return False
            rev_file = self.settings.blocklist_path.parent / "revoked_accounts.json"
            if not rev_file.exists():
                return False
            try:
                data = json.loads(rev_file.read_text(encoding="utf-8"))
                bare = target.strip().split("\\")[-1].split("@")[0].strip().lower()
                return bare in {str(k).strip().lower() for k in data.keys()}
            except Exception:
                return False
        return True

    def _claim_action(self, proposal: ActionProposal, level: str, now: int) -> bool:
        with self.store.transaction() as conn:
            row = conn.execute("SELECT status FROM actions WHERE action_id=?", (proposal.action_id,)).fetchone()
            if row and row["status"] in {"pending", "executed"}:
                return False
            active_target = conn.execute(
                "SELECT action_id, status FROM actions WHERE action=? AND target=? AND status IN ('pending','executed') "
                "AND (expires_at IS NULL OR expires_at > ?) ORDER BY executed_at DESC LIMIT 1",
                (proposal.action, proposal.target, now),
            ).fetchone()
            if active_target and (
                active_target["status"] == "pending"
                or self._is_target_actively_enforced(proposal.action, proposal.target)
            ):
                return False
            conn.execute(
                "INSERT INTO actions(action_id,action,target,target_type,group_id,level,status,executed_at,detail) "
                "VALUES(?,?,?,?,?,?,'pending',?,'{}') "
                "ON CONFLICT(action_id) DO UPDATE SET action=excluded.action,target=excluded.target,target_type=excluded.target_type,group_id=excluded.group_id,level=excluded.level,status='pending',executed_at=excluded.executed_at,expires_at=NULL,reverted_at=NULL,detail='{}'",
                (proposal.action_id, proposal.action, proposal.target, proposal.target_type, proposal.group_id, level, now),
            )
        return True

    def set_kill_switch(self, enabled: bool, by_user: str, reason: str, now: int) -> None:
        if not enabled:
            self._record(now, "kill_switch", {"enabled": False, "by_user": by_user, "reason": reason[:500]})
        with self.store.transaction() as conn:
            conn.execute(
                "INSERT INTO kv(key,value) VALUES('kill_switch',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                ("true" if enabled else "false",),
            )
        if enabled:
            self.settings.kill_file.parent.mkdir(parents=True, exist_ok=True)
            self.settings.kill_file.write_text(f"{by_user}: {reason}\n", encoding="utf-8")
        elif self.settings.kill_file.exists():
            self.settings.kill_file.unlink()
        if enabled:
            self._record(now, "kill_switch", {"enabled": True, "by_user": by_user, "reason": reason[:500]})

    def set_hold(self, group_id: str, by_user: str, reason: str, now: int) -> None:
        with self.store.transaction() as conn:
            conn.execute(
                "INSERT INTO holds(group_id,by_user,reason,ts) VALUES(?,?,?,?) "
                "ON CONFLICT(group_id) DO UPDATE SET by_user=excluded.by_user,reason=excluded.reason,ts=excluded.ts",
                (group_id, by_user, reason[:500], now),
            )
        self._record(now, "hold", {"group_id": group_id, "enabled": True, "by_user": by_user, "reason": reason[:500]})

    def clear_hold(self, group_id: str, by_user: str, now: int) -> bool:
        self._record(now, "hold", {"group_id": group_id, "enabled": False, "by_user": by_user})
        with self.store.transaction() as conn:
            cursor = conn.execute("DELETE FROM holds WHERE group_id=?", (group_id,))
        return cursor.rowcount > 0

    def _revert(self, action_id: str, now: int, reason: str, by_user: str) -> ExecutionResult:
        row = self.store.get_action(action_id)
        if row is None or row["status"] != "executed":
            return ExecutionResult(status="duplicate", action_id=action_id, detail={"reason": "not_executed"})
        self._record(now, "action_revert_requested", {"action_id": action_id, "reason": reason, "by_user": by_user})
        try:
            detail = self.backend.revert(row["action"], row["target"])
        except Exception:
            attempts = int(row.get("attempts", 0)) + 1
            with self.store.transaction() as conn:
                conn.execute("UPDATE actions SET attempts=?,last_revert_attempt=? WHERE action_id=?", (attempts, now, action_id))
            seq = self._record(now, "revert_failed", {"action_id": action_id, "attempt": attempts, "reason": reason, "by_user": by_user})
            return ExecutionResult(status="failed", action_id=action_id, detail={"revert_attempt": attempts}, record_seq=seq)
        with self.store.transaction() as conn:
            conn.execute("UPDATE actions SET status='reverted',reverted_at=?,detail=? WHERE action_id=?", (now, json.dumps(detail), action_id))
        seq = self._record(now, "action_reverted", {"action_id": action_id, "reason": reason, "by_user": by_user, "detail": detail})
        return ExecutionResult(status="reverted", action_id=action_id, detail=detail, record_seq=seq)

    def revert_action(self, action_id: str, now: int, by_user: str, reason: str = "manual") -> ExecutionResult:
        return self._revert(action_id, now, reason, by_user)

    def rollback_recent(self, minutes: int, now: int, by_user: str, reason: str) -> list[ExecutionResult]:
        with self.store.reader() as conn:
            rows = conn.execute(
                "SELECT action_id FROM actions WHERE status='executed' AND executed_at>=? ORDER BY executed_at DESC",
                (now - minutes * 60,),
            ).fetchall()
        results = [self._revert(row["action_id"], now, "rollback", by_user) for row in rows]
        self._record(now, "rollback", {"minutes": minutes, "by_user": by_user, "reason": reason[:500], "results": [item.status for item in results]})
        return results

    def expire_due(self, now: int) -> list[ExecutionResult]:
        with self.store.reader() as conn:
            rows = conn.execute(
                "SELECT action_id,attempts,last_revert_attempt FROM actions WHERE status='executed' AND expires_at IS NOT NULL AND expires_at<=? ORDER BY expires_at",
                (now,),
            ).fetchall()
        due = []
        for row in rows:
            attempts = int(row["attempts"] or 0)
            last_attempt = row["last_revert_attempt"]
            delay = min(3600, 60 * (2 ** max(attempts - 1, 0))) if attempts else 0
            if last_attempt is None or now >= int(last_attempt) + delay:
                due.append(row["action_id"])
        return [self._revert(action_id, now, "ttl_expired", "ttl-worker") for action_id in due]
