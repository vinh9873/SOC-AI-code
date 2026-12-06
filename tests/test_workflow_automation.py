"""Verify durable automation decisions without contacting lab services."""

from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import time
import types
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import patch


# The production image installs ldap3; these orchestration tests never bind LDAP.
sys.modules.setdefault("ldap3", types.SimpleNamespace(Connection=None, Server=None, Tls=None))
from workflow_bridge import main as bridge  # noqa: E402
from oncall import main as oncall  # noqa: E402


class AutomationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.db_path = Path(self.directory.name) / "workflows.db"
        self.path_patch = patch.object(bridge, "DB_PATH", self.db_path)
        self.path_patch.start()
        self.addCleanup(self.path_patch.stop)

    def test_auto_action_executes_once_and_records_case(self) -> None:
        group = {"group_id": "group-auto", "events": [{"host": "lab-client", "rule_id": "1001", "severity": 8}]}
        signed = {"proposal": {"group_id": "group-auto", "action_id": "a" * 32}, "signature": "test", "kid": "test"}
        triage = {"group_id": "group-auto", "route": "auto_action", "proposal": signed, "risk_score": 91,
                  "model": "lab-model", "verdict": {"verdict": "malicious"}}
        with patch.dict(os.environ, {"SOC_API_URL": "http://example.invalid", "SOC_API_KEYS": "test-key"}), \
             patch.object(bridge, "call_json", return_value=triage) as call, \
             patch.object(bridge, "execute", return_value={"status": "dry_run"}) as execute, \
             patch.object(bridge, "case_for", return_value="~123") as case:
            first = bridge.triage_case(group)
            second = bridge.triage_case(group)
        self.assertEqual(first, second)
        self.assertEqual(first["case_id"], "~123")
        self.assertEqual(first["execution"]["status"], "dry_run")
        call.assert_called_once()
        execute.assert_called_once()
        case.assert_called_once()
        self.assertEqual(bridge.outcome("triage", "group-auto")["status"], "complete")

    def test_case_approval_resumes_execution_without_manual_wf03(self) -> None:
        group = {"group_id": "group-review", "events": [{"host": "dc01", "rule_id": "1002", "severity": 12}]}
        signed = {"proposal": {"group_id": "group-review", "action_id": "b" * 32,
                               "action": "block_ip", "target": "203.0.113.42", "expires_at": int(time.time()) + 3600},
                  "signature": "test", "kid": "test"}
        triage = {"group_id": "group-review", "route": "await_approval", "proposal": signed,
                  "risk_score": 90, "model": "lab-model", "verdict": {"verdict": "malicious"}}
        with patch.dict(os.environ, {"SOC_API_URL": "http://example.invalid", "SOC_API_KEYS": "test-key"}), \
             patch.object(bridge, "call_json", return_value=triage), \
             patch.object(bridge, "case_for", return_value="~456"), \
             patch.object(bridge, "approval_task", return_value="~task") as task, \
             patch.object(bridge, "send_workflow_email") as email:
            result = bridge.triage_case(group)
            self.assertEqual(bridge.triage_case(group), result)
        self.assertEqual(result["case_id"], "~456")
        task.assert_called_once()
        email.assert_called_once()
        with bridge.database() as db:
            pending = db.execute("SELECT signed,case_id,notified FROM pending_actions WHERE group_id=?",
                                 ("group-review",)).fetchone()
            self.assertEqual(json.loads(pending[0]), signed)
            self.assertEqual(pending[1:], ("~456", 1))
            db.execute("INSERT INTO approvals VALUES(?,?,?,?,?,?,?)",
                       ("group-review", "b" * 32, "", "reviewer@soclabs.local", "approved", int(time.time()) + 600, 1))
            db.commit()
        with patch.object(bridge, "execute", return_value={"status": "dry_run"}) as execute, \
             patch.object(bridge, "case_comment") as comment:
            approved = bridge.resume_approval("group-review")
            self.assertEqual(bridge.resume_approval("group-review"), approved)
        self.assertEqual(approved["execution"]["status"], "dry_run")
        execute.assert_called_once()
        comment.assert_called_once()
        self.assertEqual(bridge.outcome("approval", "group-review")["status"], "complete")

    def test_oncall_marks_sent_only_after_bridge_completion(self) -> None:
        db = oncall.open_db(Path(self.directory.name) / "oncall.db")
        self.addCleanup(db.close)
        event = {"id": "critical-1", "level": 12, "agent": "lab-client", "rule_id": "1003"}
        with db:
            db.execute("INSERT INTO alerts(id,payload,created_at) VALUES(?,?,?)",
                       (event["id"], json.dumps(event), int(time.time())))
        settings = {"SOC_CRITICAL_SHUFFLE_WEBHOOK": "http://shuffle.invalid/hook",
                    "SOC_CRITICAL_SHUFFLE_KEY": "test-key",
                    "SOC_CRITICAL_OUTCOME_URL": "http://bridge.invalid/v1/outcomes",
                    "SOC_CRITICAL_OUTCOME_KEY": "test-key"}
        response = io.BytesIO(b'{"status":"complete"}')
        with patch.dict(os.environ, settings), \
             patch.object(oncall, "request_json", return_value={"success": True, "execution_id": "execution-1"}), \
             patch.object(oncall.urllib.request, "urlopen", return_value=response):
            oncall.forward_shuffle(db)
            self.assertEqual(db.execute("SELECT shuffle_sent FROM alerts").fetchone()[0], 0)
            oncall.forward_shuffle(db)
        self.assertEqual(db.execute("SELECT shuffle_sent FROM alerts").fetchone()[0], 1)

    def test_oncall_timeout_schedules_retry_without_marking_sent(self) -> None:
        db = oncall.open_db(Path(self.directory.name) / "oncall-timeout.db")
        self.addCleanup(db.close)
        event = {"id": "critical-timeout", "level": 12}
        with db:
            db.execute("INSERT INTO alerts(id,payload,created_at,shuffle_execution_id,shuffle_accepted_at) "
                       "VALUES(?,?,?,?,?)", (event["id"], json.dumps(event), int(time.time()),
                                       "execution-timeout", int(time.time()) - 200))
        settings = {"SOC_CRITICAL_SHUFFLE_WEBHOOK": "http://shuffle.invalid/hook",
                    "SOC_CRITICAL_SHUFFLE_KEY": "test-key",
                    "SOC_CRITICAL_OUTCOME_URL": "http://bridge.invalid/v1/outcomes",
                    "SOC_CRITICAL_OUTCOME_KEY": "test-key"}
        missing = urllib.error.HTTPError("http://bridge.invalid/v1/outcomes", 404, "missing", {}, None)
        with patch.dict(os.environ, settings), patch.object(oncall.urllib.request, "urlopen", side_effect=missing):
            oncall.forward_shuffle(db)
        row = db.execute("SELECT shuffle_sent,shuffle_execution_id,attempts,next_attempt FROM alerts").fetchone()
        self.assertEqual(row[:3], (0, None, 1))
        self.assertGreater(row[3], int(time.time()))

    def test_rejected_approval_never_calls_executor(self) -> None:
        with bridge.database() as db:
            db.execute("INSERT INTO pending_actions(group_id,signed,case_id) VALUES(?,?,?)",
                       ("group-rejected", json.dumps({"proposal": {"action_id": "c" * 32}}), "~789"))
            db.execute("INSERT INTO approvals VALUES(?,?,?,?,?,?,?)",
                       ("group-rejected", "c" * 32, "", "reviewer@soclabs.local", "rejected",
                        int(time.time()) + 600, 1))
        with patch.object(bridge, "execute") as execute, patch.object(bridge, "case_comment") as comment:
            result = bridge.resume_approval("group-rejected")
        self.assertEqual(result["decision"], "rejected")
        self.assertIsNone(result["execution"])
        execute.assert_not_called()
        comment.assert_called_once()


if __name__ == "__main__":
    unittest.main()
