"""Adversarial stress-testing suite for Milestone 4 (SOAR Workflows & Rollback Audit).

Verifies:
1. Containment revert logic, atomic file restoration, and zero residual state leakage.
2. Hash-chained ledger integrity, genesis block, and tamper detection across payload/hash/seq.
3. Workflow bridge approval token single-use semantics and replay immunity.
4. Live execution evidence artifact validation (logs, hashes, status codes).
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest.mock import patch

# Setup sys.path for test imports
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))
sys.path.insert(0, str(PROJECT_ROOT / "services"))
sys.path.insert(0, str(PROJECT_ROOT / "services" / "platform"))
sys.path.insert(0, str(PROJECT_ROOT / "libs"))

# Mock ldap3 for unit testing bridge orchestration without live domain controller
sys.modules.setdefault("ldap3", types.SimpleNamespace(Connection=None, Server=None, Tls=None))

from soc_common.canonical import canonical_json, sha256_hex
from soc_platform.backends import BackendError, FileBlocklistBackend
from soc_platform.store import ZERO_HASH, Store
from workflow_bridge import main as bridge


class TestAdversarialBlocklistRollback(unittest.TestCase):
    """Stress-test file blocklist containment, byte-for-byte SHA256 rollback, and residual isolation."""

    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmpdir.cleanup)
        self.blocklist_path = Path(self.tmpdir.name) / "blocklist.txt"
        self.backend = FileBlocklistBackend(self.blocklist_path)

    def test_adv_01_empty_file_baseline_and_rollback_hash_identity(self) -> None:
        """Verify adding an IP and reverting restores the exact empty file SHA256 baseline."""
        self.blocklist_path.touch()
        baseline_bytes = self.blocklist_path.read_bytes()
        baseline_hash = hashlib.sha256(baseline_bytes).hexdigest()
        self.assertEqual(baseline_hash, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")

        target_ip = "203.0.113.42"
        # Containment apply
        apply_res = self.backend.apply("block_ip", target_ip, ttl_hours=1.0)
        self.assertEqual(apply_res["target"], target_ip)

        contained_bytes = self.blocklist_path.read_bytes()
        contained_hash = hashlib.sha256(contained_bytes).hexdigest()
        self.assertNotEqual(contained_hash, baseline_hash)
        self.assertIn(target_ip, contained_bytes.decode("utf-8").splitlines())

        # Rollback revert
        revert_res = self.backend.revert("block_ip", target_ip)
        self.assertTrue(revert_res["reverted"])

        reverted_bytes = self.blocklist_path.read_bytes()
        reverted_hash = hashlib.sha256(reverted_bytes).hexdigest()
        self.assertEqual(reverted_hash, baseline_hash)
        self.assertNotIn(target_ip, reverted_bytes.decode("utf-8").splitlines())
        self.assertEqual(len(reverted_bytes), 0)

    def test_adv_02_preexisting_multi_ip_isolation_and_order_preservation(self) -> None:
        """Verify containment and rollback in populated blocklist preserves other entries in sorted order."""
        preexisting = ["198.51.100.5", "192.0.2.10", "198.51.100.99"]
        # Populate initially
        for ip in preexisting:
            self.backend.apply("block_ip", ip, ttl_hours=None)

        baseline_bytes = self.blocklist_path.read_bytes()
        baseline_hash = hashlib.sha256(baseline_bytes).hexdigest()
        baseline_lines = [line.strip() for line in baseline_bytes.decode("utf-8").splitlines() if line.strip()]
        self.assertEqual(baseline_lines, sorted(preexisting))

        # Contain rogue IP
        target_ip = "203.0.113.42"
        self.backend.apply("block_ip", target_ip, ttl_hours=2.0)
        self.assertIn(target_ip, self.blocklist_path.read_text().splitlines())

        # Revert rogue IP
        self.backend.revert("block_ip", target_ip)
        reverted_bytes = self.blocklist_path.read_bytes()
        reverted_hash = hashlib.sha256(reverted_bytes).hexdigest()
        reverted_lines = [line.strip() for line in reverted_bytes.decode("utf-8").splitlines() if line.strip()]

        # 100% byte fidelity restoration
        self.assertEqual(reverted_hash, baseline_hash)
        self.assertEqual(reverted_lines, sorted(preexisting))
        self.assertNotIn(target_ip, reverted_lines)

    def test_adv_03_double_revert_idempotence(self) -> None:
        """Verify calling revert multiple times on the same target is idempotent and clean."""
        target_ip = "203.0.113.42"
        self.backend.apply("block_ip", target_ip, ttl_hours=1.0)
        res1 = self.backend.revert("block_ip", target_ip)
        self.assertTrue(res1["reverted"])
        h1 = hashlib.sha256(self.blocklist_path.read_bytes()).hexdigest()

        # Second revert
        res2 = self.backend.revert("block_ip", target_ip)
        self.assertTrue(res2["reverted"])
        h2 = hashlib.sha256(self.blocklist_path.read_bytes()).hexdigest()

        self.assertEqual(h1, h2)
        self.assertNotIn(target_ip, self.blocklist_path.read_text().splitlines())

    def test_adv_04_revert_nonexistent_ip_noop(self) -> None:
        """Verify reverting an unblocked IP does not corrupt file or raise exception."""
        self.backend.apply("block_ip", "192.0.2.1", ttl_hours=None)
        h_before = hashlib.sha256(self.blocklist_path.read_bytes()).hexdigest()

        res = self.backend.revert("block_ip", "203.0.113.99")
        self.assertTrue(res["reverted"])
        h_after = hashlib.sha256(self.blocklist_path.read_bytes()).hexdigest()

        self.assertEqual(h_before, h_after)
        self.assertEqual(self.blocklist_path.read_text().splitlines(), ["192.0.2.1"])

    def test_adv_05_unsupported_action_raises_backend_error(self) -> None:
        """Verify only block_ip action is supported; other actions reject."""
        with self.assertRaises(BackendError):
            self.backend.apply("isolate_host", "client01", ttl_hours=1.0)
        with self.assertRaises(BackendError):
            self.backend.revert("isolate_host", "client01")


class TestAdversarialLedgerIntegrity(unittest.TestCase):
    """Stress-test SQLite hash-chained ledger: tamper detection, sequence validation, and chain breaks."""

    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmpdir.cleanup)
        self.db_path = Path(self.tmpdir.name) / "test_ledger.db"
        self.jsonl_path = Path(self.tmpdir.name) / "test_ledger.jsonl"
        self.store = Store(self.db_path, ledger_jsonl=self.jsonl_path)

    def test_ledger_01_genesis_and_chain_continuity(self) -> None:
        """Verify chain integrity from ZERO_HASH genesis through 10 sequential records."""
        for i in range(1, 11):
            rec = self.store.append_record(
                ts=1700000000 + i,
                kind="test_action",
                payload={"index": i, "target": f"203.0.113.{i}", "action": "block_ip"},
            )
            self.assertEqual(rec["seq"], i)
            if i == 1:
                self.assertEqual(rec["prev_hash"], ZERO_HASH)

        status = self.store.verify_ledger()
        self.assertTrue(status["ok"])
        self.assertEqual(status["records"], 10)
        self.assertIn("head", status)

    def test_ledger_02_tamper_payload_detection(self) -> None:
        """Adversarial Attack: Mutate payload in SQLite -> verify verify_ledger catches it."""
        for i in range(1, 6):
            self.store.append_record(
                ts=1700000000 + i,
                kind="test_action",
                payload={"index": i, "target": f"203.0.113.{i}"},
            )
        self.assertTrue(self.store.verify_ledger()["ok"])

        # Tamper record #3 payload
        with self.store.transaction() as conn:
            conn.execute(
                "UPDATE records SET payload=? WHERE seq=3",
                (json.dumps({"index": 3, "target": "TAMPERED_IP"}),),
            )

        status = self.store.verify_ledger()
        self.assertFalse(status["ok"])
        self.assertEqual(status["first_bad_seq"], 3)

    def test_ledger_03_tamper_prev_hash_detection(self) -> None:
        """Adversarial Attack: Mutate prev_hash -> verify verify_ledger catches it."""
        for i in range(1, 5):
            self.store.append_record(ts=1700000000 + i, kind="k", payload={"n": i})

        with self.store.transaction() as conn:
            conn.execute("UPDATE records SET prev_hash=? WHERE seq=2", ("f" * 64,))

        status = self.store.verify_ledger()
        self.assertFalse(status["ok"])
        self.assertEqual(status["first_bad_seq"], 2)

    def test_ledger_04_tamper_sequence_gap_detection(self) -> None:
        """Adversarial Attack: Delete record #2 (break chain sequence) -> verify verify_ledger catches it."""
        for i in range(1, 5):
            self.store.append_record(ts=1700000000 + i, kind="k", payload={"n": i})

        with self.store.transaction() as conn:
            conn.execute("DELETE FROM records WHERE seq=2")

        status = self.store.verify_ledger()
        self.assertFalse(status["ok"])
        self.assertEqual(status["first_bad_seq"], 3)

    def test_ledger_05_tamper_hash_spoof_detection(self) -> None:
        """Adversarial Attack: Corrupt hash digest in row -> verify verify_ledger catches it."""
        for i in range(1, 4):
            self.store.append_record(ts=1700000000 + i, kind="k", payload={"n": i})

        with self.store.transaction() as conn:
            conn.execute("UPDATE records SET hash=? WHERE seq=1", ("0" * 64,))

        status = self.store.verify_ledger()
        self.assertFalse(status["ok"])
        self.assertEqual(status["first_bad_seq"], 1)

    def test_ledger_06_jsonl_stream_persistence(self) -> None:
        """Verify jsonl file receives identical hash chain records."""
        rec = self.store.append_record(ts=1700000100, kind="action", payload={"key": "val"})
        self.assertTrue(self.jsonl_path.exists())
        lines = self.jsonl_path.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 1)
        logged = json.loads(lines[0])
        self.assertEqual(logged["hash"], rec["hash"])
        self.assertEqual(logged["prev_hash"], ZERO_HASH)


class TestAdversarialWorkflowBridgeReplay(unittest.TestCase):
    """Stress-test Workflow Bridge: token replay immunity, expired tokens, and approver validation."""

    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmpdir.cleanup)
        self.db_path = Path(self.tmpdir.name) / "workflows.db"
        self.path_patch = patch.object(bridge, "DB_PATH", self.db_path)
        self.path_patch.start()
        self.addCleanup(self.path_patch.stop)

        self.mock_env = {
            "SOC_API_URL": "http://127.0.0.1:8080",
            "SOC_API_KEYS": "admin-key-1,admin-key-2",
            "SOC_WORKFLOW_KEY": "wf-secret-key",
            "SOC_APPROVER_API_KEYS": json.dumps({"nv.a@soclabs.local": "approver-key-1"}),
            "SOC_THEHIVE_KEY_FILE": str(Path(self.tmpdir.name) / "thehive.key"),
            "SOC_LDAP_CA_FILE": str(Path(self.tmpdir.name) / "ca.pem"),
            "SOC_LDAP_HOST": "dc01.soclabs.local",
        }
        Path(self.mock_env["SOC_THEHIVE_KEY_FILE"]).write_text("thehive-key", encoding="utf-8")
        Path(self.mock_env["SOC_LDAP_CA_FILE"]).write_text("ca-cert", encoding="utf-8")

    def test_wf_01_token_replay_attack_rejected(self) -> None:
        """Adversarial Attack: Replay a consumed approval token -> MUST raise ValueError."""
        group_id = "group-replay-test"
        action_id = "a" * 32
        token = secrets.token_urlsafe(32)
        digest = hashlib.sha256(token.encode()).hexdigest()
        now = int(time.time())

        # Set up pending action and issued token in DB
        signed_proposal = {
            "proposal": {
                "group_id": group_id,
                "action_id": action_id,
                "action": "block_ip",
                "target": "203.0.113.42",
                "expires_at": now + 3600,
            },
            "signature": "sig",
            "kid": "k1",
        }
        with bridge.database() as db:
            db.execute(
                "INSERT INTO pending_actions(group_id, signed, case_id) VALUES(?,?,?)",
                (group_id, json.dumps(signed_proposal), "~case-01"),
            )
            db.execute(
                "INSERT INTO approvals(group_id, action_id, token_hash, approved_by, decision, expires_at, consumed) "
                "VALUES(?,?,?,?,?,?,0)",
                (group_id, action_id, digest, "nv.a@soclabs.local", "approved", now + 600),
            )
            db.commit()

        with patch.dict(os.environ, self.mock_env), \
             patch.object(bridge, "execute", return_value={"status": "dry_run"}) as exec_mock, \
             patch.object(bridge, "case_comment"):

            # First consumption -> MUST succeed
            res1 = bridge.finalize_approval({"group_id": group_id, "approval_token": token})
            self.assertEqual(res1["decision"], "approved")
            self.assertEqual(res1["execution"]["status"], "dry_run")
            exec_mock.assert_called_once()

            # Verify in DB: consumed=1, token_hash is wiped
            with bridge.database() as db:
                row = db.execute("SELECT consumed, token_hash FROM approvals WHERE group_id=?", (group_id,)).fetchone()
                self.assertEqual(row[0], 1)
                self.assertEqual(row[1], "")

            # Adversarial Replay: Submit same token a second time -> MUST RAISE ValueError
            with self.assertRaises(ValueError) as ctx:
                bridge.finalize_approval({"group_id": group_id, "approval_token": token})
            self.assertIn("approval token invalid or expired", str(ctx.exception))

    def test_wf_02_expired_token_rejected(self) -> None:
        """Adversarial Attack: Submit an approval token past expires_at -> MUST raise ValueError."""
        group_id = "group-expired-test"
        token = secrets.token_urlsafe(32)
        digest = hashlib.sha256(token.encode()).hexdigest()
        now = int(time.time())

        with bridge.database() as db:
            db.execute(
                "INSERT INTO approvals(group_id, action_id, token_hash, approved_by, decision, expires_at, consumed) "
                "VALUES(?,?,?,?,?,?,0)",
                (group_id, "b" * 32, digest, "nv.a@soclabs.local", "approved", now - 30),
            )
            db.commit()

        with patch.dict(os.environ, self.mock_env):
            with self.assertRaises(ValueError) as ctx:
                bridge.finalize_approval({"group_id": group_id, "approval_token": token})
            self.assertIn("approval token invalid or expired", str(ctx.exception))

    def test_wf_03_forged_token_hash_mismatch_rejected(self) -> None:
        """Adversarial Attack: Submit wrong token value -> MUST raise ValueError."""
        group_id = "group-forged-test"
        real_token = secrets.token_urlsafe(32)
        fake_token = secrets.token_urlsafe(32)
        digest = hashlib.sha256(real_token.encode()).hexdigest()
        now = int(time.time())

        with bridge.database() as db:
            db.execute(
                "INSERT INTO approvals(group_id, action_id, token_hash, approved_by, decision, expires_at, consumed) "
                "VALUES(?,?,?,?,?,?,0)",
                (group_id, "c" * 32, digest, "nv.a@soclabs.local", "approved", now + 600),
            )
            db.commit()

        with patch.dict(os.environ, self.mock_env):
            with self.assertRaises(ValueError) as ctx:
                bridge.finalize_approval({"group_id": group_id, "approval_token": fake_token})
            self.assertIn("approval token invalid or expired", str(ctx.exception))

    def test_wf_04_unauthorized_approver_rejected(self) -> None:
        """Adversarial Attack: Request approval token for identity not in SOC_APPROVER_API_KEYS."""
        with patch.dict(os.environ, self.mock_env):
            with self.assertRaises(ValueError) as ctx:
                bridge.issue_approval_token({
                    "group_id": "group-x",
                    "action_id": "d" * 32,
                    "username": "attacker@soclabs.local",
                    "password": "wrongpassword",
                    "decision": "approved",
                })
            self.assertIn("approver not allowed", str(ctx.exception))

    def test_wf_05_mismatched_action_id_rejected(self) -> None:
        """Adversarial Attack: Request token with action_id not matching pending_action."""
        group_id = "group-mismatch"
        now = int(time.time())
        signed_proposal = {
            "proposal": {
                "group_id": group_id,
                "action_id": "e" * 32,
                "expires_at": now + 600,
            }
        }
        with bridge.database() as db:
            db.execute(
                "INSERT INTO pending_actions(group_id, signed, case_id) VALUES(?,?,?)",
                (group_id, json.dumps(signed_proposal), "~case-02"),
            )
            db.commit()

        with patch.dict(os.environ, self.mock_env):
            with self.assertRaises(ValueError) as ctx:
                bridge.issue_approval_token({
                    "group_id": group_id,
                    "action_id": "f" * 32,  # mismatched
                    "username": "nv.a@soclabs.local",
                    "password": "pass",
                    "decision": "approved",
                })
            self.assertIn("pending action mismatch or expired", str(ctx.exception))


class TestAdversarialLiveRevertArtifacts(unittest.TestCase):
    """Verify live system revert logs and cryptographic audit trail on disk."""

    def test_live_01_verify_revert_log_markers(self) -> None:
        """Verify docs/soc-wf03-live-revert-20261113.log contains all required execution and revert assertions."""
        log_path = PROJECT_ROOT / "docs" / "soc-wf03-live-revert-20261113.log"
        self.assertTrue(log_path.exists(), f"Log file missing: {log_path}")
        content = log_path.read_text(encoding="utf-8")

        self.assertIn("execution_accepted=True", content)
        self.assertIn("action_status=executed", content)
        self.assertIn("blocklist_contains_target=yes", content)
        self.assertIn("revert_status=reverted", content)
        self.assertIn('"dry_run":true', content)
        self.assertIn("blocklist_contains_target_after_revert=no", content)
        self.assertIn("blocklist_hash_restored=yes", content)

    def test_live_02_verify_finalize_log_markers(self) -> None:
        """Verify docs/soc-wf03-finalize-revert-20261113.log confirms zero residual state and reverted status."""
        log_path = PROJECT_ROOT / "docs" / "soc-wf03-finalize-revert-20261113.log"
        self.assertTrue(log_path.exists(), f"Log file missing: {log_path}")
        content = log_path.read_text(encoding="utf-8")

        self.assertIn("blocklist_file_exists=no", content)
        self.assertIn("test_target_present=no", content)
        self.assertIn('"dry_run":true', content)
        self.assertIn("ledger_action_status=reverted", content)

    def test_live_03_verify_challenger_audit_matches(self) -> None:
        """Verify challenger independently verified SOC VM state with zero residual leakage."""
        log_path = PROJECT_ROOT / "docs" / "soc-wf03-finalize-revert-challenger.log"
        self.assertTrue(log_path.exists(), f"Challenger log missing: {log_path}")
        content = log_path.read_text(encoding="utf-8")

        self.assertIn("blocklist_file_exists=no", content)
        self.assertIn("test_target_present=no", content)
        self.assertIn('"dry_run":true', content)
        self.assertIn("ledger_action_status=reverted", content)


if __name__ == "__main__":
    unittest.main()
