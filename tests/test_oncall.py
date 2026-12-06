import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from oncall import main as oncall


def alert(alert_id: str, level: int) -> bytes:
    return (json.dumps({
        "id": alert_id, "timestamp": "2026-11-09T00:00:00Z",
        "rule": {"id": "1001", "level": level, "description": "Lab alert"},
        "agent": {"name": "lab-client"},
    }) + "\n").encode()


class OncallTests(unittest.TestCase):
    def test_wazuh_critical_path_queues_only_level_12_and_above(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "alerts.json"
            source.write_bytes(alert("low", 11) + alert("critical", 12))
            db = oncall.open_db(root / "state.db")
            try:
                self.assertEqual(oncall.ingest(db, source, replay_from_start=True), 1)
                self.assertEqual(oncall.ingest(db, source, replay_from_start=True), 0)
                self.assertEqual(db.execute("SELECT id FROM alerts").fetchall(), [("critical",)])
                source.write_bytes(source.read_bytes() + alert("critical-2", 13))
                self.assertEqual(oncall.ingest(db, source), 1)
                self.assertEqual(db.execute("SELECT COUNT(*) FROM alerts").fetchone()[0], 2)
            finally:
                db.close()

    def test_delivery_retains_failed_gmail_without_resending_telegram(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "alerts.json"
            source.write_bytes(alert("critical", 12))
            db = oncall.open_db(root / "state.db")
            calls = []
            try:
                oncall.ingest(db, source, replay_from_start=True)

                def telegram(payload):
                    calls.append("telegram")

                def fail_gmail(payload):
                    calls.append("gmail-failed")
                    raise RuntimeError("diagnostic failure")

                with patch.object(oncall, "send_telegram", telegram), patch.object(oncall, "send_gmail", fail_gmail):
                    self.assertEqual(oncall.deliver(db, external=True), 1)
                self.assertEqual(calls, ["telegram", "gmail-failed"])
                self.assertEqual(db.execute("SELECT telegram_sent,gmail_sent FROM alerts").fetchone(), (1, 0))
                db.execute("UPDATE alerts SET next_attempt=?", (int(time.time()) - 1,))
                db.commit()
                with patch.object(oncall, "send_gmail", lambda payload: calls.append("gmail-ok")):
                    self.assertEqual(oncall.deliver(db, external=True), 1)
                self.assertEqual(calls, ["telegram", "gmail-failed", "gmail-ok"])
                self.assertEqual(db.execute("SELECT telegram_sent,gmail_sent FROM alerts").fetchone(), (1, 1))
            finally:
                db.close()


if __name__ == "__main__":
    unittest.main()
