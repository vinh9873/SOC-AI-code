"""Unit tests for Step C: 2-Layer isolate_host (Wazuh Active Response + pfSense Fallback) and Rails."""

from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))
sys.path.insert(0, str(PROJECT_ROOT / "services" / "platform"))
sys.path.insert(0, str(PROJECT_ROOT / "libs"))

try:
    from soc_common.models import (
        ActionProposal,
        AlertContext,
        AssetContext,
        Category,
        IndicatorContext,
        LLMVerdict,
        Playbook,
        VerdictName,
    )
    _HAS_PYDANTIC = True
except ModuleNotFoundError:
    _HAS_PYDANTIC = False
    sys.modules.setdefault("soc_common.models", types.SimpleNamespace(ActionProposal=object))

from soc_platform.backends import BackendError, FileBlocklistBackend
from soc_platform.rails import Rails


def _make_proposal(action: str, target: str, target_type: str = "host", ttl_hours: float | None = 24.0):
    gid = "grp-step-c-01"
    aid = hashlib.sha256(f"{gid}|{action}|{target}".encode()).hexdigest()[:32]
    if not _HAS_PYDANTIC:
        return types.SimpleNamespace(
            action_id=aid,
            action=action,
            target=target,
            target_type=target_type,
            group_id=gid,
            ttl_hours=ttl_hours,
        )
    verdict = LLMVerdict(
        verdict=VerdictName.TRUE_POSITIVE,
        confidence=0.95,
        category=Category.MALWARE,
        attack_techniques=["T1059"],
        recommended_playbook=Playbook.ENDPOINT_MALWARE,
        evidence_ids=["ev-1"],
        rationale="Phát hiện hành vi bất thường trên máy đích.",
    )
    return ActionProposal(
        action_id=aid,
        action=action,
        target=target,
        target_type=target_type,
        group_id=gid,
        ttl_hours=ttl_hours,
        blast_radius=1,
        created_at=1700000000,
        expires_at=1700086400,
        verdict=verdict,
        downgraded=False,
        risk_score=90,
        indicator=IndicatorContext(independent_signals=2, src_verified=True, ti_sources_malicious=1),
        asset=AssetContext(criticality="standard", privileged_account=False),
        alert=AlertContext(severity=12, injection_suspected=False),
        rule_precision=0.9,
    )


class TestStepCIsolateHost(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmpdir.cleanup)
        self.state_dir = Path(self.tmpdir.name)
        self.blocklist_path = self.state_dir / "blocklist.txt"
        self.pfsense_auth = self.state_dir / ".pfsense_auth.json"
        self.pfsense_auth.write_text(
            json.dumps({"url": "https://10.10.40.1", "user": "u", "password": "p"}),
            encoding="utf-8",
        )

    def test_01_rails_allows_valid_host_and_blocks_protected(self) -> None:
        rails = Rails(PROJECT_ROOT / "policy")
        self.assertEqual(rails.check(_make_proposal("isolate_host", "webserver")), [])
        self.assertEqual(rails.check(_make_proposal("isolate_host", "client01", ttl_hours=None)), [])
        # Protected: 10.10.40.0/24 SOC segment + DC01 (10.10.20.10).
        self.assertEqual(rails.check(_make_proposal("isolate_host", "dc01")), ["protected_host"])
        self.assertEqual(rails.check(_make_proposal("isolate_host", "DC01")), ["protected_host"])
        self.assertEqual(rails.check(_make_proposal("isolate_host", "wazuh.manager")), ["protected_host"])
        self.assertEqual(rails.check(_make_proposal("isolate_host", "soc-vm-0")), ["protected_host"])
        self.assertEqual(rails.check(_make_proposal("isolate_host", "10.10.50.10")), ["invalid_host"])
        self.assertEqual(rails.check(_make_proposal("isolate_host", "webserver", target_type="ip")), ["target_type_mismatch"])

    def test_02_layer1_wazuh_ar_primary_and_revert(self) -> None:
        backend = FileBlocklistBackend(
            self.blocklist_path,
            wazuh_api_url="https://wazuh.manager:55000",
            wazuh_api_password="secret",
        )
        agent_active = {
            "id": "002",
            "name": "webserver",
            "ip": "10.10.50.10",
            "status": "active",
            "os_platform": "ubuntu",
            "keepalive_age_s": 4.2,
        }
        with patch.object(backend, "_wazuh_authenticate", return_value="jwt-tok"), \
             patch.object(backend, "_wazuh_lookup_agent", return_value=agent_active), \
             patch.object(backend, "_wazuh_run_ar") as ar_mock, \
             patch.object(backend, "_sync_pfsense") as pf_mock:
            res = backend.apply("isolate_host", "webserver", ttl_hours=12.0)
            self.assertEqual(res["layer"], "wazuh_ar")
            self.assertFalse(res["fallback_used"])
            self.assertEqual(res["ip"], "10.10.50.10")
            ar_mock.assert_called_once_with("jwt-tok", "002", "ubuntu", "isolate")
            pf_mock.assert_not_called()
            self.assertTrue(backend.isolated_hosts_path.exists())

            rev = backend.revert("isolate_host", "webserver")
            self.assertTrue(rev["reverted"])
            self.assertEqual(rev["layers_reverted"], ["wazuh_ar"])
            ar_mock.assert_called_with("jwt-tok", "002", "ubuntu", "unisolate")
            pf_mock.assert_not_called()
            self.assertFalse(backend.isolated_hosts_path.exists())

    def test_03_layer2_pfsense_fallback_when_agent_disconnected(self) -> None:
        backend = FileBlocklistBackend(
            self.blocklist_path,
            wazuh_api_url="https://wazuh.manager:55000",
            wazuh_api_password="secret",
        )
        agent_dead = {
            "id": "003",
            "name": "CLIENT01",
            "ip": "10.10.30.50",
            "status": "disconnected",
            "os_platform": "windows",
            "keepalive_age_s": 900.0,
        }
        with patch.object(backend, "_wazuh_authenticate", return_value="jwt-tok"), \
             patch.object(backend, "_wazuh_lookup_agent", return_value=agent_dead), \
             patch.object(backend, "_wazuh_run_ar") as ar_mock, \
             patch.object(backend, "_sync_pfsense") as pf_mock:
            res = backend.apply("isolate_host", "client01", ttl_hours=6.0)
            self.assertEqual(res["layer"], "pfsense_fallback")
            self.assertTrue(res["fallback_used"])
            self.assertEqual(res["fallback_reason"], "agent_disconnected")
            self.assertEqual(res["ip"], "10.10.30.50")
            ar_mock.assert_not_called()
            pf_mock.assert_called_once_with("add", "10.10.30.50")

            rev = backend.revert("isolate_host", "client01")
            self.assertTrue(rev["reverted"])
            self.assertEqual(rev["layers_reverted"], ["pfsense_fallback"])
            pf_mock.assert_called_with("delete", "10.10.30.50")
            self.assertFalse(backend.isolated_hosts_path.exists())

    def test_04_layer2_pfsense_fallback_when_keepalive_stale_or_ar_fails(self) -> None:
        backend = FileBlocklistBackend(
            self.blocklist_path,
            wazuh_api_url="https://wazuh.manager:55000",
            wazuh_api_password="secret",
            wazuh_keepalive_max_age_s=45,
        )
        agent_stale = {
            "id": "002",
            "name": "webserver",
            "ip": "10.10.50.10",
            "status": "active",
            "os_platform": "ubuntu",
            "keepalive_age_s": 75.0,
        }
        with patch.object(backend, "_wazuh_authenticate", return_value="jwt-tok"), \
             patch.object(backend, "_wazuh_lookup_agent", return_value=agent_stale), \
             patch.object(backend, "_wazuh_run_ar") as ar_mock, \
             patch.object(backend, "_sync_pfsense") as pf_mock:
            res = backend.apply("isolate_host", "webserver", ttl_hours=2.0)
            self.assertEqual(res["layer"], "pfsense_fallback")
            self.assertEqual(res["fallback_reason"], "keepalive_stale")
            ar_mock.assert_not_called()
            pf_mock.assert_called_once_with("add", "10.10.50.10")
            backend.revert("isolate_host", "webserver")

    def test_05_protected_host_and_ip_hard_denied_in_backend(self) -> None:
        backend = FileBlocklistBackend(
            self.blocklist_path,
            wazuh_api_url="https://wazuh.manager:55000",
            wazuh_api_password="secret",
        )
        with self.assertRaises(BackendError):
            backend.apply("isolate_host", "dc01", ttl_hours=1.0)
        with self.assertRaises(BackendError):
            backend._validate_host_and_ip("rogue-dc", "10.10.20.10")
        with self.assertRaises(BackendError):
            backend.apply("isolate_host", "fw-edge-01", ttl_hours=1.0)
        with self.assertRaises(BackendError):
            backend._validate_host_and_ip("rogue-box", "10.10.40.77")
        with self.assertRaises(BackendError):
            backend.apply("isolate_host", "soc-vm-0", ttl_hours=1.0)


if __name__ == "__main__":
    unittest.main()
