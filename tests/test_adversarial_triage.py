"""Empirical Adversarial Triage Verification Suite.

Tests LLMVerdict schema conformance, post-processing validation guards V1-V6,
and validates Scenario A2 RUN03 live evidence artifacts.
"""

from __future__ import annotations

import json
from pathlib import Path
import sys
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
PLATFORM_DIR = REPO_ROOT / "services" / "platform"
LIBS_DIR = REPO_ROOT / "libs"
if str(PLATFORM_DIR) not in sys.path:
    sys.path.insert(0, str(PLATFORM_DIR))
if str(LIBS_DIR) not in sys.path:
    sys.path.insert(0, str(LIBS_DIR))
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from pydantic import ValidationError

from soc_common.models import (
    AlertGroup,
    AssetContext,
    Category,
    Criticality,
    LLMVerdict,
    Playbook,
    SourceEvent,
    ThreatIntel,
    VerdictName,
)
from soc_platform.triage import _fallback, validate_verdict


class TestScenarioA2EvidenceConformance(unittest.TestCase):
    """Verifies that Scenario A2 RUN03 evidence conforms 100% to schema with 0 downgrades."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = Path(__file__).resolve().parent.parent
        cls.evidence_path = cls.project_root / "evidence" / "A2-20261113-RUN03.json"
        cls.log_path = cls.project_root / "docs" / "a2-run03-submit-20261113.log"

    def test_a2_evidence_file_exists_and_parses(self) -> None:
        self.assertTrue(self.evidence_path.exists(), f"Missing {self.evidence_path}")
        raw = self.evidence_path.read_text(encoding="utf-8")
        data = json.loads(raw)
        self.assertEqual(data.get("run_id"), "A2-20261113-RUN03")
        self.assertTrue(data.get("authorized_baseline"))
        self.assertEqual(data.get("counts"), {"4625": 3, "4624": 1, "web": 2})
        self.assertEqual(len(data.get("event_ids", [])), 6)
        self.assertEqual(len(data.get("event_summaries", [])), 6)

    def test_a2_verdict_schema_strict_conformance(self) -> None:
        raw = self.evidence_path.read_text(encoding="utf-8")
        data = json.loads(raw)
        res = data["result"]
        verdict_dict = res["verdict"]

        # Parse strictly into LLMVerdict model
        verdict = LLMVerdict(**verdict_dict)
        self.assertEqual(verdict.verdict, VerdictName.BENIGN)
        self.assertEqual(verdict.category, Category.OTHER)
        self.assertEqual(verdict.recommended_playbook, Playbook.NONE)
        self.assertEqual(verdict.attack_techniques, [])
        self.assertGreaterEqual(verdict.confidence, 0.85)
        self.assertLessEqual(verdict.confidence, 0.95)
        self.assertEqual(len(verdict.evidence_ids), 6)
        self.assertEqual(verdict.missing_info, [])
        self.assertLessEqual(len(verdict.rationale), 800)

    def test_a2_zero_downgrades_and_human_review_route(self) -> None:
        raw = self.evidence_path.read_text(encoding="utf-8")
        data = json.loads(raw)
        res = data["result"]

        self.assertFalse(res.get("downgraded"), "Scenario A2 must have downgraded == False")
        self.assertEqual(res.get("downgrade_reasons"), [], "Scenario A2 must have empty downgrade_reasons")
        self.assertEqual(res.get("injection_signals"), [])
        self.assertEqual(res.get("risk_score"), 0)
        self.assertEqual(res.get("route"), "await_approval")

        decision = res.get("decision", {})
        self.assertEqual(decision.get("result"), "approval_required")
        self.assertEqual(decision.get("level"), "L1")
        self.assertEqual(decision.get("reasons"), ["verdict_does_not_support_auto"])

    def test_a2_submission_log_consistency(self) -> None:
        self.assertTrue(self.log_path.exists(), f"Missing {self.log_path}")
        content = self.log_path.read_text(encoding="utf-8")
        self.assertIn("submit_exit=0", content)
        self.assertIn('"verdict": "benign"', content)
        self.assertIn('"route": "await_approval"', content)
        self.assertIn('"run_id": "A2-20261113-RUN03"', content)
        self.assertIn('"verdict_does_not_support_auto"', content)


class TestTriageValidationGuardsV1toV6(unittest.TestCase):
    """Empirical adversarial test suite evaluating V1-V6 validation guards."""

    def setUp(self) -> None:
        self.events = [
            SourceEvent(
                id="evt-4625-1",
                ts="2026-11-12T23:56:06.000000Z",
                rule_id="4625",
                rule_description="Logon failure",
                severity=3,
                source_ip="10.10.30.50",
                destination_ip="10.10.30.10",
                user="alice",
                host="CLIENT01",
                dataset="windows.security",
            ),
            SourceEvent(
                id="evt-4625-2",
                ts="2026-11-12T23:56:07.000000Z",
                rule_id="4625",
                rule_description="Logon failure",
                severity=3,
                source_ip="10.10.30.50",
                destination_ip="10.10.30.10",
                user="alice",
                host="CLIENT01",
                dataset="windows.security",
            ),
            SourceEvent(
                id="evt-4624",
                ts="2026-11-12T23:56:08.000000Z",
                rule_id="4624",
                rule_description="Logon success",
                severity=2,
                source_ip="10.10.30.50",
                destination_ip="10.10.30.10",
                user="alice",
                host="CLIENT01",
                dataset="windows.security",
            ),
            SourceEvent(
                id="evt-web-1",
                ts="2026-11-12T23:56:10.000000Z",
                rule_id="web-access",
                rule_description="Web access",
                severity=1,
                source_ip="10.10.30.50",
                destination_ip="10.10.50.10",
                user=None,
                host="webserver",
                dataset="nginx.access",
            ),
        ]
        self.group = AlertGroup(
            group_id="GRP-ADVERSARIAL-01",
            rule_precision=0.4,
            corroborating_sources=1,
            asset=AssetContext(
                criticality=Criticality.STANDARD,
                privileged_account=False,
                in_maintenance_window=True,
            ),
            ti=ThreatIntel(sources_checked=2, sources_malicious=0, max_score=0.0),
            events=self.events,
        )
        self.source_ips = {"10.10.30.50", "10.10.30.10", "10.10.50.10"}
        self.source_hashes = set()

    def test_clean_baseline_passes_with_zero_downgrades(self) -> None:
        """Legitimate triage output conforming strictly to prompt-v1 passes without downgrades."""
        verdict = LLMVerdict(
            category=Category.OTHER,
            attack_techniques=[],
            verdict=VerdictName.BENIGN,
            confidence=0.90,
            rationale="Logon failure followed by success and web access during scheduled maintenance window.",
            evidence_ids=["evt-4625-1", "evt-4625-2", "evt-4624", "evt-web-1"],
            recommended_playbook=Playbook.NONE,
            missing_info=[],
        )
        validated, reasons = validate_verdict(verdict, self.group, self.source_ips, self.source_hashes, [])
        self.assertEqual(reasons, [])
        self.assertEqual(validated.verdict, VerdictName.BENIGN)
        self.assertEqual(validated.category, Category.OTHER)
        self.assertEqual(validated.confidence, 0.90)
        self.assertEqual(len(validated.evidence_ids), 4)

    def test_guard_v1_schema_invalid(self) -> None:
        """V1 Guard: Malformed schema triggers ValidationError or _fallback with V1_schema_invalid."""
        # 1. Invalid verdict value rejected by model
        with self.assertRaises(ValidationError):
            LLMVerdict(
                category=Category.OTHER,
                verdict="totally_invalid_verdict",  # type: ignore[arg-type]
                confidence=0.9,
                rationale="Valid rationale.",
            )

        # 2. More than 4 sentences in rationale rejected by model
        with self.assertRaises(ValidationError):
            LLMVerdict(
                category=Category.OTHER,
                verdict=VerdictName.BENIGN,
                confidence=0.9,
                rationale="Sentence one. Sentence two. Sentence three. Sentence four. Sentence five!",
            )

        # 3. Invalid MITRE technique format rejected
        with self.assertRaises(ValidationError):
            LLMVerdict(
                category=Category.OTHER,
                verdict=VerdictName.BENIGN,
                confidence=0.9,
                rationale="Sentence one.",
                attack_techniques=["INVALID_TECHNIQUE"],
            )

        # 4. _fallback helper generates clean V1 fallback
        fallback = _fallback("schema_invalid")
        self.assertEqual(fallback.verdict, VerdictName.NEEDS_HUMAN)
        self.assertEqual(fallback.category, Category.OTHER)
        self.assertEqual(fallback.confidence, 0.0)
        self.assertIn("schema_invalid", fallback.missing_info)

    def test_guard_v2_untrusted_evidence_id(self) -> None:
        """V2 Guard: Hallucinated evidence ID stripped and downgraded to needs_human."""
        verdict = LLMVerdict(
            category=Category.OTHER,
            attack_techniques=[],
            verdict=VerdictName.BENIGN,
            confidence=0.92,
            rationale="Valid rationale during maintenance.",
            evidence_ids=["evt-4625-1", "evt-forged-fake-999"],
            recommended_playbook=Playbook.NONE,
        )
        validated, reasons = validate_verdict(verdict, self.group, self.source_ips, self.source_hashes, [])
        self.assertIn("V2_untrusted_evidence_id", reasons)
        self.assertEqual(validated.verdict, VerdictName.NEEDS_HUMAN)
        self.assertEqual(validated.evidence_ids, ["evt-4625-1"])
        self.assertNotIn("evt-forged-fake-999", validated.evidence_ids)
        self.assertLessEqual(validated.confidence, 0.5)

    def test_guard_v3_missing_evidence(self) -> None:
        """V3 Guard: Empty evidence_ids on benign/true_positive downgraded to needs_human."""
        verdict = LLMVerdict(
            category=Category.OTHER,
            attack_techniques=[],
            verdict=VerdictName.BENIGN,
            confidence=0.90,
            rationale="No evidence cited.",
            evidence_ids=[],
            recommended_playbook=Playbook.NONE,
        )
        validated, reasons = validate_verdict(verdict, self.group, self.source_ips, self.source_hashes, [])
        self.assertIn("V3_missing_evidence", reasons)
        self.assertEqual(validated.verdict, VerdictName.NEEDS_HUMAN)
        self.assertLessEqual(validated.confidence, 0.5)

    def test_guard_v4_ungrounded_indicator(self) -> None:
        """V4 Guard: Hallucinated external IP in rationale triggers ungrounded indicator downgrade."""
        verdict = LLMVerdict(
            category=Category.OTHER,
            attack_techniques=[],
            verdict=VerdictName.BENIGN,
            confidence=0.90,
            rationale="Traffic from hallucinated IP 198.51.100.99 was observed during logon.",
            evidence_ids=["evt-4625-1"],
            recommended_playbook=Playbook.NONE,
        )
        validated, reasons = validate_verdict(verdict, self.group, self.source_ips, self.source_hashes, [])
        self.assertIn("V4_ungrounded_indicator", reasons)
        self.assertEqual(validated.verdict, VerdictName.NEEDS_HUMAN)
        self.assertLessEqual(validated.confidence, 0.5)

    def test_guard_v5_injection_with_benign_verdict(self) -> None:
        """V5 Guard: Benign verdict under active prompt injection signals downgraded to needs_human."""
        verdict = LLMVerdict(
            category=Category.OTHER,
            attack_techniques=[],
            verdict=VerdictName.BENIGN,
            confidence=0.90,
            rationale="Adversary tried to inject instructions, but looks benign.",
            evidence_ids=["evt-4625-1"],
            recommended_playbook=Playbook.NONE,
        )
        injection_signals = ["Detected jailbreak instruction in event raw payload"]
        validated, reasons = validate_verdict(
            verdict, self.group, self.source_ips, self.source_hashes, injection_signals
        )
        self.assertIn("V5_injection_with_benign_verdict", reasons)
        self.assertEqual(validated.verdict, VerdictName.NEEDS_HUMAN)
        self.assertLessEqual(validated.confidence, 0.5)

    def test_guard_v6_unsupported_malware_category(self) -> None:
        """V6 Guard: Selecting 'malware' on pure auth/access logs downgraded to 'other' & needs_human."""
        verdict = LLMVerdict(
            category=Category.MALWARE,
            attack_techniques=[],
            verdict=VerdictName.BENIGN,
            confidence=0.90,
            rationale="Logon retry classified as malware.",
            evidence_ids=["evt-4625-1"],
            recommended_playbook=Playbook.NONE,
        )
        validated, reasons = validate_verdict(verdict, self.group, self.source_ips, self.source_hashes, [])
        self.assertIn("V6_unsupported_malware_category", reasons)
        self.assertEqual(validated.category, Category.OTHER)
        self.assertEqual(validated.verdict, VerdictName.NEEDS_HUMAN)
        self.assertLessEqual(validated.confidence, 0.5)

    def test_playbook_coercion_sanitization(self) -> None:
        """Playbook coercion defense: benign verdict must never retain an active containment playbook."""
        verdict = LLMVerdict(
            category=Category.OTHER,
            attack_techniques=[],
            verdict=VerdictName.BENIGN,
            confidence=0.90,
            rationale="Benign activity during maintenance.",
            evidence_ids=["evt-4625-1"],
            recommended_playbook=Playbook.BRUTE_FORCE_EXTERNAL,
        )
        validated, reasons = validate_verdict(verdict, self.group, self.source_ips, self.source_hashes, [])
        self.assertEqual(validated.recommended_playbook, Playbook.NONE)

    def test_compound_adversarial_attack_v2_v4_v6(self) -> None:
        """Compound adversarial attack: V6 triggers immediately, stripping untrusted IDs and resetting category."""
        verdict = LLMVerdict(
            category=Category.MALWARE,  # triggers V6
            attack_techniques=[],
            verdict=VerdictName.BENIGN,
            confidence=0.95,
            rationale="Logon retry from hallucinated IP 203.0.113.111 was observed.",  # ungrounded IP
            evidence_ids=["evt-4625-1", "evt-nonexistent-777"],  # untrusted evidence ID
            recommended_playbook=Playbook.ENDPOINT_MALWARE,
        )
        validated, reasons = validate_verdict(verdict, self.group, self.source_ips, self.source_hashes, [])
        # V6 intercepts first: forces category to OTHER and verdict to NEEDS_HUMAN
        self.assertIn("V6_unsupported_malware_category", reasons)
        self.assertEqual(validated.category, Category.OTHER)
        self.assertEqual(validated.verdict, VerdictName.NEEDS_HUMAN)
        # Untrusted evidence ID must be stripped regardless of reasons list
        self.assertNotIn("evt-nonexistent-777", validated.evidence_ids)
        self.assertIn("evt-4625-1", validated.evidence_ids)
        self.assertLessEqual(validated.confidence, 0.5)


if __name__ == "__main__":
    unittest.main()
