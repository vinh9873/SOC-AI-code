"""Extended Empirical Adversarial Stress Test Suite for Milestone 3 Sanitizer.

Evaluates:
1. All variations of numeric and decimal event IDs:
   - wazuh-1794527768.22703500-4625
   - wazuh-1794527768.22703500-4625-1
   - 1794527768.22703500-4625 (standalone without prefix)
   - wazuh-1794188090.5169654-client-4625
   - sec-1710000000.123-event-99
   - additional SIEM prefix variants (audit-, event-)
2. Boundary phone numbers across US, UK, Vietnam (+84, 090, 028), France, and formatting delimiters (dash, dot, paren, space).
3. Hostile input combinations: lines with both event IDs and phone numbers.
4. Zero false positives (IDs/IPs/timestamps preserved) and zero false negatives (phones redacted).
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

# Add services/platform to sys.path
REPO_ROOT = Path(__file__).resolve().parent.parent
PLATFORM_DIR = REPO_ROOT / "services" / "platform"
if str(PLATFORM_DIR) not in sys.path:
    sys.path.insert(0, str(PLATFORM_DIR))

from soc_platform.sanitize import _redact_text, _redact_value


class TestMilestone3ExtendedAdversarialSanitize(unittest.TestCase):
    """Adversarial challenge test harness for sanitizer regex resilience."""

    def setUp(self) -> None:
        self.salt = b"adversarial-stress-m3-salt"

    # =========================================================================
    # Task 1.1: Numeric and Decimal Event IDs Preservation (Zero False Positives)
    # =========================================================================
    def test_required_event_id_variations_preservation(self) -> None:
        """Required event IDs from challenge dispatch must NOT be redacted."""
        required_event_ids = [
            "wazuh-1794527768.22703500-4625",
            "wazuh-1794527768.22703500-4625-1",
            "1794527768.22703500-4625",
            "wazuh-1794188090.5169654-client-4625",
            "sec-1710000000.123-event-99",
        ]
        for eid in required_event_ids:
            with self.subTest(eid=eid):
                result = _redact_text(eid, self.salt)
                self.assertEqual(
                    result,
                    eid,
                    f"False Positive detected! Required event ID was corrupted/redacted: {eid} -> {result}"
                )

    def test_extended_event_id_variations_preservation(self) -> None:
        """Extended variants with prefixes, multiple hyphen segments, and decimals."""
        extended_eids = [
            # Wazuh prefix with multiple hyphens and decimals
            "wazuh-1794527768.22703500-4625-2",
            "wazuh-1794527768.22703500-4625-sub-1",
            "wazuh-1794188090.5169654-server-01",
            "wazuh-1794527768.22703500",
            # Standard SIEM prefixes
            "sec-1710000000.123-event-99-crit",
            "event-1794527768.22703500-4625",
            "audit-1794527768.22703500-4625",
            "audit-1794527768-4625",
            "event-1794527768-4625",
            "sec-1794527768-4625",
            "wazuh-1794527768-4625",
            # Standalone decimal epoch with hyphenated segments
            "1794527768.22703500",
            "1794527768.22703500-4625-99",
            "1794527768.22703500-1-2-3",
            "4625-1794527768.22703500",
        ]
        for eid in extended_eids:
            with self.subTest(eid=eid):
                result = _redact_text(eid, self.salt)
                self.assertEqual(
                    result,
                    eid,
                    f"Extended event ID {eid} was incorrectly altered: {result}"
                )

    # =========================================================================
    # Task 1.2: Boundary Phone Numbers in Various Formats (Zero False Negatives)
    # =========================================================================
    def test_us_phone_numbers_redacted(self) -> None:
        """US phone numbers in diverse formats must be redacted."""
        us_phones = [
            "+1-555-123-4567",
            "+1 (555) 123-4567",
            "(555) 123-4567",
            "555-123-4567",
            "555.123.4567",
            "+15551234567",
            "1-800-555-0199",
            "18005550199",
            "+1 800 555 0199",
        ]
        for phone in us_phones:
            with self.subTest(phone=phone):
                result = _redact_text(phone, self.salt)
                self.assertIn(
                    "[REDACTED_PHONE]",
                    result,
                    f"False Negative! US phone leaked: {phone} -> {result}"
                )

    def test_uk_phone_numbers_redacted(self) -> None:
        """UK phone numbers in diverse formats must be redacted."""
        uk_phones = [
            "+44 20 7183 8750",
            "+442071838750",
            "020 7183 8750",
            "020-7183-8750",
            "020.7183.8750",
            "+44 (0) 20 7183 8750",
            "+44-20-7183-8750",
        ]
        for phone in uk_phones:
            with self.subTest(phone=phone):
                result = _redact_text(phone, self.salt)
                self.assertIn(
                    "[REDACTED_PHONE]",
                    result,
                    f"False Negative! UK phone leaked: {phone} -> {result}"
                )

    def test_vietnam_phone_numbers_redacted(self) -> None:
        """Vietnam phone numbers (+84, 090, 028) must be redacted."""
        vn_phones = [
            # E.164 and international
            "+84901234567",
            "+84 90 123 4567",
            "+84-90-123-4567",
            "+84 (90) 123-4567",
            "+84.90.123.4567",
            "+842838291234",
            "+84 28 3829 1234",
            "+84-28-3829-1234",
            # Mobile 090
            "0901234567",
            "090-123-4567",
            "090.123.4567",
            "090 123 4567",
            "(090) 123-4567",
            # Landline 028 (Ho Chi Minh City)
            "02838291234",
            "028-3829-1234",
            "028.3829.1234",
            "028 3829 1234",
            "(028) 3829 1234",
            "(028) 3829-1234",
        ]
        for phone in vn_phones:
            with self.subTest(phone=phone):
                result = _redact_text(phone, self.salt)
                self.assertIn(
                    "[REDACTED_PHONE]",
                    result,
                    f"False Negative! Vietnam phone leaked: {phone} -> {result}"
                )

    def test_france_phone_numbers_redacted(self) -> None:
        """France phone numbers (+33, 01) must be redacted."""
        fr_phones = [
            "+33 1 42 68 55 00",
            "+33142685500",
            "+33-1-42-68-55-00",
            "01.23.45.67.89",
            "01 23 45 67 89",
            "01-23-45-67-89",
        ]
        for phone in fr_phones:
            with self.subTest(phone=phone):
                result = _redact_text(phone, self.salt)
                self.assertIn(
                    "[REDACTED_PHONE]",
                    result,
                    f"False Negative! France phone leaked: {phone} -> {result}"
                )

    # =========================================================================
    # Task 1.3: Hostile Input Combinations (Same Line Collision Tests)
    # =========================================================================
    def test_hostile_same_line_combinations(self) -> None:
        """Hostile strings containing both event IDs and phone numbers on the same line."""
        test_cases = [
            (
                "Alert wazuh-1794527768.22703500-4625 escalated to on-call +84901234567 at DC01",
                "Alert wazuh-1794527768.22703500-4625 escalated to on-call [REDACTED_PHONE] at DC01",
            ),
            (
                "ID: 1794527768.22703500-4625 | Contact: 555-123-4567 | Source: 10.10.10.10",
                "ID: 1794527768.22703500-4625 | Contact: [REDACTED_PHONE] | Source: 10.10.10.10",
            ),
            (
                "Event wazuh-1794188090.5169654-client-4625 alerted +44 20 7183 8750 (IP: 192.168.100.128)",
                "Event wazuh-1794188090.5169654-client-4625 alerted [REDACTED_PHONE] (IP: 192.168.100.128)",
            ),
            (
                "sec-1710000000.123-event-99 detected, call +1 (555) 123-4567 or 01.23.45.67.89 now",
                "sec-1710000000.123-event-99 detected, call [REDACTED_PHONE] or [REDACTED_PHONE] now",
            ),
            (
                "wazuh-1794527768.22703500-4625-1: hotline 090.123.4567 and alt 028-3829-1234",
                "wazuh-1794527768.22703500-4625-1: hotline [REDACTED_PHONE] and alt [REDACTED_PHONE]",
            ),
            (
                "1794527768.22703500-4625 caller: 0901234567, emergency: 1-800-555-0199",
                "1794527768.22703500-4625 caller: [REDACTED_PHONE], emergency: [REDACTED_PHONE]",
            ),
        ]
        for input_text, expected_text in test_cases:
            with self.subTest(input_text=input_text):
                result = _redact_text(input_text, self.salt)
                self.assertEqual(
                    result,
                    expected_text,
                    f"Collision failure!\nInput:    {input_text}\nExpected: {expected_text}\nActual:   {result}"
                )

    # =========================================================================
    # Task 1.4: IP & Timestamp Preservation vs Invalid IP Redaction
    # =========================================================================
    def test_valid_ips_and_urls_preserved(self) -> None:
        """Valid IPs and web ports must remain unredacted."""
        samples = [
            "10.10.40.20",
            "192.168.100.128",
            "127.0.0.1",
            "https://10.10.40.20:5601/app/discover",
            "http://192.168.100.128:80/dvwa/login.php",
        ]
        for s in samples:
            with self.subTest(s=s):
                result = _redact_text(s, self.salt)
                self.assertNotIn("[REDACTED_PHONE]", result)
                self.assertEqual(result, s)

    def test_invalid_ips_redacted(self) -> None:
        """Invalid IP addresses (>10 chars) are treated as numbers and redacted."""
        invalids = [
            "999.999.999.999",
            "256.100.100.100",
            "192.168.1.1.1",
        ]
        for inv in invalids:
            with self.subTest(inv=inv):
                result = _redact_text(inv, self.salt)
                self.assertEqual(result, "[REDACTED_PHONE]")

    # =========================================================================
    # Task 1.5: Punctuation Wrapping, Protocol Prefixes, and High Precision
    # =========================================================================
    def test_punctuation_wrapped_event_ids(self) -> None:
        """Event IDs enclosed in brackets, quotes, or followed by punctuation."""
        wrapped_cases = [
            ("[wazuh-1794527768.22703500-4625]", "[wazuh-1794527768.22703500-4625]"),
            ("(wazuh-1794527768.22703500-4625)", "(wazuh-1794527768.22703500-4625)"),
            ("wazuh-1794527768.22703500-4625: alert", "wazuh-1794527768.22703500-4625: alert"),
            ("wazuh-1794527768.22703500-4625, next", "wazuh-1794527768.22703500-4625, next"),
            ("wazuh-1794527768.22703500-4625; done", "wazuh-1794527768.22703500-4625; done"),
            ('"1794527768.22703500-4625"', '"1794527768.22703500-4625"'),
            ("'1794527768.22703500-4625'", "'1794527768.22703500-4625'"),
            ("[1794527768.22703500-4625]", "[1794527768.22703500-4625]"),
        ]
        for inp, exp in wrapped_cases:
            with self.subTest(inp=inp):
                result = _redact_text(inp, self.salt)
                self.assertEqual(result, exp)

    def test_phone_protocol_prefixes_redacted(self) -> None:
        """Phone numbers preceded by tel:, callto:, or hotline: prefixes."""
        prefixed = [
            ("tel:+84901234567", "tel:[REDACTED_PHONE]"),
            ("callto:+1-555-123-4567", "callto:[REDACTED_PHONE]"),
            ("hotline:+442071838750", "hotline:[REDACTED_PHONE]"),
            ("contact: 0901234567", "contact: [REDACTED_PHONE]"),
        ]
        for inp, exp in prefixed:
            with self.subTest(inp=inp):
                result = _redact_text(inp, self.salt)
                self.assertEqual(result, exp)

    def test_high_precision_and_chaining(self) -> None:
        """Very high subsecond precision (nanoseconds) and repeated chained IDs."""
        nano_id = "wazuh-1794527768.123456789012-4625"
        self.assertEqual(_redact_text(nano_id, self.salt), nano_id)

        standalone_nano = "1794527768.123456789012-4625"
        self.assertEqual(_redact_text(standalone_nano, self.salt), standalone_nano)

        chained = " ".join([f"wazuh-1794527768.{i:08d}-4625" for i in range(20)])
        redacted_chained = _redact_text(chained, self.salt)
        self.assertEqual(redacted_chained, chained)



if __name__ == "__main__":
    unittest.main(verbosity=2)
