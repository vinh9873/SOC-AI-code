"""Protect automatic containment from invented source and corroboration evidence."""

import unittest

from grouper.main import to_group


def alert(**overrides):
    item = {
        'id': 'wazuh-1', '@timestamp': '2026-11-17T12:00:00Z',
        'soc': {'severity': 15, 'src_verified': True},
        'source': {'ip': '192.0.2.17'},
        'rule': {'id': '31168', 'description': 'Shellshock attack detected'},
        'location': '/var/log/nginx/access.log',
        'full_log': '192.0.2.17 - - [17/Nov/2026:19:00:00 +0700] "GET /login.php HTTP/1.1" 200 123 "-" "test"',
    }
    item.update(overrides)
    return item


class SourceEvidenceTests(unittest.TestCase):
    def test_verified_nginx_remote_address_has_no_invented_intel(self):
        group = to_group(alert(event={'original': '{"wazuh":"wrapper"}'}))
        self.assertTrue(group.events[0].src_verified)
        self.assertEqual(group.corroborating_sources, 1)
        self.assertEqual(group.ti.sources_checked, 0)
        self.assertEqual(group.ti.sources_malicious, 0)
        self.assertIsNone(group.rule_precision)

    def test_high_severity_and_claimed_flag_do_not_verify_source(self):
        group = to_group(alert(location='10.10.40.1'))
        self.assertFalse(group.events[0].src_verified)

    def test_mismatched_nginx_address_does_not_verify_source(self):
        item = alert(full_log='198.51.100.10 - - [17/Nov/2026:19:00:00 +0700] "GET / HTTP/1.1" 200 1 "-" "-"')
        self.assertFalse(to_group(item).events[0].src_verified)

    def test_spoofed_forwarded_header_is_not_remote_address(self):
        item = alert(full_log='198.51.100.10 - - [17/Nov/2026:19:00:00 +0700] "GET / HTTP/1.1" 200 1 "-" "-" "192.0.2.17"')
        self.assertFalse(to_group(item).events[0].src_verified)


if __name__ == '__main__':
    unittest.main()
