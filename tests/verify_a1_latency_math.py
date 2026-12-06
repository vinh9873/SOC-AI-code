"""Verify timestamp math and latency calculations in docs/a1-latency-table-run09-20261113.json.

Ensures:
1. Exact difference between SourceUtc and SocFirstSeenUtc matches SocSeconds (and Seconds).
2. Exact difference between SourceUtc and WazuhFirstSeenUtc matches WazuhSeconds.
3. All latencies are strictly under the 30.0s SLA requirement.
4. Matches the summary text table in docs/a1-latency-run09-20261113.log.
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path


def verify_latency_table() -> bool:
    repo_root = Path(__file__).resolve().parent.parent
    table_path = repo_root / "docs" / "a1-latency-table-run09-20261113.json"
    log_path = repo_root / "docs" / "a1-latency-run09-20261113.log"

    with open(table_path, "r", encoding="utf-8-sig") as f:
        data = json.load(f)

    with open(log_path, "r", encoding="utf-8-sig") as f:
        log_content = f.read()

    print(f"Loaded {len(data)} entries from {table_path.name}")
    print("=" * 95)
    header = f"{'VM Name':<10} | {'Agent':<12} | {'Calc Soc (s)':<12} | {'JSON Soc':<10} | {'Calc Wazuh':<12} | {'JSON Wazuh':<10} | {'SLA Status'}"
    print(header)
    print("-" * 95)

    all_passed = True
    for entry in data:
        src_dt = datetime.fromisoformat(entry["SourceUtc"])
        soc_dt = datetime.fromisoformat(entry["SocFirstSeenUtc"])
        wazuh_dt = datetime.fromisoformat(entry["WazuhFirstSeenUtc"])

        calc_soc = (soc_dt - src_dt).total_seconds()
        calc_wazuh = (wazuh_dt - src_dt).total_seconds()

        json_soc = entry["SocSeconds"]
        json_sec = entry["Seconds"]
        json_wazuh = entry["WazuhSeconds"]
        sla_status = entry["SlaStatus"]

        # Check math within 0.01 rounding tolerance
        soc_match = abs(round(calc_soc, 2) - json_soc) < 1e-4
        sec_match = abs(json_soc - json_sec) < 1e-4
        wazuh_match = abs(round(calc_wazuh, 2) - json_wazuh) < 1e-4

        # Check SLA threshold (< 30.0 seconds)
        sla_pass = (calc_soc < 30.0) and (calc_wazuh < 30.0) and (sla_status == "PASS")

        # Check consistency with log text
        in_log = (f"{json_soc:.2f}" in log_content) and (f"{json_wazuh:.2f}" in log_content)

        row_ok = soc_match and sec_match and wazuh_match and sla_pass and in_log
        if not row_ok:
            all_passed = False

        status_str = "OK" if row_ok else "FAIL"
        print(
            f"{entry['Name']:<10} | {entry['Agent']:<12} | "
            f"{calc_soc:<12.4f} | {json_soc:<10.2f} | "
            f"{calc_wazuh:<12.4f} | {json_wazuh:<10.2f} | "
            f"{sla_status} [{status_str}]"
        )

    print("=" * 95)
    print(f"Overall Mathematical & SLA Verification: {'PASSED' if all_passed else 'FAILED'}")
    return all_passed


if __name__ == "__main__":
    import sys
    success = verify_latency_table()
    sys.exit(0 if success else 1)
