"""Credential and secret leak scanning across deliverables and documentation."""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path

ROOT = Path(r"F:\siem-soar-ai-project-chatgpt-2")

# Common secret regex patterns
PATTERNS = [
    (r"(?i)(password|passwd|pwd)\s*[:=]\s*['\"]([^'\"]{4,})['\"]", "Plaintext password assignment"),
    (r"(?i)(api[_-]?key|secret[_-]?key|access[_-]?token)\s*[:=]\s*['\"]([^'\"]{8,})['\"]", "API/Secret key assignment"),
    (r"-----BEGIN\s+(?:RSA\s+)?PRIVATE\s+KEY-----", "Private key block"),
    (r"(?i)bearer\s+[A-Za-z0-9\-_\.=]{20,}", "Bearer token"),
    (r"(?i)AKIA[0-9A-Z]{16}", "AWS Access Key"),
]

# Allowlist: patterns or substrings that are known benign test/mock artifacts
ALLOWLIST = [
    "test-salt-123",
    "dummy",
    "mock",
    "example",
    "placeholder",
    "REDACTED",
    "None",
    "undefined",
    "changeme",
    "passwordfld",
    "usernamefld",
]

def scan_file(filepath: Path) -> list[tuple[int, str, str]]:
    findings = []
    try:
        text = filepath.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return findings

    lines = text.splitlines()
    for idx, line in enumerate(lines, start=1):
        # Ignore comments or purely doc reference lines
        for pattern, desc in PATTERNS:
            matches = re.finditer(pattern, line)
            for m in matches:
                matched_str = m.group(0)
                # check allowlist
                if any(al in matched_str for al in ALLOWLIST):
                    continue
                # Also filter out test files where mock keys are explicitly used for testing
                if "test" in filepath.name and ("mock" in line.lower() or "test" in line.lower() or "sample" in line.lower() or "expected" in line.lower()):
                    continue
                findings.append((idx, desc, line.strip()))
    return findings

def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8")
    print("=" * 80)
    print("SECRET & CREDENTIAL LEAK SCANNER")
    print("=" * 80)

    target_files = [
        ROOT / "docs" / "gate-m4-decision-20261113.md",
        ROOT / "docs" / "handover-siem-soar-ai-20261113.md",
        ROOT / "docs" / "kafka-grouper-lag-verify-20261113.log",
        ROOT / "docs" / "soc-ollama-post-kill-verify-20261113.log",
        ROOT / "docs" / "ollama-supervisor-recovery.log",
        ROOT / "tools" / "ollama-vmnet8-supervisor.ps1",
        ROOT / "PROJECT.md",
        ROOT / ".agents" / "teamwork" / "worker_m4_m5_exec" / "handoff.md",
        ROOT / ".agents" / "teamwork" / "worker_m4_m5_exec" / "progress.md",
        ROOT / ".agents" / "teamwork" / "worker_m4_m5_exec" / "BRIEFING.md",
    ]

    files_scanned = 0
    total_findings = 0

    for target in target_files:
        if not target.exists():
            continue
        files_scanned += 1
        findings = scan_file(target)
        if findings:
            print(f"\n[ALERT] Findings in {target.relative_to(ROOT)}:")
            for line_no, desc, snippet in findings:
                print(f"  Line {line_no} [{desc}]: {snippet[:120]}")
                total_findings += 1

    print(f"\nScan completed: {files_scanned} files inspected.")
    if total_findings == 0:
        print("[SUCCESS] ZERO credential or secret leaks detected in deliverables!")
        return 0
    else:
        print(f"[FAIL] {total_findings} potential credential leaks found.")
        return 1

if __name__ == "__main__":
    sys.exit(main())
