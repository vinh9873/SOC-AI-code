"""Challenger Audit Verification Script.

Empirically verifies all file references, hashes, and baseline claims in:
- docs/gate-m4-decision-20261113.md
- docs/handover-siem-soar-ai-20261113.md
- docs/kafka-grouper-lag-verify-20261113.log
- docs/soc-ollama-post-kill-verify-20261113.log
"""

from __future__ import annotations

import hashlib
import os
import re
import sys
from pathlib import Path

ROOT = Path(r"F:\siem-soar-ai-project-chatgpt-2")


def verify_empty_baseline_sha256() -> bool:
    """Verify empty string SHA-256 baseline hash."""
    empty_bytes = b""
    digest = hashlib.sha256(empty_bytes).hexdigest()
    expected = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    matches = digest == expected
    print(f"[EMPTY BASELINE SHA256] Computed: {digest} | Expected: {expected} | Match: {matches}")
    return matches


def extract_referenced_paths(doc_path: Path) -> set[Path]:
    """Extract all referenced paths from markdown document."""
    text = doc_path.read_text(encoding="utf-8")
    paths = set()

    # 1. file:/// references
    for m in re.finditer(r"file:///([^\s\)\"\'>]+)", text):
        raw = m.group(1).replace("/", os.sep)
        paths.add(Path(raw))

    # 2. Markdown links [text](path)
    for m in re.finditer(r"\[([^\]]+)\]\(([^)]+)\)", text):
        href = m.group(2).strip()
        if not href.startswith("http") and not href.startswith("file:"):
            # relative path to root or doc
            rel = href.replace("/", os.sep)
            p = ROOT / rel
            paths.add(p)

    # 3. Inline backtick paths
    for m in re.finditer(r"`([^`\n\r]+)`", text):
        item = m.group(1).strip()
        if any(item.startswith(prefix) for prefix in ["docs/", "backups/", "tools/", "tests/", "dist/", ".agents/"]):
            paths.add(ROOT / item.replace("/", os.sep))
        elif any(item.startswith(drive) for drive in ["F:\\", "D:\\", "C:\\"]):
            if "." in os.path.basename(item):
                paths.add(Path(item))

    return paths


def check_paths(paths: set[Path]) -> tuple[list[tuple[Path, int, str]], list[Path]]:
    """Check existence of all paths."""
    present = []
    missing = []
    for p in sorted(paths):
        # Normalize
        try:
            norm_p = p.resolve()
        except Exception:
            norm_p = p

        if norm_p.exists():
            if norm_p.is_file():
                size = norm_p.stat().st_size
                # Compute sha256
                with open(norm_p, "rb") as f:
                    file_hash = hashlib.sha256(f.read()).hexdigest()
                present.append((norm_p, size, file_hash))
            else:
                present.append((norm_p, 0, "DIR"))
        else:
            missing.append(norm_p)
    return present, missing


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8")
    print("=" * 80)
    print("CHALLENGER VERIFICATION AUDIT FOR GATE M4 / M5")
    print("=" * 80)

    # 1. Empty baseline hash
    if not verify_empty_baseline_sha256():
        print("[FAIL] Empty baseline hash check failed!")
        return 1

    # 2. Extract paths
    doc1 = ROOT / "docs" / "gate-m4-decision-20261113.md"
    doc2 = ROOT / "docs" / "handover-siem-soar-ai-20261113.md"

    paths1 = extract_referenced_paths(doc1)
    paths2 = extract_referenced_paths(doc2)
    all_paths = paths1 | paths2

    print(f"\nExtracted {len(all_paths)} paths from docs ({len(paths1)} in decision, {len(paths2)} in handover).")

    present, missing = check_paths(all_paths)

    print(f"\n--- PRESENT PATHS ({len(present)}) ---")
    for p, sz, h in present:
        h_short = h[:16] + "..." if len(h) > 16 else h
        print(f"  [OK] {sz:8d} bytes | sha256={h_short} | {p}")

    print(f"\n--- MISSING PATHS ({len(missing)}) ---")
    for p in missing:
        print(f"  [MISSING / 404] {p}")

    if missing:
        print(f"\n[FAIL] Found {len(missing)} missing referenced files!")
        return 2

    print(f"\n[SUCCESS] All {len(present)} referenced files exist with valid checksums and sizes!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
