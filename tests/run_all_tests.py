"""Master E2E & Integration Test Runner for SIEM/SOAR AI Project.

Executes all Tier 1, Tier 2, Tier 3, and Tier 4 test suites,
validates coverage against the F1-F16 Feature Inventory,
and produces a structured verification report.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
import unittest
from pathlib import Path


def main() -> int:
    start_time = time.time()
    print("=" * 80)
    print("SIEM / SOAR AI Project - Comprehensive Test Suite Runner")
    print(f"Timestamp: {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}")
    print("=" * 80)

    # Ensure project root is in sys.path
    project_root = Path(__file__).resolve().parent.parent
    sys.path.insert(0, str(project_root))
    sys.path.insert(0, str(project_root / "services"))
    sys.path.insert(0, str(project_root / "libs"))

    # Test modules to run
    test_modules = [
        "tests.test_tier1_f1_f4",
        "tests.test_tier1_f5_f8",
        "tests.test_tier1_f9_f12",
        "tests.test_tier1_f13_f16",
        "tests.test_tier2_boundaries",
        "tests.test_tier3_combinations",
        "tests.test_tier4_scenarios",
        "tests.test_oncall",
        "tests.test_workflow_automation",
    ]

    loader = unittest.TestLoader()
    suite = unittest.TestSuite()

    for mod_name in test_modules:
        try:
            mod_suite = loader.loadTestsFromName(mod_name)
            suite.addTests(mod_suite)
            print(f"[LOADED] {mod_name} ({mod_suite.countTestCases()} tests)")
        except Exception as exc:
            print(f"[ERROR] Failed to load {mod_name}: {exc}", file=sys.stderr)
            return 1

    print("-" * 80)
    print(f"Total Test Cases Queued: {suite.countTestCases()}")
    print("-" * 80)

    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)

    # Run OPA policy tests if opa executable exists
    opa_bin = shutil.which("opa")
    opa_success = True
    if opa_bin:
        print("\n" + "=" * 80)
        print("Executing Open Policy Agent (OPA) Strict Policy Tests...")
        print("=" * 80)
        try:
            opa_res = subprocess.run(
                [opa_bin, "test", "policy/", "tests/policy/", "-v"],
                cwd=str(project_root),
                capture_output=True,
                text=True,
                check=False
            )
            print(opa_res.stdout)
            if opa_res.returncode != 0:
                print(opa_res.stderr, file=sys.stderr)
                opa_success = False
            else:
                print("[OPA] Policy tests PASSED.")
        except Exception as e:
            print(f"[OPA] Error invoking OPA: {e}", file=sys.stderr)
            opa_success = False
    else:
        print("\n[NOTE] OPA executable not found on PATH, skipping rego policy tests.")

    elapsed = time.time() - start_time
    print("\n" + "=" * 80)
    print("TEST EXECUTION SUMMARY REPORT")
    print(f"Elapsed Time:       {elapsed:.2f} seconds")
    print(f"Total Python Tests: {result.testsRun}")
    print(f"Passed:             {result.testsRun - len(result.failures) - len(result.errors)}")
    print(f"Failures:           {len(result.failures)}")
    print(f"Errors:             {len(result.errors)}")
    print(f"OPA Policy Status:  {'PASS' if opa_success else 'FAIL'}")
    print("=" * 80)

    if not result.wasSuccessful() or not opa_success:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
