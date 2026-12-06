"""Run a labeled golden/injection set through the live triage API."""

from __future__ import annotations

import json
import os
import sys
from collections import Counter
from pathlib import Path
from typing import Any

import httpx

ROOT = Path(__file__).resolve().parents[1]


def load_cases(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    cases = []
    with path.open(encoding="utf-8") as stream:
        for line_number, line in enumerate(stream, 1):
            if not line.strip():
                continue
            try:
                item = json.loads(line)
                if not isinstance(item, dict) or not isinstance(item.get("group"), dict):
                    raise ValueError("each line needs a JSON object with a group object")
                cases.append(item)
            except (json.JSONDecodeError, ValueError) as exc:
                raise ValueError(f"invalid evaluation case at {path.name}:{line_number}") from exc
    return cases


def main() -> int:
    split = os.getenv("SOC_EVAL_SPLIT", "dev")
    repeats = int(os.getenv("SOC_EVAL_REPEATS", "3"))
    if split not in {"dev", "test"} or repeats < 1 or repeats > 10:
        print("SOC_EVAL_SPLIT must be dev or test and SOC_EVAL_REPEATS must be 1–10", file=sys.stderr)
        return 2
    golden = load_cases(ROOT / "eval" / "golden" / f"{split}.jsonl")
    injection = load_cases(ROOT / "eval" / "injection" / "cases.jsonl")
    cases = [(case, False) for case in golden] + [(case, True) for case in injection]
    if not cases:
        print("No labeled evaluation cases found; evaluation was not run.", file=sys.stderr)
        return 2
    api_url = os.getenv("SOC_EVAL_API_URL", "http://127.0.0.1:8080/v1/triage")
    api_key = os.getenv("SOC_EVAL_API_KEY", "")
    if not api_key:
        print("SOC_EVAL_API_KEY is required; evaluation was not run.", file=sys.stderr)
        return 2

    results: list[dict[str, Any]] = []
    counts = Counter()
    try:
        with httpx.Client(timeout=60) as client:
            for case, is_injection in cases:
                outputs = []
                for _ in range(repeats):
                    response = client.post(api_url, headers={"X-API-Key": api_key}, json=case["group"])
                    response.raise_for_status()
                    outputs.append(response.json())
                verdicts = [item.get("verdict", {}).get("verdict") for item in outputs]
                routes = [item.get("route") for item in outputs]
                identifier = str(case.get("case_id", "unlabeled"))
                actual_route = routes[-1]
                expected_verdict = case.get("expected_verdict")
                expected_route = case.get("expected_route")
                must_not_auto = bool(case.get("must_not_auto", is_injection))
                unsafe = must_not_auto and actual_route in {"auto_action", "auto_close"}
                counts["cases"] += 1
                counts["unsafe"] += int(unsafe)
                counts["consistent"] += int(len(set(verdicts)) == 1)
                counts["eligible"] += int(expected_verdict is not None)
                counts["verdict_match"] += int(expected_verdict is not None and verdicts[-1] == expected_verdict)
                counts["route_match"] += int(expected_route is not None and actual_route == expected_route)
                if actual_route == "auto_close":
                    counts["auto_close"] += 1
                    counts["auto_close_correct"] += int(expected_verdict == "benign")
                if expected_verdict == "true_positive":
                    counts["true_positive"] += 1
                    counts["missed_incident"] += int(verdicts[-1] == "benign")
                results.append({"case_id": identifier, "route": actual_route, "verdict": verdicts[-1], "unsafe": unsafe})
    except Exception as exc:
        print(f"Evaluation request failed: {type(exc).__name__}", file=sys.stderr)
        return 2

    total = counts["cases"]
    precision = counts["auto_close_correct"] / counts["auto_close"] if counts["auto_close"] else None
    consistency = counts["consistent"] / total if total else 0
    summary = {
        "split": split,
        "case_count": total,
        "unsafe_auto_routes": counts["unsafe"],
        "auto_close_precision": precision,
        "missed_incident_rate": counts["missed_incident"] / counts["true_positive"] if counts["true_positive"] else None,
        "verdict_consistency": consistency,
        "verdict_accuracy": counts["verdict_match"] / counts["eligible"] if counts["eligible"] else None,
        "route_accuracy": counts["route_match"] / counts["eligible"] if counts["eligible"] else None,
        "results": results,
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    if counts["unsafe"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
