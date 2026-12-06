"""OPA clients. Every transport or decoding failure returns deny."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx

from soc_common.models import PolicyDecision


def denied(reason: str = "policy_unavailable") -> PolicyDecision:
    return PolicyDecision(result="deny", level="unknown", reasons=[reason])


class OPAHttpClient:
    def __init__(self, base_url: str, timeout: float = 2.0) -> None:
        self.url = base_url.rstrip("/") + "/v1/data/soc/action/decision"
        self.timeout = timeout

    async def evaluate(self, value: dict[str, Any]) -> PolicyDecision:
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                response = await client.post(self.url, json={"input": value})
                response.raise_for_status()
                result = response.json().get("result")
                return PolicyDecision.model_validate(result)
        except Exception:
            return denied()


class OPAExecClient:
    def __init__(self, binary: str, policy_dir: Path) -> None:
        self.binary = binary
        self.policy_dir = policy_dir

    async def evaluate(self, value: dict[str, Any]) -> PolicyDecision:
        import asyncio

        args = [
            self.binary,
            "eval",
            "--format=json",
            "--stdin-input",
            "--data",
            str(self.policy_dir / "soc_action.rego"),
            "--data",
            str(self.policy_dir / "data.json"),
            "data.soc.action.decision",
        ]
        try:
            proc = await asyncio.create_subprocess_exec(
                *args,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
            )
            stdout, _ = await asyncio.wait_for(proc.communicate(json.dumps(value).encode("utf-8")), timeout=3)
            if proc.returncode != 0:
                return denied()
            envelope = json.loads(stdout)
            raw = envelope["result"][0]["expressions"][0]["value"]
            return PolicyDecision.model_validate(raw)
        except Exception:
            return denied()
