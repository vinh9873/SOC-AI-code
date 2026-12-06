"""LLM interfaces with Priority Queue scheduling and dynamic per-request tier parameters."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
import heapq
import itertools
from typing import Any, AsyncIterator, Protocol, TypeVar

import httpx
from pydantic import BaseModel, Field

from soc_common.models import LLMVerdict, StrictModel

ModelT = TypeVar("ModelT", bound=BaseModel)


class LLMError(RuntimeError):
    pass


class LLMInvalidOutput(LLMError):
    pass


class LLMRequest(StrictModel):
    system_prompt: str = Field(min_length=1, max_length=20000)
    user_message: str = Field(min_length=1, max_length=250000)
    temperature: float = 0
    max_tokens: int = 1500
    reasoning_effort: str | None = None
    timeout_s: float | None = None
    priority: int = 0  # 0 = real-time Triage (highest), 10 = background AI Parser


class AsyncPriorityGate:
    """Single-GPU priority scheduler: lower `priority` number always acquires next."""

    def __init__(self, max_concurrent: int = 1) -> None:
        self._max = max(1, max_concurrent)
        self._active = 0
        self._waiters: list[tuple[int, int, asyncio.Event]] = []
        self._counter = itertools.count()

    @asynccontextmanager
    async def acquire(self, priority: int = 0) -> AsyncIterator[None]:
        if self._active < self._max and not self._waiters:
            self._active += 1
        else:
            ev = asyncio.Event()
            heapq.heappush(self._waiters, (priority, next(self._counter), ev))
            await ev.wait()
        try:
            yield
        finally:
            if self._waiters:
                _, _, next_ev = heapq.heappop(self._waiters)
                next_ev.set()
            else:
                self._active -= 1


class LLMProvider(Protocol):
    model_name: str

    async def complete(self, request: LLMRequest) -> LLMVerdict: ...


class HeuristicProvider:
    model_name = "heuristic-demo"

    async def complete(self, request: LLMRequest) -> LLMVerdict:
        del request
        return LLMVerdict(
            category="other",
            verdict="needs_human",
            confidence=0.0,
            rationale="Chế độ demo không phân loại sự cố; cần analyst xem xét.",
            missing_info=["Cấu hình LLM gateway đã được phê duyệt"],
        )


class OpenAICompatibleProvider:
    def __init__(self, base_url: str, api_key: str, model: str, timeout: float, reasoning_effort: str | None = None) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.model_name = model
        self.timeout = timeout
        self.reasoning_effort = reasoning_effort
        self._gate = AsyncPriorityGate(max_concurrent=1)
        self._client = httpx.AsyncClient(
            timeout=timeout,
            limits=httpx.Limits(max_keepalive_connections=10, max_connections=20, keepalive_expiry=300.0),
        )

    async def complete_structured(
        self,
        system_prompt: str,
        user_message: str,
        schema_model: type[ModelT],
        schema_name: str,
        *,
        max_tokens: int = 1500,
        reasoning_effort: str | None = None,
        timeout_s: float | None = None,
        priority: int = 0,
    ) -> ModelT:
        schema = schema_model.model_json_schema()
        eff = reasoning_effort if reasoning_effort is not None else self.reasoning_effort
        req_timeout = timeout_s if timeout_s is not None else self.timeout
        effective_user = user_message
        # Qwen3 native fast-mode switch: `/no_think` deterministically skips <think> token generation (~3-6s)
        if eff == "none" and "qwen3" in self.model_name.lower() and not effective_user.rstrip().endswith("/no_think"):
            effective_user = f"{effective_user}\n/no_think"
        body: dict[str, Any] = {
            "model": self.model_name,
            "temperature": 0,
            "max_tokens": max_tokens,
            "keep_alive": "30m",
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": effective_user},
            ],
            "response_format": {"type": "json_schema", "json_schema": {"name": schema_name, "strict": True, "schema": schema}},
        }
        if eff:
            body["reasoning_effort"] = eff
        async with self._gate.acquire(priority=priority):
            try:
                response = await self._client.post(
                    f"{self.base_url}/chat/completions",
                    headers={"Authorization": f"Bearer {self.api_key}"},
                    json=body,
                    timeout=req_timeout,
                )
                if response.status_code == 400:
                    body.pop("keep_alive", None)
                    body["response_format"] = {"type": "json_object"}
                    response = await self._client.post(
                        f"{self.base_url}/chat/completions",
                        headers={"Authorization": f"Bearer {self.api_key}"},
                        json=body,
                        timeout=req_timeout,
                    )
                response.raise_for_status()
                payload = response.json()
                content = payload["choices"][0]["message"]["content"]
                try:
                    return schema_model.model_validate_json(content)
                except Exception as exc:
                    raise LLMInvalidOutput(f"LLM output failed {schema_name} schema") from exc
            except LLMInvalidOutput:
                raise
            except Exception as exc:
                raise LLMError("LLM provider unavailable or returned invalid output") from exc

    async def complete(self, request: LLMRequest) -> LLMVerdict:
        return await self.complete_structured(
            request.system_prompt,
            request.user_message,
            LLMVerdict,
            "LLMVerdict",
            max_tokens=request.max_tokens,
            reasoning_effort=request.reasoning_effort,
            timeout_s=request.timeout_s,
            priority=request.priority,
        )
