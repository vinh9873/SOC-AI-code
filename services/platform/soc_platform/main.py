"""Combined lab API for triage and executor endpoints."""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import os
import secrets
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any, AsyncIterator

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import Field

from soc_common.models import AlertGroup, ExecutionRequest, ExecutionResult, StrictModel
from soc_common.signing import ProposalSigner, ProposalVerifier

from .backends import FileBlocklistBackend, NotConfiguredBackend
from .executor import Executor
from .llm import HeuristicProvider, LLMError, OpenAICompatibleProvider
from .parser_engine import AIParserService, ExtractRequest, SynthesizeRequest, extract_semantic_fields
from .policy_client import OPAExecClient, OPAHttpClient
from .rails import Rails
from .settings import Settings
from .store import LedgerUnavailable, Store
from .triage import TriageService

logger = logging.getLogger("soc_platform")


class KillSwitchRequest(StrictModel):
    enabled: bool
    by_user: str = Field(min_length=1, max_length=256)
    reason: str = Field(min_length=1, max_length=500)


class HoldRequest(StrictModel):
    by_user: str = Field(min_length=1, max_length=256)
    reason: str = Field(min_length=1, max_length=500)


class RollbackRequest(StrictModel):
    minutes: int = Field(ge=1, le=10080)
    by_user: str = Field(min_length=1, max_length=256)
    reason: str = Field(default="manual rollback", max_length=500)


@dataclass
class Services:
    settings: Settings
    store: Store
    executor: Executor
    triage: TriageService
    parser: AIParserService


class MetricBook:
    def __init__(self) -> None:
        import threading

        self.lock = threading.Lock()
        self.triage_requests: dict[tuple[str, str], int] = {}
        self.execution_results: dict[tuple[str, str], int] = {}
        self.llm_errors = 0
        self.injection_flags = 0

    def add(self, family: str, labels: tuple[str, str] | None = None) -> None:
        with self.lock:
            if family == "triage" and labels:
                self.triage_requests[labels] = self.triage_requests.get(labels, 0) + 1
            elif family == "actions" and labels:
                self.execution_results[labels] = self.execution_results.get(labels, 0) + 1
            elif family == "llm_errors":
                self.llm_errors += 1
            elif family == "injection_flags":
                self.injection_flags += 1


metrics = MetricBook()


class RequestSizeLimitMiddleware:
    """Bound JSON payload size before framework parsing allocates full models."""

    def __init__(self, app: Any, max_bytes: int = 10 * 1024 * 1024) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        headers = dict(scope.get("headers", []))
        try:
            if int(headers.get(b"content-length", b"0")) > self.max_bytes:
                await self._too_large(send)
                return
        except ValueError:
            await self._too_large(send)
            return
        chunks: list[bytes] = []
        total = 0
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunk = message.get("body", b"")
            total += len(chunk)
            if total > self.max_bytes:
                await self._too_large(send)
                return
            chunks.append(chunk)
            if not message.get("more_body", False):
                break
        body = b"".join(chunks)
        delivered = False

        async def replay() -> dict[str, Any]:
            nonlocal delivered
            if delivered:
                return {"type": "http.disconnect"}
            delivered = True
            return {"type": "http.request", "body": body, "more_body": False}

        await self.app(scope, replay, send)

    @staticmethod
    async def _too_large(send: Any) -> None:
        body = b'{"error":{"code":"request_too_large"}}'
        await send({"type": "http.response.start", "status": 413, "headers": [(b"content-type", b"application/json")]})
        await send({"type": "http.response.body", "body": body})


def _make_services() -> Services:
    settings = Settings.load()
    store = Store(settings.db_path, settings.ledger_jsonl)
    provider = (
        HeuristicProvider()
        if settings.llm_provider == "heuristic"
        else OpenAICompatibleProvider(
            settings.llm_base_url or "",
            settings.llm_api_key or "",
            settings.llm_model or "",
            settings.llm_timeout,
            settings.llm_reasoning_effort,
        )
    )
    policy = (
        OPAHttpClient(settings.opa_url)
        if settings.opa_url
        else OPAExecClient(settings.opa_bin, settings.policy_dir)
    )
    signer = ProposalSigner.from_env()
    verifier = ProposalVerifier.from_env()
    rails = Rails(settings.policy_dir)
    from .zones import NetworkPolicyConfig

    zone_cfg = NetworkPolicyConfig.load(settings.policy_dir)
    never_hosts = set(zone_cfg.protected_hosts)
    never_cidrs = list(zone_cfg.protected_cidrs)
    never_accounts = {
        str(a).strip().lower()
        for a in rails.data.get("never_touch", {}).get("accounts", [])
        if str(a).strip()
    }
    backend = (
        FileBlocklistBackend(
            settings.blocklist_path,
            wazuh_api_url=settings.wazuh_api_url,
            wazuh_api_user=settings.wazuh_api_user,
            wazuh_api_password=settings.wazuh_api_password,
            wazuh_manager_ip=settings.wazuh_manager_ip,
            wazuh_keepalive_max_age_s=settings.wazuh_keepalive_max_age_s,
            protected_hosts=never_hosts,
            protected_cidrs=never_cidrs,
            protected_accounts=never_accounts,
            host_inventory=zone_cfg.host_to_ip,
            dual_layer_isolation=os.getenv("SOC_DUAL_LAYER_ISOLATION", "true").strip().lower() in {"1", "true", "yes"},
        )
        if settings.blocklist_path
        else NotConfiguredBackend()
    )
    executor = Executor(settings, verifier, policy, store, rails, backend)
    triage = TriageService(settings, provider, policy, signer, store)
    parser = AIParserService(provider, store)
    return Services(settings, store, executor, triage, parser)


async def _expiry_loop(services: Services) -> None:
    while True:
        await asyncio.sleep(60)
        try:
            services.executor.expire_due(int(time.time()))
        except Exception as exc:
            # Avoid exception text: backend errors can contain targets or credentials.
            logger.error("expiry worker failed (%s)", type(exc).__name__)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    services = _make_services()
    app.state.services = services
    task = asyncio.create_task(_expiry_loop(services))
    try:
        yield
    finally:
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass


app = FastAPI(title="SOC Platform Lab API", version="1.0", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(RequestSizeLimitMiddleware, max_bytes=10 * 1024 * 1024)


def _services(request: Request) -> Services:
    services = getattr(request.app.state, "services", None)
    if services is None:
        raise HTTPException(status_code=503, detail={"code": "service_not_ready"})
    return services


def _match_key(provided: str | None, expected: frozenset[str]) -> bool:
    if not provided:
        return False
    found = False
    for key in expected:
        found = secrets.compare_digest(provided.encode("utf-8"), key.encode("utf-8")) or found
    return found


def require_service(
    request: Request,
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
) -> None:
    services = _services(request)
    if _match_key(x_api_key, services.settings.service_keys):
        return
    if _match_key(x_api_key, services.settings.admin_keys):
        raise HTTPException(status_code=403, detail={"code": "forbidden"})
    raise HTTPException(status_code=401, detail={"code": "unauthorized"})


def require_admin(
    request: Request,
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
) -> None:
    services = _services(request)
    if _match_key(x_api_key, services.settings.admin_keys):
        return
    if _match_key(x_api_key, services.settings.service_keys):
        raise HTTPException(status_code=403, detail={"code": "forbidden"})
    raise HTTPException(status_code=401, detail={"code": "unauthorized"})


def _approver_identity(provided: str | None, configured: tuple[tuple[str, str], ...]) -> str | None:
    if not provided:
        return None
    identity = None
    for candidate, key in configured:
        if secrets.compare_digest(provided.encode("utf-8"), key.encode("utf-8")):
            identity = candidate
    return identity


def require_action_submitter(
    request: Request,
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
) -> str:
    settings = _services(request).settings
    if _match_key(x_api_key, settings.admin_keys):
        return "admin"
    if _match_key(x_api_key, settings.service_keys):
        return "service"
    identity = _approver_identity(x_api_key, settings.approver_keys)
    if identity:
        return f"approver:{identity}"
    raise HTTPException(status_code=401, detail={"code": "unauthorized"})


@app.exception_handler(RequestValidationError)
async def validation_error_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
    del request
    errors = [{"loc": list(error.get("loc", ())), "msg": error.get("msg", "invalid value"), "type": error.get("type", "value_error")} for error in exc.errors()]
    return JSONResponse(status_code=422, content={"error": {"code": "validation_error", "fields": errors}})


@app.exception_handler(HTTPException)
async def http_error_handler(request: Request, exc: HTTPException) -> JSONResponse:
    del request
    detail = exc.detail if isinstance(exc.detail, dict) else {"code": "request_failed"}
    return JSONResponse(status_code=exc.status_code, content={"error": detail}, headers=exc.headers)


@app.exception_handler(Exception)
async def internal_error_handler(request: Request, exc: Exception) -> JSONResponse:
    del request
    logger.error("request failed (%s)", type(exc).__name__)
    return JSONResponse(status_code=500, content={"error": {"code": "internal_error"}})


@app.get("/healthz")
def healthz(request: Request) -> dict[str, Any]:
    services = _services(request)
    return {
        "status": "ok",
        "dry_run": services.settings.dry_run,
        "kill_switch": services.executor.kill_switch_on(),
        "version": services.settings.service_version,
    }


@app.post("/v1/triage", dependencies=[Depends(require_service)])
async def triage(group: AlertGroup, request: Request) -> Any:
    services = _services(request)
    now = int(time.time())
    runtime = services.executor.runtime_context(group.group_id, now)
    try:
        result = await services.triage.triage(group, now, runtime)
    except LedgerUnavailable as exc:
        raise HTTPException(status_code=503, detail={"code": "ledger_unavailable"}) from exc
    metrics.add("triage", (result.route, result.verdict.verdict.value))
    metrics.add("injection_flags") if result.injection_signals else None
    metrics.add("llm_errors") if "llm_unavailable" in result.downgrade_reasons else None
    return result


@app.post("/v1/actions/execute")
async def execute(
    body: ExecutionRequest,
    request: Request,
    actor: str = Depends(require_action_submitter),
) -> ExecutionResult:
    approver = body.approval.approved_by
    if approver is not None and actor != f"approver:{approver}":
        raise HTTPException(status_code=403, detail={"code": "approval_identity_mismatch"})
    if approver is None and actor.startswith("approver:"):
        raise HTTPException(status_code=403, detail={"code": "approval_identity_required"})
    services = _services(request)
    try:
        result = await services.executor.execute(body, int(time.time()))
    except LedgerUnavailable as exc:
        raise HTTPException(status_code=503, detail={"code": "ledger_unavailable"}) from exc
    metric_action = body.proposal.action if body.proposal.action in {
        "close_alert", "block_ip", "quarantine_email", "revoke_sessions", "isolate_host",
        "disable_account", "block_range", "kill_process", "change_firewall_rule",
        "delete_data", "reimage_host", "change_iam_policy", "shutdown_service",
    } else "unknown"
    metrics.add("actions", (metric_action, result.status))
    return result


@app.get("/v1/actions", dependencies=[Depends(require_service)])
def list_actions(request: Request, limit: int = 100) -> dict[str, Any]:
    return {"actions": _services(request).store.list_actions(limit), "server_time": int(time.time())}


@app.get("/v1/actions/{action_id}", dependencies=[Depends(require_service)])
def action_status(action_id: str, request: Request) -> dict[str, Any]:
    row = _services(request).store.get_action(action_id)
    if row is None:
        raise HTTPException(status_code=404, detail={"code": "action_not_found"})
    return row


@app.post("/v1/actions/{action_id}/revert")
def revert_action_by_approver(
    action_id: str,
    request: Request,
    reason: str = "manual_ui_revert",
    actor: str = Depends(require_action_submitter),
) -> ExecutionResult:
    if not actor.startswith("approver:"):
        raise HTTPException(status_code=403, detail={"code": "approver_key_required"})
    by_user = actor.split(":", 1)[1].strip() or "unknown_approver"
    return _services(request).executor.revert_action(action_id, int(time.time()), by_user, reason[:256])


@app.post("/v1/admin/kill-switch", dependencies=[Depends(require_admin)])
def kill_switch(body: KillSwitchRequest, request: Request) -> dict[str, Any]:
    services = _services(request)
    try:
        services.executor.set_kill_switch(body.enabled, body.by_user, body.reason, int(time.time()))
    except LedgerUnavailable as exc:
        raise HTTPException(status_code=503, detail={"code": "ledger_unavailable"}) from exc
    return {"enabled": services.executor.kill_switch_on()}


@app.put("/v1/admin/holds/{group_id}", dependencies=[Depends(require_admin)])
def put_hold(group_id: str, body: HoldRequest, request: Request) -> dict[str, Any]:
    services = _services(request)
    services.executor.set_hold(group_id, body.by_user, body.reason, int(time.time()))
    return {"group_id": group_id, "hold": True}


@app.delete("/v1/admin/holds/{group_id}", dependencies=[Depends(require_admin)])
def delete_hold(group_id: str, request: Request, by_user: str) -> dict[str, Any]:
    services = _services(request)
    existed = services.executor.clear_hold(group_id, by_user, int(time.time()))
    return {"group_id": group_id, "hold": False, "existed": existed}


@app.post("/v1/admin/rollback", dependencies=[Depends(require_admin)])
def rollback(body: RollbackRequest, request: Request) -> dict[str, Any]:
    results = _services(request).executor.rollback_recent(body.minutes, int(time.time()), body.by_user, body.reason)
    return {"results": [result.model_dump(mode="json") for result in results]}


@app.post("/v1/admin/actions/{action_id}/revert", dependencies=[Depends(require_admin)])
def revert_action(action_id: str, request: Request, by_user: str) -> ExecutionResult:
    return _services(request).executor.revert_action(action_id, int(time.time()), by_user)


@app.get("/v1/admin/ledger/verify", dependencies=[Depends(require_admin)])
def verify_ledger(request: Request) -> dict[str, Any]:
    return _services(request).store.verify_ledger()


@app.post("/v1/parser/synthesize")
async def synthesize_parser(
    body: SynthesizeRequest,
    request: Request,
    _actor: str = Depends(require_action_submitter),
) -> dict[str, Any]:
    services = _services(request)
    try:
        return await services.parser.synthesize(body)
    except LLMError as exc:
        raise HTTPException(status_code=503, detail={"code": "parser_llm_unavailable", "msg": str(exc)}) from exc


@app.get("/v1/parser/proposals")
def list_parser_proposals(
    request: Request,
    limit: int = 50,
    _actor: str = Depends(require_action_submitter),
) -> dict[str, Any]:
    return {"proposals": _services(request).parser.list_proposals(min(max(1, limit), 200))}


@app.post("/v1/parser/extract")
def extract_log_semantics(
    body: ExtractRequest,
    _actor: str = Depends(require_action_submitter),
) -> dict[str, Any]:
    return {"results": [extract_semantic_fields(line) for line in body.logs]}


@app.get("/metrics")
def prometheus_metrics(request: Request) -> PlainTextResponse:
    client = request.client.host if request.client else ""
    try:
        address = ipaddress.ip_address(client)
        if not (address.is_loopback or address.is_private or address.is_link_local):
            raise HTTPException(status_code=403, detail={"code": "forbidden"})
    except ValueError:
        raise HTTPException(status_code=403, detail={"code": "forbidden"})
    lines = [
        "# TYPE triage_requests_total counter",
        "# TYPE actions_executed_total counter",
        "# TYPE llm_errors_total counter",
        "# TYPE injection_flags_total counter",
    ]
    with metrics.lock:
        for (route, verdict), value in sorted(metrics.triage_requests.items()):
            lines.append(f'triage_requests_total{{route="{route}",verdict="{verdict}"}} {value}')
        for (action, status), value in sorted(metrics.execution_results.items()):
            lines.append(f'actions_executed_total{{action="{action}",status="{status}"}} {value}')
        lines.extend([f"llm_errors_total {metrics.llm_errors}", f"injection_flags_total {metrics.injection_flags}"])
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/plain; version=0.0.4")
