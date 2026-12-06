#!/usr/bin/env python3
"""Unified configuration loader & deployer for SOC-AI.

Reads a single `soc-config.yaml` (or `.json`) file, validates all settings,
updates `.env`, `policy/data.json`, and optional `state/.pfsense_auth.json`,
and can optionally build & deploy the Docker stack in one command.

Usage:
    python3 deploy/apply_config.py --config soc-config.yaml
    python3 deploy/apply_config.py --config soc-config.yaml --deploy
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parent.parent


def _parse_scalar(raw: str) -> Any:
    val = raw.strip()
    if not val:
        return ""
    if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
        return val[1:-1]
    low = val.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if low in ("null", "~"):
        return None
    if re.fullmatch(r"-?\d+", val):
        return int(val)
    if re.fullmatch(r"-?\d+\.\d+", val):
        return float(val)
    return val


def _fallback_parse_yaml(text: str) -> dict[str, Any]:
    """Zero-dependency parser for the indentation-based YAML subset used by soc-config.yaml."""
    lines: list[tuple[int, str]] = []
    for raw in text.splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        lines.append((indent, stripped))

    def parse_block(idx: int, min_indent: int) -> tuple[Any, int]:
        if idx >= len(lines):
            return {}, idx
        indent, content = lines[idx]
        if content.startswith("- "):
            items: list[Any] = []
            while idx < len(lines):
                cur_indent, cur_text = lines[idx]
                if cur_indent < min_indent or not cur_text.startswith("- "):
                    break
                items.append(_parse_scalar(cur_text[2:]))
                idx += 1
            return items, idx

        mapping: dict[str, Any] = {}
        while idx < len(lines):
            cur_indent, cur_text = lines[idx]
            if cur_indent < min_indent:
                break
            if cur_text.startswith("- "):
                break
            if ":" not in cur_text:
                raise ValueError(f"Invalid YAML line: {cur_text}")
            key, rest = cur_text.split(":", 1)
            key = key.strip()
            rest = rest.strip()
            idx += 1
            if rest:
                mapping[key] = _parse_scalar(rest)
            else:
                if idx < len(lines) and lines[idx][0] > cur_indent:
                    child, idx = parse_block(idx, lines[idx][0])
                    mapping[key] = child
                else:
                    mapping[key] = ""
        return mapping, idx

    parsed, _ = parse_block(0, 0)
    if not isinstance(parsed, dict):
        raise ValueError("Top-level config must be a mapping")
    return parsed


def load_config(path: Path) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".json":
        data = json.loads(text)
    else:
        try:
            import yaml  # type: ignore

            data = yaml.safe_load(text)
        except ImportError:
            data = _fallback_parse_yaml(text)
    if not isinstance(data, dict):
        raise ValueError("Config root must be an object/mapping")
    return data


def validate_config(cfg: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    llm = cfg.get("llm", {})
    provider = str(llm.get("provider", "openai_compat"))
    if provider not in {"openai_compat", "heuristic"}:
        errors.append(f"llm.provider must be 'openai_compat' or 'heuristic', got {provider!r}")
    if provider == "openai_compat":
        for req in ("base_url", "model"):
            if not str(llm.get(req, "")).strip():
                errors.append(f"llm.{req} is required when provider=openai_compat")
    effort = str(llm.get("reasoning_effort", "")).strip()
    if effort and effort not in {"none", "minimal", "low", "medium", "high"}:
        errors.append(f"llm.reasoning_effort invalid: {effort!r}")
    prompt_file = str(llm.get("prompt_file", "prompts/triage-v2.md")).strip()
    if prompt_file and not (ROOT / prompt_file).exists():
        errors.append(f"llm.prompt_file not found: {ROOT / prompt_file}")

    policy = cfg.get("policy", {})
    for cidr in policy.get("protected_cidrs", []) or []:
        try:
            ipaddress.ip_network(str(cidr).strip(), strict=False)
        except ValueError:
            errors.append(f"Invalid CIDR/IP in policy.protected_cidrs: {cidr!r}")

    soc_api = cfg.get("soc_api", {})
    for key_name in ("api_keys", "admin_api_keys", "signing_key", "redaction_salt"):
        val = str(soc_api.get(key_name, "")).strip()
        if val and len(val.encode("utf-8")) < 32:
            errors.append(f"soc_api.{key_name} must be >= 32 bytes when specified")

    return errors


def update_env_file(env_path: Path, updates: dict[str, str]) -> int:
    existing_lines = env_path.read_text(encoding="utf-8").splitlines() if env_path.exists() else []
    applied: set[str] = set()
    new_lines: list[str] = []
    changed = 0
    for line in existing_lines:
        if "=" in line and not line.lstrip().startswith("#"):
            key = line.split("=", 1)[0].strip()
            if key in updates:
                new_line = f"{key}={updates[key]}"
                if new_line != line:
                    changed += 1
                new_lines.append(new_line)
                applied.add(key)
                continue
        new_lines.append(line)
    for key, val in updates.items():
        if key not in applied:
            new_lines.append(f"{key}={val}")
            changed += 1
    env_path.write_text("\n".join(new_lines) + "\n", encoding="utf-8", newline="\n")
    return changed


def build_env_updates(cfg: dict[str, Any]) -> dict[str, str]:
    updates: dict[str, str] = {}

    def put_nonempty(env_key: str, val: Any) -> None:
        if val is None:
            return
        s = str(val).strip()
        if s != "":
            updates[env_key] = s

    def put_bool(env_key: str, val: Any) -> None:
        if isinstance(val, bool):
            updates[env_key] = "true" if val else "false"

    llm = cfg.get("llm", {})
    put_nonempty("SOC_LLM_PROVIDER", llm.get("provider"))
    put_nonempty("SOC_LLM_BASE_URL", llm.get("base_url"))
    put_nonempty("SOC_LLM_MODEL", llm.get("model"))
    put_nonempty("SOC_LLM_API_KEY", llm.get("api_key"))
    put_nonempty("SOC_LLM_REASONING_EFFORT", llm.get("reasoning_effort"))
    put_nonempty("SOC_LLM_TIMEOUT", llm.get("timeout_seconds"))
    put_nonempty("SOC_PROMPT_FILE", llm.get("prompt_file"))
    put_nonempty("SOC_RATIONALE_LANG", llm.get("rationale_lang"))

    policy = cfg.get("policy", {})
    put_bool("SOC_DRY_RUN", policy.get("dry_run"))
    th = policy.get("thresholds", {})
    put_nonempty("SOC_RATE_LIMIT_PER_HOUR", th.get("rate_limit_per_hour"))
    put_nonempty("SOC_DEFAULT_BLOCK_TTL_HOURS", th.get("default_block_ttl_hours"))

    soc_api = cfg.get("soc_api", {})
    put_nonempty("SOC_API_KEYS", soc_api.get("api_keys"))
    put_nonempty("SOC_ADMIN_API_KEYS", soc_api.get("admin_api_keys"))
    put_nonempty("SOC_SIGNING_KEY", soc_api.get("signing_key"))
    put_nonempty("SOC_REDACTION_SALT", soc_api.get("redaction_salt"))
    put_nonempty("SOC_WORKFLOW_KEY", soc_api.get("workflow_key"))

    notif = cfg.get("notifications", {})
    put_bool("SOC_NOTIFY_EXTERNAL", notif.get("notify_external"))
    put_nonempty("SOC_ONCALL_CHANNELS", notif.get("channels"))
    put_nonempty("SOC_GMAIL_MODE", notif.get("gmail_mode"))
    put_nonempty("SOC_GMAIL_SENDER", notif.get("gmail_sender"))
    put_nonempty("SOC_GMAIL_RECIPIENT", notif.get("gmail_recipient"))
    put_nonempty("SOC_TELEGRAM_BOT_TOKEN", notif.get("telegram_bot_token"))
    put_nonempty("SOC_TELEGRAM_CHAT_ID", notif.get("telegram_chat_id"))

    ldaps = cfg.get("ldaps", {})
    put_nonempty("SOC_LDAPS_URL", ldaps.get("url"))
    put_nonempty("SOC_LDAPS_BASE_DN", ldaps.get("base_dn"))
    put_nonempty("SOC_LDAPS_APPROVER_GROUP", ldaps.get("approver_group"))

    soar = cfg.get("soar_tools", {})
    put_nonempty("SHUFFLE_DEFAULT_USERNAME", soar.get("shuffle_default_username"))
    put_nonempty("SHUFFLE_DEFAULT_PASSWORD", soar.get("shuffle_default_password"))
    put_nonempty("WAZUH_API_PASSWORD", soar.get("wazuh_api_password"))
    put_nonempty("SOC_CRITICAL_SHUFFLE_WEBHOOK", soar.get("critical_shuffle_webhook"))
    put_nonempty("SOC_CRITICAL_SHUFFLE_KEY", soar.get("critical_shuffle_key"))

    pipe = cfg.get("pipeline", {})
    put_nonempty("SOC_GROUPER_WINDOW_S", pipe.get("grouper_window_seconds"))
    put_nonempty("SOC_GROUPER_CRITICAL_WINDOW_S", pipe.get("grouper_critical_window_seconds"))
    put_nonempty("SOC_GROUPER_MAX_EVENTS", pipe.get("grouper_max_events"))

    return updates


def write_policy_data(cfg: dict[str, Any], policy_data_path: Path) -> None:
    existing = json.loads(policy_data_path.read_text(encoding="utf-8")) if policy_data_path.exists() else {}
    policy = cfg.get("policy", {})
    th = policy.get("thresholds", {})

    never_touch = existing.get("never_touch", {})
    if "protected_cidrs" in policy and policy["protected_cidrs"]:
        cidrs = []
        for item in policy["protected_cidrs"]:
            net = ipaddress.ip_network(str(item).strip(), strict=False)
            cidrs.append(str(net))
        never_touch["cidrs"] = cidrs
    if "protected_hosts" in policy:
        never_touch["hosts"] = [str(h).strip().lower() for h in (policy["protected_hosts"] or []) if str(h).strip()]
    if "protected_accounts" in policy:
        never_touch["accounts"] = [str(a).strip().lower() for a in (policy["protected_accounts"] or []) if str(a).strip()]
    existing["never_touch"] = never_touch

    if "approvers" in policy:
        existing["approvers"] = [str(a).strip() for a in (policy["approvers"] or []) if str(a).strip()]
    if "autoclose_categories" in policy:
        existing["autoclose_categories"] = [str(c).strip() for c in (policy["autoclose_categories"] or []) if str(c).strip()]

    thresholds = existing.get("thresholds", {})
    for k in ("min_risk_score", "min_independent_signals", "max_ttl_hours", "autoclose_max_severity", "never_autoclose_severity_floor"):
        if k in th and th[k] != "":
            thresholds[k] = th[k]
    if isinstance(th.get("min_confidence"), dict):
        mc = thresholds.get("min_confidence", {})
        mc.update(th["min_confidence"])
        thresholds["min_confidence"] = mc
    if isinstance(th.get("max_blast_radius"), dict):
        br = thresholds.get("max_blast_radius", {})
        br.update(th["max_blast_radius"])
        thresholds["max_blast_radius"] = br
    existing["thresholds"] = thresholds

    policy_data_path.write_text(json.dumps(existing, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")


def write_pfsense_auth(cfg: dict[str, Any], auth_path: Path) -> bool:
    pf = cfg.get("pfsense", {})
    url = str(pf.get("url", "")).strip()
    user = str(pf.get("username", "")).strip()
    password = str(pf.get("password", "")).strip()
    if not (url and user and password):
        return False
    auth_path.parent.mkdir(parents=True, exist_ok=True)
    auth_path.write_text(
        json.dumps({"url": url, "user": user, "password": password}, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    try:
        os.chmod(auth_path, 0o600)
    except OSError:
        pass
    return True


def deploy_stack() -> None:
    compose_lab = ROOT / "deploy" / "docker-compose.lab.yml"
    compose_gmail = ROOT / "deploy" / "docker-compose.gmail-smtp.yml"
    env_file = ROOT / ".env"
    cmd = ["docker", "compose", "-f", str(compose_lab)]
    if compose_gmail.exists():
        cmd += ["-f", str(compose_gmail)]
    cmd += [
        "--env-file", str(env_file),
        "--profile", "full",
        "--profile", "workflow",
        "up", "-d", "--build",
        "soc-api", "grouper", "workflow-bridge",
    ]
    print("Running:", " ".join(cmd))
    subprocess.run(cmd, cwd=str(ROOT), check=True)
    subprocess.run(["docker", "restart", "soc-ai-opa-1"], check=True)
    print("Deployment completed successfully.")


def main() -> int:
    parser = argparse.ArgumentParser(description="Apply unified SOC-AI config and optionally deploy.")
    parser.add_argument("--config", default="soc-config.yaml", help="Path to soc-config.yaml or .json")
    parser.add_argument("--deploy", action="store_true", help="Rebuild and restart SOC-AI services after applying config")
    parser.add_argument("--dry-run", action="store_true", help="Validate config only without writing files")
    args = parser.parse_args()

    cfg_path = Path(args.config)
    if not cfg_path.is_absolute():
        cfg_path = ROOT / cfg_path
    if not cfg_path.exists():
        print(f"ERROR: Config file not found: {cfg_path}", file=sys.stderr)
        return 1

    cfg = load_config(cfg_path)
    errors = validate_config(cfg)
    if errors:
        print("Config validation FAILED:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 2

    env_updates = build_env_updates(cfg)
    if args.dry_run:
        print(f"Config OK. Would update {len(env_updates)} .env keys, policy/data.json, and optional pfSense auth.")
        return 0

    env_path = ROOT / ".env"
    if env_path.exists():
        shutil.copy2(env_path, ROOT / ".env.bak-apply-config")
    changed = update_env_file(env_path, env_updates)
    write_policy_data(cfg, ROOT / "policy" / "data.json")
    pf_written = write_pfsense_auth(cfg, ROOT / "state" / ".pfsense_auth.json")

    print(f"[OK] Updated {env_path} ({changed} keys changed)")
    print(f"[OK] Updated {ROOT / 'policy' / 'data.json'} (protected_cidrs={cfg.get('policy', {}).get('protected_cidrs')})")
    if pf_written:
        print(f"[OK] Updated {ROOT / 'state' / '.pfsense_auth.json'} (chmod 600)")
    else:
        print("[SKIP] state/.pfsense_auth.json unchanged (pfsense.password empty)")

    if args.deploy:
        deploy_stack()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
