"""Action backends: atomic file blocklist, pfSense perimeter enforcement, and 2-layer host isolation."""

from __future__ import annotations

import base64
from datetime import datetime
from html.parser import HTMLParser
import http.cookiejar
import ipaddress
import json
import os
import re
import ssl
import tempfile
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Protocol


_DEFAULT_LAB_HOST_IPS: dict[str, str] = {
    "webserver": "10.10.50.10",
    "client01": "10.10.30.50",
    "dataserver": "10.10.20.20",
    "itadmin-pc": "10.10.10.10",
}

_BUILTIN_PROTECTED_HOSTS: frozenset[str] = frozenset(
    {"dc01", "fw-edge-01", "soc-vm-0", "wazuh.manager", "localhost"}
)

_BUILTIN_PROTECTED_ACCOUNTS: frozenset[str] = frozenset(
    {"administrator", "root", "krbtgt", "system", "local service", "network service"}
)

_BUILTIN_PROTECTED_CIDRS: tuple[str, ...] = (
    "0.0.0.0/8",
    "127.0.0.0/8",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "::1/128",
    "ff00::/8",
    # Protected: SOC management segment (SOC-VM-0, Wazuh manager, pfSense LAN gateway) + DC01
    # (AD/DNS/Kerberos/LDAPS for the whole lab). Every other address/host is eligible for block_ip or isolate_host.
    "10.10.40.0/24",
    "10.10.20.10/32",
)


class _CSRFInputs(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.csrf: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "input":
            field = dict(attrs)
            if field.get("name") == "__csrf_magic" and field.get("value"):
                self.csrf = field["value"]


class BackendError(RuntimeError):
    pass


class ActionBackend(Protocol):
    def apply(self, action: str, target: str, ttl_hours: float | None) -> dict[str, Any]: ...

    def revert(self, action: str, target: str) -> dict[str, Any]: ...


class NotConfiguredBackend:
    def apply(self, action: str, target: str, ttl_hours: float | None) -> dict[str, Any]:
        del action, target, ttl_hours
        raise BackendError("backend_not_configured")

    def revert(self, action: str, target: str) -> dict[str, Any]:
        del action, target
        raise BackendError("backend_not_configured")


def _atomic_write_text(path: Path, text: str, prefix: str = ".state-") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=prefix, dir=str(path.parent), text=True)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp_name, path)
    except Exception:
        try:
            os.unlink(temp_name)
        except OSError:
            pass
        raise


class FileBlocklistBackend:
    """Executes `block_ip` and 2-layer `isolate_host` (Wazuh Active Response + pfSense Fallback)."""

    def __init__(
        self,
        path: Path,
        *,
        wazuh_api_url: str | None = None,
        wazuh_api_user: str = "wazuh-wui",
        wazuh_api_password: str | None = None,
        wazuh_manager_ip: str = "10.10.40.20",
        wazuh_keepalive_max_age_s: int = 45,
        protected_hosts: set[str] | None = None,
        protected_cidrs: list[str] | None = None,
        protected_accounts: set[str] | None = None,
        host_inventory: dict[str, str] | None = None,
        dual_layer_isolation: bool = False,
    ) -> None:
        self.path = path
        self.isolated_hosts_path = path.parent / "isolated_hosts.json"
        self.revoked_accounts_path = path.parent / "revoked_accounts.json"
        self.wazuh_api_url = wazuh_api_url.rstrip("/") if wazuh_api_url else None
        self.wazuh_api_user = wazuh_api_user
        self.wazuh_api_password = wazuh_api_password
        self.wazuh_manager_ip = wazuh_manager_ip
        self.wazuh_keepalive_max_age_s = wazuh_keepalive_max_age_s
        self.dual_layer_isolation = bool(dual_layer_isolation)
        self.protected_hosts = set(_BUILTIN_PROTECTED_HOSTS) | {
            h.strip().lower() for h in (protected_hosts or set()) if h.strip()
        }
        self.protected_accounts = set(_BUILTIN_PROTECTED_ACCOUNTS) | {
            a.strip().lower() for a in (protected_accounts or set()) if a.strip()
        }
        cidr_strs = list(_BUILTIN_PROTECTED_CIDRS)
        for c in protected_cidrs or []:
            if c and c not in cidr_strs:
                cidr_strs.append(c)
        self.protected_networks = [ipaddress.ip_network(c, strict=False) for c in cidr_strs]
        self._custom_host_inventory = {
            k.strip().lower(): v.strip() for k, v in (host_inventory or {}).items() if k.strip() and v.strip()
        }

    def _write(self, entries: set[str]) -> None:
        content = "".join(f"{entry}\n" for entry in sorted(entries))
        _atomic_write_text(self.path, content, prefix=".blocklist-")

    def _pfsense_configured(self) -> bool:
        return (self.path.parent / ".pfsense_auth.json").exists()

    def _wazuh_configured(self) -> bool:
        return bool(self.wazuh_api_url and self.wazuh_api_password)

    def _isolation_configured(self) -> bool:
        return self._wazuh_configured() or self._pfsense_configured()

    def _read_isolated_hosts(self) -> dict[str, dict[str, Any]]:
        if not self.isolated_hosts_path.exists():
            return {}
        try:
            raw = json.loads(self.isolated_hosts_path.read_text(encoding="utf-8"))
            return raw if isinstance(raw, dict) else {}
        except Exception:
            return {}

    def _write_isolated_hosts(self, mapping: dict[str, dict[str, Any]]) -> None:
        if not mapping:
            if self.isolated_hosts_path.exists():
                try:
                    self.isolated_hosts_path.unlink()
                except OSError:
                    _atomic_write_text(self.isolated_hosts_path, "{}\n", prefix=".isolated-")
            return
        payload = json.dumps(mapping, indent=2, sort_keys=True) + "\n"
        _atomic_write_text(self.isolated_hosts_path, payload, prefix=".isolated-")

    def _resolve_host_ip(self, host_key: str) -> str | None:
        inv_file = self.path.parent / "host_inventory.json"
        if inv_file.exists():
            try:
                disk_inv = json.loads(inv_file.read_text(encoding="utf-8"))
                if isinstance(disk_inv, dict):
                    for k, v in disk_inv.items():
                        if str(k).strip().lower() == host_key and str(v).strip():
                            return str(v).strip()
            except Exception:
                pass
        if host_key in self._custom_host_inventory:
            return self._custom_host_inventory[host_key]
        return _DEFAULT_LAB_HOST_IPS.get(host_key)

    def _validate_host_and_ip(self, host_raw: str, ip_candidate: str | None) -> tuple[str, str | None]:
        host_key = host_raw.strip().lower()
        if (
            not host_key
            or host_raw.strip() != host_raw
            or "/" in host_key
            or any(ch.isspace() for ch in host_key)
            or re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,127}", host_key) is None
        ):
            raise BackendError("invalid_host")
        try:
            ipaddress.ip_address(host_key)
            raise BackendError("invalid_host")
        except ValueError:
            pass
        if host_key in self.protected_hosts:
            raise BackendError("protected_host")
        norm_ip: str | None = None
        if ip_candidate and ip_candidate.lower() != "any":
            try:
                addr = ipaddress.ip_address(ip_candidate.strip())
                if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
                    addr = addr.ipv4_mapped
                if any(addr.version == net.version and addr in net for net in self.protected_networks):
                    raise BackendError("protected_host_ip")
                norm_ip = str(addr)
            except ValueError:
                norm_ip = None
        return host_key, norm_ip

    def _wazuh_opener(self) -> urllib.request.OpenerDirector:
        return urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPSHandler(context=ssl._create_unverified_context()),
        )

    def _wazuh_authenticate(self) -> str:
        if not self._wazuh_configured() or not self.wazuh_api_url or not self.wazuh_api_password:
            raise BackendError("wazuh_not_configured")
        creds = base64.b64encode(f"{self.wazuh_api_user}:{self.wazuh_api_password}".encode("utf-8")).decode("ascii")
        req = urllib.request.Request(
            f"{self.wazuh_api_url}/security/user/authenticate?raw=true",
            method="POST",
            headers={"Authorization": f"Basic {creds}"},
        )
        with self._wazuh_opener().open(req, timeout=8) as resp:
            token = resp.read().decode("utf-8", "replace").strip()
        if not token:
            raise BackendError("wazuh_empty_token")
        return token

    def _wazuh_lookup_agent(self, token: str, host_key: str) -> dict[str, Any] | None:
        if not self.wazuh_api_url:
            return None
        req = urllib.request.Request(
            f"{self.wazuh_api_url}/agents?limit=500",
            headers={"Authorization": f"Bearer {token}"},
        )
        with self._wazuh_opener().open(req, timeout=8) as resp:
            payload = json.loads(resp.read().decode("utf-8", "replace"))
        items = (payload.get("data") or {}).get("affected_items") or []
        for item in items:
            aid = str(item.get("id") or "")
            if aid == "000":
                continue
            name = str(item.get("name") or "").strip().lower()
            if name == host_key:
                kp_raw = str(item.get("lastKeepAlive") or "").strip()
                kp_age: float | None = None
                if kp_raw:
                    try:
                        dt = datetime.fromisoformat(kp_raw.replace("Z", "+00:00"))
                        kp_age = max(0.0, time.time() - dt.timestamp())
                    except Exception:
                        kp_age = None
                os_info = item.get("os") or {}
                return {
                    "id": aid,
                    "name": str(item.get("name") or host_key),
                    "ip": str(item.get("ip") or "").strip() or None,
                    "status": str(item.get("status") or "unknown").strip().lower(),
                    "os_platform": str(os_info.get("platform") or "").strip().lower(),
                    "keepalive_age_s": round(kp_age, 2) if kp_age is not None else None,
                }
        return None

    def _wazuh_run_ar(self, token: str, agent_id: str, os_platform: str, op: str) -> None:
        if not self.wazuh_api_url:
            raise BackendError("wazuh_not_configured")
        script = "!soc-isolate-host.cmd" if "windows" in os_platform else "!soc-isolate-host.sh"
        body = json.dumps(
            {"command": script, "arguments": [op, self.wazuh_manager_ip]},
            separators=(",", ":"),
        ).encode("utf-8")
        query = urllib.parse.urlencode({"agents_list": agent_id})
        req = urllib.request.Request(
            f"{self.wazuh_api_url}/active-response?{query}",
            data=body,
            method="PUT",
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
            },
        )
        with self._wazuh_opener().open(req, timeout=10) as resp:
            result = json.loads(resp.read().decode("utf-8", "replace"))
        data = result.get("data") or {}
        affected = [str(x) for x in (data.get("affected_items") or [])]
        failed_count = int(data.get("total_failed_items") or 0)
        if int(result.get("error") or 0) != 0 or failed_count > 0 or agent_id not in affected:
            raise BackendError("wazuh_ar_rejected")

    def _sync_pfsense(self, op: str, target: str) -> None:
        auth_file = self.path.parent / ".pfsense_auth.json"
        if not auth_file.exists():
            return
        ip_str = str(ipaddress.ip_address(target.strip()))
        cfg = json.loads(auth_file.read_text(encoding="utf-8"))
        base = cfg.get("url", "https://10.10.40.1").rstrip("/")
        user = cfg["user"]
        password = cfg["password"]
        jar = http.cookiejar.CookieJar()
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPCookieProcessor(jar),
            urllib.request.HTTPSHandler(context=ssl._create_unverified_context()),
        )
        with opener.open(base + "/", timeout=10) as r:
            p1 = _CSRFInputs()
            p1.feed(r.read().decode("utf-8", "replace"))
        if not p1.csrf:
            raise BackendError("pfsense_csrf_missing")
        login_body = urllib.parse.urlencode(
            {"__csrf_magic": p1.csrf, "usernamefld": user, "passwordfld": password, "login": "Sign In"}
        ).encode()
        req1 = urllib.request.Request(base + "/", data=login_body, headers={"Referer": base + "/"})
        with opener.open(req1, timeout=10) as r:
            r.read()
        with opener.open(base + "/diag_command.php", timeout=10) as r:
            p2 = _CSRFInputs()
            p2.feed(r.read().decode("utf-8", "replace"))
        if not p2.csrf:
            raise BackendError("pfsense_diag_csrf_missing")
        if op == "add":
            php_raw = (
                'require_once("config.inc"); require_once("util.inc"); '
                f'$ip = "{ip_str}"; '
                'foreach ($config["aliases"]["alias"] as $idx => $a) { '
                '  if (($a["name"] ?? "") === "SOAR_Blocklist") { '
                '    $ips = array_values(array_filter(explode(" ", trim($a["address"] ?? "")))); '
                '    if (!in_array($ip, $ips, true)) { $ips[] = $ip; } '
                '    $config["aliases"]["alias"][$idx]["address"] = implode(" ", $ips); '
                '    $config["aliases"]["alias"][$idx]["detail"] = implode("||", array_fill(0, count($ips), "SOAR active block")); '
                '    write_config("SOAR blocked IP " . $ip); '
                '    break; '
                '  } '
                '}'
            )
            b64 = base64.b64encode(php_raw.encode("utf-8")).decode("ascii")
            cmd = (
                f'php -r \'eval(base64_decode("{b64}"));\'; '
                f"pfctl -t SOAR_Blocklist -T add {ip_str}; "
                f"pfctl -t snort2c -T add {ip_str}; "
                f"pfctl -k {ip_str}; "
                f"pfctl -k 0.0.0.0/0 -k {ip_str}"
            )
        else:
            php_raw = (
                'require_once("config.inc"); require_once("util.inc"); '
                f'$ip = "{ip_str}"; '
                'foreach ($config["aliases"]["alias"] as $idx => $a) { '
                '  if (($a["name"] ?? "") === "SOAR_Blocklist") { '
                '    $ips = array_values(array_diff(array_values(array_filter(explode(" ", trim($a["address"] ?? "")))), [$ip])); '
                '    $config["aliases"]["alias"][$idx]["address"] = implode(" ", $ips); '
                '    $config["aliases"]["alias"][$idx]["detail"] = empty($ips) ? "" : implode("||", array_fill(0, count($ips), "SOAR active block")); '
                '    write_config("SOAR unblocked IP " . $ip); '
                '    break; '
                '  } '
                '}'
            )
            b64 = base64.b64encode(php_raw.encode("utf-8")).decode("ascii")
            cmd = (
                f'php -r \'eval(base64_decode("{b64}"));\'; '
                f"pfctl -t SOAR_Blocklist -T delete {ip_str}; "
                f"pfctl -t snort2c -T delete {ip_str}"
            )
        cmd_body = urllib.parse.urlencode(
            {"__csrf_magic": p2.csrf, "txtCommand": cmd, "submit": "EXEC"}
        ).encode()
        req2 = urllib.request.Request(
            base + "/diag_command.php", data=cmd_body, headers={"Referer": base + "/diag_command.php"}
        )
        with opener.open(req2, timeout=15) as r:
            r.read()

    def _apply_isolate_host(self, target: str, ttl_hours: float | None) -> dict[str, Any]:
        if not self._isolation_configured():
            raise BackendError("backend_not_configured")
        host_key, _ = self._validate_host_and_ip(target, None)

        token: str | None = None
        agent_info: dict[str, Any] | None = None
        wazuh_err: str | None = None
        if self._wazuh_configured():
            try:
                token = self._wazuh_authenticate()
                agent_info = self._wazuh_lookup_agent(token, host_key)
            except Exception as exc:
                wazuh_err = type(exc).__name__

        candidate_ip = (agent_info or {}).get("ip") or self._resolve_host_ip(host_key)
        _, host_ip = self._validate_host_and_ip(host_key, candidate_ip)
        if not host_ip and candidate_ip is None:
            fallback_ip = self._resolve_host_ip(host_key)
            if fallback_ip:
                _, host_ip = self._validate_host_and_ip(host_key, fallback_ip)

        # Layer 1 (Primary): Wazuh Active Response FIRST while the Agent's TCP channel (port 1514)
        # through pfSense is still open, so Windows/Linux host firewall rules immediately block same-VLAN
        # traffic (e.g. RDP from 10.10.30.100 -> 10.10.30.50) before pfSense perimeter cut runs.
        kp_age = (agent_info or {}).get("keepalive_age_s")
        agent_healthy = bool(
            token
            and agent_info
            and agent_info.get("status") == "active"
            and (kp_age is None or float(kp_age) <= float(self.wazuh_keepalive_max_age_s))
        )
        ar_failed = False
        if agent_healthy and token and agent_info:
            try:
                self._wazuh_run_ar(token, str(agent_info["id"]), str(agent_info.get("os_platform") or ""), "isolate")
                pfsense_applied = False
                if self.dual_layer_isolation and host_ip and self._pfsense_configured():
                    time.sleep(1.5)
                    try:
                        self._sync_pfsense("add", host_ip)
                        pfsense_applied = True
                    except Exception:
                        pfsense_applied = False
                layer_name = "dual_wazuh_ar_and_pfsense" if pfsense_applied else "wazuh_ar"
                isolated = self._read_isolated_hosts()
                isolated[host_key] = {
                    "host": host_key,
                    "ip": host_ip,
                    "agent_id": agent_info["id"],
                    "os_platform": agent_info.get("os_platform") or "",
                    "layer": layer_name,
                    "pfsense_blocked": pfsense_applied,
                    "fallback_used": False,
                    "fallback_reason": None,
                    "ttl_hours": ttl_hours,
                    "isolated_at": int(time.time()),
                }
                self._write_isolated_hosts(isolated)
                return {
                    "backend": "hybrid_host_isolation",
                    "target": host_key,
                    "ip": host_ip,
                    "agent_id": agent_info["id"],
                    "layer": layer_name,
                    "pfsense_blocked": pfsense_applied,
                    "fallback_used": False,
                    "fallback_reason": None,
                    "ttl_hours": ttl_hours,
                }
            except Exception:
                ar_failed = True

        # Layer 2 (Fallback): pfSense perimeter quarantine when agent is stopped/disconnected/stale/unreachable
        if ar_failed:
            fallback_reason = "wazuh_ar_failed"
        elif wazuh_err:
            fallback_reason = "wazuh_api_unreachable"
        elif agent_info is None:
            fallback_reason = "agent_not_found"
        elif agent_info.get("status") != "active":
            fallback_reason = "agent_disconnected"
        elif kp_age is not None and float(kp_age) > float(self.wazuh_keepalive_max_age_s):
            fallback_reason = "keepalive_stale"
        else:
            fallback_reason = "wazuh_unavailable"

        if not host_ip or not self._pfsense_configured():
            raise BackendError(f"isolation_fallback_unavailable:{fallback_reason}")

        self._sync_pfsense("add", host_ip)
        isolated = self._read_isolated_hosts()
        isolated[host_key] = {
            "host": host_key,
            "ip": host_ip,
            "agent_id": (agent_info or {}).get("id"),
            "os_platform": (agent_info or {}).get("os_platform") or "",
            "layer": "pfsense_fallback",
            "fallback_used": True,
            "fallback_reason": fallback_reason,
            "ttl_hours": ttl_hours,
            "isolated_at": int(time.time()),
        }
        self._write_isolated_hosts(isolated)
        return {
            "backend": "hybrid_host_isolation",
            "target": host_key,
            "ip": host_ip,
            "agent_id": (agent_info or {}).get("id"),
            "layer": "pfsense_fallback",
            "fallback_used": True,
            "fallback_reason": fallback_reason,
            "ttl_hours": ttl_hours,
        }

    def _revert_isolate_host(self, target: str) -> dict[str, Any]:
        if not self._isolation_configured():
            raise BackendError("backend_not_configured")
        host_key, _ = self._validate_host_and_ip(target, None)
        isolated = self._read_isolated_hosts()
        entry = isolated.get(host_key)

        token: str | None = None
        agent_info: dict[str, Any] | None = None
        if self._wazuh_configured():
            try:
                token = self._wazuh_authenticate()
                agent_info = self._wazuh_lookup_agent(token, host_key)
            except Exception:
                token = None
                agent_info = None

        candidate_ip = (
            (entry or {}).get("ip")
            or (agent_info or {}).get("ip")
            or self._resolve_host_ip(host_key)
        )
        _, host_ip = self._validate_host_and_ip(host_key, candidate_ip)

        layers_reverted: list[str] = []

        # 1. Remove pfSense perimeter block first (unless host_ip is also in block_ip blocklist)
        if host_ip and self._pfsense_configured():
            blocked_ips = (
                {line.strip() for line in self.path.read_text(encoding="utf-8").splitlines() if line.strip()}
                if self.path.exists()
                else set()
            )
            if (
                (entry and (entry.get("layer") in ("pfsense_fallback", "dual_wazuh_ar_and_pfsense") or entry.get("pfsense_blocked")))
                or (entry is None and host_ip not in blocked_ips)
            ):
                if host_ip not in blocked_ips:
                    self._sync_pfsense("delete", host_ip)
                    layers_reverted.append("pfsense_fallback")

        # 2. Unisolate local host firewall via Wazuh Active Response if agent is reachable
        agent_id = (agent_info or {}).get("id") or (entry or {}).get("agent_id")
        os_plat = str((agent_info or {}).get("os_platform") or (entry or {}).get("os_platform") or "")
        kp_age = (agent_info or {}).get("keepalive_age_s")
        agent_online = bool(
            token
            and agent_info
            and agent_info.get("status") == "active"
            and (kp_age is None or float(kp_age) <= float(self.wazuh_keepalive_max_age_s))
        )
        if agent_online and token and agent_id:
            self._wazuh_run_ar(token, str(agent_id), os_plat, "unisolate")
            layers_reverted.append("wazuh_ar")
        elif entry and entry.get("layer") == "wazuh_ar":
            raise BackendError("wazuh_agent_offline_cannot_unisolate")

        if host_key in isolated:
            isolated.pop(host_key, None)
            self._write_isolated_hosts(isolated)

        return {
            "backend": "hybrid_host_isolation",
            "target": host_key,
            "ip": host_ip,
            "reverted": True,
            "layers_reverted": layers_reverted,
        }

    def _session_revocation_configured(self) -> bool:
        return self._wazuh_configured() or (self.path.parent / ".ldap_admin_auth.json").exists()

    def _read_revoked_accounts(self) -> dict[str, dict[str, Any]]:
        if not self.revoked_accounts_path.exists():
            return {}
        try:
            raw = json.loads(self.revoked_accounts_path.read_text(encoding="utf-8"))
            return raw if isinstance(raw, dict) else {}
        except Exception:
            return {}

    def _write_revoked_accounts(self, mapping: dict[str, dict[str, Any]]) -> None:
        if not mapping:
            if self.revoked_accounts_path.exists():
                try:
                    self.revoked_accounts_path.unlink()
                except OSError:
                    _atomic_write_text(self.revoked_accounts_path, "{}\n", prefix=".revoked-")
            return
        payload = json.dumps(mapping, indent=2, sort_keys=True) + "\n"
        _atomic_write_text(self.revoked_accounts_path, payload, prefix=".revoked-")

    def _validate_account(self, account_raw: str) -> str:
        acct = account_raw.strip()
        if (
            not acct
            or acct != account_raw
            or "/" in acct
            or any(ch.isspace() for ch in acct)
            or acct.endswith("$")
            or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._@\\-]{0,127}", acct) is None
        ):
            raise BackendError("invalid_account")
        bare = acct.split("\\")[-1].split("@")[0].strip().lower()
        if not bare or acct.lower() in self.protected_accounts or bare in self.protected_accounts:
            raise BackendError("protected_account")
        return bare

    def _apply_revoke_sessions(self, target: str, ttl_hours: float | None) -> dict[str, Any]:
        if not self._session_revocation_configured():
            raise BackendError("backend_not_configured")
        acct_key = self._validate_account(target)
        agents_dispatched: list[str] = []
        dispatched_names: set[str] = set()
        wazuh_err: str | None = None
        token: str | None = None
        if self._wazuh_configured() and self.wazuh_api_url:
            try:
                token = self._wazuh_authenticate()
                req = urllib.request.Request(
                    f"{self.wazuh_api_url}/agents?limit=500",
                    headers={"Authorization": f"Bearer {token}"},
                )
                with self._wazuh_opener().open(req, timeout=8) as resp:
                    payload = json.loads(resp.read().decode("utf-8", "replace"))
                for item in ((payload.get("data") or {}).get("affected_items") or []):
                    aid = str(item.get("id") or "")
                    aname = str(item.get("name") or "").strip().lower()
                    astatus = str(item.get("status") or "").strip().lower()
                    # Allow dispatching account disable/revoke to Domain Controller (dc01) while skipping other protected infra
                    if aid == "000" or not aid or astatus != "active" or (aname in self.protected_hosts and aname != "dc01"):
                        continue
                    # Verify fresh keepalive for managed workstations so stopped agents trigger pfSense fallback
                    if aname.startswith("client"):
                        info = self._wazuh_lookup_agent(token, aname)
                        kp_age = (info or {}).get("keepalive_age_s")
                        if kp_age is not None and float(kp_age) > float(self.wazuh_keepalive_max_age_s):
                            continue
                    os_plat = str((item.get("os") or {}).get("platform") or "").strip().lower()
                    script = "!soc-revoke-sessions.cmd" if "windows" in os_plat else "!soc-revoke-sessions.sh"
                    try:
                        body = json.dumps(
                            {"command": script, "arguments": ["revoke", acct_key]},
                            separators=(",", ":"),
                        ).encode("utf-8")
                        ar_req = urllib.request.Request(
                            f"{self.wazuh_api_url}/active-response?{urllib.parse.urlencode({'agents_list': aid})}",
                            data=body,
                            method="PUT",
                            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
                        )
                        with self._wazuh_opener().open(ar_req, timeout=6) as ar_resp:
                            ar_res = json.loads(ar_resp.read().decode("utf-8", "replace"))
                        if int(ar_res.get("error") or 0) == 0:
                            agents_dispatched.append(f"{aname}({aid})")
                            dispatched_names.add(aname)
                    except Exception:
                        continue
            except Exception as exc:
                wazuh_err = type(exc).__name__

        # Layer 2 Fallback (Defense-in-Depth): if a managed user workstation (e.g., client01)
        # has its Wazuh Agent stopped/disconnected/stale, enforce pfSense perimeter block + kill-state
        # so cached Kerberos TGT/TGS tickets in RAM cannot keep querying AD on DC01.
        pfsense_fallback_hosts: list[dict[str, str]] = []
        if self._pfsense_configured():
            workstations = sorted(
                h for h in (set(self._custom_host_inventory.keys()) | {"client01"})
                if h.startswith("client") and h not in self.protected_hosts
            )
            for ws_host in workstations:
                if ws_host in dispatched_names:
                    continue
                ws_ip = self._resolve_host_ip(ws_host)
                if not ws_ip:
                    continue
                reason = "wazuh_api_unreachable" if wazuh_err else "workstation_agent_offline_or_stale"
                if token:
                    try:
                        info = self._wazuh_lookup_agent(token, ws_host)
                        if info is None:
                            reason = "agent_not_found"
                        elif info.get("status") != "active":
                            reason = "agent_disconnected"
                        elif info.get("keepalive_age_s") is not None and float(info["keepalive_age_s"]) > float(self.wazuh_keepalive_max_age_s):
                            reason = "keepalive_stale"
                    except Exception:
                        pass
                try:
                    self._sync_pfsense("add", ws_ip)
                    pfsense_fallback_hosts.append({"host": ws_host, "ip": ws_ip, "reason": reason})
                except Exception:
                    continue

        revoked = self._read_revoked_accounts()
        revoked[acct_key] = {
            "account": acct_key,
            "raw_target": target,
            "agents_dispatched": agents_dispatched,
            "pfsense_fallback_hosts": pfsense_fallback_hosts,
            "fallback_used": bool(pfsense_fallback_hosts),
            "ttl_hours": ttl_hours,
            "revoked_at": int(time.time()),
        }
        self._write_revoked_accounts(revoked)
        return {
            "backend": "session_revocation",
            "target": acct_key,
            "agents_dispatched": agents_dispatched,
            "fallback_used": bool(pfsense_fallback_hosts),
            "pfsense_fallback_hosts": pfsense_fallback_hosts,
            "ttl_hours": ttl_hours,
        }

    def _revert_revoke_sessions(self, target: str) -> dict[str, Any]:
        if not self._session_revocation_configured():
            raise BackendError("backend_not_configured")
        acct_key = self._validate_account(target)
        revoked = self._read_revoked_accounts()
        entry = revoked.get(acct_key) or {}
        agents_reverted: list[str] = []
        pfsense_reverted: list[str] = []
        if self._wazuh_configured() and self.wazuh_api_url:
            try:
                token = self._wazuh_authenticate()
                req = urllib.request.Request(
                    f"{self.wazuh_api_url}/agents?limit=500",
                    headers={"Authorization": f"Bearer {token}"},
                )
                with self._wazuh_opener().open(req, timeout=8) as resp:
                    payload = json.loads(resp.read().decode("utf-8", "replace"))
                for item in ((payload.get("data") or {}).get("affected_items") or []):
                    aid = str(item.get("id") or "")
                    aname = str(item.get("name") or "").strip().lower()
                    astatus = str(item.get("status") or "").strip().lower()
                    if aid == "000" or not aid or astatus != "active" or aname != "dc01":
                        continue
                    try:
                        body = json.dumps(
                            {"command": "!soc-revoke-sessions.cmd", "arguments": ["revert", acct_key]},
                            separators=(",", ":"),
                        ).encode("utf-8")
                        ar_req = urllib.request.Request(
                            f"{self.wazuh_api_url}/active-response?{urllib.parse.urlencode({'agents_list': aid})}",
                            data=body,
                            method="PUT",
                            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
                        )
                        with self._wazuh_opener().open(ar_req, timeout=6) as ar_resp:
                            ar_res = json.loads(ar_resp.read().decode("utf-8", "replace"))
                        if int(ar_res.get("error") or 0) == 0:
                            agents_reverted.append(f"{aname}({aid})")
                    except Exception:
                        continue
            except Exception:
                pass
        if self._pfsense_configured():
            blocked_ips = (
                {line.strip() for line in self.path.read_text(encoding="utf-8").splitlines() if line.strip()}
                if self.path.exists()
                else set()
            )
            isolated_ips = {
                str(v.get("ip") or "").strip()
                for v in self._read_isolated_hosts().values()
                if isinstance(v, dict)
            }
            for fb in (entry.get("pfsense_fallback_hosts") or []):
                fb_ip = str(fb.get("ip") or "").strip() if isinstance(fb, dict) else ""
                if fb_ip and fb_ip not in blocked_ips and fb_ip not in isolated_ips:
                    try:
                        self._sync_pfsense("delete", fb_ip)
                        pfsense_reverted.append(fb_ip)
                    except Exception:
                        continue
        revoked.pop(acct_key, None)
        self._write_revoked_accounts(revoked)
        return {
            "backend": "session_revocation",
            "target": acct_key,
            "agents_reverted": agents_reverted,
            "pfsense_reverted": pfsense_reverted,
            "reverted": True,
        }

    def apply(self, action: str, target: str, ttl_hours: float | None) -> dict[str, Any]:
        if action == "isolate_host":
            return self._apply_isolate_host(target, ttl_hours)
        if action == "revoke_sessions":
            return self._apply_revoke_sessions(target, ttl_hours)
        if action != "block_ip":
            raise BackendError("backend_not_configured")
        current = set(self.path.read_text(encoding="utf-8").splitlines()) if self.path.exists() else set()
        current.add(target)
        self._write(current)
        self._sync_pfsense("add", target)
        return {"backend": "file_blocklist", "target": target, "ttl_hours": ttl_hours}

    def revert(self, action: str, target: str) -> dict[str, Any]:
        if action == "isolate_host":
            return self._revert_isolate_host(target)
        if action == "revoke_sessions":
            return self._revert_revoke_sessions(target)
        if action != "block_ip":
            raise BackendError("backend_not_configured")
        current = set(self.path.read_text(encoding="utf-8").splitlines()) if self.path.exists() else set()
        current.discard(target)
        self._write(current)
        self._sync_pfsense("delete", target)
        return {"backend": "file_blocklist", "target": target, "reverted": True}
