"""Independent executor-side safety rails (kept separate from Rego policy)."""

from __future__ import annotations

import ipaddress
import hashlib
import json
import re
from pathlib import Path

from soc_common.models import ActionProposal

_PROTECTED = tuple(
    ipaddress.ip_network(value)
    for value in (
        "0.0.0.0/8", "127.0.0.0/8", "224.0.0.0/4", "240.0.0.0/4",
        "::1/128", "ff00::/8",
    )
)
_LEVELS = {
    "close_alert": "L1", "block_ip": "L1", "quarantine_email": "L1", "revoke_sessions": "L1", "isolate_host": "L1",
    "disable_account": "L2", "block_range": "L2", "kill_process": "L2", "change_firewall_rule": "L2",
    "delete_data": "L3", "reimage_host": "L3", "change_iam_policy": "L3", "shutdown_service": "L3",
}


def protected_networks() -> tuple[str, ...]:
    """Expose built-ins for policy review and operational inventory tooling."""
    return tuple(str(network) for network in _PROTECTED)


def load_protected_cidrs(policy_dir: Path | None = None) -> list[str]:
    """Return built-in + policy/data.json never_touch CIDRs as strings."""
    base = [str(network) for network in _PROTECTED]
    pdir = policy_dir or Path("policy")
    data_file = pdir / "data.json"
    if data_file.exists():
        try:
            data = json.loads(data_file.read_text(encoding="utf-8"))
            for cidr in data.get("never_touch", {}).get("cidrs", []):
                val = str(cidr).strip()
                if val and val not in base:
                    base.append(val)
            for cidr in data.get("network_zones", {}).get("protected", {}).get("cidrs", []):
                val = str(cidr).strip()
                if val and val not in base:
                    base.append(val)
        except Exception:
            pass
    return base


class Rails:
    def __init__(self, policy_dir: Path) -> None:
        self.policy_dir = policy_dir
        self.data = json.loads((policy_dir / "data.json").read_text(encoding="utf-8"))

    def check(self, proposal: ActionProposal) -> list[str]:
        action = proposal.action
        expected_id = hashlib.sha256(f"{proposal.group_id}|{action}|{proposal.target}".encode()).hexdigest()[:32]
        if proposal.action_id != expected_id:
            return ["action_id_mismatch"]
        if _LEVELS.get(action) == "L3":
            return ["action_never_executable"]
        if action == "isolate_host":
            if proposal.target_type != "host":
                return ["target_type_mismatch"]
            host = proposal.target.strip()
            if (
                not host
                or host != proposal.target
                or "/" in host
                or any(ch.isspace() for ch in host)
                or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", host) is None
            ):
                return ["invalid_host"]
            try:
                ipaddress.ip_address(host)
                return ["invalid_host"]
            except ValueError:
                pass
            never_hosts = {
                str(item).strip().lower()
                for item in self.data.get("never_touch", {}).get("hosts", [])
                if str(item).strip()
            } | {"soc-vm-0", "wazuh.manager"}
            if host.lower() in never_hosts:
                return ["protected_host"]
            max_ttl = float(self.data.get("thresholds", {}).get("max_ttl_hours", 24))
            if proposal.ttl_hours is not None and (proposal.ttl_hours <= 0 or proposal.ttl_hours > max_ttl):
                return ["ttl_invalid"]
            return []
        if action == "revoke_sessions":
            if proposal.target_type != "account":
                return ["target_type_mismatch"]
            acct = proposal.target.strip()
            if (
                not acct
                or acct != proposal.target
                or "/" in acct
                or any(ch.isspace() for ch in acct)
                or acct.endswith("$")
                or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._@\\-]{0,127}", acct) is None
            ):
                return ["invalid_account"]
            acct_bare = acct.split("\\")[-1].split("@")[0].strip().lower()
            never_accounts = {
                str(item).strip().lower()
                for item in self.data.get("never_touch", {}).get("accounts", [])
                if str(item).strip()
            } | {"administrator", "root", "krbtgt", "system", "local service", "network service"}
            if acct.lower() in never_accounts or acct_bare in never_accounts:
                return ["protected_account"]
            max_ttl = float(self.data.get("thresholds", {}).get("max_ttl_hours", 24))
            if proposal.ttl_hours is not None and (proposal.ttl_hours <= 0 or proposal.ttl_hours > max_ttl):
                return ["ttl_invalid"]
            return []
        if action != "block_ip":
            return ["action_not_executable"]
        if proposal.target_type != "ip":
            return ["target_type_mismatch"]
        try:
            if "/" in proposal.target or proposal.target.strip() != proposal.target or any(ch.isspace() for ch in proposal.target):
                return ["not_single_ip"]
            address = ipaddress.ip_address(proposal.target)
            if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
                address = address.ipv4_mapped
            target = str(address)
        except ValueError:
            return ["invalid_ip"]
        networks = [*(_PROTECTED)]
        all_protected_cidrs = list(self.data.get("never_touch", {}).get("cidrs", [])) + list(
            self.data.get("network_zones", {}).get("protected", {}).get("cidrs", [])
        )
        for cidr in all_protected_cidrs:
            try:
                networks.append(ipaddress.ip_network(cidr, strict=False))
            except ValueError:
                # Invalid protective config must never silently reduce rails.
                return ["protected_ip"]
        address = ipaddress.ip_address(target)
        if any(
            address.version == network.version and address in network for network in networks
        ):
            return ["protected_ip"]
        if proposal.ttl_hours is None or proposal.ttl_hours <= 0 or proposal.ttl_hours > float(
            self.data.get("thresholds", {}).get("max_ttl_hours", 24)
        ):
            return ["ttl_invalid"]
        return []
