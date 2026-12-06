"""Unified network-zone and asset-inventory loader backed by policy/data.json."""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_DEFAULT_POLICY_DIR = Path(__file__).resolve().parents[3] / "policy"

_BUILTIN_NEVER_TOUCH_CIDRS: tuple[str, ...] = (
    "0.0.0.0/8",
    "127.0.0.0/8",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "::1/128",
    "ff00::/8",
)


@dataclass(frozen=True)
class ZoneRule:
    name: str
    network: ipaddress.IPv4Network | ipaddress.IPv6Network
    criticality: str
    auto_contain: bool


@dataclass(frozen=True)
class AssetRecord:
    ip: str
    host: str
    zone: str
    criticality: str


class NetworkPolicyConfig:
    """Single source of truth for network zones, assets, and protected targets."""

    def __init__(
        self,
        *,
        zone_rules: tuple[ZoneRule, ...],
        assets_by_ip: dict[str, AssetRecord],
        assets_by_host: dict[str, AssetRecord],
        protected_hosts: frozenset[str],
        protected_cidrs: tuple[str, ...],
    ) -> None:
        # Sort longest prefix first so /32 (e.g. DC01 10.10.20.10/32) beats /24 (10.10.20.0/24).
        self.zone_rules = tuple(sorted(zone_rules, key=lambda r: r.network.prefixlen, reverse=True))
        self.assets_by_ip = assets_by_ip
        self.assets_by_host = assets_by_host
        self.protected_hosts = protected_hosts
        self.protected_cidrs = protected_cidrs
        self._protected_nets = tuple(ipaddress.ip_network(c, strict=False) for c in protected_cidrs)
        self.ip_to_host: dict[str, str] = {ip: rec.host for ip, rec in assets_by_ip.items()}
        self.host_to_ip: dict[str, str] = {rec.host: ip for ip, rec in assets_by_ip.items()}

    @classmethod
    def load(cls, policy_dir: Path | None = None) -> "NetworkPolicyConfig":
        pdir = policy_dir or _DEFAULT_POLICY_DIR
        data_file = pdir / "data.json"
        raw: dict[str, Any] = {}
        if data_file.exists():
            try:
                loaded = json.loads(data_file.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    raw = loaded
            except Exception:
                raw = {}

        never_touch = raw.get("never_touch") if isinstance(raw.get("never_touch"), dict) else {}
        protected_hosts = frozenset(
            str(h).strip().lower() for h in (never_touch.get("hosts") or []) if str(h).strip()
        ) | frozenset({"soc-vm-0", "wazuh.manager"})

        cidr_list: list[str] = list(_BUILTIN_NEVER_TOUCH_CIDRS)
        for c in never_touch.get("cidrs") or []:
            cs = str(c).strip()
            if cs and cs not in cidr_list:
                cidr_list.append(cs)

        zone_rules: list[ZoneRule] = []
        raw_zones = raw.get("network_zones") if isinstance(raw.get("network_zones"), dict) else {}
        for zname, zcfg in raw_zones.items():
            if not isinstance(zcfg, dict):
                continue
            zkey = str(zname).strip().lower()
            crit = str(zcfg.get("criticality") or "standard").strip().lower()
            auto_ok = bool(zcfg.get("auto_contain", zkey != "protected"))
            for cidr in zcfg.get("cidrs") or []:
                cs = str(cidr).strip()
                if not cs:
                    continue
                try:
                    net = ipaddress.ip_network(cs, strict=False)
                except ValueError:
                    continue
                zone_rules.append(ZoneRule(name=zkey, network=net, criticality=crit, auto_contain=auto_ok))
                if zkey == "protected" and cs not in cidr_list:
                    cidr_list.append(cs)

        assets_by_ip: dict[str, AssetRecord] = {}
        assets_by_host: dict[str, AssetRecord] = {}
        raw_assets = raw.get("assets") if isinstance(raw.get("assets"), dict) else {}
        for ip_raw, acfg in raw_assets.items():
            if not isinstance(acfg, dict):
                continue
            try:
                ip_norm = str(ipaddress.ip_address(str(ip_raw).strip()))
            except ValueError:
                continue
            host = str(acfg.get("host") or "").strip().lower()
            if not host:
                continue
            zone = str(acfg.get("zone") or "").strip().lower()
            crit = str(acfg.get("criticality") or "standard").strip().lower()
            rec = AssetRecord(ip=ip_norm, host=host, zone=zone, criticality=crit)
            assets_by_ip[ip_norm] = rec
            assets_by_host[host] = rec

        return cls(
            zone_rules=tuple(zone_rules),
            assets_by_ip=assets_by_ip,
            assets_by_host=assets_by_host,
            protected_hosts=protected_hosts,
            protected_cidrs=tuple(cidr_list),
        )

    def is_protected_ip(self, ip_raw: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip_raw.strip())
            if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
                addr = addr.ipv4_mapped
        except ValueError:
            return False
        return any(addr.version == net.version and addr in net for net in self._protected_nets)

    def resolve_ip_zone(self, ip_raw: str | None) -> str | None:
        if not ip_raw or not str(ip_raw).strip():
            return None
        try:
            addr = ipaddress.ip_address(str(ip_raw).strip())
            if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
                addr = addr.ipv4_mapped
        except ValueError:
            return None
        if addr.is_loopback:
            return "loopback"
        for rule in self.zone_rules:
            if addr.version == rule.network.version and addr in rule.network:
                return rule.name
        return "external"

    def resolve_host_zone(self, host_raw: str | None) -> str | None:
        if not host_raw or not str(host_raw).strip():
            return None
        hk = str(host_raw).strip().lower()
        rec = self.assets_by_host.get(hk)
        if rec and rec.zone:
            return rec.zone
        if hk in self.protected_hosts:
            return "protected"
        return None

    def resolve_criticality(self, host_raw: str | None = None, ip_raw: str | None = None) -> str | None:
        if host_raw and str(host_raw).strip():
            rec = self.assets_by_host.get(str(host_raw).strip().lower())
            if rec:
                return rec.criticality
        if ip_raw and str(ip_raw).strip():
            try:
                addr = ipaddress.ip_address(str(ip_raw).strip())
                if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
                    addr = addr.ipv4_mapped
                rec = self.assets_by_ip.get(str(addr))
                if rec:
                    return rec.criticality
                for rule in self.zone_rules:
                    if addr.version == rule.network.version and addr in rule.network:
                        return rule.criticality
            except ValueError:
                pass
        return None

    @staticmethod
    def criticality_rank(crit: str | None) -> int:
        return {"low": 1, "standard": 2, "high": 3, "critical": 4}.get(str(crit or "").strip().lower(), 0)

    @classmethod
    def is_lower_to_higher_criticality(cls, src_crit: str | None, dst_crit: str | None) -> bool:
        dst_r = cls.criticality_rank(dst_crit)
        if dst_r < 3:
            return False
        src_r = cls.criticality_rank(src_crit)
        return src_r < dst_r
