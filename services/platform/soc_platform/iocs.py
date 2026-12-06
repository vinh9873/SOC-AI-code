"""Extract and normalize observable indicators without trusting LLM output."""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Iterator

from soc_common.models import AlertGroup

_HASH = re.compile(r"(?i)(?<![a-f0-9])(?:[a-f0-9]{64}|[a-f0-9]{40}|[a-f0-9]{32})(?![a-f0-9])")
_IP_LIKE = re.compile(r"(?<![0-9a-f:.])(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f]{0,4}:[0-9a-f:.%]+)(?![0-9a-f:.])", re.I)


def normalize_ip(value: str) -> str:
    if not value or value.strip() != value or "/" in value or any(ch.isspace() for ch in value):
        raise ValueError("not a single IP address")
    address = ipaddress.ip_address(value)
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        return str(address.ipv4_mapped)
    return str(address)


def _strings(value: Any) -> Iterator[str]:
    if isinstance(value, dict):
        for key, item in value.items():
            yield str(key)
            yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)
    elif isinstance(value, str):
        yield value


def source_iocs(group: AlertGroup) -> tuple[set[str], set[str]]:
    ips: set[str] = set()
    hashes: set[str] = set()
    for event in group.events:
        for value in (event.source_ip, event.destination_ip):
            if value:
                try:
                    ips.add(normalize_ip(value))
                except ValueError:
                    pass
        for text in _strings(event.raw):
            hashes.update(match.group(0).lower() for match in _HASH.finditer(text))
            for match in _IP_LIKE.finditer(text):
                try:
                    ips.add(normalize_ip(match.group(0)))
                except ValueError:
                    continue
    return ips, hashes


def rationale_has_ungrounded_ioc(rationale: str, allowed_ips: set[str], allowed_hashes: set[str]) -> bool:
    mentioned_ips: set[str] = set()
    for match in _IP_LIKE.finditer(rationale):
        try:
            mentioned_ips.add(normalize_ip(match.group(0)))
        except ValueError:
            continue
    mentioned_hashes = {match.group(0).lower() for match in _HASH.finditer(rationale)}
    return not mentioned_ips.issubset(allowed_ips) or not mentioned_hashes.issubset(allowed_hashes)
