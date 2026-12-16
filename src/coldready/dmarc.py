"""DMARC lookup and parsing (RFC 7489)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional

VALID_POLICIES = {"none", "quarantine", "reject"}
_DMARC_RE = re.compile(r"^v\s*=\s*dmarc1\s*(;|$)", re.IGNORECASE)


def is_dmarc(record: str) -> bool:
    return bool(_DMARC_RE.match(record.strip()))


@dataclass
class DmarcResult:
    domain: str
    records: List[str] = field(default_factory=list)
    record: Optional[str] = None
    tags: Dict[str, str] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)

    @property
    def found(self) -> bool:
        return bool(self.records)

    @property
    def policy(self) -> Optional[str]:
        p = self.tags.get("p")
        return p.lower() if p else None

    @property
    def rua(self) -> List[str]:
        raw = self.tags.get("rua", "")
        return [u.strip() for u in raw.split(",") if u.strip()]

    @property
    def pct(self) -> int:
        try:
            return int(self.tags.get("pct", "100"))
        except ValueError:
            return 100


def parse_tags(record: str) -> Dict[str, str]:
    tags: Dict[str, str] = {}
    for part in record.split(";"):
        part = part.strip()
        if not part or "=" not in part:
            continue
        key, value = part.split("=", 1)
        tags[key.strip().lower()] = value.strip()
    return tags


def check_dmarc(domain: str, resolver) -> DmarcResult:
    result = DmarcResult(domain=domain)
    candidates = resolver.txt(f"_dmarc.{domain}")
    result.records = [r for r in candidates if is_dmarc(r)]
    if len(result.records) != 1:
        return result
    result.record = result.records[0]
    result.tags = parse_tags(result.record)
    policy = result.policy
    if policy is None:
        result.errors.append("The DMARC record has no p= tag, so receivers ignore it.")
    elif policy not in VALID_POLICIES:
        result.errors.append(f"p={policy} is not a valid DMARC policy (use none, quarantine or reject).")
    for uri in result.rua:
        if not uri.lower().startswith("mailto:"):
            result.errors.append(f"rua address '{uri}' must start with mailto:.")
    if "pct" in result.tags:
        try:
            pct = int(result.tags["pct"])
            if not 0 <= pct <= 100:
                raise ValueError
        except ValueError:
            result.errors.append(f"pct={result.tags['pct']} must be a number from 0 to 100.")
    return result


def suggest_dmarc(domain: str, report_address: Optional[str] = None) -> str:
    address = report_address or f"dmarc@{domain}"
    return f"v=DMARC1; p=none; rua=mailto:{address}"
