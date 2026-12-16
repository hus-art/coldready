"""SPF parsing and evaluation (RFC 7208), focused on what breaks cold email."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List, Optional, Set

from .resolver import DNSLookupError

LOOKUP_LIMIT = 10
MAX_DEPTH = 10
LOOKUP_MECHANISMS = {"include", "a", "mx", "ptr", "exists"}
KNOWN_MECHANISMS = LOOKUP_MECHANISMS | {"all", "ip4", "ip6"}
_SPF_RE = re.compile(r"^v=spf1(\s|$)", re.IGNORECASE)


def is_spf(record: str) -> bool:
    return bool(_SPF_RE.match(record.strip()))


@dataclass
class Term:
    kind: str  # "mechanism" or "modifier"
    name: str
    qualifier: str = "+"
    value: Optional[str] = None


def parse_terms(record: str) -> List[Term]:
    """Split an SPF record into mechanisms and modifiers."""
    terms: List[Term] = []
    for raw in record.strip().split()[1:]:
        low = raw.lower()
        eq, colon = low.find("="), low.find(":")
        if eq > 0 and (colon == -1 or eq < colon):
            terms.append(Term("modifier", low[:eq], value=raw[eq + 1 :]))
            continue
        qualifier = "+"
        if low[0] in "+-~?":
            qualifier, low, raw = low[0], low[1:], raw[1:]
        name = re.split(r"[:/]", low, maxsplit=1)[0]
        value = raw[len(name) + 1 :] if raw[len(name) : len(name) + 1] == ":" else None
        terms.append(Term("mechanism", name, qualifier, value))
    return terms


def _domain_part(value: Optional[str]) -> Optional[str]:
    if not value:
        return None
    return value.split("/")[0].strip().rstrip(".").lower() or None


@dataclass
class SpfResult:
    domain: str
    records: List[str] = field(default_factory=list)
    record: Optional[str] = None
    lookups: int = 0
    all_qualifier: Optional[str] = None
    includes: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    uses_ptr: bool = False

    @property
    def found(self) -> bool:
        return bool(self.records)

    @property
    def multiple(self) -> bool:
        return len(self.records) > 1


def check_spf(domain: str, resolver) -> SpfResult:
    result = SpfResult(domain=domain)
    result.records = [r for r in resolver.txt(domain) if is_spf(r)]
    if len(result.records) != 1:
        return result
    result.record = result.records[0]
    visited: Set[str] = {domain.lower()}
    result.all_qualifier = _walk(result.record, domain, resolver, result, visited, depth=0)
    return result


def _fetch_spf(target: str, resolver, result: SpfResult, via: str) -> Optional[str]:
    try:
        records = [r for r in resolver.txt(target) if is_spf(r)]
    except DNSLookupError as exc:
        result.errors.append(f"{via}:{target} could not be resolved ({exc}).")
        return None
    if not records:
        result.errors.append(f"{via}:{target} has no SPF record, so receivers treat your SPF as broken (permerror).")
        return None
    if len(records) > 1:
        result.errors.append(f"{via}:{target} publishes more than one SPF record (permerror).")
        return None
    return records[0]


def _walk(record: str, domain: str, resolver, result: SpfResult, visited: Set[str], depth: int) -> Optional[str]:
    """Count DNS lookups recursively. Returns the record's `all` qualifier."""
    if depth > MAX_DEPTH:
        result.errors.append("SPF include chain is nested too deeply.")
        return None
    all_qualifier: Optional[str] = None
    redirect: Optional[str] = None
    for term in parse_terms(record):
        if term.kind == "modifier":
            if term.name == "redirect":
                redirect = _domain_part(term.value)
                result.lookups += 1
            continue
        name = term.name
        if name not in KNOWN_MECHANISMS:
            result.errors.append(f"Unknown SPF mechanism '{name}' in the record for {domain}.")
            continue
        if name == "all":
            all_qualifier = term.qualifier
            continue
        if name in LOOKUP_MECHANISMS:
            result.lookups += 1
        if name == "ptr":
            result.uses_ptr = True
        if name == "include":
            target = _domain_part(term.value)
            if not target:
                result.errors.append(f"include without a domain in the record for {domain}.")
                continue
            result.includes.append(target)
            if "%" in target:
                result.warnings.append(f"include:{target} uses SPF macros; its lookups were not counted.")
                continue
            if target in visited:
                result.errors.append(f"include:{target} creates a loop.")
                continue
            visited.add(target)
            sub = _fetch_spf(target, resolver, result, "include")
            if sub:
                _walk(sub, target, resolver, result, visited, depth + 1)
    if redirect and all_qualifier is None:
        if redirect in visited:
            result.errors.append(f"redirect={redirect} creates a loop.")
        else:
            visited.add(redirect)
            sub = _fetch_spf(redirect, resolver, result, "redirect")
            if sub:
                result.includes.append(redirect)
                all_qualifier = _walk(sub, redirect, resolver, result, visited, depth + 1)
    return all_qualifier


_ALL_RE = re.compile(r"^[+\-~?]?all$", re.IGNORECASE)


def suggest_spf(existing: Optional[str], include: Optional[str] = None) -> str:
    """Return a corrected SPF record.

    Keeps every existing sender, adds `include` if given, turns `+all`, `?all`
    and a missing `all` into `~all`, and leaves `-all` alone.
    """
    if not existing:
        return f"v=spf1 include:{include} ~all" if include else "v=spf1 ~all"
    rest = existing.split()[1:]
    out = ["v=spf1"]
    if include and not any(p.lower().lstrip("+") == f"include:{include.lower()}" for p in rest):
        out.append(f"include:{include}")
    has_all = False
    for part in rest:
        if _ALL_RE.match(part):
            has_all = True
            part = "-all" if part.startswith("-") else "~all"
        out.append(part)
    if not has_all and not any(p.lower().startswith("redirect=") for p in rest):
        out.append("~all")
    return " ".join(out)


def merge_spf(records: List[str], include: Optional[str] = None) -> str:
    """Merge several SPF records into one, keeping every authorised sender."""
    seen: List[str] = []
    for record in records:
        for part in record.split()[1:]:
            if _ALL_RE.match(part):
                continue
            if part.lower() not in [s.lower() for s in seen]:
                seen.append(part)
    if include and f"include:{include}" not in [s.lower() for s in seen]:
        seen.insert(0, f"include:{include}")
    return " ".join(["v=spf1", *seen, "~all"])
