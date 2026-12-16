"""Run every check on a sending domain and turn the results into findings."""

from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence

from . import dkim as dkim_mod
from . import dmarc as dmarc_mod
from . import redirect as redirect_mod
from . import spf as spf_mod
from .providers import COMMON_SELECTORS, Provider, get_provider, provider_from_mx, provider_from_spf
from .resolver import DNSLookupError, Resolver

PASS, INFO, WARN, ERROR, FAIL = "pass", "info", "warn", "error", "fail"
CHECKS = ("domain", "mx", "spf", "dkim", "dmarc", "redirect")
_RANK = {PASS: 0, INFO: 0, WARN: 1, ERROR: 2, FAIL: 3}
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)([a-z0-9-]{1,63}(?<!-)\.)+[a-z][a-z0-9-]{0,62}$")


@dataclass
class Finding:
    check: str
    status: str
    message: str
    fix: Optional[str] = None


@dataclass
class AuditOptions:
    provider: Optional[str] = None
    selectors: Sequence[str] = ()
    check_redirect: bool = False
    main_site: Optional[str] = None
    dmarc_report_address: Optional[str] = None
    redirect_timeout: float = 8.0
    fetch: Optional[Callable[[str, float], str]] = None


@dataclass
class DomainReport:
    domain: str
    provider: Optional[str] = None
    findings: List[Finding] = field(default_factory=list)
    details: Dict[str, Any] = field(default_factory=dict)

    def add(self, check: str, status: str, message: str, fix: Optional[str] = None) -> None:
        self.findings.append(Finding(check, status, message, fix))

    def status_for(self, check: str) -> Optional[str]:
        statuses = [f.status for f in self.findings if f.check == check]
        if not statuses:
            return None
        return max(statuses, key=lambda s: _RANK[s])

    @property
    def verdict(self) -> str:
        ranks = [_RANK[f.status] for f in self.findings]
        worst = max(ranks) if ranks else 0
        return {0: "ready", 1: "ready with warnings", 2: "could not check", 3: "not ready"}[worst]

    @property
    def problems(self) -> List[Finding]:
        return [f for f in self.findings if f.status in (WARN, ERROR, FAIL)]

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["verdict"] = self.verdict
        data["summary"] = {c: self.status_for(c) for c in CHECKS if self.status_for(c)}
        return data


def normalize_domain(value: str) -> str:
    value = value.strip().lower()
    value = re.sub(r"^[a-z][a-z0-9+.-]*://", "", value)
    value = value.split("/")[0].split("?")[0].split("#")[0]
    value = value.split("@")[-1].split(":")[0].rstrip(".")
    if value.startswith("www."):
        value = value[4:]
    return value


def audit_domain(domain: str, resolver=None, options: Optional[AuditOptions] = None) -> DomainReport:
    resolver = resolver or Resolver()
    options = options or AuditOptions()
    domain = normalize_domain(domain)
    report = DomainReport(domain=domain)

    if not _DOMAIN_RE.match(domain):
        report.add("domain", FAIL, f"'{domain}' is not a valid domain name.")
        return report
    try:
        if not resolver.exists(domain):
            tld = domain.rsplit(".", 1)[-1]
            if not resolver.exists(tld):
                report.add("domain", ERROR, f"Your DNS resolver says even the .{tld} zone does not exist, so it "
                           "is not answering normally. Check your network, or rerun with --nameserver 1.1.1.1.")
                return report
            report.add("domain", FAIL, "The domain does not exist in DNS. It may be unregistered or expired.")
            return report
    except DNSLookupError as exc:
        report.add("domain", ERROR, f"Could not reach DNS for this domain ({exc}). Nothing else was checked; "
                   "rerun later or with --nameserver 1.1.1.1.")
        return report

    forced = get_provider(options.provider) if options.provider else None
    if options.provider and options.provider != "auto" and forced is None:
        report.add("domain", WARN, f"Unknown provider '{options.provider}'; detecting it from DNS instead.")

    mx_hosts = _check_mx(report, domain, resolver, forced)
    spf = _safe(report, "spf", lambda: spf_mod.check_spf(domain, resolver))

    provider = forced or provider_from_mx(mx_hosts)
    if provider is None and spf is not None:
        matches = provider_from_spf(spf.includes)
        provider = matches[0] if len(matches) == 1 else None
    report.provider = provider.name if provider else None

    if spf is not None:
        _judge_spf(report, spf, provider)
    _check_dkim(report, domain, resolver, provider, options.selectors)
    _check_dmarc(report, domain, resolver, options.dmarc_report_address)
    if options.check_redirect:
        _check_redirect(report, domain, options)
    return report


def audit_domains(
    domains: Iterable[str],
    resolver=None,
    options: Optional[AuditOptions] = None,
    workers: int = 8,
) -> List[DomainReport]:
    resolver = resolver or Resolver()
    unique: List[str] = []
    for d in domains:
        d = normalize_domain(d)
        if d and d not in unique:
            unique.append(d)
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        return list(pool.map(lambda d: audit_domain(d, resolver, options), unique))


def _safe(report: DomainReport, check: str, fn):
    try:
        return fn()
    except DNSLookupError as exc:
        report.add(check, ERROR, f"Could not check {check.upper()}: {exc}")
        return None


def _check_mx(report: DomainReport, domain: str, resolver, provider: Optional[Provider]) -> List[str]:
    records = _safe(report, "mx", lambda: resolver.mx(domain))
    if records is None:
        return []
    hosts = [h for _, h in records if h]
    report.details["mx"] = hosts
    if not hosts:
        fix = provider.mx_help if provider else "Add the MX records your mailbox provider gives you."
        report.add("mx", FAIL, "No MX records. Replies to this domain will bounce, and some receivers "
                   "distrust senders whose domain cannot receive mail.", fix)
    else:
        report.add("mx", PASS, "MX: " + ", ".join(hosts[:3]) + (" ..." if len(hosts) > 3 else ""))
    return hosts


def _judge_spf(report: DomainReport, spf: spf_mod.SpfResult, provider: Optional[Provider]) -> None:
    include = provider.spf_include if provider else None
    report.details["spf"] = {"record": spf.record, "lookups": spf.lookups, "includes": spf.includes}
    if not spf.found:
        fix = (f"Add TXT at {spf.domain}: {spf_mod.suggest_spf(None, include)}" if include
               else f"Add a TXT record at {spf.domain} that starts with v=spf1 and includes your mailbox provider.")
        report.add("spf", FAIL, "No SPF record. Receivers cannot tell which servers may send for this domain.", fix)
        return
    if spf.multiple:
        report.details["spf"]["records"] = spf.records
        report.add("spf", FAIL, f"{len(spf.records)} SPF records found. Only one is allowed, so SPF fails everywhere.",
                   f"Replace them with one TXT record: {spf_mod.merge_spf(spf.records, include)}")
        return

    before = len(report.findings)
    for error in spf.errors:
        report.add("spf", FAIL, error)
    for warning in spf.warnings:
        report.add("spf", WARN, warning)
    if spf.lookups > spf_mod.LOOKUP_LIMIT:
        report.add("spf", FAIL, f"SPF needs {spf.lookups} DNS lookups; the limit is 10, so SPF fails (permerror).",
                   "Remove includes for tools you no longer send from, or replace them with ip4:/ip6: ranges.")
    elif spf.lookups >= 8:
        report.add("spf", WARN, f"SPF uses {spf.lookups} of 10 DNS lookups. One more tool could break it.")

    q = spf.all_qualifier
    if q == "+":
        report.add("spf", FAIL, "SPF ends in +all, which lets any server on the internet send as this domain.",
                   f"Use: {spf_mod.suggest_spf(spf.record, include)}")
    elif q == "?":
        report.add("spf", WARN, "SPF ends in ?all (neutral), which protects nothing.",
                   f"Use: {spf_mod.suggest_spf(spf.record, include)}")
    elif q is None:
        report.add("spf", WARN, "SPF has no 'all' at the end, so unlisted senders are not flagged.",
                   f"Use: {spf_mod.suggest_spf(spf.record, include)}")

    if provider and not any(i in provider.spf_includes for i in spf.includes):
        report.add("spf", FAIL, f"MX points to {provider.name}, but SPF does not include {provider.spf_include}. "
                   "Mail sent from these mailboxes will fail SPF.",
                   f"Use: {spf_mod.suggest_spf(spf.record, provider.spf_include)}")
    if spf.uses_ptr:
        report.add("spf", WARN, "SPF uses the ptr mechanism, which is deprecated and ignored by some receivers.")

    if len(report.findings) == before:
        report.add("spf", PASS, f"SPF valid ({spf.lookups}/10 lookups, ends in {q}all).")


def _check_dkim(report: DomainReport, domain: str, resolver, provider: Optional[Provider],
                extra: Sequence[str]) -> None:
    expected = list(provider.dkim_selectors) if provider else []
    selectors = [*extra, *expected, *COMMON_SELECTORS]
    keys, errors = dkim_mod.find_keys(domain, resolver, selectors)
    report.details["dkim"] = [{"selector": k.selector, "bits": k.bits, "type": k.key_type} for k in keys]
    help_text = provider.dkim_help if provider else None
    if not keys:
        if errors:
            report.add("dkim", ERROR, "Could not check DKIM: " + errors[0])
        elif extra:
            names = ", ".join(f"{s}._domainkey" for s in extra)
            report.add("dkim", FAIL, f"No DKIM key at {names}, the selector(s) you gave. "
                       "Mail signed with that selector will fail DKIM.", help_text)
        elif expected:
            names = ", ".join(f"{s}._domainkey" for s in expected)
            report.add("dkim", WARN, f"No DKIM key at {names}, the {provider.name} default. Either DKIM is not "
                       "set up yet, or it uses a custom selector: rerun with --selector NAME to check it.", help_text)
        else:
            report.add("dkim", WARN, "No DKIM key found at common selectors. If your provider uses its own "
                       "selector, rerun with --selector NAME.", help_text)
        return
    for key in keys:
        label = f"DKIM selector '{key.selector}'"
        if key.revoked:
            report.add("dkim", FAIL, f"{label} has an empty key (revoked), so signatures fail.", help_text)
        elif key.error:
            report.add("dkim", FAIL, f"{label}: {key.error}", help_text)
        elif key.key_type == "rsa" and key.bits is not None and key.bits < 1024:
            report.add("dkim", FAIL, f"{label} uses a {key.bits}-bit key. Receivers reject keys under 1024 bits.",
                       "Generate a new 2048-bit key with your provider.")
        elif key.key_type == "rsa" and key.bits is not None and key.bits < 2048:
            report.add("dkim", WARN, f"{label} uses a {key.bits}-bit key. 2048-bit is the current standard.",
                       "Generate a 2048-bit key with your provider and replace the record.")
        else:
            size = f"{key.bits}-bit " if key.bits else ""
            report.add("dkim", PASS, f"{label} found ({size}{key.key_type}).")


def _check_dmarc(report: DomainReport, domain: str, resolver, report_address: Optional[str]) -> None:
    result = _safe(report, "dmarc", lambda: dmarc_mod.check_dmarc(domain, resolver))
    if result is None:
        return
    report.details["dmarc"] = {"record": result.record, "policy": result.policy}
    suggestion = dmarc_mod.suggest_dmarc(domain, report_address)
    if not result.found:
        report.add("dmarc", FAIL, "No DMARC record. Gmail and Yahoo require DMARC from bulk senders, and "
                   "domains without it are trusted less.", f"Add TXT at _dmarc.{domain}: {suggestion}")
        return
    if len(result.records) > 1:
        report.add("dmarc", FAIL, f"{len(result.records)} DMARC records found. Receivers ignore DMARC when "
                   "there is more than one.", f"Keep one TXT record at _dmarc.{domain}: {suggestion}")
        return
    for error in result.errors:
        report.add("dmarc", FAIL, error, f"Use: {suggestion}")
    if result.errors:
        return
    if not result.rua:
        report.add("dmarc", WARN, "DMARC has no rua= address, so you get no reports about who sends as you.",
                   f"Add rua, for example: {suggestion}")
    if result.pct < 100:
        report.add("dmarc", INFO, f"DMARC applies to {result.pct}% of mail (pct={result.pct}).")
    note = " (monitoring only, fine for sending domains)" if result.policy == "none" else ""
    report.add("dmarc", PASS, f"DMARC policy p={result.policy}{note}.")


def _check_redirect(report: DomainReport, domain: str, options: AuditOptions) -> None:
    result = redirect_mod.check_redirect(domain, options.redirect_timeout, options.fetch)
    report.details["redirect"] = {"final_url": result.final_url, "error": result.error}
    target = options.main_site or "your main website"
    fix = f"Forward {domain} (and www.{domain}) to {target} with a 301 redirect at your registrar."
    if result.error:
        report.add("redirect", WARN, f"The website at {domain} does not load ({result.error}).", fix)
    elif not result.redirects_away:
        report.add("redirect", WARN, f"{domain} does not forward to another site. Prospects who visit it "
                   "see a parked or empty page.", fix)
    elif options.main_site and not redirect_mod.same_site(result.final_host or "", options.main_site):
        report.add("redirect", WARN, f"{domain} forwards to {result.final_host}, not {options.main_site}.", fix)
    else:
        report.add("redirect", PASS, f"Forwards to {result.final_host}.")
