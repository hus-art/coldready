"""Mailbox providers that cold email senders commonly use.

Each entry says how to recognise the provider (MX hosts, SPF includes), which
DKIM selectors it publishes by default and what the correct records look like.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional, Sequence, Tuple


@dataclass(frozen=True)
class Provider:
    key: str
    name: str
    mx_suffixes: Tuple[str, ...]
    spf_includes: Tuple[str, ...]
    dkim_selectors: Tuple[str, ...] = ()
    dkim_help: str = ""
    mx_help: str = ""
    aliases: Tuple[str, ...] = field(default_factory=tuple)

    @property
    def spf_include(self) -> str:
        return self.spf_includes[0]


GOOGLE = Provider(
    key="google",
    name="Google Workspace",
    mx_suffixes=("google.com", "googlemail.com"),
    spf_includes=("_spf.google.com",),
    dkim_selectors=("google",),
    dkim_help="Google Admin console > Apps > Google Workspace > Gmail > Authenticate email: "
    "generate a 2048-bit key, publish the TXT record at google._domainkey, then click Start authentication.",
    mx_help="Add Google Workspace MX: smtp.google.com (priority 1), as shown in the Admin console.",
    aliases=("gmail", "workspace", "gsuite", "g-suite"),
)

MICROSOFT = Provider(
    key="microsoft",
    name="Microsoft 365",
    mx_suffixes=("mail.protection.outlook.com", "mx.microsoft"),
    spf_includes=("spf.protection.outlook.com",),
    dkim_selectors=("selector1", "selector2"),
    dkim_help="Microsoft Defender portal > Email authentication settings > DKIM: publish the two CNAME "
    "records (selector1._domainkey and selector2._domainkey) shown for the domain, then enable signing.",
    mx_help="Add the MX record shown in Microsoft 365 admin center > Settings > Domains for this domain.",
    aliases=("m365", "office365", "o365", "outlook", "ms"),
)

ZOHO = Provider(
    key="zoho",
    name="Zoho Mail",
    mx_suffixes=("zoho.com", "zoho.eu", "zoho.in", "zoho.com.au", "zohomail.com"),
    spf_includes=("zohomail.com", "zoho.com", "zoho.eu", "zohomail.eu", "zoho.in", "zohomail.in"),
    dkim_selectors=(),
    dkim_help="Zoho Mail Admin Console > Domains > Email Configuration > DKIM: add a selector, "
    "publish its TXT record and verify. Pass that selector to coldready with --selector.",
    mx_help="Add the Zoho MX records shown in the Zoho Mail Admin Console for your data center.",
    aliases=(),
)

PROVIDERS: Tuple[Provider, ...] = (GOOGLE, MICROSOFT, ZOHO)

# Selectors tried when the provider is unknown or uses its own naming.
COMMON_SELECTORS: Tuple[str, ...] = (
    "google",
    "selector1",
    "selector2",
    "default",
    "dkim",
    "mail",
    "k1",
    "k2",
    "s1",
    "s2",
    "zmail",
    "zoho",
    "smtp",
    "key1",
)


def get_provider(value: Optional[str]) -> Optional[Provider]:
    if not value:
        return None
    value = value.strip().lower()
    for provider in PROVIDERS:
        if value == provider.key or value in provider.aliases:
            return provider
    return None


def _host_matches(host: str, suffix: str) -> bool:
    host = host.rstrip(".").lower()
    return host == suffix or host.endswith("." + suffix)


def provider_from_mx(hosts: Sequence[str]) -> Optional[Provider]:
    for provider in PROVIDERS:
        if any(_host_matches(h, s) for h in hosts for s in provider.mx_suffixes):
            return provider
    return None


def provider_from_spf(includes: Sequence[str]) -> List[Provider]:
    found = []
    for provider in PROVIDERS:
        if any(inc.lower() in provider.spf_includes for inc in includes):
            found.append(provider)
    return found
