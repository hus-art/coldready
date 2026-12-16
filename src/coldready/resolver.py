"""Small DNS layer so every check can run against a real or a fake resolver."""

from __future__ import annotations

from typing import Dict, Iterable, List, Optional, Sequence, Tuple

import dns.exception
import dns.resolver

FALLBACK_NAMESERVERS = ["1.1.1.1", "8.8.8.8"]


class DNSLookupError(Exception):
    """A lookup could not be completed (timeout, no nameservers, refused)."""


def normalize_name(name: str) -> str:
    return name.strip().rstrip(".").lower()


class Resolver:
    """Wrapper around dnspython that returns plain Python values.

    Missing names and missing records both return an empty list. Real failures
    (timeouts, servers that do not answer) raise DNSLookupError, so a check can
    tell "no record" apart from "could not check".
    """

    def __init__(self, nameservers: Optional[Sequence[str]] = None, timeout: float = 5.0):
        if nameservers:
            resolver = dns.resolver.Resolver(configure=False)
            resolver.nameservers = list(nameservers)
        else:
            try:
                resolver = dns.resolver.Resolver()
            except dns.resolver.NoResolverConfiguration:
                resolver = dns.resolver.Resolver(configure=False)
                resolver.nameservers = list(FALLBACK_NAMESERVERS)
        resolver.timeout = timeout
        resolver.lifetime = timeout * 2
        self._resolver = resolver

    def _query(self, name: str, rdtype: str):
        try:
            return self._resolver.resolve(normalize_name(name), rdtype)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return None
        except (dns.resolver.NoNameservers, dns.exception.Timeout, dns.resolver.LifetimeTimeout) as exc:
            raise DNSLookupError(f"{rdtype} lookup for {name} failed: {exc.__class__.__name__}") from exc

    def txt(self, name: str) -> List[str]:
        answer = self._query(name, "TXT")
        if answer is None:
            return []
        out = []
        for rdata in answer:
            out.append(b"".join(rdata.strings).decode("utf-8", errors="replace"))
        return out

    def mx(self, name: str) -> List[Tuple[int, str]]:
        answer = self._query(name, "MX")
        if answer is None:
            return []
        return sorted((int(r.preference), normalize_name(r.exchange.to_text())) for r in answer)

    def exists(self, name: str) -> bool:
        """True if the name exists in DNS (any of NS, SOA, A answers)."""
        try:
            self._resolver.resolve(normalize_name(name), "NS")
            return True
        except dns.resolver.NoAnswer:
            return True
        except dns.resolver.NXDOMAIN:
            return False
        except (dns.resolver.NoNameservers, dns.exception.Timeout, dns.resolver.LifetimeTimeout) as exc:
            raise DNSLookupError(f"NS lookup for {name} failed: {exc.__class__.__name__}") from exc


class FakeResolver:
    """In-memory resolver for tests and offline examples.

    records maps (rdtype, name) to answers: lists of strings for TXT,
    lists of (preference, host) for MX. Names in `nxdomain` do not exist.
    Names in `broken` raise DNSLookupError.
    """

    def __init__(
        self,
        records: Optional[Dict[Tuple[str, str], list]] = None,
        nxdomain: Iterable[str] = (),
        broken: Iterable[str] = (),
    ):
        self.records = {(t.upper(), normalize_name(n)): v for (t, n), v in (records or {}).items()}
        self.nxdomain = {normalize_name(n) for n in nxdomain}
        self.broken = {normalize_name(n) for n in broken}
        self.queries: List[Tuple[str, str]] = []

    def _get(self, rdtype: str, name: str) -> list:
        name = normalize_name(name)
        self.queries.append((rdtype, name))
        if name in self.broken:
            raise DNSLookupError(f"{rdtype} lookup for {name} failed: Timeout")
        return list(self.records.get((rdtype, name), []))

    def txt(self, name: str) -> List[str]:
        return self._get("TXT", name)

    def mx(self, name: str) -> List[Tuple[int, str]]:
        return sorted((int(p), normalize_name(h)) for p, h in self._get("MX", name))

    def exists(self, name: str) -> bool:
        name = normalize_name(name)
        if name in self.broken:
            raise DNSLookupError(f"NS lookup for {name} failed: Timeout")
        return name not in self.nxdomain
