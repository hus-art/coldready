"""Check where a sending domain's website goes.

Secondary cold email domains should forward visitors to the main website, so a
prospect who types the domain lands somewhere real instead of a parked page.
"""

from __future__ import annotations

import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Callable, Optional
from urllib.parse import urlparse

USER_AGENT = "coldready (+https://github.com/hus-art/coldready)"


@dataclass
class RedirectResult:
    domain: str
    final_url: Optional[str] = None
    final_host: Optional[str] = None
    error: Optional[str] = None

    @property
    def redirects_away(self) -> bool:
        if not self.final_host:
            return False
        return _bare(self.final_host) != _bare(self.domain)


def _bare(host: str) -> str:
    host = host.lower().rstrip(".")
    return host[4:] if host.startswith("www.") else host


def _default_fetch(url: str, timeout: float) -> str:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310 (http/https only)
        return response.geturl()


def check_redirect(
    domain: str,
    timeout: float = 8.0,
    fetch: Optional[Callable[[str, float], str]] = None,
) -> RedirectResult:
    fetch = fetch or _default_fetch
    result = RedirectResult(domain=domain)
    last_error = None
    for scheme in ("https", "http"):
        try:
            final = fetch(f"{scheme}://{domain}", timeout)
        except urllib.error.HTTPError as exc:
            final = exc.geturl() if hasattr(exc, "geturl") else None
            if not final:
                last_error = f"HTTP {exc.code}"
                continue
        except Exception as exc:  # network errors, TLS errors, timeouts
            last_error = f"{exc.__class__.__name__}: {exc}"
            continue
        result.final_url = final
        result.final_host = urlparse(final).hostname
        return result
    result.error = last_error or "no response"
    return result


def same_site(host: str, main_site: str) -> bool:
    host, main_site = _bare(host), _bare(main_site)
    return host == main_site or host.endswith("." + main_site)
