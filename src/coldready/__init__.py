"""coldready: check whether cold email sending domains are ready to send."""

from __future__ import annotations

__version__ = "0.1.0"

from .audit import AuditOptions, DomainReport, Finding, audit_domain, audit_domains  # noqa: E402

__all__ = [
    "__version__",
    "AuditOptions",
    "DomainReport",
    "Finding",
    "audit_domain",
    "audit_domains",
]
