"""Command line interface: coldready DOMAIN [DOMAIN ...] [options]."""

from __future__ import annotations

import argparse
import csv
import sys
from pathlib import Path
from typing import List, Optional, Sequence

from . import __version__
from .audit import ERROR, FAIL, WARN, AuditOptions, audit_domains
from .providers import PROVIDERS
from .report import FORMATTERS
from .resolver import Resolver

DOMAIN_HEADERS = ("domain", "domains", "sending domain", "website", "url")


def read_domains(path: str) -> List[str]:
    """Read domains from .txt (one per line), .csv or .xlsx (a 'Domain' column)."""
    p = Path(path)
    suffix = p.suffix.lower()
    if suffix == ".xlsx":
        return _read_xlsx(p)
    text = p.read_text(encoding="utf-8-sig")
    if suffix == ".csv" or ("," in text.splitlines()[0] if text.strip() else False):
        rows = list(csv.reader(text.splitlines()))
        if rows:
            header = [h.strip().lower() for h in rows[0]]
            for name in DOMAIN_HEADERS:
                if name in header:
                    i = header.index(name)
                    return [row[i].strip() for row in rows[1:] if len(row) > i and row[i].strip()]
            return [row[0].strip() for row in rows if row and row[0].strip() and "." in row[0]]
    out = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            out.append(line)
    return out


def _read_xlsx(path: Path) -> List[str]:
    try:
        from openpyxl import load_workbook
    except ImportError:
        raise SystemExit("Reading .xlsx needs openpyxl: pip install 'coldready[xlsx]'")
    wb = load_workbook(path, read_only=True, data_only=True)
    sheets = [wb["Domains"]] if "Domains" in wb.sheetnames else wb.worksheets
    for ws in sheets:
        rows = list(ws.iter_rows(values_only=True))
        for r, row in enumerate(rows[:20]):
            header = [str(c).strip().lower() if c is not None else "" for c in row]
            for name in DOMAIN_HEADERS:
                if name in header:
                    i = header.index(name)
                    return [str(x[i]).strip() for x in rows[r + 1 :]
                            if len(x) > i and x[i] and "." in str(x[i])]
    raise SystemExit(f"No 'Domain' column found in {path}.")


def build_parser() -> argparse.ArgumentParser:
    providers = ", ".join(p.key for p in PROVIDERS)
    parser = argparse.ArgumentParser(
        prog="coldready",
        description="Check whether cold email sending domains are ready to send: "
        "MX, SPF, DKIM, DMARC and website forwarding, with exact fixes.",
    )
    parser.add_argument("domains", nargs="*", help="domains to check")
    parser.add_argument("-f", "--file", action="append", default=[],
                        help="read domains from a .txt, .csv or .xlsx file (repeatable)")
    parser.add_argument("-p", "--provider", default="auto",
                        help=f"mailbox provider: auto (default), {providers}")
    parser.add_argument("-s", "--selector", action="append", default=[],
                        help="extra DKIM selector to check (repeatable)")
    parser.add_argument("-o", "--format", choices=sorted(FORMATTERS), default="text", help="output format")
    parser.add_argument("--check-redirect", action="store_true",
                        help="also check that each domain's website forwards to your main site")
    parser.add_argument("--main-site", help="main website the sending domains should forward to")
    parser.add_argument("--dmarc-rua", metavar="EMAIL", help="report address to use in suggested DMARC records")
    parser.add_argument("--nameserver", action="append", default=[], help="DNS server to query (repeatable)")
    parser.add_argument("--timeout", type=float, default=5.0, help="DNS timeout in seconds (default 5)")
    parser.add_argument("--workers", type=int, default=8, help="domains checked in parallel (default 8)")
    parser.add_argument("--strict", action="store_true", help="exit with code 1 on warnings too")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: Optional[Sequence[str]] = None, resolver=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    domains = list(args.domains)
    for path in args.file:
        try:
            domains += read_domains(path)
        except OSError as exc:
            parser.error(f"cannot read {path}: {exc}")
    if not domains:
        parser.error("give at least one domain, or --file")

    options = AuditOptions(
        provider=None if args.provider == "auto" else args.provider,
        selectors=args.selector,
        check_redirect=args.check_redirect or bool(args.main_site),
        main_site=args.main_site,
        dmarc_report_address=args.dmarc_rua,
    )
    resolver = resolver or Resolver(nameservers=args.nameserver or None, timeout=args.timeout)
    reports = audit_domains(domains, resolver, options, workers=args.workers)
    sys.stdout.write(FORMATTERS[args.format](reports).rstrip("\n") + "\n")

    statuses = {f.status for r in reports for f in r.findings}
    if FAIL in statuses or ERROR in statuses or (args.strict and WARN in statuses):
        return 1
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
