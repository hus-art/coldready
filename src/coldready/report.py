"""Output formats: terminal text, JSON, Markdown and CSV."""

from __future__ import annotations

import csv
import io
import json
from typing import List

from .audit import CHECKS, ERROR, FAIL, INFO, PASS, WARN, DomainReport

_SYMBOL = {PASS: "ok", INFO: "ok", WARN: "warn", ERROR: "ERR", FAIL: "FAIL", None: "-"}
_MD_SYMBOL = {PASS: "✅", INFO: "✅", WARN: "⚠️", ERROR: "❔", FAIL: "❌", None: "–"}


def _columns(reports: List[DomainReport]) -> List[str]:
    return [c for c in CHECKS if c != "domain" and any(r.status_for(c) for r in reports)]


def to_text(reports: List[DomainReport]) -> str:
    cols = _columns(reports)
    headers = ["DOMAIN", "PROVIDER", *[c.upper() for c in cols], "VERDICT"]
    rows = [[r.domain, r.provider or "unknown", *[_SYMBOL[r.status_for(c)] for c in cols], r.verdict]
            for r in reports]
    widths = [max(len(str(x)) for x in col) for col in zip(headers, *rows)]
    line = lambda vals: "  ".join(str(v).ljust(w) for v, w in zip(vals, widths)).rstrip()  # noqa: E731
    out = [line(headers), line(["-" * w for w in widths]), *[line(r) for r in rows]]

    for r in reports:
        if not r.problems:
            continue
        out.append("")
        out.append(f"{r.domain}: {r.verdict}")
        for f in sorted(r.problems, key=lambda f: f.status != FAIL):
            out.append(f"  [{_SYMBOL[f.status]}] {f.check.upper()}: {f.message}")
            if f.fix:
                out.append(f"         fix: {f.fix}")

    ready = sum(r.verdict == "ready" for r in reports)
    warned = sum(r.verdict == "ready with warnings" for r in reports)
    failed = sum(r.verdict == "not ready" for r in reports)
    unknown = sum(r.verdict == "could not check" for r in reports)
    out.append("")
    summary = f"{len(reports)} domain(s): {ready} ready, {warned} ready with warnings, {failed} not ready"
    out.append(summary + (f", {unknown} could not be checked." if unknown else "."))
    return "\n".join(out)


def to_json(reports: List[DomainReport]) -> str:
    return json.dumps([r.to_dict() for r in reports], indent=2)


def to_markdown(reports: List[DomainReport]) -> str:
    cols = _columns(reports)
    out = ["# Sending domain audit", ""]
    out.append("| Domain | Provider | " + " | ".join(c.upper() for c in cols) + " | Verdict |")
    out.append("|" + "---|" * (len(cols) + 3))
    for r in reports:
        cells = [_MD_SYMBOL[r.status_for(c)] for c in cols]
        out.append(f"| {r.domain} | {r.provider or 'unknown'} | " + " | ".join(cells) + f" | {r.verdict} |")
    for r in reports:
        if not r.problems:
            continue
        out += ["", f"## {r.domain}", ""]
        for f in sorted(r.problems, key=lambda f: f.status != FAIL):
            out.append(f"- {_MD_SYMBOL[f.status]} **{f.check.upper()}**: {f.message}")
            if f.fix:
                out.append(f"  - Fix: `{f.fix}`")
    return "\n".join(out) + "\n"


def to_csv(reports: List[DomainReport]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["domain", "provider", "verdict", *CHECKS[1:], "issues", "fixes"])
    for r in reports:
        writer.writerow([
            r.domain,
            r.provider or "",
            r.verdict,
            *[r.status_for(c) or "" for c in CHECKS[1:]],
            " | ".join(f"{f.check}: {f.message}" for f in r.problems),
            " | ".join(f.fix for f in r.problems if f.fix),
        ])
    return buf.getvalue()


FORMATTERS = {"text": to_text, "json": to_json, "markdown": to_markdown, "md": to_markdown, "csv": to_csv}
