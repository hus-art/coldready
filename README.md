# coldready

Check whether your cold email sending domains are ready to send.

`coldready` audits a batch of sending domains in one command: MX, SPF, DKIM, DMARC and website forwarding. For every problem it prints the exact DNS record to add or replace. It knows the setups cold email teams use most (Google Workspace, Microsoft 365, Zoho), so it can catch mistakes a generic checker misses. One example is Microsoft 365 mailboxes on a domain whose SPF record was copied from a Google setup.

It runs as a command-line tool, a Python library, or an **agent skill** that Claude Code, Codex and other coding agents can use to audit domains and write the fix list for you.

```text
$ coldready getexample.com tryexample.com examplehq.com

DOMAIN          PROVIDER          MX  SPF   DKIM  DMARC  VERDICT
--------------  ----------------  --  ----  ----  -----  -------------------
getexample.com  Google Workspace  ok  ok    ok    ok     ready
tryexample.com  Google Workspace  ok  ok    warn  warn   ready with warnings
examplehq.com   Microsoft 365     ok  FAIL  warn  FAIL   not ready

tryexample.com: ready with warnings
  [warn] DKIM: DKIM selector 'google' uses a 1024-bit key. 2048-bit is the current standard.
         fix: Generate a 2048-bit key with your provider and replace the record.
  [warn] DMARC: DMARC has no rua= address, so you get no reports about who sends as you.
         fix: Add rua, for example: v=DMARC1; p=none; rua=mailto:dmarc@tryexample.com

examplehq.com: not ready
  [FAIL] SPF: 2 SPF records found. Only one is allowed, so SPF fails everywhere.
         fix: Replace them with one TXT record: v=spf1 include:spf.protection.outlook.com include:_spf.google.com include:sendgrid.net ~all
  [FAIL] DMARC: No DMARC record. Gmail and Yahoo require DMARC from bulk senders, and domains without it are trusted less.
         fix: Add TXT at _dmarc.examplehq.com: v=DMARC1; p=none; rua=mailto:dmarc@examplehq.com
  [warn] DKIM: No DKIM key at selector1._domainkey, selector2._domainkey, the Microsoft 365 default. Either DKIM is not set up yet, or it uses a custom selector: rerun with --selector NAME to check it.
         fix: Microsoft Defender portal > Email authentication settings > DKIM: publish the two CNAME records ...

3 domain(s): 1 ready, 1 ready with warnings, 1 not ready.
```

(This output comes from `examples/offline_demo.py`, which uses made-up DNS data.)

## Why

Outbound teams set up sending domains in batches, often 5 to 50 at a time, across more than one mailbox provider. Mistakes made at setup are common and quiet:

- two SPF records after adding a second tool, which breaks SPF completely
- SPF that does not include the mailbox provider the domain actually uses
- DKIM never switched on in the admin console
- no DMARC record, or one with no reporting address
- a sending domain that shows a parked page instead of forwarding to the main site

Each problem hurts inbox placement, and you usually find out only after a campaign underperforms. `coldready` checks the whole batch before warm-up starts, and again whenever something changes.

## Install

```bash
pip install git+https://github.com/hus-art/coldready
# to read .xlsx domain plans as well:
pip install "coldready[xlsx] @ git+https://github.com/hus-art/coldready"
```

Requires Python 3.10+. The only required dependency is [dnspython](https://www.dnspython.org/).

## Usage

```bash
coldready getacme.com tryacme.com                  # check domains
coldready -f domains.txt                           # one domain per line, # for comments
coldready -f plan.xlsx                             # reads the "Domain" column
coldready -f domains.csv --provider google         # force the provider instead of detecting it
coldready getacme.com --main-site acme.com         # also check forwarding to the main site
coldready getacme.com -s mykey                     # also check a custom DKIM selector
coldready -f domains.txt -o markdown > audit.md    # text, json, markdown or csv output
```

| Option | Meaning |
|---|---|
| `-f, --file` | Read domains from `.txt`, `.csv` or `.xlsx` (a `Domain` column; a `Domains` sheet is used first). |
| `-p, --provider` | `auto` (default), `google`, `microsoft` or `zoho`. Auto-detection uses MX, then SPF. |
| `-s, --selector` | Extra DKIM selector to look up. Repeatable. |
| `-o, --format` | `text`, `json`, `markdown`, `csv`. |
| `--check-redirect` / `--main-site` | Check that each domain's website forwards to your main site. |
| `--dmarc-rua` | Report address used in suggested DMARC records. |
| `--nameserver` | DNS server to query, for example `1.1.1.1`. Repeatable. |
| `--strict` | Exit with code 1 on warnings too, not only failures. |

**Exit codes:** `0` no failures, `1` at least one failure or unreachable lookup (or any warning with `--strict`), `2` usage error. This makes it usable in CI or a scheduled job.

## What it checks

| Check | Fails when | Warns when |
|---|---|---|
| Domain | domain does not exist in DNS | – |
| MX | no MX records (replies bounce) | – |
| SPF | missing; more than one record; more than 10 DNS lookups; `+all`; include points to a domain with no SPF; include loop; mailbox provider missing from SPF | 8–10 lookups; `?all`; no `all`; `ptr` used |
| DKIM | a selector you named with `--selector` is missing; empty (revoked) key; unreadable key; RSA key under 1024 bits | 1024-bit key; provider's default selector missing; no key found at common selectors |
| DMARC | missing; more than one record; invalid `p=`, `rua` or `pct` | no `rua` reporting address |
| Redirect (optional) | – | website does not load, does not forward, or forwards to the wrong site |

If DNS lookups time out, or the resolver answers abnormally (for example it says even `.com` does not exist), the domain is reported as **could not check**, never as passing or failing.

SPF lookups are counted recursively through every `include` and `redirect`, the same way receivers count them.

## Use it from Python

```python
from coldready import AuditOptions, audit_domains

reports = audit_domains(["getacme.com", "tryacme.com"], options=AuditOptions(main_site="acme.com"))
for report in reports:
    print(report.domain, report.verdict)
    for finding in report.problems:
        print(" ", finding.check, finding.status, finding.message, finding.fix)
```

## Use it with AI coding agents

`skills/cold-domain-audit/` is an agent skill in the open `SKILL.md` format. It tells an agent when to run `coldready`, how to read the JSON output, and how to turn it into a registrar-ready list of DNS changes for each domain.

Copy the folder into your agent's skills directory, for example:

```bash
cp -r skills/cold-domain-audit ~/.claude/skills/      # Claude Code
cp -r skills/cold-domain-audit ~/.codex/skills/       # Codex
```

Then ask: *"Audit my sending domains in domains.txt and tell me exactly what to change in DNS."*

## Limits (v0.1)

- DKIM selectors cannot be listed through DNS. `coldready` tries the provider's default selectors plus common ones; pass custom ones with `--selector`.
- DMARC is checked at the domain itself. Inheriting a policy from a parent domain is not evaluated yet.
- No blocklist checks yet (see roadmap).
- The redirect check makes a normal HTTP request to the domain.

## Roadmap

- DNS blocklist checks for sending domains
- Custom tracking domain (CNAME) checks
- Watch mode that compares today's results with the last run and reports changes
- More providers

Ideas and bug reports are welcome in [issues](https://github.com/hus-art/coldready/issues).

## Development

```bash
git clone https://github.com/hus-art/coldready && cd coldready
pip install -e ".[dev]"
pytest
python examples/offline_demo.py
```

Tests use an in-memory DNS resolver, so they run offline. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT. See [LICENSE](LICENSE).
