---
name: cold-domain-audit
description: Audit cold email sending domains (MX, SPF, DKIM, DMARC, forwarding) with the coldready CLI and turn the results into an exact, registrar-ready list of DNS changes per domain. Use when someone asks to check, audit or troubleshoot sending domains, email authentication, deliverability setup, or wants to know if new domains are ready for warm-up.
---

# Cold domain audit

Runs `coldready` on a set of sending domains and gives back two things: which domains are ready to send, and exactly what to change in DNS for the rest.

## 1. Collect inputs

- **Domains.** A list in the message, a `.txt`/`.csv` file, or an `.xlsx` domain plan (any sheet with a `Domain` column). Required.
- **Main website** the sending domains should forward to, for example `acme.com`. Optional. If it is given, the forwarding check runs.
- **Mailbox provider** (`google`, `microsoft`, `zoho`). Optional; `coldready` detects it from MX.
- **Custom DKIM selector**, if the person knows one. Optional.

Ask only for the domains if they are missing. Use defaults for everything else.

## 2. Make sure the tool is installed

```bash
coldready --version || pip install git+https://github.com/hus-art/coldready
```

Add `"coldready[xlsx] @ git+https://github.com/hus-art/coldready"` when the input is an `.xlsx` file.

## 3. Run the audit

```bash
coldready <domains or -f FILE> [--main-site MAIN] [--provider P] [-s SELECTOR] -o json
```

Exit code 1 means at least one domain failed a check or could not be checked. That is an expected result, not a tool error. Exit code 2 is a usage error: fix the command and run again.

If any finding has status `error`, rerun once with `--nameserver 1.1.1.1`. If it still fails, report the domain as "could not check", never as passing.

## 4. Read the JSON

Each item has `domain`, `provider`, `verdict` (`ready`, `ready with warnings`, `could not check`, `not ready`), `summary` (worst status per check) and `findings` (`check`, `status`, `message`, `fix`).

- `fail` must be fixed before warm-up or sending.
- `warn` should be fixed, but does not block sending.
- `error` means the lookup failed, not that the record is wrong. Report it as "could not check".
- `pass` and `info` need no action.

## 5. Write the answer

Start with one line: how many domains are ready, ready with warnings, and not ready.

Then a summary table: domain, provider, MX, SPF, DKIM, DMARC, (redirect), verdict.

Then, for each domain that is not ready or has warnings, a DNS change table the person can copy into their registrar:

| Action | Type | Host / Name | Value |
|---|---|---|---|
| Replace | TXT | `@` | `v=spf1 include:_spf.google.com ~all` |
| Add | TXT | `_dmarc` | `v=DMARC1; p=none; rua=mailto:dmarc@getacme.com` |

Rules for this table:

- Take record values only from the `fix` field. Never invent a value.
- "Replace" when the fix says replace or when a record of that type already exists at that host; otherwise "Add".
- More than one SPF record: tell the person to delete all of them and add the single merged record.
- DKIM keys cannot be written by hand. Point to the `fix` text, which says where in the provider's admin console to generate the key, and remind them to click "start authentication" or "enable" afterwards.
- Forwarding problems are set at the registrar (a 301 forward), not as a DNS TXT record.

End with the order of work: SPF and MX, then DKIM, then DMARC, then forwarding. Tell them to rerun the audit after DNS changes propagate (usually minutes, sometimes up to 48 hours), and not to start warm-up until every domain shows `ready` or `ready with warnings`.

## Do not

- Do not mark a domain as passing when a lookup failed or timed out.
- Do not suggest `p=reject` for brand-new sending domains; `p=none` with a report address is the safe starting point.
- Do not change DNS or registrar settings yourself unless the person explicitly asks and gives you access.
