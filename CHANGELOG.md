# Changelog

All notable changes to this project are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-12-16

### Added
- Batch audit of sending domains: domain existence, MX, SPF, DKIM, DMARC.
- Recursive SPF lookup counting through `include` and `redirect`, with loop detection.
- Provider detection for Google Workspace, Microsoft 365 and Zoho Mail from MX and SPF.
- Provider-aware checks: SPF must include the provider the domain uses; a missing key at the provider's default DKIM selector is flagged.
- DKIM key size check for RSA keys (SubjectPublicKeyInfo and PKCS#1).
- Exact fix suggestions: merged SPF records, corrected `all`, starter DMARC records.
- Optional website forwarding check (`--check-redirect`, `--main-site`).
- Input from arguments, `.txt`, `.csv` and `.xlsx` files; output as text, JSON, Markdown or CSV.
- CI-friendly exit codes and `--strict`.
- `cold-domain-audit` agent skill.
- "Could not check" verdict when DNS lookups fail, so an unreachable resolver is never reported as a pass or a failure.
- CI on Python 3.10 to 3.13, plus a live check against public domains.
