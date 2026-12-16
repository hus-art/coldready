# Security policy

## Supported versions

Only the latest release receives fixes.

## Reporting a vulnerability

Please do not open a public issue for security problems. Use GitHub's private reporting instead: go to the **Security** tab of this repository and click **Report a vulnerability**.

You will get a reply within 7 days. Once a fix is ready, it will be released with credit to you, unless you prefer not to be named.

## What coldready does with your data

`coldready` only makes DNS queries, plus HTTP requests when you use `--check-redirect` or `--main-site`. It sends nothing anywhere else, stores nothing, and needs no API keys or credentials.
