# Notes for coding agents

- Source is in `src/coldready/`. Each check has its own module (`spf.py`, `dkim.py`, `dmarc.py`, `redirect.py`); `audit.py` turns results into findings; `report.py` formats them; `cli.py` is the command line.
- Every DNS call goes through a resolver object with `txt()`, `mx()` and `exists()`. Tests pass `FakeResolver` from `resolver.py`; never make real network calls in tests.
- A finding is `(check, status, message, fix)`. Status is `pass`, `info`, `warn` or `fail`. Messages are plain English for non-experts; `fix` holds an exact record or an exact place to click.
- Run `pytest` before finishing. Add tests for both the passing and failing case of any new check.
- Update `CHANGELOG.md` under "Unreleased".
