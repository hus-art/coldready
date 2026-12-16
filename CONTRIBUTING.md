# Contributing to coldready

Thanks for helping. Bug reports, provider knowledge and code are all welcome.

## Reporting a wrong result

The most useful issue says:

- the command you ran
- what `coldready` reported
- what you expected, and why (a link to provider documentation helps)

Please do not paste client domains or private DNS data into public issues. Swap in `example.com` names, or open the issue and ask to share details privately.

## Adding or fixing a provider

Provider details live in `src/coldready/providers.py`: MX host suffixes, SPF includes, default DKIM selectors and setup hints. Link the provider's official documentation in your pull request.

## Development setup

```bash
git clone https://github.com/hus-art/coldready && cd coldready
pip install -e ".[dev]"
pytest
```

Tests use `FakeResolver`, an in-memory DNS resolver, so they never touch the network. Every new check needs a test for the passing case and the failing case.

## Pull requests

- Keep each pull request to one change.
- Write messages for people who are not DNS experts: say what is wrong, why it matters for sending, and the exact fix.
- Run `pytest` before you open the pull request; CI runs it on Python 3.10 to 3.13.
- Add a line under "Unreleased" in `CHANGELOG.md`.

By contributing you agree that your work is released under the MIT License.
