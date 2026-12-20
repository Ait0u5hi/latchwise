# Contributing to latchwise

This repo follows the shared
[Ait0u5hi contribution standard](https://github.com/Ait0u5hi/gh-workflows/blob/main/docs/CONTRIBUTION-STANDARD.md):
Conventional Commits, one concern per PR, SHA-pinned Actions, cross-platform Python, contributor attribution and the
verification bar. Read that first. What follows is only what differs here.

## Build and test

```bash
make ci   # must be green before you open a PR
```

`make ci` is the one check: it builds a repo-local `.venv` from the hash-pinned `requirements-ci.txt` (Python 3.11 or
newer, wheels only), then runs the public-text check, the vendored-copy check, ruff, every test of the Python files
(including the example server against the conformance check) and the conformance check's own tests. GitHub Actions
runs the same `make ci` on every pull request, on Python 3.11 and 3.13, beside the shared checks from gh-workflows:
PR checks (title, body, attribution, cross-platform Python, required docs, documented commands), the public scan
(secrets and private names), the quality ratchet (report-only, against `.quality-baseline.json`), OSV, dependency
review and CodeQL.

## Changing a module

- A change to a rule starts in [docs/rules.md](docs/rules.md), then the code, then a test that fails before the change
  and passes after.
- Bump the module's `VERSION` and add a line to [CHANGELOG.md](CHANGELOG.md) naming the files it touches, so apps
  know which copies to update.
- Keep each module importable both as a plain file and inside a package: the `if __package__:` branch at the top of
  each file, never a fallback by name that could pick up another module.
- New dependencies need a strong reason. The hard parts stay in argon2-cffi, py_webauthn, Authlib and joserfc.

## Tests

Tests bind 127.0.0.1 only and never touch your home folder. `python/latchwise/testing/` holds a software passkey and a
stand-in OpenID Connect server, so no test needs a browser or a network.

## Pull requests

Titles are Conventional Commits (`fix(accounts): ...`), 72 characters or fewer. The pull request template has six
sections; keep them all. Dependencies move by hand, after review: Dependabot only proposes GitHub Actions updates.

## Reporting a security issue

Do not open a public issue: see [SECURITY.md](SECURITY.md).

## Public text

Every file is written for an outside reader. `scripts/check_public_text.py` (a pinned copy of the shared check in
[gh-workflows](https://github.com/Ait0u5hi/gh-workflows)) refuses private names, machine paths and addresses, session
links and internal-voice phrases. A clone without the maintainer's private-name list runs it with
`git config publictext.names none`.
