# Changelog

Each module carries its own `VERSION`. A change lists the files it touches, so an app knows which copies to update.

## Unreleased

- First version in this repository. The Python files and their tests move here unchanged in behaviour:
  `app_gate.py` 2.0.0, `accounts.py` 2.1.1, `audit.py` 2.0.0, `passkeys.py` 2.0.0, `oidc.py` 2.0.0. Only their
  docstrings change, to point at the docs here.
- The black-box conformance check (`conformance/sign_in_check.py`) and its tests.
- Repository files from the shared standard: code of conduct, security policy, issue templates, code owners, notice.
- Docs: the rules, getting started, local accounts, passkeys and organization sign-in, conformance.
