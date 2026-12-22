# Changelog

Each module carries its own `VERSION`. A change lists the files it touches, so an app knows which copies to update.

## Unreleased

- `oidc.py` 2.1.0: `sign_out()` ends the session here and returns the issuer's sign-out URL with the session's ID
  token as `id_token_hint`, so signing out of the app also signs the person out of the organization's login server.
  The ID token is held in memory beside its session for that (SI-15). Back-channel logout now also ends sessions by
  the issuer's `sid`, and a sign-in that finishes just after its `sid` was logged out is refused. A logout token
  must carry `exp` (Back-Channel Logout 1.0, 2.4). `end_session_url()` takes an optional `id_token`.
- First version in this repository. The Python files and their tests move here unchanged in behaviour:
  `app_gate.py` 2.0.0, `accounts.py` 2.1.1, `audit.py` 2.0.0, `passkeys.py` 2.0.0, `oidc.py` 2.0.0. Only their
  docstrings change, to point at the docs here.
- The black-box conformance check (`conformance/sign_in_check.py`) and its tests.
- Repository files from the shared standard: code of conduct, security policy, issue templates, code owners, notice.
- Docs: the rules, getting started, local accounts, passkeys and organization sign-in, conformance.
