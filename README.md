# latchwise

Sign-in that ships inside your app. Accounts, roles, invites, passkeys, backup codes and "Sign in with your
organization", as a few small files you copy in, with no login server to run beside them.

latchwise is for an app that people install and run themselves, such as a self-hosted tool, an internal
dashboard or an agent workspace, and that should not need a separate identity service to let a second person in.
It keeps the hard parts in well-known libraries (Argon2id hashing, WebAuthn, OpenID Connect) and adds the rules
around them: who may sign in, how, with which role, and what gets written down.

## What you get

- **The person running it needs no sign-in.** A request from the same user on the same machine, over loopback,
  is let in. Anything else signs in.
- **Local accounts.** The first admin comes from a one-time setup link printed where the app started. Admins
  invite others with a role, reset passwords, and delete or export an account.
- **Roles.** At least viewer, editor and admin (you name them), checked on every route. The last admin cannot be
  removed.
- **Passkeys.** Several per account, user verification always on.
- **Recovery without email.** Ten single-use backup codes per account, admin reset links, and a command-line reset
  for when nobody can sign in.
- **Organization sign-in.** Point the app at any OpenID Connect server (Entra ID, Okta, Google Workspace,
  authentik, Keycloak). Groups map to roles at each sign-in, and back-channel logout ends a person's sessions.
- **Agents.** Agent accounts sign in only with keys an admin issues: scoped to a role, with an expiry, revocable
  one by one.
- **An audit log.** One JSON line per sign-in, failure, role change, key and deletion, with account ids only, kept
  90 days.
- **A guess limit.** Wrong passwords, codes and links share one limit for the whole app (5 a minute, 30 an hour).

## How it works

You copy the files into your app and pin them by hash. There is no package to depend on at run time and no service
to keep up. Your app keeps its own screens, routes and look; latchwise does only the mechanics.

```
python/latchwise/
  app_gate.py   who is asking: the local user, a trusted proxy, or someone who must sign in;
                request checks, security headers, the guess limit       (needs argon2-cffi)
  accounts.py   accounts, roles, sessions, invites, resets, backup codes, agent keys
  audit.py      the audit log                                            (standard library only)
  passkeys.py   passkeys                                                 (needs webauthn)
  oidc.py       organization sign-in over OpenID Connect                 (needs authlib)
```

| Part | Who writes it |
| --- | --- |
| Password hashing (Argon2id) | [argon2-cffi](https://github.com/hynek/argon2-cffi) |
| Passkey checks (WebAuthn) | [py_webauthn](https://github.com/duo-labs/py_webauthn) |
| OpenID Connect: PKCE, ID token checks | [Authlib](https://github.com/authlib/authlib) and [joserfc](https://github.com/authlib/joserfc) |
| Accounts, roles, invites, resets, backup codes, sessions, keys, audit log, the guess limit | latchwise |

## Quick start (Python)

Python 3.11 or newer, on Linux or macOS, on the standard library's `http.server` or any framework that hands you the
peer address, the headers and the body. The local-user check reads `/proc/net/tcp`, so on macOS everyone signs in.
Windows is not supported: the audit log locks its file with `fcntl`.

```bash
mkdir -p myapp/gate && touch myapp/gate/__init__.py
cp latchwise/python/latchwise/{app_gate,accounts,audit}.py myapp/gate/
sha256sum myapp/gate/*.py > myapp/gate/vendored.sha256   # check it in CI: sha256sum -c
pip install argon2-cffi
```

```python
from myapp.gate.accounts import Accounts
from myapp.gate.audit import AuditLog

accounts = Accounts(state / "accounts.db", AuditLog(state / "audit.log"), roles=("viewer", "editor", "admin"))
if not accounts.has_accounts():
    print(f"Open http://localhost:8080/#setup={accounts.open_setup()} to make the first account")

who = accounts.who(request.headers.get("Cookie"))   # a signed-in person, or None
accounts.require(who, "editor")                      # raises Refused below that role
```

The two example servers in `python/examples/` are complete, runnable apps: start from their handlers. Run them with
the module files on the path:

```bash
PYTHONPATH=python/latchwise python3 python/examples/example_accounts_server.py --port 8798 --state-dir ./state
```
[Getting started](docs/getting-started.md) walks through wiring one in.

## Check your app

`conformance/sign_in_check.py` drives a running app over HTTP, as a stranger would, and names the rule each check
tests. It works for an app in any language:

```bash
python3 conformance/sign_in_check.py --base http://127.0.0.1:8080 --protected /api/things --password-env PAGE_PASSWORD
```

See [Conformance](docs/conformance.md).

## Documentation

- [Rules](docs/rules.md): every rule (SI-1 to SI-25) and the standards behind them
- [Getting started](docs/getting-started.md): copy, pin and wire the files into an app
- [Local accounts](docs/accounts.md): setup, invites, roles, recovery, agents, the audit log
- [Passkeys and organization sign-in](docs/passkeys-and-org-login.md)
- [Conformance](docs/conformance.md): the black-box check and what it covers

## Status

| Language | State |
| --- | --- |
| Python | Ready: 100 tests and the conformance check pass. [skill-hall](https://github.com/Ait0u5hi/skill-hall) carries a copy |
| Rust | Planned, on argon2, webauthn-rs and openidconnect |
| Go, TypeScript | When an app needs them; [the rules](docs/rules.md#libraries) name the libraries |

Nothing here is a hosted service or a certified product. See [SECURITY.md](SECURITY.md) to report a problem.

## License

[Apache License 2.0](LICENSE).
