<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/banner-dark.png">
    <img src="docs/assets/banner-light.png" width="760" alt="latchwise: sign-in that ships inside your app.">
  </picture>
</p>

<p align="center">
  <a href="#quick-start"><strong>Quick start</strong></a> ·
  <a href="#features"><strong>Features</strong></a> ·
  <a href="#works-with"><strong>Works with</strong></a> ·
  <a href="#documentation"><strong>Docs</strong></a> ·
  <a href="#faq"><strong>FAQ</strong></a>
</p>

<p align="center">
  <a href="https://github.com/Ait0u5hi/latchwise/actions/workflows/ci.yml"><img src="https://github.com/Ait0u5hi/latchwise/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI status"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/Ait0u5hi/latchwise"><img src="https://api.scorecard.dev/projects/github.com/Ait0u5hi/latchwise/badge" alt="OpenSSF Scorecard"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue" alt="Apache 2.0 license"></a>
  <img src="https://img.shields.io/badge/python-3.11%2B-blue" alt="Python 3.11 or newer">
  <img src="https://img.shields.io/badge/status-pre--release-orange" alt="Pre-release: no tagged version yet">
</p>

<br/>

**Letting a second person into your app shouldn't mean running a login server beside it.**

latchwise is sign-in that ships inside your app: accounts, roles, invites, passkeys, backup codes and "Sign in with
your organization", as a few small files you copy in. There is no login server to run and no package to depend on at
run time. The hard parts stay in well-known libraries (Argon2id hashing, WebAuthn, OpenID Connect); latchwise adds the
rules around them: who may sign in, how, with which role, and what gets written down.

| | Step | What happens |
| --- | --- | --- |
| **01** | **Copy the files in** | Put the modules you need in your app and pin them by hash, so CI notices any change. |
| **02** | **Wire your routes** | Your app keeps its own screens and look. It asks latchwise who is calling and whether their role is enough. |
| **03** | **Check it from outside** | The conformance check drives your running app as a stranger would and names the rule behind each check. |

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/how-it-fits-dark.png">
    <img src="docs/assets/how-it-fits-light.png" width="900" alt="Your app calls latchwise, copied in and pinned by hash, which calls argon2-cffi, py_webauthn, Authlib and joserfc. No login server to run.">
  </picture>
</p>

## latchwise is for you if

- ✅ You ship an app **people install and run themselves**: a self-hosted tool, an internal dashboard, an agent workspace
- ✅ The person running it should **get straight in**, and everyone else should sign in
- ✅ You want **roles, invites and recovery** without standing up a separate identity server
- ✅ Some of your users will want **"Sign in with your organization"** through their own OpenID Connect server
- ✅ **Agents** need their own keys, scoped and revocable, not a shared password
- ✅ You want **written rules and a check you can run**, not only code you have to trust

## Features

<table>
<tr>
<td width="33%" valign="top">
<h3>🏠 The local user gets in</h3>
A request from the same user on the same machine, over loopback, is let in. Anything else signs in.
<a href="docs/rules.md#the-local-user-and-binding">Rules</a>
</td>
<td width="33%" valign="top">
<h3>👤 Accounts and roles</h3>
The first admin comes from a one-time setup link. Admins invite with a role, reset passwords, and delete or export an account. The last admin cannot be removed.
<a href="docs/accounts.md">Accounts</a>
</td>
<td width="33%" valign="top">
<h3>🔑 Passkeys</h3>
Several per account, with user verification always on, checked by py_webauthn.
<a href="docs/passkeys-and-org-login.md">Passkeys</a>
</td>
</tr>
<tr>
<td valign="top">
<h3>🛟 Recovery without email</h3>
Ten single-use backup codes per account, admin reset links, and a command-line reset for when nobody can sign in.
<a href="docs/accounts.md">Recovery</a>
</td>
<td valign="top">
<h3>🏢 Organization sign-in</h3>
Any OpenID Connect server. Groups map to roles at each sign-in, and back-channel logout ends a person's sessions.
<a href="docs/passkeys-and-org-login.md">Organization sign-in</a>
</td>
<td valign="top">
<h3>🤖 Agent keys</h3>
Agent accounts sign in only with keys an admin issues: scoped to a role, with an expiry, revocable one by one.
<a href="docs/rules.md#agents-machines-and-secrets">Agents</a>
</td>
</tr>
<tr>
<td valign="top">
<h3>📜 An audit log</h3>
One JSON line per sign-in, failure, role change, key and deletion, with account ids only, kept 90 days.
<a href="docs/accounts.md">Audit log</a>
</td>
<td valign="top">
<h3>🚦 A guess limit</h3>
Wrong passwords, codes and links share one limit for the whole app: 5 a minute, 30 an hour.
<a href="docs/rules.md#passwords">Rules</a>
</td>
<td valign="top">
<h3>✅ A conformance check</h3>
A black-box check over HTTP that works on an app in any language, each line tied to a rule from SI-1 to SI-25.
<a href="docs/conformance.md">Conformance</a>
</td>
</tr>
</table>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/conformance-dark.png">
    <img src="docs/assets/conformance-light.png" width="900" alt="The conformance check against the example server: 47 passed, 0 failed, 1 skipped, each line naming its rule.">
  </picture>
  <br/><sub>A real run against the example server in <code>python/examples/</code>, shortened to the first line of each rule.</sub>
</p>

## Quick start

Python 3.11 or newer, on Linux or macOS, on the standard library's `http.server` or any framework that hands you the
peer address, the headers and the body. The local-user check reads `/proc/net/tcp`, so on macOS everyone signs in.
Windows is not supported: the audit log locks its file with `fcntl`.

**1. Copy the files in and pin them.**

```bash
mkdir -p myapp/gate && touch myapp/gate/__init__.py
cp latchwise/python/latchwise/{app_gate,accounts,audit}.py myapp/gate/
sha256sum myapp/gate/*.py > myapp/gate/vendored.sha256   # check it in CI: sha256sum -c
pip install argon2-cffi
```

**2. Wire your routes.**

```python
from myapp.gate.accounts import Accounts
from myapp.gate.audit import AuditLog

accounts = Accounts(state / "accounts.db", AuditLog(state / "audit.log"), roles=("viewer", "editor", "admin"))
if not accounts.has_accounts():
    print(f"Open http://localhost:8080/#setup={accounts.open_setup()} to make the first account")

who = accounts.who(request.headers.get("Cookie"))   # a signed-in person, or None
accounts.require(who, "editor")                      # raises Refused below that role
```

**3. Check it from outside.** The two servers in `python/examples/` are complete, runnable apps: start from their
handlers. This runs the smaller one with a page password and points the check at it:

```bash
export PYTHONPATH=python/latchwise PAGE_PASSWORD='pick a long one'
python3 -c 'import os, app_gate; from pathlib import Path; app_gate.write_password(Path("page-password"), os.environ["PAGE_PASSWORD"])'
python3 python/examples/example_server.py --port 8799 --password-file ./page-password &
python3 conformance/sign_in_check.py --base http://127.0.0.1:8799 --protected /api/state --password-env PAGE_PASSWORD
```

[Getting started](docs/getting-started.md) walks through wiring one in, and [Conformance](docs/conformance.md) covers
every flag of the check.

## Works with

| | |
| --- | --- |
| **Web servers** | The standard library's `http.server`, or any framework that hands you the peer address, the headers and the body |
| **Organization sign-in** | Any OpenID Connect server: Entra ID, Okta, Google Workspace, authentik, Keycloak |
| **The conformance check** | Any app that speaks HTTP, in any language |
| **Operating systems** | Linux; macOS without the local-user check; not Windows |

| Part | Who writes it |
| --- | --- |
| Password hashing (Argon2id) | [argon2-cffi](https://github.com/hynek/argon2-cffi) |
| Passkey checks (WebAuthn) | [py_webauthn](https://github.com/duo-labs/py_webauthn) |
| OpenID Connect: PKCE, ID token checks | [Authlib](https://github.com/authlib/authlib) and [joserfc](https://github.com/authlib/joserfc) |
| Accounts, roles, invites, resets, backup codes, sessions, keys, audit log, the guess limit | latchwise |

## What latchwise is not

- **Not a login server.** It runs inside your app; there is nothing else to deploy, back up or patch.
- **Not a hosted service or a certified product.** Nobody runs it for you, and no auditor has signed it off. It
  does come with [compliance evidence](docs/compliance/README.md) you can use in your own audit.
- **Not a package yet.** You copy the files in and pin them by hash; there is nothing on PyPI.
- **Not your screens.** latchwise does the mechanics; your app draws the sign-in, setup and account pages.

## FAQ

<details>
<summary><strong>Why copy files instead of installing a package?</strong></summary>

So your app has no dependency on this repository at run time, and nothing changes underneath it. You pin the files by
hash (`sha256sum -c` in CI), can read every line you ship, and take an update only when you copy it in on purpose.
</details>

<details>
<summary><strong>How is this different from Keycloak, authentik or a hosted identity service?</strong></summary>

Those are servers you run, or pay for, beside your app. latchwise is for apps where that is too much: something people
install themselves, where a second person should be able to sign in on day one. When someone already has an identity
server, latchwise signs people in through it over OpenID Connect.
</details>

<details>
<summary><strong>Does the person running the app need a password?</strong></summary>

No. A request from the same user on the same machine, over loopback, is let in as the local user. Everyone else signs
in. See [the local user and binding](docs/rules.md#the-local-user-and-binding).
</details>

<details>
<summary><strong>Is it free?</strong></summary>

Yes. latchwise is open source under the Apache License 2.0.
</details>

## Status

| Language | State |
| --- | --- |
| Python | Ready: 100 tests and the conformance check pass. [skill-hall](https://github.com/Ait0u5hi/skill-hall) carries a copy |
| Rust | Planned, on argon2, webauthn-rs and openidconnect |
| Go, TypeScript | When an app needs them; [the rules](docs/rules.md#libraries) name the libraries |

No version is tagged yet. See [CHANGELOG.md](CHANGELOG.md).

## Documentation

- [Rules](docs/rules.md): every rule (SI-1 to SI-25) and the standards behind them
- [Getting started](docs/getting-started.md): copy, pin and wire the files into an app
- [Local accounts](docs/accounts.md): setup, invites, roles, recovery, agents, the audit log
- [Passkeys and organization sign-in](docs/passkeys-and-org-login.md)
- [Conformance](docs/conformance.md): the black-box check and what it covers
- [Compliance evidence](docs/compliance/README.md): the OWASP ASVS and NIST 800-63B map, signed releases, and how to
  use them in a SOC 2 or ISO 27001 audit

## Contributing

`make ci` runs every check that pull requests run. See [CONTRIBUTING](CONTRIBUTING.md) for the development setup,
[SECURITY](SECURITY.md) to report a security problem, and the [Code of Conduct](CODE_OF_CONDUCT.md).

## License

Apache License 2.0: see [LICENSE](LICENSE) and [NOTICE](NOTICE).
