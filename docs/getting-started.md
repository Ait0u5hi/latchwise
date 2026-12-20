# Getting started (Python)

latchwise is copied into your app, not installed beside it. You get the exact code you reviewed, nothing changes
under you at run time, and your app has no dependency on this repository once it ships.

## 1. Pick the files

| You want | Copy | Install |
| --- | --- | --- |
| The local user plus one page password, or a trusted front door | `app_gate.py` | `argon2-cffi` |
| Local accounts, roles, invites, recovery, agent keys, the audit log | `app_gate.py`, `accounts.py`, `audit.py` | `argon2-cffi` |
| Passkeys | add `passkeys.py` | `webauthn>=3.1,<4` |
| Organization sign-in (OpenID Connect) | add `oidc.py` | `authlib>=1.9.12,<2`, `joserfc>=1.8,<2` |

The files import each other either as plain modules side by side (`vendor/app_gate.py`) or as a package of your own
(`myapp/gate/` with an `__init__.py`). Both work unchanged.

For tests, `python/latchwise/testing/` has a software passkey (`soft_authenticator.py`) and a stand-in login server
(`fake_issuer.py`). Copy them into your tests, never into the app.

## 2. Pin them

```bash
sha256sum myapp/gate/*.py > myapp/gate/vendored.sha256
sha256sum -c myapp/gate/vendored.sha256    # add this to CI
```

A hand edit or a half-updated copy then fails CI. To take a newer version, copy the files again byte for byte and
write the new hashes. Make changes here first, not in your copy.

## 3. Wire the requests

`python/examples/example_server.py` (page password) and `python/examples/example_accounts_server.py` (local accounts)
are complete apps on the standard library's `http.server`. Start from their handlers; run them with
`PYTHONPATH=python/latchwise` so they find the module files. Per request, the app:

1. Works out who is asking: `app_gate.peer_kind` and `app_gate.is_own` for the local user (SI-1),
   `app_gate.proxy_identity` for a trusted front door (SI-14), `accounts.who` for a session cookie,
   `accounts.who_by_key` for an agent's key.
2. Checks every POST with `app_gate.admit_post` before reading it (SI-12): JSON only, a size cap, the page's own
   origin.
3. Names the role each route needs: `accounts.require(who, "editor")`, which raises `Refused` below that role
   (SI-21).
4. Sends `app_gate.security_headers(csp)` on every response (SI-13).
5. Sets the session cookie with `accounts.cookie_header(session, secure=app_gate.secure_request(headers))` (SI-9).

## 4. The first account

With no account yet, `accounts.open_setup()` gives a one-time code. Print `http://<host>/#setup=<code>` where the app
started; when stdout is not a terminal, write it to a file only the app's user can read. The link makes the first
account, an admin. See [Local accounts](accounts.md).

## 5. Behind a sign-in proxy (optional)

An app that sits behind a sign-in proxy on the same machine, instead of keeping accounts, starts with the proxy's
address and the key file the proxy uses for its route (0600). `proxy_identity` believes `X-Auth-Request-Email` only
when the request carries that key, because any local process can connect from 127.0.0.1 (SI-14). The example server
shows this with `--trusted-proxy 127.0.0.1 --door-key-file KEYFILE`.

## 6. Check it

Run the [conformance check](conformance.md) against a throwaway instance in CI.

## State and processes

Accounts live in one SQLite file (kept 0600) and the audit log in one append-only file (made 0600; an existing log
keeps its mode). Run one app process per state folder. A second process may open it at the same time, such as a command-line reset beside the running app.
