# Local accounts

`accounts.py` and `audit.py`, beside `app_gate.py`, let an app keep its own users with no other server.
`python/examples/example_accounts_server.py` is the smallest app on them; its docstring lists every route.

```python
accounts = Accounts(state / "accounts.db", AuditLog(state / "audit.log"), roles=("viewer", "editor", "admin"))
```

## The first account

With no account yet, `accounts.open_setup()` returns a one-time code. The app prints a link (`/#setup=<code>`) where
it started, or writes it to a 0600 file when stdout is not a terminal. `accounts.set_up(code, name, password)` makes
the first account, an admin, and returns its session and ten backup codes to show once (SI-4, SI-19).

## More people

An admin makes an invite link with a role (`accounts.invite(by, role)` gives the code for `/#invite=<code>`). It
works once, for 7 days. `accounts.accept_invite(code, name, password)` makes the account.

## Roles

The app names at least three roles, lowest first and the admin role last. Each route calls
`accounts.require(who, role)`. A role change applies at once. The last admin cannot be demoted or deleted (SI-21).

## Passwords

At least 15 characters, up to 64 or more, no composition rules (SI-5). Stored as Argon2id (SI-6). A password change
or a reset ends every session and revokes what a thief could have added: keys the account holds or issued, passkeys
and backup codes. A change returns new backup codes.

## Recovery without email

- **Backup codes.** Ten single-use codes per account, made with it, stored as hashes. `accounts.sign_in_backup(name,
  code)` signs in with one. `accounts.new_backup_codes(by)` replaces them.
- **Reset links.** An admin makes one for anyone: `accounts.reset_link(by, account_id)`, used with
  `accounts.use_reset(code, password)`.
- **Nobody can sign in.** Whoever runs the app prints a reset link from its command line: `accounts.offline_reset(name)`
  (the example server's `--reset NAME`).

A reset ends every session and replaces the backup codes.

## Agents

An admin makes an agent account, which has no password (`accounts.add_agent(by, name, role)`), and issues it keys
(`accounts.issue_key(by, account_id, role, label, days=90)`). A key starts with `agk_`, has 256 bits, is stored as a
hash, expires, and can be revoked one by one. Its role is the lowest of its own, its account's and the issuing
admin's. Agents send `Authorization: Bearer <key>`, and the audit log records the agent and the admin it acts for
(SI-16, SI-24).

Creating and changing accounts needs a person. An agent key with the admin role can list and export accounts and
revoke keys, so give agents the admin role only when they need that.

Issuing a key or new backup codes needs a sign-in within the last ten minutes. An admin's own password change also
revokes the keys they issued for agents.

## The audit log and personal data

Every sign-in, failed sign-in, account, role, key and deletion is one JSON line in the audit log, with account ids only, kept
90 days (SI-22). `accounts.export(by, account_id)` gives one person's data as JSON; `accounts.delete(by, account_id)`
ends their sessions and keys at once (SI-23).

## The guess limit

Wrong passwords, setup codes, link codes and backup codes share one limit for the whole app: 5 a minute and 30 an
hour (SI-7).

## Organization accounts

Accounts made by the organization's login server sign in only through it: no password, passkey, backup code or admin
reset link works for them. The command-line reset is the one way in when that server is down. See
[Passkeys and organization sign-in](passkeys-and-org-login.md).
