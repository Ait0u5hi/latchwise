# Security policy

## Reporting a vulnerability

Please report security problems privately, not in a public issue: use GitHub's private vulnerability reporting on
this repository (the **Security** tab, then **Report a vulnerability**).

Please include:

- what the problem lets an attacker do, and what access they need to start
- the affected commit
- a reproduction a maintainer can run in one line: a command, a script or an exact `file:line`

You can expect an acknowledgement within a week. Fixes are made in private and published with the advisory, which
credits you unless you would rather stay anonymous.

Apps carry their own copy of these files, so a fix reaches an app only when it copies the new version. Each fix is
listed in [CHANGELOG.md](CHANGELOG.md) with the files it changes.

## Supported versions

The `main` branch. Before 1.0 there are no release branches.

## Scope

latchwise is the rules and the glue around argon2-cffi, py_webauthn, Authlib and joserfc. A flaw in one of those
libraries belongs with that project; tell us too if latchwise uses it in a way that makes the flaw reachable.
