# Security policy

## Reporting a vulnerability

Please report security problems privately, not in a public issue: use GitHub's private vulnerability reporting on
this repository (the **Security** tab, then **Report a vulnerability**).

Include what you found, how to reproduce it, and the commit. You will get an answer as soon as the report has been
read; fixes are made in private and published with the report.

Apps carry their own copy of these files, so a fix reaches an app only when it copies the new version. Each fix is
listed in [CHANGELOG.md](CHANGELOG.md) with the files it changes.

## Supported versions

The `main` branch. Before 1.0 there are no release branches.

## Scope

latchwise is the rules and the glue around argon2-cffi, py_webauthn, Authlib and joserfc. A flaw in one of those
libraries belongs with that project; tell us too if latchwise uses it in a way that makes the flaw reachable.
