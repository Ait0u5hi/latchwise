# Conformance

`conformance/sign_in_check.py` checks a running app's sign-in from outside, over HTTP, as a stranger would. It needs
only the Python standard library and works for an app written in any language. Each check names the [rule](rules.md)
it tests, so a failure points at the rule.

The check sends forwarding headers, so the app never treats it as the local user (SI-1) even though it runs on
127.0.0.1. Point it at a throwaway instance: the guess-limit check (SI-7) locks sign-in for a minute or more.

```bash
python3 conformance/sign_in_check.py --base http://127.0.0.1:8080 --protected /api/things \
    [--password-env PAGE_PASSWORD] [--write-path /api/rename] [--body-cap 1048576] [--json]
```

| Option | Meaning |
| --- | --- |
| `--base` | the throwaway instance, `http://host:port` |
| `--protected` | an API path only the local user or a signed-in person may GET |
| `--password-env` | an environment variable holding a password the app accepts at `--signin` as `{"password": ...}` |
| `--signin`, `--signout` | the sign-in and sign-out paths (default `/api/signin`, `/api/signout`) |
| `--write-path` | a POST path that changes something (default: the sign-out path) |
| `--body-cap` | the app's POST body cap in bytes (default 1 MiB) |
| `--door-key-env` | for an app behind a trusted front door: the key it expects (SI-14) |
| `--parallel-guesses` | only the parallel-guess check (SI-7), on a fresh instance |
| `--json` | one JSON object per check |

With no password given, only the checks that need none run. The rest are reported as skipped, never as passed. The
exit status is 0 when every check that ran passed, 1 otherwise, and 2 for a usage error.

## What it covers

| Rule | What the check sees |
| --- | --- |
| SI-1 | a forwarded request is not the local user's |
| SI-3, SI-11 | a stranger gets the sign-in page or 401 with a JSON error, and nothing of the app |
| SI-7 | wrong passwords hit 429 within the limit, also when sent in parallel |
| SI-8, SI-9, SI-10 | a fresh session per sign-in, the cookie's attributes, sign-out ends the session |
| SI-12 | 415, 411, 413 and 403 for a POST that is not JSON, has no length, is too big, or comes from another origin |
| SI-13 | the security headers on every response |
| SI-14 | behind a front door, the door's key opens the app and the same request without it does not |
| SI-17 | no password or session token in a response body |

The other rules are marked *(review)* in [Rules](rules.md): a reviewer checks those against the code. The tests in
`python/tests/` cover them for the Python files.

## In CI

Start the app on a free port with a throwaway state folder and a known password, run the check, then run
`--parallel-guesses` against a second fresh instance. `python/tests/test_app_gate.py` (`ContractTest`) does exactly
this for the example server.

`conformance/test_sign_in_check.py` tests the check itself: a small app that follows the rules must pass, and the same
app with one fault planted at a time must fail the check that names that rule.
