# Rules

These are the rules an app using latchwise meets, in whatever language it is written. Each has an id (SI-n). The
[conformance check](conformance.md) tests the rules it can see from outside and names the id of each check, so a
failure points here. Rules it cannot see from outside are marked *(review)*: a reviewer checks those against the
code.

The app carries its own sign-in, built in, and depends on no other server: a company can adopt it on its own.

Sources: NIST SP 800-63B-4, OWASP ASVS 5.0 and the OWASP authentication, session and password-storage cheat sheets,
OpenID Connect Core 1.0, RFC 9700 (OAuth security), RFC 8693 (token exchange), RFC 8707 (resource indicators),
RFC 9728 (protected resource metadata), WebAuthn Level 3, and the MCP authorization specification (2025-11-25).

## Ways in

An app answers a request in one of these ways, and in no other:

1. **The local user.** The user running the app, on the same machine, needs no sign-in (SI-1).
2. **Local accounts, built in (the default).** The app keeps its own users: passwords, passkeys or both, invite
   links, backup codes. No email service or other server is needed.
3. **The organization's login server, optional.** One setting points the app at any OpenID Connect server: Entra
   ID, Okta, Google Workspace, Google itself, authentik or Keycloak. Local accounts may stay on beside it or be
   switched off.
4. **Agents and machines.** A scoped key the app issued, or an access token from the organization's server (SI-24).
   Never a person's password or session.

SAML is not built in: Entra ID, Okta and Google Workspace all offer OpenID Connect, and a company with SAML only can
put a broker (authentik, Keycloak) in front.

## Libraries

The hard parts come from these libraries; latchwise writes only the rules around them.

| Language | Passwords | Passkeys | OpenID Connect client |
| --- | --- | --- | --- |
| Python (this repo) | argon2-cffi | webauthn (py_webauthn) | Authlib, with joserfc for tokens |
| Rust (planned) | argon2 (RustCrypto) | webauthn-rs | openidconnect |
| Go | golang.org/x/crypto/argon2 | go-webauthn/webauthn | coreos/go-oidc with golang.org/x/oauth2 |
| TypeScript | Better Auth | Better Auth | Better Auth, or openid-client for a client only |

## The local user and binding

- **SI-1** A request is the local user's only when all of these hold: it arrives over loopback; the kernel says the
  connecting socket belongs to the user the app runs as (on Linux, `/proc/net/tcp`; where that cannot be read, no
  request counts); its `Host` is `127.0.0.1:<port>` or `localhost:<port>`; and it carries none of `Forwarded`,
  `X-Forwarded-For`, `X-Forwarded-Host`, `X-Real-IP`. A proxy on the same machine therefore never counts as the
  local user.
- **SI-2** The default bind is 127.0.0.1. An app bound anywhere else either has sign-in configured (a local account,
  a pending setup link, an OpenID Connect server, or a trusted front door) or refuses to start. Read-only pages are
  not exempt.
- **SI-3** With none of those, a request that is not the local user's gets 401 or 403 and nothing of the app.
- **SI-4** The first account (an admin) is made through a one-time setup link printed only where the app was started
  (on a terminal; under a service manager, into a file only its user can read). The code rides in the URL fragment
  (`/#setup=<code>`), never in a request line or a log; it works once; wrong codes count against SI-7.
  *(review for "never logged")*

## Passwords

- **SI-5** A password is at least **15** characters (NIST 800-63B-4 for a password used alone) and up to at least 64
  are accepted; each Unicode code point counts as one, after NFKC normalization (applied when the password is set
  and when it is checked). No composition rules, no forced expiry.
- **SI-6** It is stored only as an Argon2id PHC string with at least m=19456 KiB, t=2, p=1, a 16-byte random salt and
  a 32-byte hash (OWASP's minimum); a stored hash below that floor matches nothing. Hashes live in a store only the
  app's user may read (a 0600 file or the app's database), outside any sandbox an agent the app runs can read. Changing or clearing a password ends that account's
  sessions at once. *(review)*
- **SI-7** Wrong passwords, setup codes and backup codes: at most 5 a minute and 30 an hour for the whole app, then
  429 until the window passes. The limit is for the whole app, never per address a client can write (a forwarding
  header), and each try is counted before it is checked, so parallel guesses cannot slip past it.

## Sessions

- **SI-8** A session is a fresh random token of at least 256 bits made at each sign-in, kept server-side (memory, or a
  store holding only its hash), and capped in number. *(review for storage)*
- **SI-9** The session cookie is `HttpOnly; SameSite=Strict; Path=/` with a `Max-Age` of at most 7 days, and also
  `Secure` whenever the page is served over HTTPS (directly, or as a trusted proxy says).
- **SI-10** Sign-out (`POST /api/signout`) ends the session on the server and clears the cookie; the old cookie no
  longer works.

## Requests

- **SI-11** A request that is not the local user's and not signed in gets the sign-in page or its own files on a page
  path, 401 with a JSON `error` on an `/api/` path, and nothing else.
- **SI-12** Every POST that changes something is a JSON object (`Content-Type: application/json`, else 415), has a
  `Content-Length` (else 411), is under the app's body cap, at most 2 MiB (else 413), and comes from the page's own
  origin: an `Origin` that is not this scheme and address (an `http://` origin on a page served over HTTPS included)
  or a `Sec-Fetch-Site` other than `same-origin` (`none` included) gets 403. These checks run for the local user
  too, so another site cannot drive their browser.
- **SI-13** Every response carries `Content-Security-Policy` (with `frame-ancestors 'none'` and no `unsafe-inline`
  script), `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store` on
  anything that depends on who asks.

## Passkeys, recovery and the organization's server

- **SI-18** Passkeys use the WebAuthn library above, with the app's host name as the relying party, user
  verification required when a passkey is the only factor, and several passkeys allowed per account. Passkeys work
  only over HTTPS or on localhost, so an app served elsewhere documents how to give it a certificate. *(review)*
- **SI-19** Recovery needs no email: each account gets single-use backup codes when it is made (shown once, stored as
  hashes, counted by SI-7), and an admin can make a one-time reset link for any account, as SI-4. Email recovery is
  an extra an app may add. A tested "nobody can sign in" path is part of every app's docs.
- **SI-20** In OpenID Connect mode the app is configured with an issuer URL, a client id and a client secret read from
  a file or the environment (SI-25). It uses the authorization code flow with PKCE (S256) on the server, checks
  `state` and `nonce`, and lets the library check the ID token's signature, issuer, audience and expiry. An account
  is keyed on the pair (issuer, `sub`), never on email alone; it is made at first sign-in. A configured table maps
  the `groups` claim to the app's roles (SI-21); with no match the account gets no role. Sign-out also ends the
  session at the issuer when it offers an end-session endpoint (OpenID Connect RP-Initiated Logout 1.0, with the
  session's ID token as `id_token_hint`), and the app accepts back-channel logout when the issuer sends it, by `sub`
  (every session of that person) or by `sid` (the sessions that issuer session signed in).
- **SI-15** Tokens from a sign-in never reach the browser: the app keeps them server-side and gives the browser only
  its own session cookie (RFC 9700). The access token is dropped after sign-in; the ID token is kept only in memory,
  beside its session and never written down, as the hint the issuer's sign-out needs, and goes when the session does.
  The one exception is that hint: at sign-out it rides in the redirect to the issuer's end-session endpoint, as
  OpenID Connect RP-Initiated Logout 1.0 defines, and the app never logs that URL.

## Roles, audit and personal data

- **SI-21** Every app has roles, at least a read-only one, an editing one and an admin one (named in the app's own
  words), and every API route names the role it needs; a route with no role named refuses everyone. The first
  account is an admin. *(review; the Python tests check that the read-only role cannot write)*
- **SI-22** Each app keeps an audit log: sign-in and its failures, sign-out, accounts and roles made, changed or
  removed, keys issued and revoked. One JSON line each with time, actor (person or agent, and for an agent the
  person it acts for), action, target and result; no secret in it (SI-17); kept at least 90 days by default.
  *(review)*
- **SI-23** An admin can delete an account, which ends its sessions and keys at once, and can export one person's data
  as JSON. After deletion the audit log keeps the actor only as an opaque id. *(review)*

## Trusted front door (optional)

For an app that sits behind a sign-in proxy on the same machine (such as oauth2-proxy) instead of keeping accounts.

- **SI-14** An app takes a person from the front door only from `X-Auth-Request-Email` or `X-Auth-Request-User`, and
  only when both hold: the connection comes from the configured trusted proxy address, **and** it carries the door's
  key for this app in `X-Front-Door-Key` (compared in constant time; read from a 0600 file at start). The address
  alone is not enough: any local process, container or forwarded request can connect from 127.0.0.1. Any other
  identity header (`X-Forwarded-User`, `X-Forwarded-Email`, `Remote-User`, `Tailscale-User-Login`, ...) grants
  nothing. With the door configured but its key file missing, short or readable by others, the app refuses to
  start. The door removes every one of these headers, and any incoming `X-Front-Door-Key`, from what the browser
  sent before it sets its own.
- **SI-14a** Apps behind one front door share a host name, and cookies are not kept apart by port, so each app is sent
  every other app's cookies. An app behind the door keeps no sign-in of its own in a cookie: it takes the person from
  the door on each request. An app that needs a cookie session of its own gets its own host name.

## Agents, machines and secrets

- **SI-16** A key the app issues is a bearer token of at least 256 bits, stored as a hash, compared in constant time
  on fixed-length digests, read from a file or the environment, never from a command-line flag (it would show in
  `/proc/<pid>/cmdline`). Keys belong to a named account, carry a role (SI-21) and an expiry, are shown once, and
  can be revoked one by one. *(review)*
- **SI-17** No password, setup code, session token, cookie value or key appears in a log line, a response body or a
  URL. *(review, plus a spot check on response bodies)*
- **SI-24** An agent never signs in with a person's password, passkey or session cookie. It uses either a key the app
  issued to an agent account (SI-16), or, in OpenID Connect mode, an access token from the organization's server:
  the client credentials grant when it acts as itself, token exchange (RFC 8693) when it acts for a person. The app
  checks the token's issuer, audience (this app), expiry and scope, and records both the agent and the person in
  the audit log (SI-22). An app that serves MCP follows the MCP authorization specification: it publishes protected
  resource metadata (RFC 9728), accepts only tokens issued for itself (RFC 8707), and never passes a token it
  received on to another service.
- **SI-25** Secrets an app needs (its client secret, keys for other services, its signing keys) come from a file
  (0600) or an environment variable named in its docs, so whatever secrets manager a company runs can supply them;
  no app requires a particular one.
  Secrets the app must keep itself are encrypted at rest. *(review)*

## Adopting the rules

1. Copy the files for your language and pin them by hash ([Getting started](getting-started.md)).
2. Draw the sign-in, setup and account screens in your app's own look; only the mechanics are shared.
3. Add the [conformance check](conformance.md) to your CI, against a throwaway instance.
4. Document for your users: how to point the app at their login server, how to get back in when nobody can sign in,
   which secrets it reads (SI-25) and how to give it HTTPS.
