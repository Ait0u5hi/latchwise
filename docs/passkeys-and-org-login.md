# Passkeys and organization sign-in

## Passkeys

`passkeys.py`, on [py_webauthn](https://github.com/duo-labs/py_webauthn) (`pip install "webauthn>=3.1,<4"`), beside
`accounts.py` (SI-18).

```python
keys = Passkeys(accounts, rp_id="app.example.com", rp_name="My App", origins=["https://app.example.com"])
options = keys.begin_register(who)                # JSON for navigator.credentials.create()
keys.finish_register(who, credential, "laptop")   # the browser's answer
options = keys.begin_signin()                     # JSON for navigator.credentials.get(); no name asked
session = keys.finish_signin(credential)          # a session, as accounts.sign_in gives
```

- The relying party is the app's host name. Passkeys work only over HTTPS or on localhost.
- User verification is always required, since a passkey here is the only factor.
- Each challenge works once, for five minutes. Failed passkey sign-ins count against the guess limit.
- A passkey whose signature counter goes backwards is refused.
- Adding a passkey needs a sign-in within the last ten minutes. A password reset removes the account's passkeys.

## Organization sign-in

`oidc.py`, on [Authlib](https://github.com/authlib/authlib) and [joserfc](https://github.com/authlib/joserfc)
(`pip install "authlib>=1.9.12,<2" "joserfc>=1.8,<2"`), beside `accounts.py` (SI-15, SI-20, SI-24). It works with
any OpenID Connect server: Entra ID, Okta, Google Workspace or Google, authentik, Keycloak.

```python
org = OrgLogin(accounts, issuer="https://login.example.com/app", client_id="my-app",
               client_secret=read_secret("MY_APP_OIDC_SECRET"),     # MY_APP_OIDC_SECRET_FILE or MY_APP_OIDC_SECRET
               redirect_uri="https://app.example.com/api/oidc/callback",
               roles={"app-admins": "admin", "engineering": "editor", "everyone": "viewer"})
url, binding = org.begin()                 # send the browser to url; set binding as a short SameSite=Lax cookie
session = org.finish(query, binding)       # on the callback; refuses a callback from another browser
org.backchannel_logout(logout_token)       # a POST from the issuer: ends that person's sessions here (by sub)
```

- The code flow runs on the server with PKCE (S256), `state` and `nonce`. joserfc checks the ID token's signature,
  issuer, audience and expiry. Tokens are dropped after sign-in and never reach the browser.
- Accounts are keyed on (issuer, `sub`), never on email, and made at first sign-in.
- The role comes from the groups claim at every sign-in, through the same guards as an admin's change. With no group
  mapped, the sign-in is refused and the account's sessions and keys end.
- `end_session_url()` signs the person out at the issuer too.
- `read_secret("NAME")` reads the client secret from the file named in `NAME_FILE` (which must be 0600) or from
  `NAME` (SI-25).

Local accounts may stay on beside organization sign-in or be switched off: an app that wants only organization
sign-in simply does not serve the password routes. Accounts the organization's server made cannot use a password,
passkey, backup code or admin reset link. The command-line reset is the one way in when that server is down.

Give the very first account through the setup link, not organization sign-in, so that an admin exists before anyone
from the organization arrives.
