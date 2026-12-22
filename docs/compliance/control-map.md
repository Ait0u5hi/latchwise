# Control map: ASVS 5.0 and NIST SP 800-63B-4

This is a map of a code library, not a certification. It shows which latchwise rules answer which controls of the
[OWASP Application Security Verification Standard 5.0.0](https://github.com/OWASP/ASVS/tree/v5.0.0) (chapters V6, V7,
V8 and V10) and of [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html) (the sections a verifier or
relying party meets), and which test backs each claim. Nothing here says an app that copies latchwise passes an audit:
the app around the library (HTTPS, screens, its own data rules) carries many of these controls, and a test that
passes on the library does not prove the app is wired right. The map was made at latchwise commit `86f016f`. The rules
are in [rules.md](../rules.md); the conformance check is described in [conformance.md](../conformance.md).

ASVS rows use the requirement ids as the standard gives them; the second column is a short paraphrase, not the
requirement text. NIST rows use the section numbers of the document; where one requirement sits in a long section, the
row adds a short label.

Evidence is a test (`path::Class::test_name`), a `conformance check SI-n` (the black-box check in
`conformance/sign_in_check.py`, which tests a running app), `review` (a rule marked *(review)* in rules.md, which a
reviewer checks by hand) or `-`. Status:

- **Met**: latchwise does it and a test or check backs it.
- **Partly**: latchwise does part of it; the line says what is missing.
- **Not met**: latchwise does it in a way that falls short of the line; the line says how.
- **App's job**: the app around latchwise must do it, for example HTTPS or the screens.
- **Not covered**: latchwise does not do it, so an app that needs it must add it.
- **N/A**: does not apply to a sign-in library, with the reason.

## Summary

| Chapter | Met | Partly | Not met | App's job | Not covered | N/A | Total |
| --- | --- | --- | --- | --- | --- | --- | --- |
| ASVS V6 Authentication | 14 | 11 | 2 | 3 | 8 | 9 | 47 |
| ASVS V7 Session Management | 6 | 10 | 0 | 1 | 2 | 0 | 19 |
| ASVS V8 Authorization | 2 | 5 | 0 | 4 | 1 | 1 | 13 |
| ASVS V10 OAuth and OIDC | 5 | 4 | 0 | 0 | 0 | 5 | 14 |
| NIST SP 800-63B-4 | 16 | 14 | 1 | 3 | 8 | 0 | 42 |
| All | 43 | 44 | 3 | 11 | 19 | 15 | 135 |

Rows that cover a range of ASVS ids (for example 10.3.1 to 10.3.5) count as one.

## ASVS V6 Authentication

### V6.1 Authentication Documentation

| Control | What it asks | latchwise rule(s) | Evidence | Status |
| --- | --- | --- | --- | --- |
| ASVS 6.1.1 | Document how rate limiting and anti-automation defend against credential stuffing, without enabling malicious lockout. | SI-7 | conformance check SI-7 | Partly: limits are written in rules.md, but the limit is app-wide, so an attacker can lock sign-in for everyone for a minute; the trade-off is not discussed. |
| ASVS 6.1.2 | Document context-specific words banned from passwords. | - | - | Not covered: no word list. |
| ASVS 6.1.3 | Document all authentication pathways and the strength each needs. | Ways in | - | Partly: rules.md lists the four ways in; the app must document its own settings. |

### V6.2 Password Security

| Control | What it asks | latchwise rule(s) | Evidence | Status |
| --- | --- | --- | --- | --- |
| ASVS 6.2.1 | Passwords are at least 8 characters; 15 recommended. | SI-5 | `python/tests/test_app_gate.py::PasswordTest::test_floor_is_fifteen` | Met |
| ASVS 6.2.2 | Users can change their password. | SI-5, SI-6 | `python/tests/test_accounts.py::Recovery::test_change_password_ends_other_sessions` | Met |
| ASVS 6.2.3 | Changing a password needs the current and the new one. | SI-6 | `python/tests/test_accounts.py::Recovery::test_change_password_ends_other_sessions` | Met |
| ASVS 6.2.4 | New passwords are checked against at least the top 3000 passwords. | - | - | Not covered: no blocklist. |
| ASVS 6.2.5 | Any composition allowed, no character-type rules. | SI-5 | `python/tests/test_app_gate.py::PasswordTest::test_floor_is_fifteen` | Met: no character-type rules; only ASCII control characters are refused, so a password stays one line of printable text (no test covers that refusal). |
| ASVS 6.2.6 | Password fields use type=password. | - | - | App's job: the app draws the screen. |
| ASVS 6.2.7 | Paste, browser helpers and password managers are allowed. | - | - | App's job: the app draws the screen. |
| ASVS 6.2.8 | Verify the password as received, no truncation or case change. | SI-5 | `python/tests/test_app_gate.py::PasswordTest::test_same_password_in_another_unicode_form_matches`; `python/tests/test_app_gate.py::PasswordTest::test_password_set_before_normalizing_still_matches` | Partly: NFKC normalization is applied before hashing, a stated deviation; ASVS asks for the password exactly as received, NIST 800-63B-4 allows it |
| ASVS 6.2.9 | Passwords of 64 characters or more are allowed. | SI-5 | `python/tests/test_app_gate.py::PasswordTest::test_floor_is_fifteen` | Met: up to 256 characters. |
| ASVS 6.2.10 | A password stays valid until compromised or changed by the user; no forced rotation. | SI-5 | - | Partly: no expiry exists in the code, but no test asserts it. |
| ASVS 6.2.11 | Use the documented context word list to refuse guessable passwords. | - | - | Not covered |
| ASVS 6.2.12 | Check new passwords against breached passwords. | - | - | Not covered |

### V6.3 General Authentication Security

| Control | What it asks | latchwise rule(s) | Evidence | Status |
| --- | --- | --- | --- | --- |
| ASVS 6.3.1 | Controls against credential stuffing and brute force are implemented as documented. | SI-7 | conformance check SI-7; `python/tests/test_accounts.py::SetupAndSignIn::test_guess_limit_covers_the_product`; `python/tests/test_accounts.py::SetupAndSignIn::test_parallel_guesses_are_counted` | Met |
| ASVS 6.3.2 | No default accounts such as admin or root. | SI-4 | `python/tests/test_accounts.py::SetupAndSignIn::test_setup_once_makes_an_admin`; `python/tests/test_accounts.py::SetupAndSignIn::test_setup_code_is_one_time_and_counted` | Met: the first account is made through a one-time setup link with a name the person setting it up picks. |
| ASVS 6.3.3 | Use MFA, or a combination of single factors, to reach the app. | SI-18, SI-19 | `python/tests/test_passkeys_oidc.py::PasskeyTests::test_register_then_sign_in`; `python/tests/test_passkeys_oidc.py::PasskeyTests::test_other_origin_and_no_user_verification_refused` | Partly: a passkey with user verification is multi-factor, but a password-only account is allowed and no second factor can be required. |
| ASVS 6.3.4 | No undocumented pathways; strength is enforced the same on all. | Ways in, SI-3, SI-11 | conformance check SI-3; conformance check SI-11 | Partly: every way in is documented, but the local user (SI-1) needs no sign-in by design. |
| ASVS 6.3.5 | Notify users of suspicious sign-in attempts. | SI-22 | - | Not covered: attempts go to the audit log only; no notice is sent. |
| ASVS 6.3.6 | Email is not used as an authentication factor. | SI-19 | - | N/A: latchwise has no email factor. |
| ASVS 6.3.7 | Notify users after credential or username changes. | SI-22 | - | Not covered: changes are audited, not notified. |
| ASVS 6.3.8 | Valid users cannot be deduced from failed sign-ins, registration or reset. | SI-19 | `python/tests/test_accounts.py::SetupAndSignIn::test_wrong_name_and_wrong_password_look_the_same`; `python/tests/test_accounts.py::ReviewFindings::test_invite_does_not_tell_which_names_exist` | Partly: same status and message are tested; response time is not measured. |

### V6.4 Authentication Factor Lifecycle and Recovery

| Control | What it asks | latchwise rule(s) | Evidence | Status |
| --- | --- | --- | --- | --- |
| ASVS 6.4.1 | Initial passwords and activation codes are random, short-lived or one-use, and never become the long-term password. | SI-4, SI-19 | `python/tests/test_accounts.py::SetupAndSignIn::test_setup_code_is_one_time_and_counted`; `python/tests/test_accounts.py::Recovery::test_links_expire` | Met: links, not passwords, are issued. |
| ASVS 6.4.2 | No password hints or secret questions. | - | - | Partly: the feature does not exist, but no test asserts it. |
| ASVS 6.4.3 | Password reset is secure and does not bypass MFA. | SI-19 | `python/tests/test_accounts.py::Recovery::test_reset_link_ends_sessions_and_old_password`; `python/tests/test_passkeys_oidc.py::PasskeyTests::test_a_reset_removes_passkeys` | Not met: a reset link ends all sessions but then removes the account's passkeys, so a link holder is not stopped by them |
| ASVS 6.4.4 | A lost MFA factor needs identity proofing as strong as enrollment. | SI-19 | - | App's job: an admin decides who gets a reset link. |
| ASVS 6.4.5 | Send renewal reminders for expiring factors. | SI-16 | - | Not covered: agent keys expire (90 days by default) with no reminder. |
| ASVS 6.4.6 | Admins can start a reset but cannot choose the user's password. | SI-19 | `python/tests/test_accounts.py::Recovery::test_reset_link_ends_sessions_and_old_password` | Met |

### V6.5 General Multi-factor authentication requirements

| Control | What it asks | latchwise rule(s) | Evidence | Status |
| --- | --- | --- | --- | --- |
| ASVS 6.5.1 | Lookup secrets, OOB codes and TOTP work only once. | SI-19 | `python/tests/test_accounts.py::Recovery::test_backup_code_works_once` | Met: only backup codes (lookup secrets) exist; no OOB or TOTP. |
| ASVS 6.5.2 | Lookup secrets under 112 bits are stored with a salted password-storage hash. | SI-19 | - | Not met: backup codes are stored as a plain SHA-256 digest with no salt |
| ASVS 6.5.3 | Lookup secrets and OOB codes come from a CSPRNG. | SI-19 | - | Partly: the code uses Python's secrets module, but no test or review mark covers it. |
| ASVS 6.5.4 | Lookup secrets have at least 20 bits of entropy. | SI-19 | - | Partly: 12 characters from 31 symbols is about 59 bits by the constants in accounts.py; no test asserts it. |
| ASVS 6.5.5 | OOB codes live at most 10 minutes; TOTP 30 seconds. | - | - | N/A: no OOB or TOTP (setup and reset links last 24 hours). |
| ASVS 6.5.6 | Any factor can be revoked after loss or theft. | SI-16, SI-19 | `python/tests/test_passkeys_oidc.py::PasskeyTests::test_several_passkeys_and_removal`; `python/tests/test_accounts.py::Agents::test_revoked_expired_and_deleted_keys_stop`; `python/tests/test_accounts.py::Recovery::test_new_backup_codes_replace_the_old` | Met |
| ASVS 6.5.7 | Biometrics only as a secondary factor. | - | - | N/A: latchwise handles no biometrics. |
| ASVS 6.5.8 | TOTP is checked against a trusted time source. | - | - | N/A: no TOTP. |

### V6.6 Out-of-Band authentication mechanisms

| Control | What it asks | latchwise rule(s) | Evidence | Status |
| --- | --- | --- | --- | --- |
| ASVS 6.6.1 | PSTN or SMS codes only for validated numbers, with stronger options offered. | - | - | N/A: no SMS or phone. |
| ASVS 6.6.2 | OOB codes are bound to the request that made them. | - | - | N/A: no OOB codes. |
| ASVS 6.6.3 | Code-based OOB is rate limited. | SI-7 | - | N/A: no OOB codes (backup and setup codes are throttled under SI-7). |
| ASVS 6.6.4 | Push MFA is rate limited against push bombing. | - | - | N/A: no push MFA. |

### V6.7 Cryptographic authentication mechanism

| Control | What it asks | latchwise rule(s) | Evidence | Status |
| --- | --- | --- | --- | --- |
| ASVS 6.7.1 | Stored keys that verify cryptographic assertions are protected from change. | SI-6, SI-18 | `python/tests/test_accounts.py::SetupAndSignIn::test_files_are_private` | Met: passkey public keys live in the private account file. |
| ASVS 6.7.2 | Challenge nonce is at least 64 bits and unique. | SI-18 | `python/tests/test_passkeys_oidc.py::PasskeyTests::test_replayed_answer_refused`; `python/tests/test_passkeys_oidc.py::PasskeyTests::test_challenge_expires_and_registration_is_per_account` | Partly: challenges come from the WebAuthn library and work once; no test checks their length. |

### V6.8 Authentication with an Identity Provider

| Control | What it asks | latchwise rule(s) | Evidence | Status |
| --- | --- | --- | --- | --- |
| ASVS 6.8.1 | One IdP cannot spoof a user of another IdP. | SI-20 | `python/tests/test_passkeys_oidc.py::OidcTests::test_first_sign_in_makes_an_account_keyed_on_issuer_and_sub` | Met: accounts are keyed on (issuer, sub); one issuer per instance. |
| ASVS 6.8.2 | Signatures on assertions are always validated; unsigned or bad ones are rejected. | SI-20 | `python/tests/test_passkeys_oidc.py::OidcTests::test_token_faults_are_refused` | Met |
| ASVS 6.8.3 | SAML assertions are used once within validity. | - | - | N/A: SAML is not built in. |
| ASVS 6.8.4 | Check authentication strength or recency from the IdP when needed. | SI-20 | - | Not covered: acr, amr and auth_time are not read. |

## ASVS V7 Session Management

### V7.1 Session Management Documentation

| Control | What it asks | latchwise rule(s) | Evidence | Status |
| --- | --- | --- | --- | --- |
| ASVS 7.1.1 | Document inactivity timeout and absolute lifetime, with reasons for deviating from NIST. | SI-9 | - | Partly: the 7-day absolute lifetime is in rules.md; there is no inactivity timeout and no justification against NIST. |
| ASVS 7.1.2 | Document how many concurrent sessions are allowed and what happens at the limit. | SI-8 | `python/tests/test_accounts.py::ReviewFindings::test_one_account_cannot_sign_everyone_out` | Partly: the caps exist (32 per account, the oldest ends first) but rules.md only says "capped in number". |
| ASVS 7.1.3 | Document federated session systems and how lifetimes are coordinated. | SI-20 | - | Partly: sign-out at the issuer and back-channel logout are documented; lifetime coordination is not. |

### V7.2 Fundamental Session Management Security

| Control | What it asks | latchwise rule(s) | Evidence | Status |
| --- | --- | --- | --- | --- |
| ASVS 7.2.1 | Verify session tokens in a trusted backend service. | SI-8 | conformance check SI-8; conformance check SI-10 | Met |
| ASVS 7.2.2 | Sessions use generated tokens, not static API secrets. | SI-8 | conformance check SI-8 | Met: a new random token at each sign-in. |
| ASVS 7.2.3 | Reference tokens are unique, from a CSPRNG, with 128 bits or more. | SI-8 | conformance check SI-8 | Met: at least 256 bits. |
| ASVS 7.2.4 | A new token at each authentication, including reauthentication, and the current one ends. | SI-8, SI-10 | conformance check SI-8; `python/tests/test_accounts.py::ReviewFindings::test_one_account_cannot_sign_everyone_out` | Partly: each sign-in makes a new token, but signing in again does not end the earlier session. |

### V7.3 Session Timeout

| Control | What it asks | latchwise rule(s) | Evidence | Status |
| --- | --- | --- | --- | --- |
| ASVS 7.3.1 | An inactivity timeout forces reauthentication. | SI-9 | - | Not covered: only an absolute lifetime exists. |
| ASVS 7.3.2 | An absolute maximum session lifetime forces reauthentication. | SI-9 | conformance check SI-9; `python/tests/test_accounts.py::SetupAndSignIn::test_session_expires` | Met: 7 days at most. |

### V7.4 Session Termination

| Control | What it asks | latchwise rule(s) | Evidence | Status |
| --- | --- | --- | --- | --- |
| ASVS 7.4.1 | After logout or expiry the session cannot be used again. | SI-10 | conformance check SI-10; `python/tests/test_accounts.py::SetupAndSignIn::test_sign_out_ends_the_session`; `python/tests/test_accounts.py::SetupAndSignIn::test_session_expires` | Met |
| ASVS 7.4.2 | All sessions end when an account is disabled or deleted. | SI-23 | `python/tests/test_accounts.py::DeleteExportAudit::test_delete_ends_sessions_and_export_holds_no_secrets`; `python/tests/test_accounts.py::ReviewFindings::test_removed_admin_leaves_nothing_working` | Met: there is no "disabled" state; deleting or stripping access ends sessions. |
| ASVS 7.4.3 | Offer to end other sessions after a credential change. | SI-6 | `python/tests/test_accounts.py::Recovery::test_change_password_ends_other_sessions`; `python/tests/test_accounts.py::FreshAndWipe::test_password_change_and_reset_revoke_what_a_thief_added` | Partly: a password change or reset ends the other sessions; removing a passkey or renewing backup codes does not |
| ASVS 7.4.4 | Logout is easy to reach on every page that needs sign-in. | SI-10 | - | App's job: the app draws the screen; latchwise gives the sign-out call. |
| ASVS 7.4.5 | Admins can end sessions of one user or of all users. | SI-19, SI-23 | `python/tests/test_accounts.py::Recovery::test_reset_link_ends_sessions_and_old_password` | Partly: a reset, role change or delete ends one person's sessions; there is no direct "end sessions" call and none for all users. |

### V7.5 Defenses Against Session Abuse

| Control | What it asks | latchwise rule(s) | Evidence | Status |
| --- | --- | --- | --- | --- |
| ASVS 7.5.1 | Full reauthentication before changing sensitive authentication attributes. | SI-16, SI-18 | `python/tests/test_accounts.py::FreshAndWipe::test_keys_and_backup_codes_need_a_fresh_sign_in`; `python/tests/test_passkeys_oidc.py::PasskeyTests::test_adding_a_passkey_needs_a_fresh_sign_in` | Partly: adding a key, passkey or backup codes needs a sign-in within 10 minutes, which is not full reauthentication; removing a passkey needs none; a password change needs the old password |
| ASVS 7.5.2 | Users can view and end their active sessions. | - | - | Not covered: no session list. |
| ASVS 7.5.3 | Extra authentication before highly sensitive operations. | SI-21 | `python/tests/test_accounts.py::FreshAndWipe::test_keys_and_backup_codes_need_a_fresh_sign_in` | Partly: the fresh sign-in guards new credentials only; admin actions such as deleting an account do not ask again. |

### V7.6 Federated Reauthentication

| Control | What it asks | latchwise rule(s) | Evidence | Status |
| --- | --- | --- | --- | --- |
| ASVS 7.6.1 | RP and IdP session lifetime and termination behave as documented. | SI-20 | `python/tests/test_passkeys_oidc.py::OidcTests::test_backchannel_logout_ends_sessions_once`; `python/tests/test_passkeys_oidc.py::OidcTests::test_end_session_url` | Partly: logout at the issuer works; the IdP's time of authentication is not checked. |
| ASVS 7.6.2 | A session needs the user's consent or an explicit action. | SI-15, SI-20 | `python/tests/test_passkeys_oidc.py::OidcTests::test_callback_from_another_browser_is_refused` | Partly: the callback must come from the browser that began sign-in; the screen that starts it is the app's. |

## ASVS V8 Authorization

### V8.1 Authorization Documentation

| Control | What it asks | latchwise rule(s) | Evidence | Status |
| --- | --- | --- | --- | --- |
| ASVS 8.1.1 | Document function-level and data-specific access rules. | SI-21 | review | Partly: rules.md sets roles for functions; data-specific rules are the app's. |
| ASVS 8.1.2 | Document field-level access rules. | - | - | App's job |
| ASVS 8.1.3 | Document the environment and context attributes used in decisions. | SI-1, SI-14 | - | Partly: rules.md documents what SI-1 and SI-14 look at; the app documents its own. |
| ASVS 8.1.4 | Document how context is used in decisions and thresholds. | - | - | App's job |

### V8.2 General Authorization Design

| Control | What it asks | latchwise rule(s) | Evidence | Status |
| --- | --- | --- | --- | --- |
| ASVS 8.2.1 | Function-level access only for consumers with explicit permission. | SI-21 | `python/tests/test_accounts.py::Roles::test_roles_gate_actions`; review | Partly: `require()` refuses an account without the named role; that a route with no role named refuses everyone is the app's rule (SI-21), since latchwise has no router. |
| ASVS 8.2.2 | Data-specific access guards against IDOR and BOLA. | SI-21 | `python/tests/test_accounts.py::ReviewFindings::test_no_key_for_another_person`; `python/tests/test_passkeys_oidc.py::PasskeyTests::test_an_agent_key_cannot_manage_others_passkeys` | App's job: latchwise guards its own account objects; the app's data is the app's. |
| ASVS 8.2.3 | Field-level access guards against BOPLA. | - | - | App's job |
| ASVS 8.2.4 | Adaptive controls from time, place, IP or device. | - | - | Not covered: only the fixed SI-1 and SI-14 checks exist. |

### V8.3 Operation Level Authorization

| Control | What it asks | latchwise rule(s) | Evidence | Status |
| --- | --- | --- | --- | --- |
| ASVS 8.3.1 | Authorization is enforced in a trusted service layer, not client code. | SI-21 | `python/tests/test_accounts.py::Roles::test_roles_gate_actions`; `python/tests/test_accounts.py::OverHttp::test_setup_roles_and_an_agent` | Met |
| ASVS 8.3.2 | Changes to authorization values apply at once. | SI-21 | `python/tests/test_accounts.py::Roles::test_role_change_applies_at_once`; `python/tests/test_accounts.py::ReviewFindings::test_demoted_admin_and_their_agents_lose_admin`; `python/tests/test_passkeys_oidc.py::OidcTests::test_losing_every_group_ends_sessions_and_keys` | Met |
| ASVS 8.3.3 | Access follows the original subject's permissions, not an intermediary's. | SI-16, SI-24 | `python/tests/test_accounts.py::Agents::test_agent_key_signs_in_with_the_lower_role`; `python/tests/test_accounts.py::ReviewFindings::test_agent_revoke_and_export_name_the_person`; `python/tests/test_accounts.py::ReviewFindings::test_key_for_anothers_agent_dies_with_its_issuer` | Partly: agent keys are capped by role and tied to a person; token exchange and client credentials (SI-24) are not in the Python code. |

### V8.4 Other Authorization Considerations

| Control | What it asks | latchwise rule(s) | Evidence | Status |
| --- | --- | --- | --- | --- |
| ASVS 8.4.1 | Multi-tenant controls keep tenants apart. | - | - | N/A: one app, no tenants. |
| ASVS 8.4.2 | Admin interfaces use several layers, not network location alone. | SI-1, SI-14, SI-21 | `python/tests/test_accounts.py::Roles::test_roles_gate_actions`; `python/tests/test_accounts.py::FreshAndWipe::test_keys_and_backup_codes_need_a_fresh_sign_in` | Partly: role plus fresh sign-in for credentials, and location is never the only factor; no device posture or risk checks. |

## ASVS V10 OAuth and OIDC

### V10.1 Generic OAuth and OIDC Security

| Control | What it asks | latchwise rule(s) | Evidence | Status |
| --- | --- | --- | --- | --- |
| ASVS 10.1.1 | Tokens go only to components that need them. | SI-15 | `python/tests/test_passkeys_oidc.py::OidcTests::test_no_token_reaches_the_result_or_the_log`; `python/tests/test_passkeys_oidc.py::OidcTests::test_sign_out_ends_the_issuer_session_with_the_id_token_as_hint` | Partly: access tokens are dropped after sign-in and never reach the browser; the ID token is kept in memory beside its session and goes through the browser to the issuer once, as `id_token_hint` at sign-out, as OpenID Connect RP-Initiated Logout 1.0 asks. |
| ASVS 10.1.2 | Accept authorization responses only from a flow begun by the same user agent. | SI-20 | `python/tests/test_passkeys_oidc.py::OidcTests::test_callback_from_another_browser_is_refused`; `python/tests/test_passkeys_oidc.py::OidcTests::test_state_is_single_use_and_must_match` | Met |

### V10.2 OAuth Client

| Control | What it asks | latchwise rule(s) | Evidence | Status |
| --- | --- | --- | --- | --- |
| ASVS 10.2.1 | Code flow has CSRF protection through PKCE or state. | SI-20 | `python/tests/test_passkeys_oidc.py::OidcTests::test_pkce_verifier_is_sent`; `python/tests/test_passkeys_oidc.py::OidcTests::test_state_is_single_use_and_must_match` | Met: both are used. |
| ASVS 10.2.2 | Defend against mix-up when more than one authorization server is used. | SI-20 | - | N/A: one issuer per instance. |
| ASVS 10.2.3 | Request only the scopes needed. | SI-20 | - | Partly: the scope is configurable, default "openid profile email groups"; no test or review of what an app asks for. |

### V10.3 OAuth Resource Server

| Control | What it asks | latchwise rule(s) | Evidence | Status |
| --- | --- | --- | --- | --- |
| ASVS 10.3.1 to 10.3.5 | Resource server token rules. | - | - | N/A: latchwise is a client, not a resource server. |

### V10.4 OAuth Authorization Server

| Control | What it asks | latchwise rule(s) | Evidence | Status |
| --- | --- | --- | --- | --- |
| ASVS 10.4.1 to 10.4.16 | Authorization server rules. | - | - | N/A: latchwise is a client, not an authorization server. |

### V10.5 OIDC Client

| Control | What it asks | latchwise rule(s) | Evidence | Status |
| --- | --- | --- | --- | --- |
| ASVS 10.5.1 | Mitigate ID Token replay, for example by checking the nonce. | SI-20 | `python/tests/test_passkeys_oidc.py::OidcTests::test_token_faults_are_refused` | Met |
| ASVS 10.5.2 | Identify the user by a non-reassignable claim such as sub. | SI-20 | `python/tests/test_passkeys_oidc.py::OidcTests::test_first_sign_in_makes_an_account_keyed_on_issuer_and_sub` | Met |
| ASVS 10.5.3 | Reject server metadata whose issuer differs from the configured issuer. | SI-20 | `python/tests/test_passkeys_oidc.py::OidcTests::test_insecure_issuer_refused` | Partly: the code compares the metadata issuer, but no test feeds a mismatching one. |
| ASVS 10.5.4 | The ID Token audience equals the client_id. | SI-20 | `python/tests/test_passkeys_oidc.py::OidcTests::test_token_faults_are_refused`; `python/tests/test_passkeys_oidc.py::OidcTests::test_azp_for_another_party_refused` | Met |
| ASVS 10.5.5 | Back-channel logout: check type logout+jwt, event claim, no nonce, protect against forced logout. | SI-20 | `python/tests/test_passkeys_oidc.py::OidcTests::test_backchannel_logout_ends_sessions_once`; `python/tests/test_passkeys_oidc.py::OidcTests::test_old_logout_tokens_are_refused`; `python/tests/test_passkeys_oidc.py::OidcTests::test_a_logout_token_needs_an_expiry`; `python/tests/test_passkeys_oidc.py::OidcTests::test_backchannel_logout_by_sid_ends_only_that_session` | Partly: event, nonce, age, `exp` and jti are checked, and a logout by `sid` ends only the sessions that issuer session signed in; the token type header is not checked. |

### V10.6 OpenID Provider

| Control | What it asks | latchwise rule(s) | Evidence | Status |
| --- | --- | --- | --- | --- |
| ASVS 10.6.1 to 10.6.2 | OpenID Provider rules. | - | - | N/A: latchwise is a client, not a provider. |

### V10.7 Consent Management

| Control | What it asks | latchwise rule(s) | Evidence | Status |
| --- | --- | --- | --- | --- |
| ASVS 10.7.1 to 10.7.3 | Authorization server consent rules. | - | - | N/A: latchwise is a client, not an authorization server. |

## NIST SP 800-63B-4

### Section 3.1.1 Passwords (3.1.1.2 Verifiers)

| Control | What it asks | latchwise rule(s) | Evidence | Status |
| --- | --- | --- | --- | --- |
| NIST 3.1.1.2 length | At least 15 characters when used alone; allow at least 64. | SI-5 | `python/tests/test_app_gate.py::PasswordTest::test_floor_is_fifteen` | Met |
| NIST 3.1.1.2 Unicode | Accept Unicode; count each code point once; normalize. | SI-5 | `python/tests/test_app_gate.py::PasswordTest::test_floor_is_fifteen`; `python/tests/test_app_gate.py::PasswordTest::test_same_password_in_another_unicode_form_matches` | Met: NFKC is used. |
| NIST 3.1.1.2 composition | No composition rules. | SI-5 | `python/tests/test_app_gate.py::PasswordTest::test_floor_is_fifteen` | Met |
| NIST 3.1.1.2 expiry | No periodic change; force a change after compromise. | SI-5, SI-6 | `python/tests/test_accounts.py::Recovery::test_reset_link_ends_sessions_and_old_password` | Partly: no expiry exists; a reset after compromise works; the no-expiry rule has no test. |
| NIST 3.1.1.2 hints | No hints or knowledge-based questions. | - | - | Partly: the feature does not exist; no test asserts it. |
| NIST 3.1.1.2 whole password | Verify the whole password, no truncation. | SI-5 | `python/tests/test_app_gate.py::PasswordTest::test_same_password_in_another_unicode_form_matches` | Met |
| NIST 3.1.1.2 blocklist | Compare new passwords with a blocklist of common and breached ones, and explain a refusal. | - | - | Not covered |
| NIST 3.1.1.2 managers | Allow password managers, autofill and paste. | - | - | App's job |
| NIST 3.1.1.2 channel | Ask for passwords only over an authenticated protected channel. | SI-9 | - | App's job: the app serves HTTPS; latchwise sets Secure on the cookie when it does. |
| NIST 3.1.1.2 storage | Store salted, hashed with a password hashing scheme; salt at least 32 bits. | SI-6 | `python/tests/test_app_gate.py::PasswordTest::test_hash_is_argon2id_at_owasp_minimum`; `python/tests/test_app_gate.py::PasswordTest::test_hash_below_the_floor_matches_nothing`; review | Met: Argon2id, 16-byte salt. |
| NIST 3.1.1.2 keyed hash | Also apply a keyed hash or encryption with a secret key (SHOULD). | SI-6 | - | Not covered |

### Section 3.1.2 Look-up secrets (backup codes)

| Control | What it asks | latchwise rule(s) | Evidence | Status |
| --- | --- | --- | --- | --- |
| NIST 3.1.2.2 single use | A look-up secret works once. | SI-19 | `python/tests/test_accounts.py::Recovery::test_backup_code_works_once` | Met |
| NIST 3.1.2.2 storage | Store hashed; below 112 bits use a salted password hashing scheme. | SI-19 | - | Not met: SHA-256 digest with no salt |
| NIST 3.1.2.2 rate limit | Rate limit failed attempts. | SI-7 | `python/tests/test_accounts.py::SetupAndSignIn::test_guess_limit_covers_the_product` | Partly: one limit for the whole app (5 a minute, 30 an hour); no count of consecutive failures per account |

### Sections 3.1.6 and 3.1.7 Cryptographic authentication, 3.1.7.4 syncable authenticators (passkeys)

| Control | What it asks | latchwise rule(s) | Evidence | Status |
| --- | --- | --- | --- | --- |
| NIST 3.1.7.2 verifier | Challenge nonce at least 64 bits, unique; check that the activation factor was used. | SI-18 | `python/tests/test_passkeys_oidc.py::PasskeyTests::test_replayed_answer_refused`; `python/tests/test_passkeys_oidc.py::PasskeyTests::test_other_origin_and_no_user_verification_refused` | Partly: user verification is required and inspected, and challenges work once; no test checks the challenge length. |
| NIST 3.1.7.4 and Appendix B | Handle syncable passkeys: inspect UV, optionally use backup flags and attestation. | SI-18 | `python/tests/test_passkeys_oidc.py::PasskeyTests::test_other_origin_and_no_user_verification_refused` | Partly: UV is enforced; the backup-eligible and backup-state flags and attestation are not read. |

### Section 3.2 General Authenticator Requirements

| Control | What it asks | latchwise rule(s) | Evidence | Status |
| --- | --- | --- | --- | --- |
| NIST 3.2.2 Rate Limiting | No more than 100 consecutive failures per account before the authenticator is disabled. | SI-7 | conformance check SI-7; `python/tests/test_accounts.py::SetupAndSignIn::test_guess_limit_covers_the_product`; `python/tests/test_accounts.py::SetupAndSignIn::test_parallel_guesses_are_counted`; `python/tests/test_app_gate.py::GateTest::test_right_password_does_not_use_up_a_try` | Partly: one limit for the whole app (5 a minute, 30 an hour) slows guessing, but nothing counts consecutive failures per account or disables the authenticator after 100 |
| NIST 3.2.5 Phishing Resistance | Resist an impostor verifier; name binding is accepted. | SI-18 | `python/tests/test_passkeys_oidc.py::PasskeyTests::test_other_origin_and_no_user_verification_refused` | Met: WebAuthn binds to the app's host name; a password alone is not phishing-resistant. |
| NIST 3.2.7 Replay Resistance | A recorded authentication message cannot be replayed. | SI-18 | `python/tests/test_passkeys_oidc.py::PasskeyTests::test_replayed_answer_refused`; `python/tests/test_passkeys_oidc.py::PasskeyTests::test_replay_refused_without_a_counter`; `python/tests/test_passkeys_oidc.py::PasskeyTests::test_cloned_counter_refused` | Met for passkeys; passwords are not replay-resistant by nature. |
| NIST 3.2.8 Authentication Intent | Each authentication needs an explicit user action. | SI-18 | `python/tests/test_passkeys_oidc.py::PasskeyTests::test_other_origin_and_no_user_verification_refused` | Partly: user verification is required; the presence flag is left to the library and untested. |
| NIST 3.2.12 Random Values | Random values come from an approved random bit generator. | SI-8 | conformance check SI-8 | Partly: session tokens are checked for length; the backup-code generator has no test. |

### Section 4.1 Authenticator Binding

| Control | What it asks | latchwise rule(s) | Evidence | Status |
| --- | --- | --- | --- | --- |
| NIST 4.1 record | Keep a record of bound authenticators with dates. | SI-18 | `python/tests/test_passkeys_oidc.py::PasskeyTests::test_several_passkeys_and_removal` | Met: creation and last-use times; no source address. |
| NIST 4.1.2.1 additional | Allow several authenticators; binding needs authentication at the needed level. | SI-18 | `python/tests/test_passkeys_oidc.py::PasskeyTests::test_several_passkeys_and_removal`; `python/tests/test_passkeys_oidc.py::PasskeyTests::test_adding_a_passkey_needs_a_fresh_sign_in`; `python/tests/test_passkeys_oidc.py::PasskeyTests::test_keys_and_agents_cannot_add_passkeys` | Partly: several passkeys are allowed and adding one needs a recent sign-in, but a session from a password or a backup code alone can add a passkey, which is a stronger authenticator than the one used to sign in. |
| NIST 4.1.2.1 notice | Tell the subscriber, by an independent channel, when an authenticator is added. | SI-22 | - | Not covered: audit log only. |
| NIST 4.1.4 Renewal | Bind a replacement before an expiring authenticator ends. | SI-16 | - | Not covered: no reminders. |

### Section 4.2 Account Recovery

| Control | What it asks | latchwise rule(s) | Evidence | Status |
| --- | --- | --- | --- | --- |
| NIST 4.2.1.1 saved codes | Recovery codes of at least 64 bits, hashed, throttled. | SI-19, SI-7 | `python/tests/test_accounts.py::Recovery::test_backup_code_works_once`; `python/tests/test_accounts.py::SetupAndSignIn::test_guess_limit_covers_the_product` | Partly: codes are about 59 bits and stored as an unsalted SHA-256 digest; use is throttled. |
| NIST 4.2.1.2 and 4.2.1.3 issued codes, contacts | Recovery codes sent to an address or a contact. | SI-19 | - | Not covered: email recovery is left out on purpose. |
| NIST 4.2.1.4 repeated proofing | Recover by repeating identity proofing. | - | - | App's job |
| NIST 4.2.2 by assurance level | Recovery at AAL2 needs two codes, or a code plus an authenticator. | SI-19 | `python/tests/test_accounts.py::Recovery::test_reset_link_ends_sessions_and_old_password` | Partly: one backup code signs in alone; an admin reset link is a single step. |
| NIST 4.2.3 notification | Send a notice for every recovery. | SI-22 | - | Not covered |

### Sections 4.3 to 4.6 Loss, expiry, invalidation, notifications

| Control | What it asks | latchwise rule(s) | Evidence | Status |
| --- | --- | --- | --- | --- |
| NIST 4.3 Loss and compromise | Suspend or invalidate a compromised authenticator promptly. | SI-16, SI-19 | `python/tests/test_accounts.py::FreshAndWipe::test_password_change_and_reset_revoke_what_a_thief_added`; `python/tests/test_accounts.py::Agents::test_revoked_expired_and_deleted_keys_stop` | Met |
| NIST 4.4 Expiration | An expired authenticator is not usable. | SI-16 | `python/tests/test_accounts.py::Agents::test_revoked_expired_and_deleted_keys_stop` | Met: agent keys. |
| NIST 4.5 Invalidation | Invalidate authenticators when the account ends. | SI-23 | `python/tests/test_accounts.py::DeleteExportAudit::test_delete_ends_sessions_and_export_holds_no_secrets`; `python/tests/test_passkeys_oidc.py::PasskeyTests::test_deleting_the_account_deletes_its_passkeys` | Met |
| NIST 4.6 Account Notifications | Notify on binding, recovery and similar events. | SI-22 | - | Not covered: events are audited only. |

### Section 5 Session Management

| Control | What it asks | latchwise rule(s) | Evidence | Status |
| --- | --- | --- | --- | --- |
| NIST 5.1 secret | Session secret from an approved generator, at least 64 bits, issued at authentication. | SI-8 | conformance check SI-8 | Met: 256 bits. |
| NIST 5.1 logout | Secrets are invalidated at logout; give a way to log off. | SI-10 | conformance check SI-10; `python/tests/test_accounts.py::SetupAndSignIn::test_sign_out_ends_the_session` | Met for the server side; the button is the app's. |
| NIST 5.1 timeout | Secrets time out as set for the assurance level (2.1.3, 2.2.3, 2.3.3). | SI-9 | `python/tests/test_accounts.py::SetupAndSignIn::test_session_expires` | Partly: a fixed 7-day lifetime fits level 1 (30 days at most) but not 24 hours and 1 hour inactivity at level 2; no inactivity timeout. |
| NIST 5.1 transport | No fall back from https to http; POSTs carry CSRF protection. | SI-9, SI-12 | conformance check SI-12; conformance check SI-9 | Met: Secure when served over HTTPS, and Origin and Sec-Fetch-Site are checked on each POST. |
| NIST 5.1.1 Browser Cookies | Secure, minimal scope, HttpOnly, SameSite, opaque value. | SI-9 | conformance check SI-9; conformance check SI-8 | Met: `HttpOnly`, `SameSite=Strict`, `Path=/` and an opaque value; `Secure` is set when the app says it serves HTTPS (`cookie_header(secure=True)`); the `__Host-` prefix is not used. |
| NIST 5.1.2 Access Tokens | An access token is not proof the person is present. | SI-15, SI-24 | `python/tests/test_passkeys_oidc.py::OidcTests::test_no_token_reaches_the_result_or_the_log` | Partly: the access token is dropped after sign-in and the ID token is used only as the sign-out hint, never as proof of presence; agent access-token handling (SI-24) is not in the Python code. |
| NIST 5.2 Reauthentication | Periodic reauthentication by overall and inactivity timeouts. | SI-9 | `python/tests/test_accounts.py::SetupAndSignIn::test_session_expires` | Partly: overall timeout only. |
| NIST 5.3 Session Monitoring | Optional fraud checks during a session. | - | - | Not covered: optional in NIST. |
