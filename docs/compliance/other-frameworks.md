# GDPR, NIST SP 800-53 and FedRAMP

latchwise is code you copy into your app, not a service, so it cannot be certified, authorized or audited on its
own. This page says, for three more frameworks, what latchwise gives you to show and what stays your job. It uses
the same statuses as the [control map](control-map.md), and points to its rows for the detail.

Read on 2026-12-22. FedRAMP in particular is changing; check the linked rules before you rely on a date.

Statuses: **Met** (latchwise does it, with evidence), **Partly** (it does some of it; the gap is named), **Not met**
(it does something that conflicts), **App's job** (your app or your company does it; latchwise may help),
**Not covered** (nothing here does it), **N/A**.

## What latchwise stores about a person

You will need this for a GDPR record of processing (Article 30) and for a FedRAMP boundary description.

| Data | Where | How long |
| --- | --- | --- |
| Account id, name, kind (person or agent), role, created time, owner (for an agent) | the account file (0600) | until the account is deleted |
| Password hash (Argon2id) | the account file | until replaced or the account is deleted |
| Backup codes: digest, and when each was used | the account file | until renewed, access is stripped, or the account is deleted |
| Passkeys: credential id, public key, sign count, label, created and last-used times | the account file | until removed, a password change or reset, access is stripped, or the account is deleted |
| Keys for agents and people: digest, label (free text), role, created, expiry, revoked time, who issued it | the account file | until the account is deleted; revoked keys stay listed |
| Invite and reset links: digest, kind, account, role, expiry, who made it | the account file | until used; an expired link is removed when the next link is made; also when the account is deleted or its maker loses admin |
| In OpenID Connect mode: the issuer and `sub` | the account file | until the account is deleted |
| Session tokens, and in OpenID Connect mode the ID token (with whatever claims the login server put in it, such as email and name) | memory only | sessions: at most 7 days, or until sign-out. The ID token: until its session ends and the held list is next pruned, at an OpenID Connect sign-in, a sign-out or a back-channel logout by `sub` |
| Audit lines: time, actor id, action, target id, result, and per action extra fields such as `for` (the person an agent acts for), `role`, `via`, `invited_by`, `made_by`, `reason`, `kind`, `agents` | the audit log (0600) | 90 days by default; you set it longer |

In OpenID Connect mode the name comes from `preferred_username`, or the part of `email` before the `@`, lowercased,
with other characters turned into `-`. When a login server sets `preferred_username` to an email address (Entra ID
and Okta often do), the name keeps the address with `-` in place of `@`, so treat the name as the email address. latchwise sends nothing to any outside service, except to your own login server in
OpenID Connect mode.

## GDPR

[Regulation (EU) 2016/679](https://eur-lex.europa.eu/eli/reg/2016/679/oj). The UK GDPR has the same articles.

| Article | What it asks | Status | What latchwise gives, and what stays yours |
| --- | --- | --- | --- |
| 5(1)(c) data minimisation | Only the data needed. | Partly | latchwise keeps only the data above. The default OpenID Connect scope asks for `profile` and `email`: the ID token held in memory carries them, and the name may hold the email address. Pass a narrower `scope` if your login server allows it. |
| 5(1)(e) storage limitation | Keep data no longer than needed. | Partly | The audit log is pruned at its retention period and sessions end within 7 days. Accounts nobody deletes stay; deciding when to delete them is your policy. |
| 5(1)(f) and 32 security of processing | Security fit for the risk. | Partly | The [control map](control-map.md) shows each ASVS and NIST SP 800-63B requirement; its Not met and Not covered rows are the gaps. Choosing measures for your risk is yours. |
| 15 right of access, 20 portability | Give a person their data, in a machine-readable form. | Partly | `Accounts.export` returns the account, its keys (no secrets) and its audit lines, ready to write as JSON. A person can export their own data; an admin can export anyone's. The export gives the number of unused backup codes, but leaves out the passkey list, when backup codes were used, and the OpenID Connect issuer and `sub`. Answering requests is yours. |
| 16 rectification | Correct wrong data. | Not covered | There is no rename. In OpenID Connect mode the name is set once, at first sign-in. |
| 17 erasure | Delete data on request. | Partly | `Accounts.delete` removes the account, its sessions, keys, backup codes, links, passkeys and OpenID Connect identity. A held ID token goes when that list is next pruned (see the table above). Audit lines keep the account's opaque id until they are pruned. That id is still personal data, so you need a basis for keeping it, such as Article 17(3)(b) or (e). |
| 25 data protection by design and by default | Defaults that protect data. | Partly | No email service, no outside server, and files only the app's user can read. Access tokens never reach the browser; the ID token does once, at sign-out (SI-15). The scope default above is the exception. |
| 30 records of processing | Keep a record of what you process. | App's job | The table above lists what latchwise stores, for your record. |
| 33 and 34 breach notification | Tell the authority within 72 hours, and people when the risk is high. | App's job | The audit log records sign-ins, failures and admin changes (SI-22) and can help you find out what happened. |
| 28 processors, 44 to 49 transfers | Contracts with processors; rules for sending data abroad. | N/A | latchwise is not a processor and sends no data anywhere. Your hosting and your login server are covered by your own contracts. |

## NIST SP 800-53

[Revision 5, release 5.2.0](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final), the catalog FedRAMP Rev5 uses.
Only the controls a sign-in library touches are listed; most of the catalog is about your system and your
organization.

| Control | What it asks | Status | What latchwise gives, and what stays yours |
| --- | --- | --- | --- |
| AC-2 account management | Create, change, disable and remove accounts, with a record. | Partly | Accounts and roles are made, changed and deleted only by an admin or the login server, and each change is logged (SI-21 to SI-23). There is no automatic disabling of unused accounts (AC-2(3)). |
| AC-3 access enforcement | Enforce approved access. | Partly | `require()` refuses an account without the role a call needs, and role changes apply at once. Naming a role on every route of your app, and refusing a route with none, is yours (SI-21). Control map: ASVS 8.2.1, 8.3.1, 8.3.2. |
| AC-6 least privilege | Only the access needed. | App's job | latchwise gives at least three roles; which role each person gets is yours. |
| AC-7 unsuccessful logon attempts | Limit consecutive failed attempts. | Partly | Failed guesses are limited for the whole app (SI-7). There is no count per account. Control map: NIST 3.2.2. |
| AC-12 session termination, AC-12(1) logout | End sessions on conditions; let users sign out. | Met | Sessions end after at most 7 days and on sign-out (SI-9, SI-10), and also on a password change or reset, deletion, and in OpenID Connect mode losing every group. An admin's role change applies at once but does not end sessions. |
| AU-2, AU-3 event logging and content | Log the right events with enough detail. | Met | SI-22 lists the events and the fields of each line. Choosing more events is yours. |
| AU-9 protection of audit information | Protect logs from change and deletion. | Partly | The log is a 0600 file. Shipping it to a store that cannot be changed is yours. |
| AU-11 audit record retention | Keep logs for the set period. | Met | At least 90 days by default; you can set it longer, not shorter. |
| IA-2 identification and authentication | Uniquely identify and authenticate users. | Met | Each person has their own account; OpenID Connect accounts are keyed on issuer and `sub` (SI-20). |
| IA-2(1), IA-2(2) multi-factor | MFA for privileged and other accounts. | Partly | A passkey with user verification is multi-factor. Password-only accounts are allowed, and there is no setting to require a second factor. Control map: ASVS 6.3.3. |
| IA-2(8) replay resistance | Resist replayed authentication. | Met | Passkey challenges work once; ID tokens are checked against a single-use nonce. Control map: NIST 3.2.7, ASVS 10.5.1. |
| IA-5, IA-5(1) authenticator management, passwords | Manage authenticators; password rules. | Partly | Length, Unicode, storage and recovery follow SP 800-63B-4, with gaps: no blocklist of common passwords, and backup codes are stored without a salt. Control map: NIST 3.1.1.2 and 3.1.2.2. |
| IA-11 re-authentication | Ask again in set situations. | Partly | Adding a key, passkey or backup codes needs a sign-in in the last 10 minutes. Removing a passkey and admin actions do not ask again. Control map: ASVS 7.5.1, 7.5.3. |
| SC-8 transmission confidentiality | Protect data in transit. | App's job | Your app serves HTTPS. latchwise sets the `Secure` cookie flag over HTTPS (SI-9). |
| SC-13 cryptographic protection | Use the cryptography the system needs. | Partly | See "Cryptographic modules" under FedRAMP below. |
| SC-23 session authenticity | Protect sessions. | Met | Random 256-bit tokens, `HttpOnly` and `SameSite=Strict` cookies, and same-origin checks on every change (SI-8, SI-9, SI-12). |
| RA-5 vulnerability monitoring | Scan for known flaws. | Partly | For latchwise itself: OSV and CodeQL run on every change and weekly, dependency review on every pull request. Scanning your app, including your copy, is yours. |
| SR-4 provenance | Know where components come from. | Partly | For latchwise itself: each release has an SBOM and signed build provenance ([README](README.md)). Provenance for the rest of your system is yours. |

## FedRAMP

FedRAMP certifies cloud services for US federal agencies. It does not certify libraries. A provider using latchwise
counts it inside their service and answers for it there.

**Where FedRAMP stands.** The [Consolidated Rules for 2026](https://www.fedramp.gov/2026/) have been in effect since
July 4, 2026. There are two paths:

- **20x**, which asks for Key Security Indicators (KSIs) proven with evidence, in Classes A, B and C.
- **Rev5**, the SP 800-53 control baselines, in Classes B, C and D.

From January 1, 2027, new Rev5 applications must follow the 2026 rules too. No new Rev5 applications are taken after
June 11, 2027, and all grace periods end on February 1, 2028
([deadlines](https://www.fedramp.gov/2026/providers/updating/deadlines/)).

| FedRAMP item | What it asks | Status | What latchwise gives, and what stays yours |
| --- | --- | --- | --- |
| [KSI-IAM-APM](https://www.fedramp.gov/2026/providers/20x/c/key-security-indicators/) passwordless methods | Passwordless sign-in where feasible, otherwise strong passwords with phishing-resistant MFA. | Partly | Passkeys are passwordless and phishing-resistant (control map: NIST 3.2.5). Passwords cannot be paired with a required second factor. For FedRAMP, turn local passwords off and use passkeys, or use a login server that enforces phishing-resistant MFA. |
| [Rev5 IA-2](https://www.fedramp.gov/2026/reference/controls/identification-and-authentication/) FedRAMP guidance | MFA must be phishing-resistant, per CISA. | Partly | As above. |
| [Rev5 IA-5](https://www.fedramp.gov/2026/reference/controls/identification-and-authentication/) FedRAMP requirement and guidance | Authenticators meet SP 800-63 at the level for the class. The guidance adds that FedRAMP requires assertions passed through a third party such as a browser to be encrypted, for example an ID token with JWE. | Partly | The login server's tokens stay on the server during sign-in. At sign-out, though, the ID token goes through the browser to the login server as `id_token_hint` (SI-15), signed but not encrypted. latchwise does not accept encrypted ID tokens. Where this applies, use a login server that accepts sign-out without the hint: end the session yourself and send the browser to `end_session_url(return_to)` with no `id_token`, instead of calling `sign_out()`. The 800-63B gaps are in the control map. |
| KSI-IAM-SNU non-user authentication | Secure authentication for non-user accounts and services, persistently reviewed. | Partly | Agents use scoped keys of at least 256 bits, stored as hashes, with an expiry, and never a person's sign-in (SI-16, SI-24). Access tokens from a login server for agents (SI-24) are not in the Python code yet. Reviewing them is yours. |
| KSI-IAM-AAM automated account management | Account lifecycles and privileges managed by automation. | Partly | In OpenID Connect mode, roles come from the login server's groups at each sign-in, and losing every group ends sessions and keys. A person removed at the login server keeps a live session until it ends, unless your login server sends back-channel logout. |
| KSI-IAM-ELP, KSI-IAM-JIT least privilege, just-in-time | Least privilege, reviewed; just-in-time access. | App's job | Roles per route help. Reviews and just-in-time grants are yours. |
| KSI-IAM-SUS suspicious activity | Disable or secure privileged accounts on suspicious activity. | App's job | An admin can strip access or delete an account at once. Nothing does it automatically. |
| KSI-MLA-OSM, KSI-MLA-LET logging | Central, tamper-resistant logging of listed events. | App's job | One JSON line per event (SI-22), ready to send to a SIEM. Sending and reviewing it is yours. |
| KSI-SCR-MON supply chain monitoring | Watch third-party software for new vulnerabilities. | Partly | latchwise's own dependencies are scanned weekly. Watching the copy in your app is yours. |
| KSI-SVC-VRI resource integrity | Check integrity with cryptography. | Partly | For latchwise itself: releases carry a SHA-256 and signed provenance ([README](README.md)). The KSI covers your whole service. |
| [Cryptographic Module Use](https://www.fedramp.gov/2026/providers/20x/b/cryptographic-module-use/) | Document the cryptographic modules used and whether they are validated under the NIST CMVP (a MUST). Validated modules are encouraged (MAY, SHOULD). | Partly | Passwords are hashed with Argon2id (SI-6), which is not on NIST's list of approved security functions ([SP 800-140C](https://csrc.nist.gov/projects/cryptographic-module-validation-program/sp-800-140-series-supplemental-information/sp800-140c)), so password storage cannot be a validated service. Token and signature checks use the Python `cryptography` package, through `joserfc` and `webauthn`; whether that is validated depends on the OpenSSL build you run. Documenting the modules is yours. Where validated modules are wanted for every sign-in, use passkeys or a login server, with local passwords off. |

## Sources

- [GDPR, Regulation (EU) 2016/679](https://eur-lex.europa.eu/eli/reg/2016/679/oj)
- [NIST SP 800-53 Rev. 5, release 5.2.0](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)
- [FedRAMP Consolidated Rules for 2026](https://www.fedramp.gov/2026/), [deadlines](https://www.fedramp.gov/2026/providers/updating/deadlines/),
  [Key Security Indicators](https://www.fedramp.gov/2026/providers/20x/c/key-security-indicators/),
  [Rev5 identification and authentication controls](https://www.fedramp.gov/2026/reference/controls/identification-and-authentication/),
  [Cryptographic Module Use](https://www.fedramp.gov/2026/providers/20x/b/cryptographic-module-use/)
