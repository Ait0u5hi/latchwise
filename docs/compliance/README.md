# Compliance evidence

latchwise is a code library, so it cannot be "SOC 2 compliant" or "ISO 27001 certified". Those audits certify an
organization's controls, not a piece of code. What latchwise can give you is evidence: what it does, which standard
asks for it, and the test that shows it. You use that evidence in your own audit.

## What is here

| Evidence | Where | What it shows |
| --- | --- | --- |
| Control map | [control-map.md](control-map.md) | Each OWASP ASVS 5.0 requirement for authentication, sessions, authorization and OpenID Connect clients, and the NIST SP 800-63B-4 sections for a verifier, mapped to latchwise's rules and the test that evidences each one. It also says plainly what latchwise does not do and what your app must do. |
| GDPR, NIST SP 800-53, FedRAMP | [other-frameworks.md](other-frameworks.md) | What latchwise stores about a person, and what it gives you to show for GDPR, the SP 800-53 controls a sign-in touches, and FedRAMP's 2026 rules; what stays your job. |
| The rules | [rules.md](../rules.md) | Every rule (SI-1 to SI-25) and the standard behind it. |
| Tests | `python/tests/`, `conformance/` | `make ci` runs them; CI runs them on every change, on Python 3.11 and 3.13. |
| Conformance check | [conformance.md](../conformance.md) | Run it against your own running app: it checks your wiring, not only the library. |
| OpenSSF Scorecard | [Scorecard workflow](../../.github/workflows/scorecard.yml) | A weekly score of this repository's supply-chain practices, published at [scorecard.dev](https://scorecard.dev/viewer/?uri=github.com/Ait0u5hi/latchwise). |
| Dependency audit | OSV, dependency review and CodeQL workflows | Every pull request and every week: known advisories in the pinned libraries, new dependencies, and code scanning. |
| Signed releases | [Release workflow](../../.github/workflows/release.yml) | Each tagged release has the Python files as one archive, its SHA-256, a CycloneDX SBOM of the libraries it runs on, and signed build provenance for the archive and the SBOM (GitHub artifact attestations, signed with Sigstore). The workflow checks that the tag's commit is on main. |

## Check a release before you copy it in

```bash
gh attestation verify latchwise-python-v1.0.0.tar.gz --repo Ait0u5hi/latchwise \
    --signer-workflow Ait0u5hi/latchwise/.github/workflows/release.yml --source-ref refs/tags/v1.0.0 \
    --deny-self-hosted-runners
gh attestation verify latchwise-python-v1.0.0.tar.gz --repo Ait0u5hi/latchwise \
    --signer-workflow Ait0u5hi/latchwise/.github/workflows/release.yml --source-ref refs/tags/v1.0.0 \
    --predicate-type https://cyclonedx.org/bom --deny-self-hosted-runners
gh attestation verify latchwise-python-v1.0.0.cdx.json --repo Ait0u5hi/latchwise \
    --signer-workflow Ait0u5hi/latchwise/.github/workflows/release.yml --source-ref refs/tags/v1.0.0 \
    --deny-self-hosted-runners
sha256sum -c latchwise-python-v1.0.0.tar.gz.sha256
```

The first command shows the archive was built by this repository's release workflow, on a GitHub-hosted runner,
from the tag you name. The workflow also checks that the tag's commit is on main, but a tag on another branch would
run that branch's copy of the workflow, which could skip the check. To be sure, check it yourself in a clone:
`git merge-base --is-ancestor v1.0.0 origin/main`. The second command
shows an SBOM was signed for that same archive, and the third shows the `.cdx.json` file you downloaded is the one the
workflow built. The SBOM (`.cdx.json`) lists every library the files run on, with
exact versions, for your own vulnerability tracking. It is made for Linux and the Python on GitHub's `ubuntu-latest`
runner (CPython 3.12 today); other platforms may pull different wheels. After
you copy the files in, pin them by hash in your app ([Getting started](../getting-started.md)).

## Using it in your audit

How to use this depends on your auditor, but in practice:

- **SOC 2 (Trust Services Criteria).** The control map supports the logical access criteria, CC6.1 to CC6.3:
  authentication, sessions, roles and removing access. The audit log (SI-22) supports monitoring, CC7.2. Signed
  releases, the SBOM and the dependency audit support change management, CC8.1, and the
  management of an outside component, CC9.2. Keep the release you adopted, its attestation check and the control map at that version
  with your evidence.
- **ISO/IEC 27001:2022 (Annex A).** The same evidence supports A.5.15 (access control), A.5.17 (authentication
  information), A.8.5 (secure authentication), A.8.2 (privileged access rights), A.8.15 (logging) and A.8.28
  (secure coding). The control map's "App's job" lines are what your own controls must cover.
- **Your part.** Rows marked *App's job* or *Not covered* are yours: TLS, the screens, how you keep the state
  directory, backups, and anything latchwise leaves out, such as email recovery. An auditor will ask how you cover
  them.

Nothing here is legal or audit advice, and no auditor has reviewed latchwise.
