# Security policy

## Supported versions

| Version                | Supported          |
| ---------------------- | ------------------ |
| Latest published minor | :white_check_mark: |
| Any earlier minor      | :x:                |

An earlier minor is not patched. The latest published minor is the one
`pnpm view @vaultcompass/conductor-assess version` reports.

## Reporting a vulnerability

**Please do not open a public GitHub issue for security reports.**

Send details to **security@vaultcompass.io** (or the contact listed on
[vaultcompass.io](https://vaultcompass.io) if that address changes). Include:

- A description of the issue and its impact
- Steps to reproduce (proof-of-concept if possible)
- The affected version (`conductor-assess --version`) and the conductor
  version it ran

We aim to acknowledge receipt within **5 business days** and coordinate a
fix and disclosure timeline with you.

## The trust limit

Assess only repositories you trust. conductor-assess runs conductor over the
repository, and conductor runs programs the repository can choose:

- conductor runs here without a trusted base ref, and on such a run it
  prefers the gate programs in the repository's own `node_modules/.bin`.
- The repository's `.guardrails.yaml` can set `command` and `args` for a
  gate, which names any program for conductor to run.
- osv-scanner's call analysis builds the project.

Running conductor-assess on a repository is therefore like running that
repository's own code. A mode that reads the gates and their settings from a
trusted base ref is future work. Until it exists, a report that an untrusted
repository can run code through these routes is the documented limit, not a
vulnerability; a way around the protections that are in place (the child
PATH that leaves out entries inside the repository, the refusal of a
`--conductor` binary inside the repository, the refusal of partial clones,
the symlink checks on the output folder) is in scope.

## Scope

In scope: a finding counted as fixed while it is still present, other than
in the cases the [README](./README.md#where-findings-come-from) lists under
"Where findings come from"; an uncommitted edit to a ledger inside the
repository that `status` does not refuse; a write outside the output folder;
a way around the protections listed above; command or argument injection
through a flag, the ledger or conductor's report; supply-chain issues in the
published package.

Out of scope: a forged ledger that was committed, and any edit to a ledger
kept outside the repository with `--out`, because `status` compares a ledger
only with its committed copy (see
[Committing the ledger](./README.md#committing-the-ledger) in the README); a
finding that is wrong or missing inside a gate (report it to
dep-guard, vault-guard, gitleaks or osv-scanner); conductor's own behaviour
(report it to conductor); the trust limit above; third-party dependencies
(report to the upstream maintainer; we still welcome coordinated
notification).

## npm provenance

Version 1.0.0 is the first publish of `@vaultcompass/conductor-assess`. It is
published by hand by a maintainer, because npm offers the trusted-publisher
setting only on a package that already exists, so it carries no npm
provenance attestation. Every later release goes through this repository's
release workflow, which builds it from a tagged commit and publishes it
through npm's OIDC trusted-publisher path with a provenance attestation.
