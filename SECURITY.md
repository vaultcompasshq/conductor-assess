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

Assess only repositories you trust. conductor-assess runs
[conductor](https://github.com/vaultcompasshq/conductor) over the
repository. conductor starts a set of scanners, which it calls gates, and the
repository can choose which programs those are:

- conductor runs here without a trusted base ref (a reviewed commit to take
  its rules from), and on such a run it prefers the gate programs in the
  repository's own `node_modules/.bin`.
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
in the cases the [README](./README.md#what-this-cannot-see) lists under
"What this cannot see"; an uncommitted edit to a ledger inside the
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
provenance attestation (npm's signed record of which commit and workflow built
a package). Every later release goes through this repository's
release workflow, [release.yml](./.github/workflows/release.yml), which builds
it from a tagged commit and publishes it from GitHub Actions through npm's
trusted-publisher setting, with no stored npm token. npm attaches the
provenance attestation to a release published that way.

As of 1.0.0 there is no later release, so this describes how the workflow is
written, not something it has already done. To check a release yourself, run
`npm view @vaultcompass/conductor-assess@<version> dist.attestations`: it
prints a `provenance` entry when there is one, and nothing when there is not.
