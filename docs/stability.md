# Stability

From 1.0.0, `@vaultcompass/conductor-assess` follows semantic versioning
over the surface below. A change that breaks any of it waits for 2.0.0 and is
listed in the changelog. Additions (a new flag, a new optional key, a new
gap reason) can come in a minor release, so a reader of the JSON or the
ledger should ignore keys it does not know.

## What is covered

### Commands

- `conductor-assess assess`: take the baseline and write the ledger.
- `conductor-assess status`: re-check the committed ledger.

### Flags

| Flag | Commands |
|---|---|
| `--root <dir>` | both |
| `--out <dir>` | both |
| `--date <YYYY-MM-DD>` | both |
| `--conductor <path>` | both |
| `--report <sarif>` | `assess` only; refused on `status`. A report from a run with a trust base or `--staged` is refused |
| `--force` | `assess`; accepted and ignored by `status`. Replaces an existing ledger, so every due date restarts |
| `--format text\|json` | `status`; accepted and ignored by `assess`, which always prints text |
| `--version` | none needed |
| `--help`, or its alias `-h` | none needed |

The parser refuses only `--report` on `status`; any other flag that does
not apply to a command is accepted and has no effect there. An unknown
argument exits 2 with the usage text.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Nothing is overdue and everything was checked |
| 1 | At least one finding is overdue, suppressed ones included |
| 2 | Could not check everything: a gate did not run, conductor could not run, a finding is unverified, the ledger is invalid, not committed or dated before the last check, or a usage error. Outranks 1. |

A repository in which vault-guard has nothing to scan, in which one of the
four gates (the scanners whose findings the ledger holds: dep-guard,
vault-guard, gitleaks and osv-scanner) is turned off, or in which intent-guard is enabled and not
installed, exits 2 on every run. `status` in a GitHub Actions `pull_request`
job does too. The README's "Exit codes" and "In CI" say why and what to do.

### Files written

Two files, in `<root>/.conductor-assess/` by default or in `--out`:

- `baseline.json`, the ledger.
- `ASSESSMENT.md`, rewritten on every run. Its three parts are covered (the
  checklist, the improvements list, and the section on which conductor gates
  keep new findings out); its exact wording is not.

Nothing else is written into the repository. When only `.baseline-guard/`
holds a `baseline.json`, that folder is read and updated in place instead (see the README, "Ledgers from baseline-guard").

### Ledger schema 2

Top-level keys: `tool` (`conductor-assess`, or `baseline-guard` on a
ledger written under the earlier name, which is read the same way),
`schema` (2), `baselineDate`, `coverage` (`sources`, `gaps`, each gap
`scanner`, `reason` and optional `kind`: `not-run`, `diagnostic`, `input`
or `unplaceable`), `findings`, `history`, `controlSets`,
`unreportedSeen` and, when it applies, `replaced`.

`replaced` is there only when `assess --force` took the baseline over an
existing ledger: a list, oldest first, with the entries the replaced ledger
held and one for this replacement. Each entry has `date`, and `open` and
`overdue`, the findings the replaced ledger held on that date, counted apart as
in a history entry (both `null` when that ledger could not be read). A ledger
without the key reads as before.

`replaced` is a courtesy record, not evidence. The counts come from the working
copy of the old ledger when `--force` runs, so an uncommitted edit changes
them; earlier entries are lost when that ledger could not be read (a malformed
entry is dropped alone); and deleting the ledger before a plain `assess` leaves
no entry at all. The git history is the record that cannot be edited this way.

Each finding: `id`, `rule`, `title`, `severity`, `asvs`, `soc2`, `fix`,
`source`, `file`, `line`, `identity`, `evidence`, `firstSeen`, `due`,
`status` (`open`, `overdue` or `fixed`), `lastSeen`, `controlsFirst`,
`controlsAt`, and when they apply `advisories`, `fixedOn`, `seenHead`,
`fileSince`, `inputs`, `online`, `movedFrom`, `suppressed` (`since`, `by`), `unverified`,
`unverifiedReason`, `new`, `datedFrom` and `raisedFrom`. `fileSince` is the
check head of the first check that saw the finding in its current file; a
ledger written before that key existed is still read.

`datedFrom` is the `id` of the finding this one took its `firstSeen` from: it
matched that finding (same gate and rule, and the same masked value, package,
or file and line; see the README) and appeared while that finding was in the
ledger and not fixed. `raisedFrom` is there only with `datedFrom`: the severity
the gate gave this finding when it appeared, when that was laxer than the one
it took from the other. Both are for the reader: no check depends on them. A
ledger without the keys reads as before.

`online` is `true` on a dep-guard finding last reported while dep-guard's
online lookups were on. A ledger without the key reads as before: the finding
is then not held back when lookups are off.

A gap's `scanner` is one of the four gates, `conductor` (the run as a whole,
or, with kind `unplaceable`, results with no place in the repository) or
`intent-guard` (it could not run, or, with kind `diagnostic`, conductor wrote
something about it that this tool does not know or cannot read; no finding
waits for it). A gate can have more than one gap.

Each history entry: `date`, `conductor`, `open`, `overdue`, `fixed`,
`unverified`, `suppressed`, `new`, `head` and `ledger` (`committed` or
`outside-repo`).

A ledger of another schema is refused with exit 2. A schema change is a
major release, and the release notes say how to move a ledger forward.

### `status --format json`

Keys: `tool`, `version`, `schema`, `date`, `exit`, `conductor`, `counts`
(the history entry of this check, keys as above), `gaps` (as in the
ledger) and `findings`, each with `id`, `rule`, `severity`, `file`,
`line`, `due`, `status`, and `unverified: true`, `suppressed: true` or
`datedFrom` (as in the ledger) when they apply. Notices and errors go to stderr, never into the JSON.

### Inputs and rules

- conductor 0.14.0 or later. Raising the minimum is a major release. An id
  a later conductor adds is a coverage gap (exit 2) until a release of this
  tool classifies it.
- Due dates from first sighting: critical 7 days, high 30, medium 90, low
  180. When a check first lists a copy of findings that are not fixed, the copy
  is due no later than any of them: it counts from the first sighting of the
  one that makes it due first, at the stricter of the two severities.
- Mapping: OWASP ASVS 4.0.3 (V2.10.4 for secrets, V14.2.1 for known
  vulnerabilities, V14.2.4 for dependency source or integrity) and the
  related SOC 2 criteria (CC6.1 for secrets, CC7.1 for dependencies). SOC 2
  criteria are related, not a mapping an auditor has approved.
- Node.js 22.18 or later. Dropping a Node line that is still maintained is
  a major release.

## What is not covered

- The text output of `assess` and `status`, error and notice wording, and
  the exact text of ASSESSMENT.md.
- What counts as fixed, unverified or suppressed may get stricter in a minor
  release when a case is found that read as fixed while the finding was not
  gone. It never gets looser outside a major release.
- The list of paths vault-guard never scans. This tool keeps its own copy of
  that list, and any release can change it to follow vault-guard's.
- Anything under `scripts/`: repository tooling, not in the npm package.
  These are the checks this project runs on its own files.
- Module paths inside `dist/`: the package has no programmatic API, only
  the `conductor-assess` command.
