# conductor assess

Audit the code you already have. `conductor-assess` turns conductor's report
on a repository as it is today into a dated remediation ledger, mapped to
OWASP ASVS 4.0.3 and related SOC 2 criteria, and re-checks it until each
finding is gone.

It is preparation for a CASA or SOC 2 assessment, not the assessment. It never
prints pass, ready or compliant.

conductor assess is part of Conductor: it reads the report `conductor run`
writes and changes nothing about what conductor or any gate reports. The
gates (dep-guard, vault-guard, intent-guard) do not depend on it.

Assess only repositories you trust: see [Trust](#trust) below.

## Install

```
pnpm add -g @vaultcompass/conductor-assess
```

It needs Node.js 22.18 or later, git, and conductor 0.14.0 or later with the
gates it runs installed (see [Requirements](#requirements)).

The repository also needs conductor's policy file, `.guardrails.yaml`. If it
has none, `conductor init --dry-run` shows the file and `conductor init`
writes it. Install gitleaks and osv-scanner first: `conductor init` enables
their gates only when it finds them on PATH, and a gate that is not enabled
is a coverage gap here (exit 2). The policy it writes also enables
intent-guard, so install intent-guard too, or set `enabled: false` under
`gates.intent`; otherwise every run exits 2.

## Use

```
conductor-assess assess    # take the baseline
conductor-assess status    # later: what is fixed, open, overdue or new
```

Results go to `.conductor-assess/baseline.json` and
`.conductor-assess/ASSESSMENT.md`. Commit them: the ledger is the record. A
symlinked output folder or ledger is refused.

| Flag | Meaning |
|---|---|
| `--root <dir>` | Repository root (default `.`) |
| `--out <dir>` | Where to write results (default `<root>/.conductor-assess`) |
| `--date <YYYY-MM-DD>` | Date to record (default today, UTC) |
| `--conductor <path>` | The conductor binary (default: `conductor` on PATH). A path with a slash is resolved against the current directory; a bare name is looked up on PATH, skipping relative entries. A binary inside the repository is refused. |
| `--report <sarif>` | `assess` only: read a conductor SARIF log made earlier by the command below, instead of running conductor. It must come from a full run, with no `--trust-base` and no `--staged`; a report that shows either is refused (exit 2). `status` always runs conductor itself, so an old report cannot make a finding look fixed. |
| `--force` | `assess`: replace an existing ledger. Every due date restarts, so an overdue finding is no longer overdue; the new ledger records when it replaced one, and how many open and overdue findings that one held. |
| `--format <text\|json>` | `status`: print a JSON summary on stdout |
| `--version` | Print the version |
| `--help` | Show the usage text |

What 1.0 keeps stable (commands, flags, exit codes, files, the ledger and
JSON keys) is listed in [docs/stability.md](./docs/stability.md).

### Ledgers from baseline-guard

This tool was first named baseline-guard, and ledgers written under that name
still work. When only `.baseline-guard/` holds a `baseline.json`, that folder
is read and updated in place; to rename it, run
`git mv .baseline-guard .conductor-assess` and commit. When both folders hold
one, `.conductor-assess/` is used and the other is left untouched.

## Where findings come from

conductor-assess does not scan. Every finding comes from conductor's report, and
conductor 0.14.0 or later is needed on PATH, with a `.guardrails.yaml` in the
repository. `assess` and `status` run:

```
conductor run --project <root> --format sarif --output <tmp>/conductor.sarif
```

That runs every enabled gate over the whole tree and the whole git history,
not a change. The four gates that feed the ledger are:

| Source | Looks for | ASVS |
|---|---|---|
| gitleaks | Secrets anywhere in git history | V2.10.4 |
| vault-guard | Secrets in tracked files | V2.10.4 |
| osv-scanner | Dependencies with known vulnerabilities | V14.2.1 |
| dep-guard | Dependency source or integrity risk | V14.2.4 |

intent-guard results are ignored: they judge a change, not a baseline. An
intent-guard that is enabled and could not run still makes conductor's run
incomplete, so it is listed as a gap and the exit code is 2, but no finding
of the four gates waits for it. The same holds for a `conductor/*` id about
intent-guard that this tool does not know, for a notification about it that
cannot be read, and for a result on intent-guard's own run that cannot be
read. A result on conductor's own run that cannot be read is a gap about the
whole run, even when it names intent-guard, and holds back every finding that
is not reported. Turning intent-guard off is not a gap.

Run `status` on `push` or `schedule` in CI, not on `pull_request`. In a
GitHub Actions `pull_request` job conductor refuses to run without a trust
base, and `status` never gives it one, because a run against a trust base
judges the change and not the whole tree. So there `status` always exits 2
and leaves the ledger as it was.

All four gates in the table are required. A gate that did not run (missing,
failed, unparseable, disabled or deferred in `.guardrails.yaml`) is a coverage
gap: it is listed in the assessment, its findings are marked unverified, keep their due dates and are
never counted as fixed while it is missing. So is a gate that ran and examined
nothing, where the report says so: a vault-guard run that counts 0 files
scanned (`nothing-scanned`), or gives no usable count (`files-scanned-unknown`).
conductor writes no note for a full dep-guard run that examined nothing (see
"What this cannot see" below). Deleting the only file a repository had can cause
it too, and then the finding really is gone, but the report looks the same as
when the gate was kept from looking, so the finding stays unverified and the
exit code is 2 until the gate scans something again. A repository in which
vault-guard has nothing to scan exits 2 too; vault-guard 1.15.5 refuses such
a scan itself, so there the gap reads `gate-failed`.

dep-guard's online lookups, when they are on, run against a deadline. When
the report says some were cut off (`online-lookups-cut-off`), or that they
were on without saying how many were cut off (`online-lookups-unknown`),
dep-guard is a gap for that run. The second case is a dep-guard that sends
conductor no usable online summary: with lookups on it exits 2 on every run,
until dep-guard is upgraded or lookups are turned off. For
`online-lookups-cut-off`: dep-guard's default budget for lookups on a full run
is 20 seconds, which a large repository, or a CI runner with no saved cache,
can exceed on every run. Raise `online-budget-ms` (in milliseconds; 300000 is
accepted) under `gates.dependencies.options` in `.guardrails.yaml`, and raise
it again if lookups are still cut off. A dep-guard finding
last reported with lookups on is not closed by a run with them off: it stays
unverified, whether or not that finding needed a lookup, until they are on
again. If you turned lookups off for good, take a new baseline with
`assess --force`: it replaces the ledger, so first-seen dates, due dates and
history start again, and only the counts under `replaced` are left of the old
one. A ledger written before the lookups were recorded has no such
mark, and its findings are checked from their next sighting on.

A gap that names no gate (a `conductor/*` id with no gate, a conductor run
that did not complete and does not say which gate failed, a malformed part of
the report) holds back every finding that is not reported, whichever gate it
came from.

A finding whose location cannot be placed inside the repository is counted as
a gap too, and its path is never written. Test, docs and fixture paths are not reported; vendored paths are
ignored; lockfiles are not reported for vault-guard; a vault-guard finding in an
untracked file is a gap unless git ignores the file.

osv-scanner is judged differently. With no lockfile left, conductor says
there was nothing for it to scan (`nothing-to-scan`), and that is not a gap
by itself, so a repository with no dependencies can exit 0. An open
osv-scanner finding is then judged by its own lockfile: unverified while the
manifest beside that lockfile (`package.json`, for example) is still tracked,
fixed when the manifest is gone as well.

The reader is written to the source of conductor 0.14.0 and 1.4.0 and accepts
the shapes both write: `nothing-to-scan` as a SARIF result (0.14.0 to 0.17.0)
or a notification (0.18.0 and later), a failed gate with no run of its own
or, from 1.0.0, with one marked as not completed, and `nothing-scanned`,
which conductor writes from 1.2.0. The count of scanned files on vault-guard's
own run is read as well, which covers the versions before that. A later
conductor is accepted too, and a `conductor/*` id this tool does not know is a
gap (exit 2): for the gate it names, whose missing findings then stay
unverified, or for the run as a whole when it names none or names a gate this
tool does not know. One that names intent-guard exits 2 as well and holds back
no finding. The gap line says to upgrade conductor-assess: a release that
knows the id clears the gap, unless the id means one.

A finding is fixed only when the gate that found it ran again, with nothing
in conductor's report that puts its output in doubt, over the same inputs and
with the same ignore and tuning files as when it reported the finding, and
nothing it reports anywhere in the tree, nor any rename git records, nor
(for vault-guard) any copy git records into a path vault-guard may not have
looked at, carries the finding.
Editing the flagged line keeps the finding and its due date, and so does
moving or copying it: a finding found again in another file, including a new
copy under a test, docs, fixture or vendored path, keeps its id, first-seen
and due dates. Long secret-like tokens in evidence are masked before anything
is written.

A finding that is not reported but cannot be confirmed gone is never fixed:

- **Unverified** (exit 2): its gate did not run, or conductor's report, in a
  result or a notification, puts the gate's whole output in doubt
  (`gate-missing`, `gate-failed`, `gate-output-unparseable`,
  `gate-did-not-complete`, `nothing-scanned`, `blocking-count-mismatch`,
  `blocking-threshold-unknown`, or any `conductor/*` id this tool has not
  classified; the per-input ids, such as `lockfile-no-longer-scanned`,
  act only through the lockfile list below); a gap names no gate;
  dep-guard's online lookups were cut off, or were on when it last reported
  the finding and are off now; some results could not be placed; a lockfile
  the gate read when it reported the finding is no longer read (osv-scanner's
  list comes from conductor's report, dep-guard's from the tracked files);
  the file is still tracked but gone from the working tree (the gates read
  the working tree, and vault-guard skips such a file; a sparse checkout's
  skip-worktree files read this way too, which fails closed); git, comparing
  the working tree (staged or not) with the commit of the check that last saw
  the finding, records the file as renamed, or for vault-guard as copied from
  a file that also changed into a path vault-guard never scans or, whenever
  any vault-guard control file (`.vault-guard.json`,
  `.vault-guard.local.json`, `.vault-guard.baseline.json`, root or nested)
  is present, into any path, and the gate did not report it at the new
  path; the clone is shallow; or gitleaks stopped reporting a
  commit that is still in history. With no vault-guard control file at all,
  a copy into a path vault-guard does scan, where it reported nothing, is
  vault-guard's own verdict: moving keys to the environment and adding a
  `config.example.js` with placeholders closes the findings. That is the
  exception, not the rule: `vault-guard init` writes a `.vault-guard.json` by
  default, so in any repository where vault-guard init has run, the same
  remediation stays unverified (exit 2) for as long as git records the copy.
  An ignore or baseline entry could cover the copy's path, vault-guard does
  not say which files it scanned, and its control files are hashed, never
  parsed, so a scanned path cannot be told from an ignored one.
  The paths vault-guard never scans
  are mirrored from vault-guard 1.15.5 (its never-scanned root directories,
  and `.lock`, `.log`, `.map`, lockfile names, minified and bundled files,
  `.pnp.cjs` and `.pnp.loader.mjs`) and must be re-checked on a vault-guard
  upgrade; vault-guard's content-based binary classifier is not mirrored, so
  a copy into a file vault-guard classifies as binary is a residual. The
  commit compared against must hold the finding's file: when the recorded
  commit is gone (squashed and collected), the newest recorded check commit
  dated no later than the finding's last sighting, still in history and
  holding the file, is used, or else the commit that last changed the ledger
  if it holds the file and that ledger's last check is dated no later than
  the finding's last sighting; with none, a gone file stays unverified. A
  commit dated after the last sighting is never used: another file may have
  taken the old path by then.
- **Suppressed** (keeps its due date; overdue still exits 1): one of the
  gate's own control files changed since the finding was first or last seen
  (`.vault-guard.json`, `.vault-guard.local.json`,
  `.vault-guard.baseline.json`, `.gitleaksignore`, `.gitleaks.toml`,
  `osv-scanner.toml` at the root or in any directory holding a tracked file,
  `.dep-guard.json`, `.dep-guard.local.json`, `.dep-guard.baseline.json`,
  `.npmrc`), whether tracked, untracked or git-ignored, or conductor says
  osv-scanner's own `osv-scanner.toml` filtered it. The
  files are hashed, never parsed. ASSESSMENT.md lists suppressed findings in
  their own section with the files that changed. A suppressed finding leaves
  that state only when the gate reports it again or the files are back to how
  they were; there is no manual close yet. So a gitleaks fingerprint listed in
  `.gitleaksignore` after rotating stays suppressed, and overdue, until
  accept-with-reason exists.

What this cannot see, and so still reads as fixed: an inline vault-guard
ignore directive in the source line; a line moved into an existing file the
gate skips or an unchanged `.vault-guard.json` already ignores; a moved or
copied file rewritten until less than 30 percent of it is the original (the similarity
threshold this tool gives git; below it git sees a removal and a new file,
and only a gate that reports the secret at the new path keeps the finding); a
copy already present under a path vault-guard never scans when the finding
was first seen; a copy made under such a path after the first sighting when
history is then rewritten past that sighting (no recorded base before the
copy survives); a lockfile edited in place to drop a package; a finding from
vault-guard, osv-scanner or dep-guard whose gate was since upgraded or
downgraded to a build that no longer reports a rule, with its control files
unchanged (the report names each gate's version, and this tool reads it but
does not compare it between runs; a gitleaks finding stays unverified instead
while its commit is in history).

The report leaves these out too, so they also still read as fixed:

- A change in `.guardrails.yaml` that makes a gate look at less. The file is
  not hashed. `gates.<role>.command` and `args` can replace the gate, which is
  the known trust gap described under Trust, and an entry under
  `gates.<role>.options` can turn a check off or narrow it. The one such change
  this tool sees is dep-guard's online lookups going off.
- A full dep-guard run that examined nothing. conductor writes
  `nothing-scanned` for dep-guard only on a `--staged` run with nothing staged.
- dep-guard online lookups that were cut off, when dep-guard sends conductor
  no usable online summary and conductor did not give it `--online`. conductor
  then records only that the flag was not given, and dep-guard's own
  `.dep-guard.json` may have turned lookups on.
- dep-guard online lookups that failed for another reason, such as a registry
  that did not answer. On a full run dep-guard still completes, and conductor's
  report does not carry the failure.
- A lockfile osv-scanner read no package from, when its verbosity is lowered
  in the policy. conductor marks such a lockfile from osv-scanner's own output
  lines, and a lower verbosity hides them.

A supplied `--report` from a `--staged` run is recognised by dep-guard's mode
or by an empty index. With dep-guard not in the report and something staged,
nothing in it says so.

Reading moves runs no repository program: conductor-assess writes the working
tree into a throwaway index and object folder with git plumbing that runs no
hook, clean filter, git-lfs or fsmonitor, and changes nothing in the
repository's index, refs or object content (hashing an object the repository
already has can refresh that object file's timestamp). It hashes every
tracked and untracked, not-ignored file once per base commit; on a tree with
about 3000 untracked files that took about 9 seconds and 390 MB of temporary
space.

A partial clone (`git clone --filter`) is refused: `status`, and `assess`
unless it reads a supplied `--report`, exit 2 before conductor or any git
history lookup runs, and ask for a full clone. In a partial clone git fetches
a missing object on demand by running the remote's transport, including an
`upload-pack` program set in the repository's own config; gitleaks reading
history triggers it, and so would this tool's move and history lookups. Any
`extensions.partialClone` key, whatever its value, or a `promisor` remote
counts as partial. conductor-assess's own git calls also set
`GIT_NO_LAZY_FETCH` (honoured by git 2.44 and later).

A copy under a test, docs, fixture or vendored path holds a finding open only
if it appeared after the finding was first seen; a fixture that was already
there when the baseline was taken does not.

vault-guard identifies a secret by its type, the first four characters and
the length, so two different keys with the same three in different files can
be paired: the older finding's id and dates move to the newer key. That keeps
a finding open, never closes one, but it can make a new key read as older
than it is.

Run `status` on a full clone (in GitHub Actions, `fetch-depth: 0`): in a
shallow clone a gitleaks finding that is not reported cannot be told from one
whose commit is outside the fetched history, so it stays unverified. A
gitleaks finding becomes fixed only when its commit is no longer in history.

A rename and a fix made in the same change read as unverified, because git
records the move and the gate reports nothing at the new path. Run `status`
between the two changes, as with a control-file edit and a fix.

A control file that differs between machines (an untracked
`.vault-guard.local.json` on a laptop but not in CI) turns real fixes into
suppressed ones, so run `status` in one environment, preferably CI. In the
same way, a CI step that writes a per-run token into the repository's
`.npmrc` before `status` changes that file on every run, so every dep-guard
fix reads as suppressed: write the token to the user-level `~/.npmrc` or pass
it through the environment instead.

### Committing the ledger

`status` starts only from the committed ledger: it refuses to run when
`.conductor-assess/baseline.json` is not committed or differs from its
committed copy, and when `--date` is earlier than the last check. Commit the
ledger after `assess` (including `assess --force`) and after every `status`.
A ledger written outside the repository with `--out` cannot be committed;
`status` runs and records the check as `outside-repo`, and edits to such a
ledger cannot be detected. A `.gitattributes` filter or eol rule on the
ledger makes it differ from its committed copy, so leave it unfiltered.

What `assess --force` records under `replaced` is a courtesy, not evidence: it
counts the working copy of the old ledger, so an uncommitted edit changes the
counts, and deleting the ledger before a plain `assess` records nothing. The
git history is the record that cannot be edited this way.

Committing makes every change to the ledger attributable and reviewable in a
pull request; it does not prove anyone looked. Add a CODEOWNERS entry for
`.conductor-assess/` and for the control files listed above, as vault-guard
and dep-guard recommend for their own. A forged ledger committed together
with code is not detected: reading the ledger from a trusted base is future
work.

Due dates run from the day a finding is first seen: critical 7 days, high 30,
medium 90, low 180.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Nothing is overdue and everything was checked |
| 1 | At least one finding is overdue, suppressed ones included: suppressing a finding does not stop its clock |
| 2 | Could not check everything: a gate did not run, conductor could not run, a finding is unverified, the ledger is invalid, not committed or dated before the last check, or a usage error. Outranks 1, because an unchecked finding has verified nothing. |

Three setups exit 2 on every run. No setting turns off the first two, because
an unlooked-at tree would otherwise read as clean:

- vault-guard has nothing to scan. It clears once the repository has at least
  one tracked file vault-guard scans. Until then, read the gaps in
  ASSESSMENT.md or in `--format json`. The `vault-guard` reason is
  `gate-failed` or `nothing-scanned`, depending on the vault-guard version
  (`gate-failed` also covers other vault-guard failures). If that is the only
  gap, everything else was checked.
- One of the four gates is turned off, deferred or not installed. Enable it
  and install its program. Turning vault-guard off does not help a repository
  it has nothing to scan in: that is a gap too.
- intent-guard is enabled, as `conductor init` writes it, and not installed.
  Install it, or set `enabled: false` under `gates.intent` in
  `.guardrails.yaml`. No finding waits for it.

## ASSESSMENT.md

Three parts, rewritten on every run:

1. A checklist: coverage (what ran, what did not, and the areas no gate looks
   at), then one table per severity with ASVS, related SOC 2 criteria, due date
   and status, then the fixed items.
2. An improvements list of at most seven lines, overdue first. Coverage gaps
   are never dropped from it; if there are too many lines, the lowest-priority
   ones fold into "and N more". It lists what is left, never a claim that the
   baseline is stable.
3. A guardrails handoff: which conductor gates keep future changes from adding
   to the ledger, pointing at `conductor init` rather than writing a policy
   file. Coverage comes from conductor's report; `.guardrails.yaml` is not
   parsed.

Text taken from conductor's report, such as an id or a path, is shown on one
line here and on the console: a control character prints as `{U+000A}`, text
over 300 characters is cut in the middle and says how much, and in this file
Markdown in it is escaped. `baseline.json` keeps the text of a gap uncut.

## Trust

Assess only repositories you trust. conductor-assess runs conductor, and
conductor runs the assessed repository's own programs:

- conductor runs without a trusted base ref here, and on such a run it
  prefers the gate programs in the repository's own `node_modules/.bin`, so
  a repository can supply the code that scans it.
- The repository's own `.guardrails.yaml` can set `gates.<role>.command` and
  `args`, which names any program for conductor to run. `.guardrails.yaml`
  is not hashed, so a change there is not seen as a change to the gates.
- osv-scanner's call analysis builds the project.

conductor's child process gets only the absolute PATH entries that lie
outside the repository, and a `--conductor` binary inside the repository is
refused, but that does not make an untrusted repository safe to assess. A
mode that reads the gates and their settings from a trusted base ref is
future work. See [SECURITY.md](./SECURITY.md).

## Requirements

Node.js 22.18 or later, git, and conductor 0.14.0 or later with the gates it
runs installed: dep-guard, vault-guard, gitleaks and osv-scanner.
[conductor's README](https://github.com/vaultcompasshq/conductor#readme) says
how to install them.

## Security

Report a vulnerability privately as [SECURITY.md](./SECURITY.md) describes,
not in a public issue.

## License

MIT, see [LICENSE](./LICENSE).
