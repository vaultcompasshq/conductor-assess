# conductor assess

`conductor-assess` turns a security scan of a repository you already have into
a dated list of findings, and checks that list again as you work through it.
It is for teams preparing for a CASA or SOC 2 assessment. It is not the
assessment, and it never prints pass, ready or compliant.

[conductor](https://github.com/vaultcompasshq/conductor) is a separate tool
that runs up to five security checks over a repository, which it calls gates,
and writes one report. conductor-assess runs conductor, reads that report, and
scans nothing itself.

## What you get

Part of a real `ASSESSMENT.md`, for a small sample repository with a made-up
token and two old npm packages in it. It is trimmed: the full file also lists
what was checked, the high findings, and what to do next.

> **4 open findings (2 critical, 2 high), 0 fixed, 0 overdue.**
>
> | | ID | Rule | Where | ASVS | SOC 2 | Due | Status |
> |---|---|---|---|---|---|---|---|
> | [ ] | 7e52d8ea1849 | vault-guard/github-token Secret in a tracked file | `src/config.js:3` | V2.10.4 | CC6.1 | 2027-01-07 | open |
> | [ ] | f72ddab9ced7 | osv-scanner/package Dependency with a known vulnerability | `package-lock.json` | V14.2.1 | CC7.1 | 2027-01-07 | open |
>
> - **7e52d8ea1849** `github-token ghp_...(40c)`. Fix: Remove it from the file, rotate it, and load it from the environment.
> - **f72ddab9ced7** `minimist@1.2.5` (GHSA-xvch-5gv4-984h). Fix: Upgrade to a fixed version that is at least seven days old.

## Set it up

You need Node.js 22.18 or later, git, and a full clone of a repository you
trust. Run the last three commands at the top of that repository.

```sh
brew install gitleaks osv-scanner    # or install both from their own releases
npm install -g @vaultcompass/conductor @vaultcompass/dep-guard @vaultcompass/vault-guard @vaultcompass/intent-guard @vaultcompass/conductor-assess

conductor init             # writes .guardrails.yaml, conductor's settings
conductor-assess assess    # writes .conductor-assess/ASSESSMENT.md and baseline.json
git add .guardrails.yaml .gitignore .conductor-assess && git commit -m "Security baseline"
```

`assess` prints one summary line and exits 0 when every check ran, even with
findings open: nothing is overdue on the first day. For the sample above:

```
Baseline 2026-12-31: 4 open findings (2 critical, 2 high), 0 fixed, 0 overdue.
```

If it exits 2, the output names what could not be checked. Later, run
`conductor-assess status`: it exits 1 once a finding is past its due date.

## What it does not do

- It finds nothing of its own. It is only as good as the four gates it reads.
- It does not look at authorization, business logic, cloud settings or
  company policies. `ASSESSMENT.md` lists the areas nothing looked at.
- It does not know whether you rotated a leaked secret.
- It does not catch every way a finding can be hidden rather than fixed. The
  known cases are [listed below](#what-this-cannot-see).
- It does not make an untrusted repository safe to scan. Assess only
  repositories you trust: see [Trust](#trust).

## What happens to a finding

This is what `status` said about the token in the sample, after one change at
a time to the baseline above. The due date was 2027-01-07.

| Change | Finding in `src/config.js` | Exit code |
|---|---|---|
| **Fix**: the line reads `process.env.GITHUB_TOKEN`, and the edit is committed | fixed | 0 |
| **Move**: the line is cut from the file and put in `src/keys.js`, in one commit | open, same ID and due date, now at `src/keys.js:2` | 0 |
| **Rename**: `git mv src/config.js src/settings.js` | open, same ID and due date, now at `src/settings.js:3` | 0 |
| **Rename out of sight**: `git mv src/config.js vendor/config.js`, a folder vault-guard does not scan | open, unverified, same due date | 2 |
| **Ignore**: a new `.vault-guard.json` tells vault-guard to skip the file | open, suppressed, same due date | 0 |
| **Nothing**, checked on 2027-01-08 | overdue | 1 |

The same token was also a second finding, from gitleaks, because it is in git
history. That one stayed open in every row: editing a file does not take a
secret out of history. Moving the token in a new commit added a gitleaks
finding for that commit too.

Two things to know:

- Stage or commit a fix before you run `status`. vault-guard reads the staged
  copy of a file as well as the one on disk, so an edit that is not staged
  leaves the finding open.
- If a secret is copied to a second file while its finding is not fixed, and a
  check sees both, the copy is a finding of its own, due no later than the
  first. Removing the first copy then closes the first finding, and the second
  stays open with its due date. It can be overdue on the day it appears.

The table is from runs with conductor 1.4.0, vault-guard 1.15.5 and gitleaks
8.30.1, using `--date` to set the day. The tests cover the same changes with
recorded and edited conductor reports: see
[tests/cli.test.ts](./tests/cli.test.ts), under "missing is not fixed".
The full rules are in [How findings are matched](#how-findings-are-matched-detail).
The table was not made again for conductor 1.6.0 and vault-guard 1.17.0, which
the tool was checked against later. The copied secret, in the second point
above, was seen on those two.

## Where findings come from

Every finding comes from conductor's report. `assess` and `status` run:

```
conductor run --project <root> --format sarif --output <tmp>/conductor.sarif
```

That checks the whole tree and the whole git history, not one change. Four of
conductor's five gates feed the ledger, which is the file the findings and
their dates are kept in:

| Gate | Looks for | OWASP ASVS 4.0.3 | What that requirement asks | Related SOC 2 criterion |
|---|---|---|---|---|
| [gitleaks](https://github.com/gitleaks/gitleaks) | Secrets anywhere in git history | V2.10.4 | Secrets and API keys are managed securely and are not in source code or its repositories | CC6.1 |
| [vault-guard](https://github.com/vaultcompasshq/vault-guard) | Secrets in tracked files | V2.10.4 | The same | CC6.1 |
| [osv-scanner](https://github.com/google/osv-scanner) | Dependencies with known vulnerabilities | V14.2.1 | Components are up to date, preferably checked by a dependency checker | CC7.1 |
| [dep-guard](https://github.com/vaultcompasshq/dep-guard) | Dependency source or integrity risk | V14.2.4 | Third-party components come from pre-defined, trusted and maintained repositories | CC7.1 |

That is the whole mapping: one row for each gate, whatever the rule, kept in
[src/mapping.ts](./src/mapping.ts). The ASVS column is this project's reading
of the
[ASVS 4.0.3 text](https://github.com/OWASP/ASVS/tree/v4.0.3/4.0/en), shortened
here. The SOC 2 criteria are related, not a mapping an auditor has approved.
A finding is evidence about one requirement. A list with no findings does not
show that the requirement is met.

The fifth gate, [intent-guard](https://github.com/vaultcompasshq/intent-guard),
checks a change against what was approved for it. It says nothing about code
that is already there, so its results are not in the ledger.

Findings under test, docs and fixture paths are not reported, and nor are
those in vendored or generated code. A secret in git history is reported
whatever its path was. Long secret-like tokens are masked before anything is
written.

Due dates run from the day a finding is first seen: critical 7 days, high 30,
medium 90, low 180.

## Use

```
conductor-assess assess    # take the baseline
conductor-assess status    # later: what is fixed, open, overdue or new
```

Results go to `.conductor-assess/baseline.json`, the ledger, and
`.conductor-assess/ASSESSMENT.md`. Commit them: the ledger is the record. A
symlinked output folder or ledger is refused.

| Flag | Meaning |
|---|---|
| `--root <dir>` | Repository root (default `.`) |
| `--out <dir>` | Where to write results (default `<root>/.conductor-assess`) |
| `--date <YYYY-MM-DD>` | Date to record (default today, UTC) |
| `--conductor <path>` | The conductor binary (default: `conductor` on PATH). A path with a slash is resolved against the current directory; a bare name is looked up on PATH, skipping relative entries. A binary inside the repository is refused. |
| `--report <sarif>` | `assess` only: read a conductor SARIF log made earlier by the command above, instead of running conductor. It must come from a full run, with no `--trust-base` and no `--staged`; a report that shows either is refused (exit 2). `status` always runs conductor itself, so an old report cannot make a finding look fixed. |
| `--force` | `assess`: replace an existing ledger. Every due date restarts, so an overdue finding is no longer overdue; the new ledger records when it replaced one, and how many open and overdue findings that one held. |
| `--format <text\|json>` | `status`: print a JSON summary on stdout |
| `--version` | Print the version |
| `--help` | Show the usage text |

What 1.0 keeps stable (commands, flags, exit codes, files, the ledger and
JSON keys) is listed in [docs/stability.md](./docs/stability.md).

### In CI

Run `status` on `push` or `schedule`, not on `pull_request`. In a GitHub
Actions `pull_request` job conductor refuses to run without a trust base (the
commit it should take its rules from), and `status` never gives it one,
because a run against a trust base judges the change and not the whole tree.
So there `status` always exits 2 and leaves the ledger as it was.

Use a full clone (in GitHub Actions, `fetch-depth: 0`). In a shallow clone a
gitleaks finding that is not reported cannot be told from one whose commit is
outside the fetched history, so it stays unverified.

Run `status` in one environment, preferably CI. A gate's settings file that
differs between machines (an untracked `.vault-guard.local.json` on a laptop
but not in CI) turns real fixes into suppressed ones. In the same way, a CI
step that writes a per-run token into the repository's `.npmrc` before
`status` changes that file on every run, so every dep-guard fix reads as
suppressed: write the token to the user-level `~/.npmrc` or pass it through
the environment instead.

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
`.conductor-assess/` and for the gates' own settings files
([listed below](#suppressed)), so that a change to them asks for a review.
A forged ledger committed together
with code is not detected: `status` compares the ledger only with the copy
committed on the branch it runs on, never with another branch.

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
  and install its program. `conductor init` turns gitleaks and osv-scanner on
  only when it finds them on PATH, so install them before you run it. Turning
  vault-guard off does not help a repository it has nothing to scan in: that
  is a gap too.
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
3. "Guardrails for future changes": which conductor gates keep new changes
   from adding to the ledger. It points at `conductor init` rather than
   writing a policy file. What it says ran comes from conductor's report;
   `.guardrails.yaml` is not parsed.

Text taken from conductor's report, such as an id or a path, is shown on one
line here and on the console: a control character prints as `{U+000A}`, text
over 300 characters is cut in the middle and says how much, and in this file
Markdown in it is escaped. `baseline.json` keeps the text of a gap uncut.

## Trust

Assess only repositories you trust. conductor-assess runs conductor, and
conductor runs the assessed repository's own programs:

- conductor runs without a trusted base ref here (a reviewed commit to take
  its rules from), and on such a run it prefers the gate programs in the
  repository's own `node_modules/.bin`, so a repository can supply the code
  that scans it.
- The repository's own `.guardrails.yaml` can set `gates.<role>.command` and
  `args`, which names any program for conductor to run. `.guardrails.yaml`
  is not hashed, so a change there is not seen as a change to the gates.
- osv-scanner's call analysis builds the project.

conductor's child process gets only the absolute PATH entries that lie
outside the repository, and a `--conductor` binary inside the repository is
refused, but that does not make an untrusted repository safe to assess. There
is no setting that changes this today: a mode that reads the gates and their
settings from a trusted base ref is
future work. See [SECURITY.md](./SECURITY.md).

## Requirements

Node.js 22.18 or later, git, and conductor 0.14.0 or later with its gates
installed: dep-guard, vault-guard, gitleaks and osv-scanner, and intent-guard
unless you turn it off.
[conductor's README](https://github.com/vaultcompasshq/conductor#readme) says
how to install them. The repository needs conductor's policy file,
`.guardrails.yaml`, which `conductor init` writes and `conductor init
--dry-run` shows without writing.

conductor-assess is an addition to conductor: it changes nothing about what
conductor or any gate reports, and all of them work without it.

## How findings are matched (detail)

You do not need this section to use the tool. It is the full set of rules for
when a missing finding is called fixed, and the known cases where that is
wrong.

A finding is fixed only when the gate that found it ran again, with nothing
in conductor's report that puts its output in doubt, over the same inputs and
with the same ignore and tuning files as when it reported the finding, and
nothing shows the finding somewhere else: not a result anywhere in the tree,
not a rename git records, and, for vault-guard, not a copy git records into a
path vault-guard may not have looked at.

Editing the flagged line keeps the finding and its due date, and so does
moving it to another file between two checks. A finding found again in another
file keeps its id, first-seen and due dates. So does one whose only remaining
copy is under a test, docs, fixture or vendored path, if that copy appeared
after the finding was first seen; a fixture that was already there when the
baseline was taken does not hold a finding open.

A copy that appears while the first finding is still in the ledger and not
fixed (open, overdue, unverified or suppressed) is a finding of its own. When a
check first lists it, it is due no later than any such finding it matches. It
takes the first-seen date of one of them, and the stricter of that finding's
severity and its own; its due date is that day plus the days of that severity.
When it matches more than one, it takes the one that makes it due first. It
keeps its date when the other finding is fixed, and a copy of the copy is dated
the same way. After that each finding is checked on its own: when a gate later
reports one of them at a stricter severity, only that one is due sooner.
`ASSESSMENT.md` names the finding the date came from and what matched; the
ledger records the finding as `datedFrom`, and the copy's own severity as
`raisedFrom` when it was raised.
What counts as a match, always for one gate and one rule:

- vault-guard: the secret's type and masked value, not the secret itself.
- osv-scanner: the package, at any version, in any lockfile.
- dep-guard: the package, in any manifest.
- gitleaks: the file and line, in any commit. The same secret in another file
  is a gitleaks finding with a date of its own.

A finding that is not reported but cannot be confirmed gone is never fixed. It
is unverified or suppressed.

### Unverified

**Unverified** findings make the exit code 2. A finding that is not reported
is unverified when any of these is true:

- Its gate did not run, or conductor's report, in a result or a notification,
  puts the gate's whole output in doubt: `gate-missing`, `gate-failed`,
  `gate-output-unparseable`, `gate-did-not-complete`, `nothing-scanned`,
  `blocking-count-mismatch`, `blocking-threshold-unknown`, or any
  `conductor/*` id this tool does not know. An id about one input, such as
  `lockfile-no-longer-scanned`, acts only through the lockfile rule below.
- The report has a gap that names no gate, or some of the gate's results
  could not be placed in the repository.
- dep-guard's online lookups were cut off, or were on when it last reported
  the finding and are off now.
- A lockfile the gate read when it reported the finding is no longer read.
  osv-scanner's list comes from conductor's report, dep-guard's from the
  tracked files.
- The file is still tracked but gone from the working tree. vault-guard skips
  such a file. Files a sparse checkout leaves out read this way too.
- git records the file as renamed, and the gate did not report it at the new
  path.
- For vault-guard, git records a copy of the file, as described next.
- For vault-guard, no commit holds the file to compare with. Commit the file,
  then run `status` again.
- The file is gone and nothing git can compare with held it. For vault-guard,
  a file that a check saw untracked or staged, deleted before any commit held
  it, is the common case: git cannot tell that from a move. To clear a
  vault-guard finding once the secret is really gone, commit a file without it
  at that path and run `status`. When the finding reads fixed, that file can be
  deleted. The reason in the report says this too.
- A git command this tool needs for these comparisons failed or stopped short.
- The clone is shallow, or gitleaks stopped reporting a commit that is still
  in history. A gitleaks finding becomes fixed only when its commit is no
  longer in history.

**Copies of a file vault-guard flagged.** git looks for a copy made from a
file that also changed. A copy into a path vault-guard never scans keeps the
finding unverified, and so does, whenever
any vault-guard control file (`.vault-guard.json`, `.vault-guard.local.json`,
`.vault-guard.baseline.json`, root or nested) is present, a copy into any
path. An entry in one of those files could cover the copy's path, vault-guard
does not say which files it scanned, and this tool only hashes those files, so
it cannot tell a scanned path from an ignored one.

With no vault-guard control file at all, a copy into a path vault-guard does
scan, where it reported nothing, counts as scanned and clean. So moving keys
to the environment and adding a `config.example.js` with placeholders closes
the findings. But `vault-guard init` writes a `.vault-guard.json` by
default, so in any repository where it has run, the same change stays
unverified (exit 2) for as long as git records the copy.

The paths vault-guard never scans are mirrored from vault-guard 1.17.0: its
never-scanned root directories, and `.lock`, `.log`, `.map`, lockfile names,
minified and bundled files, `.pnp.cjs` and `.pnp.loader.mjs`. The list must be
re-checked on a vault-guard upgrade. vault-guard also skips a file whose
content looks binary. That content-based
binary classifier is not mirrored, so with no control file present, a copy
into a file vault-guard treats as binary is not noticed.

**Which commit is compared.** The working tree, staged or not, is compared
with the commit of the check that last saw the finding, and that commit must
hold the finding's file. When it is gone (squashed and collected), the newest
recorded check commit dated no later than the finding's last sighting, still
in history and holding the file, is used. Failing that, the commit that last
changed the ledger is used, if it holds the file and that ledger's last check
is dated no later than the finding's last sighting. With none of these, a gone
file stays unverified. When the finding records `fileSince` (the check head of
the first check that saw it in its current file), copies are read from every
recorded check commit still in history, dated no later than the last sighting,
equal to `fileSince` or a descendant of it, and holding the file; a copy from
any of those commits counts. A ledger written before this key existed has no
`fileSince`, and a `fileSince` commit can leave the history (the branch the
check ran on is merged as one new commit, or history is rewritten). In both
cases a copy is still looked for from the oldest recorded check
commit that is still in history and has a file at that path. When that was
already the same file, a copy committed after it, while the finding was still
reported, is noticed later. When it was a different file, a copy is not noticed
once a check has seen the finding with the copy there (see
[What this cannot see](#what-this-cannot-see)).

A vault-guard file that is gone is looked for from these same commits, because
it may have been copied before the last check that saw it and deleted after. A
copy that was already committed at that check, in a path vault-guard does scan,
does not hold the finding when no vault-guard control file is present:
vault-guard read it there and reported nothing.

To decide that a file was
deleted and not moved, a recorded check commit
dated after the last sighting is never used: another file may have taken the
old path by then.

The gates read the working tree, so a check can see a secret in a file that is
untracked, staged or edited, and then the commit of that check does not hold
the file as the gate read it. For vault-guard, a rename or a copy is therefore
also looked for from every commit that changed the file after the `fileSince`
commit. When that commit is missing, the start is the first of these still in
history: the newest recorded check dated before the finding's first-seen date,
the oldest recorded check, the check that last saw the finding. With none of
them, every commit in history that changed the file is compared. A move or a
copy found from any of these commits keeps the finding unverified.

These commits can also let a finding read as fixed. When the commit of the
check that last saw the finding is in history but does not hold the file, a
later commit has to hold it before the finding can close: that commit is then
what shows the file was not moved or copied. An older commit with a file at the
path does not count, because that may have been another file.

A finding whose ledger entry has no `fileSince`, or whose `fileSince` commit is
no longer in the history, can also stay unverified after
a real fix. This happens when its path held a different file at an earlier
recorded check, or since the commit the comparison starts from, that other file
was copied to a path vault-guard never scans
(to any path, when a vault-guard control file is present), and the finding was
moved into the path later. The reason then names that unrelated copy as where
the file moved. Look at the copy. If it does not hold the secret, remove it, or
change it until git no longer sees it as a copy (less than 30 percent of it is
the original); until then the finding stays unverified.

A rename and a fix made in the same change read as unverified, because git
records the move and the gate reports nothing at the new path. Run `status`
between the two changes. The same goes for an edit to a gate's settings file
and a fix.

### Suppressed

**Suppressed** findings keep their due date, and an overdue one still exits 1.
A finding that is not reported is suppressed when one of the gate's own
control files (its ignore, baseline and tuning files) changed since the
finding was first or last seen, or when conductor says osv-scanner's own
`osv-scanner.toml` filtered it. The control files are:

| Gate | Files |
|---|---|
| vault-guard | `.vault-guard.json`, `.vault-guard.local.json`, `.vault-guard.baseline.json`, at the root or in any directory holding a listed file |
| gitleaks | `.gitleaksignore`, `.gitleaks.toml`, at the root |
| osv-scanner | `osv-scanner.toml`, at the root or in any directory holding a listed file |
| dep-guard | `.dep-guard.json`, `.dep-guard.local.json`, `.dep-guard.baseline.json`, `.npmrc`, at the root |

A listed file is one git tracks, or one it neither tracks nor ignores. The
control file itself counts whether it is tracked, untracked
or git-ignored. The files are hashed, never parsed.

ASSESSMENT.md lists suppressed findings in their own section with the files
that changed. A suppressed finding leaves that state only when the gate
reports it again or the files are back to how they were. There is no command
that marks a finding as accepted. So when you rotate a secret and list its
fingerprint in `.gitleaksignore`, its finding stays suppressed, and is overdue
once its due date is past.

### What this cannot see

In each of these cases the problem is not gone, but this tool cannot tell, so
the finding still reads as fixed:

- An inline vault-guard ignore directive in the source line.
- A line moved into an existing file the gate skips, or one an unchanged
  `.vault-guard.json` already ignores.
- A moved or copied file rewritten until
  less than 30 percent of it is the original. That is the similarity threshold
  this tool gives git. Below it git sees a removal and a new file, and only a
  gate that reports the secret at the new path keeps the finding.
- A copy already present under a path vault-guard never scans when a check
  first saw the finding in the file it is now in, or one made there later when
  history is then rewritten so that no recorded commit from before the copy
  survives.
- A secret vault-guard saw in a file before it was committed there, when the
  file is copied or moved under a path vault-guard never scans before that
  first commit, or in the same commit. Commit the file before you copy or move
  it. This holds when the file is deleted afterwards as well.
- A dep-guard or osv-scanner finding first seen in an edit to a committed
  manifest or lockfile that was not committed yet, when the file is moved
  later to a path the gate does not report.
- A finding whose ledger entry has no `fileSince` (written before that key
  existed), or whose `fileSince` commit is no longer in the history, when the
  path held a different file at an earlier recorded check:
  a later copy can then read as fixed, or an unrelated copy of that earlier
  file can hold a real fix.
- A secret that a check has already listed in two files, once one copy is
  removed. That copy's finding is closed, and the secret stays listed under
  the other finding, with that one's dates.
- A lockfile edited in place to drop a package.
- A finding from vault-guard, osv-scanner or dep-guard whose gate was since
  upgraded or downgraded to a build that no longer reports a rule, with its
  control files unchanged. The report names each gate's version, and this tool
  reads it but does not compare it between runs. A gitleaks finding stays
  unverified instead while its commit is in history.
- A change in `.guardrails.yaml` that makes a gate look at less. The file is
  not hashed. `gates.<role>.command` and `args` can replace the gate, as
  described under [Trust](#trust), and an entry under `gates.<role>.options`
  can turn a check off or narrow it. The one such change this tool sees is
  dep-guard's online lookups going off.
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

A fixed finding gives its date to no other. A secret that is removed, checked
as fixed, and later added again in another file is a new finding, dated from
the check that sees it there.

One mismatch goes the other way. vault-guard identifies a secret by its type,
the first four characters and the length, so two different keys with the same
three in different files can be paired: the older finding's id and dates move
to the newer key. In the same way, a different key added while the older
finding is not fixed takes the older one's first-seen date, and so does a
different secret gitleaks finds at the same file and line in another commit.
Most token types start with the same characters and have one length, so for
them this is every token of the type: a new secret of that type, added while an
older one is still open, takes the older one's date and can be overdue on its
first check. That keeps a finding open, never closes one, and only ever makes a
due date earlier, but it can make a new key read as older than it is.

### Coverage gaps

All four gates in the table under
[Where findings come from](#where-findings-come-from) are required. A gate
that did not run (missing, failed, unparseable, disabled or deferred in
`.guardrails.yaml`) is a coverage gap: it is listed in the assessment, its
findings are marked unverified, keep their due dates and are never counted as
fixed while it is missing. These are gaps too:

- **vault-guard examined nothing.** The report counts 0 files scanned
  (`nothing-scanned`), or gives no usable count (`files-scanned-unknown`).
  Deleting the only file a repository had can cause it, and then the finding
  really is gone, but the report looks the same as when the gate was kept from
  looking. So the finding stays unverified and the exit code is 2 until the
  gate scans something again. vault-guard 1.15.5 refuses such a scan itself,
  so there the gap reads `gate-failed`.
- **A finding has no place in the repository.** A
  vault-guard finding in an untracked file is counted here unless git ignores
  the file. The path is not written, with two exceptions, both for an untracked
  file that git does not ignore. When a finding already in the ledger has moved
  into the file, the ledger records that path. When git sees the file as a move
  or a copy of a finding's file and the gate reports nothing there, the reason
  names it. A git-ignored path, or one outside the repository, is never written;
  an untracked symlink counts as a file of the repository under its own path,
  and the path it points to is not written. For any other vault-guard result in
  an untracked file that git does not ignore, the ledger keeps, under
  `unreportedSeen`, the date it was first seen and a 12-character hash of its
  rule, path, token type and masked value. The path cannot be read from the
  hash, but someone who guesses all four can confirm the guess. The hash is
  what keeps a file that already held the secret at the baseline from being
  taken for the place a finding moved to. A vault-guard finding in a lockfile
  is not reported.
- **A gap names no gate**: a `conductor/*` id with no gate, a conductor run
  that did not complete and does not say which gate failed, or a malformed
  part of the report. It holds back every finding that is not reported,
  whichever gate it came from.

**dep-guard's online lookups**, when they are on, run against a deadline. When
the report says some were cut off (`online-lookups-cut-off`), dep-guard is a
gap for that run. Its default budget for lookups on a full run is 20 seconds,
which a large repository, or a CI runner with no saved cache, can exceed on
every run. Raise `online-budget-ms` (in milliseconds; 300000 is accepted) under
`gates.dependencies.options` in `.guardrails.yaml`, and raise it again if
lookups are still cut off.

dep-guard is also a gap when the report says lookups were on without saying
how many were cut off (`online-lookups-unknown`). That is a dep-guard that
sends conductor no usable online summary: with lookups on it exits 2 on every
run, until dep-guard is upgraded or lookups are turned off.

A dep-guard finding last reported with lookups on is not closed by a run with
them off: it stays unverified, whether or not that finding needed a lookup,
until they are on again. If you turned lookups off for good, take a new
baseline with `assess --force`: it replaces the ledger, so first-seen dates,
due dates and history start again, and only the counts under `replaced` are
left of the old one. A ledger written before the lookups were recorded has no
such mark, and its findings are checked from their next sighting on.

**osv-scanner with no lockfile** is not a gap by itself. conductor says there
was nothing for it to scan (`nothing-to-scan`), so a repository with no
dependencies can exit 0. An open osv-scanner finding is then judged by its own
lockfile: unverified while the manifest beside that lockfile (`package.json`,
for example) is still tracked, fixed when the manifest is gone as well.

**intent-guard** never holds back a finding of the four gates. It is listed as
a gap, with exit code 2, when it is enabled and could not run, when conductor
writes a `conductor/*` id about it that this tool does not know, or when a
notification about it, or a result on its own run, cannot be read. A result on
conductor's own run that cannot be read is a gap about the whole run, even
when it names intent-guard. Turning intent-guard off is not a gap.

### Which conductor reports it can read

conductor-assess was checked against the source of three versions of conductor,
0.14.0, 1.4.0 and 1.6.0, and accepts the report as all three write it. Between
the first two some messages changed form:

- "Nothing to scan" is a SARIF result from 0.14.0 to 0.17.0 and a notification
  from 0.18.0.
- A failed gate has no run of its own, or, from 1.0.0, one marked as not
  completed.
- `nothing-scanned` is written from 1.2.0. The count of scanned files on
  vault-guard's own run is read as well, which covers the versions before that.

A later conductor is accepted too. If it writes a `conductor/*` id that this
version does not know, that is a gap (exit 2): for the gate it names, whose
missing findings then stay unverified, or for the run as a whole when it names
none or names a gate this tool does not know. The gap line says to upgrade
conductor-assess: a release that knows the id clears the gap, unless the id
means one.

### How moved files are found

To see whether a file was moved or copied, conductor-assess runs git and no
other program. It writes the working tree into a throwaway index and object
folder in a way that runs no hook, clean filter, git-lfs or fsmonitor, so
nothing the repository has set up for git starts in this step. A test sets up hooks, a clean filter and an
fsmonitor program and checks that none of them ran
([tests/paths.test.ts](./tests/paths.test.ts), "runs no repository-configured
program"). This is about this step only: conductor itself does run programs
the repository can choose, as [Trust](#trust) says.

The step changes nothing in the repository's index, refs or object content,
though hashing an object the repository already has can refresh that object
file's timestamp. It hashes every tracked and untracked, not-ignored file once
per run, so its time and temporary disk space grow with the size of the tree,
untracked files included. Each commit it compares with then adds one
`git diff`. For a vault-guard finding that is no longer reported, that is every
commit that changed its file since the finding was first seen there, and the
commits of the recorded checks that copies are read from, so the time
grows with their number: in a small test repository with 200 files changed and
200 added since, a run took about 2 seconds for 50 such commits and about 36
seconds for 1000. There is no limit on it.

A partial clone (`git clone --filter`) is refused: `status`, and `assess`
unless it reads a supplied `--report`, exit 2 before conductor or any git
history lookup runs, and ask for a full clone. In a partial clone git fetches
a missing object on demand by running the remote's transport, including an
`upload-pack` program set in the repository's own config; gitleaks reading
history triggers it, and so would this tool's move and history lookups. Any
`extensions.partialClone` key, whatever its value, or a `promisor` remote
counts as partial. conductor-assess's own git calls also set
`GIT_NO_LAZY_FETCH` (honoured by git 2.44 and later).

### Ledgers from baseline-guard

An earlier version of this tool was called baseline-guard, and ledgers written
under that name still work. When only `.baseline-guard/` holds a
`baseline.json`, that folder is read and updated in place; to rename it, run
`git mv .baseline-guard .conductor-assess` and commit. When both folders hold
one, `.conductor-assess/` is used and the other is left untouched.

## Security

Report a vulnerability privately as [SECURITY.md](./SECURITY.md) describes,
not in a public issue.

## License

MIT, see [LICENSE](./LICENSE).
