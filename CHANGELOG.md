# Changelog

## [Unreleased]

- The setup block now adds `.gitignore` as well, because `conductor init` appends `.guardrails/` to that file.
- A finding now records `fileSince`, the check head of the first check that saw it in its current file. Copies of a vault-guard finding are read from every recorded check commit still in history, dated no later than the last sighting, equal to that commit or a descendant of it, and holding the file. A path that held a different file at an earlier check no longer hides a later copy, and an unrelated copy of that earlier file no longer holds a real fix. A ledger written before this key existed has no `fileSince` and is read as before, and so is a finding whose `fileSince` commit is no longer in the history (the branch a check ran on was merged as one new commit, or history was rewritten). The schema number stays 2.
- Fixed: a vault-guard finding first seen in a file that was not committed yet could read as fixed after the file was copied to a path vault-guard never scans and the original stripped. Two cases, with different histories. Untracked at the check: 1.0.0 has this too. Staged at the check, then committed with or before the ledger: 1.0.0 reads it as unverified, and `main` read it as fixed from pull request 12 (the `fileSince` change above) until this fix; no release has that. The same fault with the ledger committed first or kept outside the repository, with a secret edited into a committed file, and with a copy made between two checks is in 1.0.0 and is fixed here, for a finding already in a ledger 1.0.0 wrote as well.
  - A finding in the ledger that moves into an untracked file git does not ignore is now followed there, and the ledger records that path. The run still has the gap for a finding with no place in the repository, and a new finding in such a file is still not listed.
  - Renames and copies of a vault-guard file are also looked for from the commits that changed it since the finding was first seen in it.
  - Three new reasons for unverified: no commit holds the file to compare with; the file is gone and no commit ever held it (the reason says how to clear that); a git command failed or stopped short. In the last case 1.0.0 could read a finding as fixed.
  - A commit from before the last sighting no longer shows that a file was not moved when the commit of that sighting lacks the file: the path may have held a different file then.
  - The reason for a vault-guard finding whose file is no longer tracked now says how to clear it.
  - Still not seen: a copy or a move made before the first commit of the file, or in the same commit (README, "What this cannot see").
- Fixed: a vault-guard finding read as fixed when its file was copied to a path vault-guard never scans, a check still saw the original, and the original was then deleted. 1.0.0 has this too. The copy is now looked for from the earlier recorded checks, as it already was for a file that is still there. A copy in a path vault-guard does scan, committed by the last check that saw the finding, does not hold it when no vault-guard control file is present.
- Fixed: with `log.showSignature` on and a signed ledger commit, the commit that last changed the ledger could not be read, and git started the signature program. `git rev-list` is used instead.
- Fixed: on a file system that ignores case, a rename that changes only case (`Vendor/` to `vendor/`) was not seen as a move, and the finding could read as fixed.
- The working tree is hashed once per `status` run, not once for each commit it is compared with.

## [1.0.0] - 2026-12-31

First public release.

conductor assess is for teams preparing for a CASA or SOC 2 assessment.
[conductor](https://github.com/vaultcompasshq/conductor) runs several security
scanners, which it calls gates, over a repository. conductor assess reads the
report `conductor run` writes and turns it into a ledger: a dated list of
findings, each with a due date, that it checks again on every later run. Each
finding names an OWASP ASVS 4.0.3 requirement and a related SOC 2 criterion.
No auditor has approved the SOC 2 half. It is preparation for an assessment,
not the assessment.

### Commands

- `conductor-assess assess` takes the baseline. It writes the ledger,
  `baseline.json`, and `ASSESSMENT.md` (a checklist, an improvements list, and
  which conductor gates keep new findings out) to `.conductor-assess/`, or to
  `--out`.
- `conductor-assess status` re-checks the committed ledger and says what is
  fixed, open, overdue, suppressed, unverified or new. `--format json` prints
  the summary as JSON.

Findings come only from dep-guard, vault-guard, gitleaks and osv-scanner, run
by conductor 0.14.0 or later. A due date counts from the day a finding was
first seen: critical 7 days, high 30, medium 90, low 180.

A copy of a finding that is in the ledger and not fixed, such as a secret
copied to a second file, is a finding of its own. When a check first lists a
copy, it is due no later than any such finding it matches: it takes the
first-seen date of one of them, and that one's severity when that is the
stricter. So copying a finding and then deleting the original does not put off
the due date the original had when the copy was listed. The ledger records
which finding the date came from as `datedFrom`, and a severity raised this
way as `raisedFrom`.

### Exit codes

- 0: nothing is overdue and everything was checked.
- 1: at least one finding is overdue.
- 2: something could not be checked, or an error. It outranks 1.

### Limits

- Assess only repositories you trust: conductor runs gate programs the
  repository can choose. See SECURITY.md.
- All four gates are required. One that did not run is a coverage gap: its
  findings stay unverified and the exit code is 2. The same holds for a
  vault-guard run that examined nothing, even when the flagged file was
  deleted, because the report cannot tell the two apart. So a repository in
  which vault-guard has nothing to scan exits 2 on every run. conductor writes
  no note for a full dep-guard run that examined nothing.
- An intent-guard that is enabled, as `conductor init` writes it, and not
  installed also exits 2 on every run. Install it, or set `enabled: false`
  under `gates.intent` in `.guardrails.yaml`.
- dep-guard online lookups that its deadline cut off make dep-guard a gap,
  and turning the lookups off does not close a finding last reported with
  them on.
- `assess --report` takes a report from a full run only. One made with a
  trust base or `--staged` is refused.
- `status` exits 2 in a GitHub Actions `pull_request` job, where conductor
  refuses to run without a trust base. Run it on `push` or `schedule`.
- Report reading was checked against the source of conductor 0.14.0, 1.4.0 and
  1.6.0. A later conductor is accepted, but a message id (`conductor/*`) this
  version does not know is a coverage gap (exit 2), whichever gate it names,
  intent-guard included, or when it names none. The gap line says to upgrade
  conductor-assess. A result or notification that
  cannot be read is a gap in the same way, a result with a field of the wrong
  type included, and a ledger that `status` would refuse is never written.
- Text from conductor's report is printed on one line, with control characters
  shown as `{U+000A}`, anything over 300 characters cut in the middle, and
  Markdown escaped in `ASSESSMENT.md`.
- `assess --force` replaces an existing ledger and restarts every due date, so
  an overdue finding is no longer overdue. The command says so, and the new
  ledger records under `replaced` when it happened and how many open and
  overdue findings the old one held. That is a courtesy record, not evidence:
  the git history is what cannot be edited this way.
- `status` needs a full clone. A partial clone is refused, and in a shallow
  clone a gitleaks finding that is not reported stays unverified.
- A finding that disappears after its gate's own ignore or tuning files
  changed is suppressed, not fixed, and keeps its due date. There is no manual
  close.
- A secret that is removed, checked as fixed, and later added again in another
  file is a new finding, dated from the check that sees it there.
- When a repository has any vault-guard control file (its settings, local
  settings or baseline), a copy git records of a flagged file keeps the
  finding unverified.
  `vault-guard init` writes a `.vault-guard.json` by default, so this applies
  wherever it has run.
- Some changes still read as fixed although the finding is not gone, such as
  an inline vault-guard ignore directive, a gate option turned off in
  `.guardrails.yaml` or a gate version that no longer reports a rule. The
  README lists them.
- When a finding was moved into a path that held a different file at an earlier
  recorded check, a copy of its file under a path vault-guard never scans is
  missed once a check has seen the finding with the copy there: removing the
  secret from the first file then reads as fixed.
- In the same situation, a copy of that different file under a path vault-guard
  never scans keeps the finding unverified after a real fix, until that copy is
  removed or changed enough that git no longer sees it as one.
- A forged ledger that was committed, or one kept outside the repository with
  `--out`, is not detected.

Ledgers written under the tool's former name, baseline-guard, are still read.
