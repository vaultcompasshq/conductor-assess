# Rules for agents working in this repository

- conductor-assess never prints pass, ready or compliant. It prepares a
  repository for an assessment; it is not the result of one.
- conductor-assess does not scan. Findings come only from conductor's report;
  no regex rules, no wrapped scanners, no reading source files for findings.
- conductor-assess never derives, locates or scores a finding from file
  content. It may read git metadata (the tracked file list, ancestry,
  shallowness, the HEAD commit, whether a tracked path is present on disk,
  which commits changed a finding's file, and git's own
  rename and copy detection between a recorded commit, or one that changed
  the file, and the working tree, built in a throwaway index and object folder with plumbing
  that runs no hook, filter or fsmonitor and changes no index, ref or object
  content in the repository) and the bytes of a fixed list of gate control
  files (src/controls.ts), the latter only to hash them. Such
  reads can only withhold "fixed" (leave a finding open, unverified or
  suppressed); they never create a finding, raise or lower one, or close
  one. `.guardrails.yaml` is not one of the hashed control files.
- A finding is never counted as fixed unless the check started from the
  committed ledger, is dated no earlier than the last check, the gate that
  found it ran again with nothing in conductor's report, result or
  notification, that puts its whole output in doubt (a per-input statement,
  such as a lockfile not read, acts through the inputs condition), over the
  same inputs it read when it last reported the finding, with the same suppression and tuning files as when the finding
  was first and last seen, and nothing that gate reports anywhere in the
  tree carries the finding, nor any rename git records, nor, for
  vault-guard, any copy git records from a file that also changed into a
  path vault-guard never scans or, whenever any vault-guard control file is
  present, into any path. A recorded check commit is only HEAD at that check
  and need not hold what the gate read, so for vault-guard the commits that
  changed the file since are compared as well. A move found from one of them
  keeps the finding open, and so does one found from the recorded checks that
  copies are read from, also when the file itself is gone by now; and when the commit of the last sighting is in
  history but lacks the file, a later commit that holds it is required before
  the finding can close. A git call that fails or stops short on the way, or a
  vault-guard file that no such commit holds, leaves the finding unverified.
  The path of an untracked file is written to the ledger only when git does not
  ignore the file, and then only when it carries a finding already in the
  ledger or git sees it as a move or a copy of such a finding's file (the gap
  reason names it); a git-ignored path or one outside the repository never is.
  A gate that did not run, that is reported to
  have examined nothing (`conductor/nothing-scanned`, or a vault-guard file
  count that is not a positive whole number; a full dep-guard run gives no
  such signal), whose online lookups were cut off (dep-guard), or that did
  not read the same inputs, leaves its findings unverified, and `status`
  exits 2. A gap that names no gate leaves every missing finding unverified;
  a failed intent-guard, an unknown `conductor/*` id or an unreadable
  notification about it, or an unreadable result on its own run, is a gap
  that holds back none. An unreadable result on conductor's own run names no
  gate, even when its details name intent-guard. A changed
  control file leaves them suppressed: never fixed, due date kept. A partial
  clone is refused before conductor or any git history lookup runs (git
  would fetch through the repository's configured remote); only `assess
  --report` proceeds there.
- A report from a run with a trust base or `--staged` is refused, never read
  as full coverage.
- Every `conductor/*` id is classified in `DIAGNOSTIC_CLASSES`
  (src/conductor-report.ts), whichever form conductor writes it in. An id
  that is not there is a gap, whichever gate it names (intent-guard
  included) and when it names none. When conductor adds one, read its source and
  classify it there.
- Text from conductor's report is printed only through src/display.ts
  (`oneLine` on the console, `markdownText` or `markdownCode` in
  ASSESSMENT.md). The ledger keeps a gap's text as it is.
- What that rule cannot see, and so still reads as fixed: an inline
  vault-guard ignore directive in the source line; a line moved into an
  existing file the gate skips or an unchanged `.vault-guard.json` already
  ignores; a moved or copied file rewritten until under 30 percent of it is
  the original (the similarity threshold given to git); a copy already
  present under a path vault-guard never scans when a check first saw the
  finding in the file it is now in, or made there later when history is then
  rewritten past that sighting; a secret vault-guard saw in a file before it
  was committed there, copied or moved under a path vault-guard never scans
  before that first commit or in the same one; a dep-guard or osv-scanner
  finding first seen in an uncommitted edit to a committed file that is moved
  later; a finding whose ledger entry has no
  `fileSince` (written before that key existed) or whose `fileSince` commit
  is no longer in the history, when the path held a
  different file at an earlier recorded check; a
  lockfile edited in place to drop a package; another version of a gate
  other than gitleaks that no longer reports a rule (versions are read, not
  compared between runs); a gate program, arguments or
  options changed in `.guardrails.yaml` (`command`, `args`, `options`), except
  dep-guard's online lookups going off; a full dep-guard run that examined
  nothing; dep-guard online lookups that failed, or that were cut off when
  the report has no online summary; a ledger edit committed in the
  same commit as code. The other way round, a finding that is really fixed
  stays unverified when its ledger entry has no `fileSince`, or one no longer
  in the history, and its path held a different file at an earlier recorded
  check, or since the commit the comparison starts from, and git still records
  a copy of that other file as described above.
- The name is conductor assess (package `@vaultcompass/conductor-assess`,
  command `conductor-assess`). A `*-guard` name is a standalone gate; a
  `conductor-*` name is part of Conductor. The tool was first named
  baseline-guard: a ledger whose `tool` is `baseline-guard` and a
  `.baseline-guard/` folder must keep working (see the README, "Ledgers from
  baseline-guard"). Never write both folders.
- It never changes what `conductor run` reports or exits with, and no gate
  depends on it.
- Assess only repositories you trust. The trust limit (conductor runs the
  repository's own gate programs, and `.guardrails.yaml` can set `command`
  and `args`) stays written in the README and SECURITY.md until a base-ref
  mode exists.
- docs/stability.md lists the surface 1.0 keeps stable. A change to it is a
  major release; update that file with any change to the CLI, the ledger or
  the JSON.
- `scripts/` is not part of the npm package (`files` ships `dist/` only).
- Tracked files are plain ASCII, except the masked values in the two repo1
  SARIF fixtures, which keep the ellipsis character vault-guard writes. No em
  or en dashes, no machine paths and no internal names; `pnpm lint` checks
  those three.
- Tests use the Node.js built-in test runner (`node --test`), not Jest.
  Tests that make commits need `GIT_CONFIG_GLOBAL=/dev/null` on a machine
  with a global hooks path.
- Never commit to `main`, and never commit with `--no-verify`.
