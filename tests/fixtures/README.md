# Fixtures

SARIF logs: four captured from real conductor 0.14.0 runs, then scrubbed, and
four crafted by hand (see below). They are the input contract conductor-assess
reads; the tests read them as they are.

## The first two captures

`conductor-0.14.0-all-ran.sarif.json` and
`conductor-0.14.0-gate-missing.sarif.json` were captured on 2026-10-26 with
conductor 0.14.0, dep-guard 0.11.1, vault-guard 1.9.1, gitleaks 8.30.1 and
osv-scanner 2.6.0:

1. A throwaway git repository with one commit, holding:
   - a `.guardrails.yaml` enabling `dependencies` (dep-guard), `secrets`
     (vault-guard), `secrets-history` (gitleaks) and `vulnerabilities`
     (osv-scanner), with `intent` set to `enabled: false`;
   - `config.py`, one line assigning a GitHub-token-shaped test value that was
     generated at capture time and exists nowhere in this repository;
   - an npm `package.json` and `package-lock.json` pinning `lodash@4.17.20`.
2. `conductor run --format sarif --output all.sarif` (exit 1: four product
   runs, no `conductor` run). Saved as `conductor-0.14.0-all-ran.sarif.json`.
3. The same repository with `command: /nonexistent/dep-guard` added under
   `dependencies`, then the same command (exit 2: a `conductor` run with one
   `conductor/gate-missing` result, `details.product: "dep-guard"`,
   `executionSuccessful: false`). Saved as
   `conductor-0.14.0-gate-missing.sarif.json`.

## The repo1 captures

`conductor-0.14.0-repo1.sarif.json` and
`conductor-0.14.0-repo1-no-lockfile.sarif.json` were captured on
2026-10-27 from the npm `@vaultcompass/conductor@0.14.0` package (dep-guard
0.16.1, vault-guard 1.12.1, gitleaks 8.30.1, osv-scanner 2.4.0, intent-guard
1.5.2) on a throwaway repository with three planted fake keys in
`src/config.js` and lodash 4.17.15, minimist 1.2.5 and esbuild 0.19.2 in
`package-lock.json`. The second was taken after `git mv package-lock.json
package-lock.json.bak`: it is the shape conductor 0.14.0 writes with no
lockfile at all, with no `details` on the osv-scanner run, a
`conductor/nothing-to-scan` result naming osv-scanner in the conductor run,
and `"lockfileFormat": "none"` on the dep-guard run. Both are re-serialised
with the masked-value ellipsis written as the character itself (U+2026), not
as an escape; the parsed content is unchanged. Tests edit copies only by removing results or moving their paths.

`conductor-0.14.0-blocking-count-mismatch.sarif.json` is CRAFTED, not
captured: no live conductor run produced this diagnostic. It follows the
shape conductor's SARIF writer emits for it (conductor src/output-sarif.ts,
diagnosticFindings: a note-level `conductor/blocking-count-mismatch` result
in the conductor run with `details.role` and `details.product`), with the
message text from conductor src/normalize.ts, and the four gate runs empty
but for the `details` conductor writes on every completed dep-guard run.

## The 1.4.0 logs, crafted

The three `conductor-1.4.0-crafted-*` files are written by hand from the
source of conductor 1.4.0 (src/output-sarif.ts, src/gate-runner.ts,
src/normalize.ts, src/rule-ids.ts). None is captured from a run. Each holds
four empty gate runs with no gate version, and a `conductor` run. The
dep-guard run carries the mode and online facts of an offline full run. In 1.4.0
every run has `invocations[0].executionSuccessful`, and a notification is an
entry of `invocations[0].toolExecutionNotifications` with the id in
`descriptor.id` and the gate in `properties.details.product`.

- `conductor-1.4.0-crafted-nothing-scanned.sarif.json`: vault-guard ran
  clean over 0 files. `details.filesScanned` is 0 on its run, and the
  `conductor` run has the `conductor/nothing-scanned` notification with
  `reason: "zero-files-reported"`.
- `conductor-1.4.0-crafted-nothing-to-scan.sarif.json`: no lockfile. The
  osv-scanner run has no `details`, and `conductor/nothing-to-scan` is a
  notification on the `conductor` run (0.14.0 writes it as a result).
- `conductor-1.4.0-crafted-gate-did-not-complete.sarif.json`: vault-guard
  exited 2. Its own run has `executionSuccessful: false` and the
  `conductor/gate-did-not-complete` notification, and the `conductor` run has
  the `conductor/gate-failed` result.

## Scrubbing

conductor already wrote every location as a `%SRCROOT%`-relative uri, so no
machine path was present; all four captures were checked for absolute paths
and `file://` uris and have none but the made-up `/nonexistent/dep-guard`
above.
The commit ids and fingerprints are kept as
captured. The files are re-serialised as indented JSON, nothing else changed.
`vault-guard scan` over this folder finds nothing: the logs carry only
vault-guard's masked value (the masked form) and fingerprints, never the token.

## Coverage note

The dep-guard run in the first capture is empty (lodash 4.17.20 is an osv-scanner finding,
not a dep-guard one), so the dep-guard mapping is exercised by a synthetic
result written inline in `tests/conductor-report.test.ts`, not by a fixture.
