import assert from 'node:assert/strict';
import { dirname, join } from 'node:path';
import { describe, it } from 'node:test';
import { SCRATCH, scratchDir } from './helpers/scratch.ts';
import { fileURLToPath } from 'node:url';
import {
  addDays,
  coverageFromReport,
  createBaseline,
  exitCodeFor,
  reconcile,
  replacing,
  validateBaseline,
  type Baseline,
  type CheckContext,
  type Coverage,
  type Finding,
} from '../src/baseline.ts';
import { REQUIRED_SOURCES, findingsFromReport, readConductorReport, type RawFinding, type Source } from '../src/conductor-report.ts';
import { controlSet, type ControlSet } from '../src/controls.ts';
import { DUE_DAYS } from '../src/rules.ts';
import { ruleInfoFor } from '../src/mapping.ts';
import { placeFindings } from '../src/paths.ts';
import type { Severity } from '../src/rules.ts';

const FIXTURES = join(dirname(fileURLToPath(import.meta.url)), 'fixtures');
const fixture = (name: string) => join(FIXTURES, name);

const FULL: Coverage = { sources: [...REQUIRED_SOURCES], gaps: [] };
const COMMIT_A = 'a'.repeat(40);
const COMMIT_B = 'b'.repeat(40);

function controlsWith(files: Partial<Record<Source, Record<string, string>>> = {}): Record<Source, ControlSet> {
  const out = {} as Record<Source, ControlSet>;
  for (const s of REQUIRED_SOURCES) out[s] = controlSet(s, files[s] ?? {});
  return out;
}
const QUIET = controlsWith();
const IGNORED = controlsWith({
  'vault-guard': { '.vault-guard.json': `sha256:${'1'.repeat(64)}` },
  gitleaks: { '.gitleaksignore': `sha256:${'2'.repeat(64)}` },
  'osv-scanner': { 'osv-scanner.toml': `sha256:${'3'.repeat(64)}` },
  'dep-guard': { '.dep-guard.json': `sha256:${'4'.repeat(64)}` },
});

// Everything but conductor's results, with values that let a missing finding
// close: every gate ran, nothing moved, the lockfile was read, history no
// longer holds any commit. Each test overrides what it is about.
function ctx(over: Partial<CheckContext> = {}): CheckContext {
  return {
    date: '2026-01-05',
    conductor: '0.14.0',
    coverage: FULL,
    head: null,
    tracked: new Set(),
    unplaceable: {},
    controls: QUIET,
    depGuardOnline: false,
    osvScanned: new Set(['package-lock.json']),
    osvFiltered: null,
    shallow: false,
    isAncestor: () => false,
    moved: () => null,
    ledger: 'committed',
    ...over,
  };
}

function vault(over: Partial<RawFinding> = {}): RawFinding {
  return {
    ruleId: 'vault-guard/github-token',
    source: 'vault-guard',
    severity: 'critical',
    file: 'src/a.py',
    absolute: false,
    line: 3,
    identity: 'github-token|ghp_...(40c)',
    evidence: 'github-token ghp_...(40c)',
    ...over,
  };
}

function osv(version: string, over: Partial<RawFinding> = {}): RawFinding {
  return {
    ruleId: 'osv-scanner/package',
    source: 'osv-scanner',
    severity: 'high',
    file: 'package-lock.json',
    absolute: false,
    line: 0,
    identity: `lodash@${version}`,
    evidence: `lodash@${version}`,
    advisories: ['GHSA-29mw-wpgm-hmr9'],
    packageName: 'lodash',
    ...over,
  };
}

function depGuard(name = 'left-pad', over: Partial<RawFinding> = {}): RawFinding {
  return {
    ruleId: 'dep-guard/git-source',
    source: 'dep-guard',
    severity: 'medium',
    file: 'package.json',
    absolute: false,
    line: 0,
    identity: `${name}|dep-guard/git-source`,
    evidence: `${name}: git source`,
    packageName: name,
    ...over,
  };
}

function leak(commit = COMMIT_A, over: Partial<RawFinding> = {}): RawFinding {
  return {
    ruleId: 'gitleaks/github-pat',
    source: 'gitleaks',
    severity: 'high',
    file: 'config.py',
    absolute: false,
    line: 1,
    identity: `${commit}:config.py:github-pat:1`,
    evidence: 'github-pat in commit aaaaaaaaaaaa',
    ...over,
  };
}

const take = (raw: RawFinding[], date = '2026-01-01', over: Partial<CheckContext> = {}) => createBaseline(raw, ctx({ date, ...over }));
const recheck = (b: Baseline, raw: RawFinding[], date: string, tracked?: ReadonlySet<string>, over: Partial<CheckContext> = {}) =>
  reconcile(b, raw, ctx({ date, ...(tracked ? { tracked } : {}), ...over }));
const valid = (b: Baseline) => assert.doesNotThrow(() => validateBaseline(JSON.parse(JSON.stringify(b))));
const only = (b: Baseline) => {
  assert.equal(b.findings.length, 1);
  return b.findings[0]!;
};

describe('ids and dates', () => {
  it('keeps an ID when the finding moves to another line', () => {
    const b = take([vault({ line: 3 })]);
    const next = recheck(b, [vault({ line: 40 })], '2026-01-05');
    assert.equal(only(next).id, b.findings[0]!.id);
    assert.equal(only(next).line, 40);
    assert.equal(only(next).status, 'open');
  });

  it('tells repeats of the same identity apart', () => {
    const b = take([vault({ line: 3 }), vault({ line: 9 })]);
    assert.equal(b.findings.length, 2);
    assert.notEqual(b.findings[0]!.id, b.findings[1]!.id);
  });

  it('sets due dates from severity', () => {
    const sev = (severity: Severity) => take([vault({ severity })], '2026-01-01').findings[0]!.due;
    assert.equal(sev('critical'), '2026-01-08');
    assert.equal(sev('high'), '2026-01-31');
    assert.equal(sev('medium'), '2026-04-01');
    assert.equal(sev('low'), '2026-06-30');
  });

  it('adds new findings with their own due date', () => {
    const b = take([vault()]);
    const next = recheck(b, [vault(), vault({ file: 'src/b.py', identity: 'github-token|ghp_...(41c)' })], '2026-01-05');
    const added = next.findings.find((f) => f.file === 'src/b.py')!;
    assert.equal(added.new, true);
    assert.equal(added.firstSeen, '2026-01-05');
    assert.equal(added.due, '2026-01-12');
    assert.equal(next.history.at(-1)!.new, 1);
  });
});

describe('status', () => {
  it('marks a finding fixed only when it no longer reproduces', () => {
    const b = take([vault(), vault({ file: 'src/b.py', identity: 'github-token|ghp_...(41c)' })]);
    const next = recheck(b, [vault()], '2026-01-05');
    assert.equal(next.findings.find((f) => f.file === 'src/a.py')!.status, 'open');
    const gone = next.findings.find((f) => f.file === 'src/b.py')!;
    assert.equal(gone.status, 'fixed');
    assert.equal(gone.fixedOn, '2026-01-05');
    assert.equal(exitCodeFor(next), 0);
    valid(next);
  });

  it('marks overdue after the due date', () => {
    const b = take([vault()]);
    assert.equal(recheck(b, [vault()], '2026-01-08').findings[0]!.status, 'open');
    const late = recheck(b, [vault()], '2026-01-09');
    assert.equal(late.findings[0]!.status, 'overdue');
    assert.equal(exitCodeFor(late), 1);
  });

  it('keeps findings of a missing gate unverified and never fixed', () => {
    const cov = coverageFromReport(readConductorReport(fixture('conductor-0.14.0-gate-missing.sarif.json')), 0);
    assert.deepEqual(cov.gaps, [{ scanner: 'dep-guard', reason: 'gate-missing' }]);
    const b = take([depGuard()]);
    const next = recheck(b, [], '2026-12-01', undefined, { coverage: cov });
    assert.equal(only(next).status, 'overdue');
    assert.equal(only(next).unverified, true);
    assert.equal(exitCodeFor(next), 2);
  });

  it('records a required gate absent from the report as a gap', () => {
    const report = readConductorReport(fixture('conductor-0.14.0-all-ran.sarif.json'));
    report.runs = report.runs.filter((r) => r.product !== 'gitleaks');
    const cov = coverageFromReport(report, 0);
    assert.equal(cov.gaps.length, 1);
    assert.equal(cov.gaps[0]!.scanner, 'gitleaks');
    assert.match(cov.gaps[0]!.reason, /^not in the report/);
    assert.deepEqual(cov.sources, ['dep-guard', 'vault-guard', 'osv-scanner']);
  });

  it('names a run that did not complete and findings with no place as gaps', () => {
    const report = readConductorReport(fixture('conductor-0.14.0-all-ran.sarif.json'));
    assert.deepEqual(coverageFromReport(report, 0).gaps, []);
    report.executionSuccessful = false;
    const cov = coverageFromReport(report, 2);
    assert.deepEqual(cov.gaps, [
      { scanner: 'conductor', reason: 'run did not complete' },
      { scanner: 'conductor', reason: '2 finding(s) had no location inside the repository', kind: 'unplaceable' },
    ]);
    assert.equal(exitCodeFor({ ...take([]), coverage: cov }), 2);
  });

  it('keeps the original due date when the flagged line is edited', () => {
    const b = take([vault()]);
    const edited = vault({ identity: 'github-token|ghp_...(41c)', evidence: 'github-token ghp_...(41c)', line: 8 });
    const f = only(recheck(b, [edited], '2026-01-05'));
    assert.equal(f.id, b.findings[0]!.id);
    assert.equal(f.firstSeen, '2026-01-01');
    assert.equal(f.due, '2026-01-08');
    assert.equal(f.evidence, 'github-token ghp_...(41c)');
    assert.equal(f.new, undefined);
  });

  it('pairs an osv finding to the same package at a new version', () => {
    const b = take([osv('4.17.20')]);
    const next = recheck(b, [osv('4.17.21')], '2026-01-05');
    assert.equal(only(next).id, b.findings[0]!.id);
    assert.equal(only(next).evidence, 'lodash@4.17.21');
    assert.equal(only(next).firstSeen, '2026-01-01');
    // A different package is a new finding, and the old one is fixed.
    const other = recheck(b, [osv('1.0.0', { identity: 'minimist@1.0.0', evidence: 'minimist@1.0.0', packageName: 'minimist' })], '2026-01-05');
    assert.deepEqual(other.findings.map((f) => f.status).sort(), ['fixed', 'open']);
  });

  it('pairs an osv finding on a long package name across a version bump', () => {
    const long = (v: string) => osv(v, { identity: `@scope/a-very-long-package-name-here@${v}`, evidence: `[redacted]@${v}`, packageName: '@scope/a-very-long-package-name-here' });
    const b = take([long('1.0.0')]);
    const f = only(recheck(b, [long('1.0.1')], '2026-01-05'));
    assert.equal(f.id, b.findings[0]!.id);
    assert.equal(f.firstSeen, '2026-01-01');
    assert.equal(f.due, b.findings[0]!.due);
    assert.equal(f.status, 'open');
  });

  it('keeps two long-named packages apart', () => {
    const long = (name: string, v: string) => osv(v, { identity: `${name}@${v}`, evidence: `[redacted]@${v}`, packageName: name });
    const a = 'a-very-long-package-name-number-one';
    const c = 'a-very-long-package-name-number-two';
    const b = take([long(a, '1.0.0'), long(c, '1.0.0')]);
    assert.equal(b.findings.length, 2);
    const next = recheck(b, [long(a, '1.0.1')], '2026-01-05');
    const byName = (n: string) => next.findings.find((f) => f.identity.startsWith(n))!;
    assert.equal(byName(a).status, 'open');
    assert.equal(byName(a).id, b.findings[0]!.id);
    assert.equal(byName(c).status, 'fixed');
    assert.equal(byName(c).id, b.findings[1]!.id);
  });

  it('an osv finding whose new advisory is critical takes the critical due date', () => {
    const b = take([osv('4.17.20')]);
    assert.equal(b.findings[0]!.due, '2026-01-31');
    const same = recheck(b, [osv('4.17.20', { severity: 'critical' })], '2026-01-10');
    assert.equal(same.findings[0]!.severity, 'critical');
    assert.equal(same.findings[0]!.due, '2026-01-08');
    assert.equal(same.findings[0]!.firstSeen, '2026-01-01');
    assert.equal(same.findings[0]!.status, 'overdue');
    assert.equal(exitCodeFor(same), 1);
    valid(same);
    const paired = recheck(b, [osv('4.17.21', { severity: 'critical' })], '2026-01-10');
    assert.equal(only(paired).id, b.findings[0]!.id);
    assert.equal(only(paired).severity, 'critical');
    assert.equal(only(paired).due, '2026-01-08');
    assert.equal(only(paired).status, 'overdue');
  });

  it("a re-check never lowers a finding's severity", () => {
    const b = take([osv('4.17.20')]);
    const same = recheck(b, [osv('4.17.20', { severity: 'low' })], '2026-01-10');
    assert.equal(same.findings[0]!.severity, 'high');
    assert.equal(same.findings[0]!.due, '2026-01-31');
    const paired = recheck(b, [osv('4.17.21', { severity: 'low' })], '2026-01-10');
    assert.equal(paired.findings[0]!.severity, 'high');
    assert.equal(paired.findings[0]!.due, '2026-01-31');
  });

  it('a vault-guard finding that becomes unplaceable stays open and unverified, never fixed', () => {
    const b = take([vault()]);
    const root = scratchDir('unplaceable-');
    const placed = placeFindings([vault()], root, new Set());
    assert.equal(placed.unplaceable, 1);
    assert.deepEqual(placed.unplaceableBySource, { 'vault-guard': 1 });
    const cov = coverageFromReport(readConductorReport(fixture('conductor-0.14.0-all-ran.sarif.json')), placed.unplaceable);
    const next = reconcile(b, placed.placed, ctx({ coverage: cov, unplaceable: placed.unplaceableBySource }));
    assert.equal(only(next).status, 'open');
    assert.equal(only(next).unverified, true);
    assert.equal(only(next).fixedOn, undefined);
    assert.equal(exitCodeFor(next), 2);
    // Another source's missing finding is still fixed.
    const both = take([vault(), osv('4.17.20')]);
    const mixed = reconcile(both, [], ctx({ coverage: cov, unplaceable: { 'vault-guard': 1 } }));
    assert.equal(mixed.findings.find((f) => f.source === 'vault-guard')!.status, 'open');
    assert.equal(mixed.findings.find((f) => f.source === 'osv-scanner')!.status, 'fixed');
  });

  it('a failed run whose only gate problem is intent-guard still exits 2', () => {
    const report = readConductorReport(fixture('conductor-0.14.0-all-ran.sarif.json'));
    report.executionSuccessful = false;
    report.diagnostics = [{ rule: 'gate-missing', product: 'intent-guard', role: 'intent' }];
    const cov = coverageFromReport(report, 0);
    assert.deepEqual(cov.gaps, [{ scanner: 'intent-guard', reason: 'gate-missing' }]);
    assert.equal(exitCodeFor({ ...take([]), coverage: cov }), 2);
    // Its findings are not in the ledger, so it holds back none of the others.
    const next = recheck(take([vault(), osv('4.17.20'), depGuard(), leak()]), [], '2026-01-05', undefined, { coverage: cov });
    assert.deepEqual(next.findings.map((f) => f.status), ['fixed', 'fixed', 'fixed', 'fixed']);
    assert.equal(exitCodeFor(next), 2);
    valid(next);
  });

  it('a gap that names no gate leaves every missing finding unverified, and the next full run can close them', () => {
    const report = () => readConductorReport(fixture('conductor-0.14.0-all-ran.sarif.json'));
    const unknown = report();
    unknown.notifications = [{ id: 'conductor/something-new', product: null }];
    const incomplete = report();
    incomplete.executionSuccessful = false;
    // Another gap does not explain why conductor's run did not complete.
    const unexplained = report();
    unexplained.executionSuccessful = false;
    unexplained.diagnostics = [{ rule: 'blocking-count-mismatch', product: 'gitleaks', role: 'secrets-history' }];
    // One failure tied to intent-guard, one tied to nothing.
    const mixed = report();
    mixed.executionSuccessful = false;
    mixed.diagnostics = [
      { rule: 'gate-missing', product: 'intent-guard', role: 'intent' },
      { rule: 'gate-failed', product: '', role: '' },
    ];
    const b = take([vault(), osv('4.17.20'), depGuard(), leak()]);
    for (const [name, r] of Object.entries({ unknown, incomplete, unexplained, mixed })) {
      const coverage = coverageFromReport(r, 0);
      const next = recheck(b, [], '2026-01-05', undefined, { coverage });
      assert.deepEqual(next.findings.map((f) => f.status), ['open', 'open', 'open', 'open'], name);
      assert.ok(next.findings.every((f) => f.unverified), name);
      assert.equal(exitCodeFor(next), 2, name);
      valid(next);
    }
    const held = recheck(b, [], '2026-01-05', undefined, { coverage: coverageFromReport(unknown, 0) });
    assert.match(held.findings[0]!.unverifiedReason!, /^conductor's run could not be relied on \(something-new \(no gate named\)\)$/);
    assert.ok(recheck(held, [], '2026-01-06').findings.every((f) => f.status === 'fixed'));
  });

  it('a failure tied to one of the four gates holds back only that gate', () => {
    const report = readConductorReport(fixture('conductor-0.14.0-all-ran.sarif.json'));
    report.executionSuccessful = false;
    report.diagnostics = [{ rule: 'gate-failed', product: 'vault-guard', role: 'secrets' }];
    const coverage = coverageFromReport(report, 0);
    assert.deepEqual(coverage.gaps, [{ scanner: 'vault-guard', reason: 'gate-failed' }]);
    const next = recheck(take([vault(), depGuard()]), [], '2026-01-05', undefined, { coverage });
    assert.deepEqual(next.findings.map((f) => f.status), ['open', 'fixed']);
  });

  it('a fixed finding keeps its fixedOn when its gate is a gap in a later run', () => {
    const b = take([vault()]);
    const fixed = recheck(b, [], '2026-01-05', new Set());
    const gap: Coverage = { sources: REQUIRED_SOURCES.filter((x) => x !== 'vault-guard'), gaps: [{ scanner: 'vault-guard', reason: 'gate-missing' }] };
    const during = recheck(fixed, [], '2026-01-06', undefined, { coverage: gap });
    assert.equal(during.findings[0]!.status, 'fixed');
    assert.equal(during.findings[0]!.fixedOn, '2026-01-05');
    assert.equal(during.findings[0]!.unverified, undefined);
    assert.equal(exitCodeFor(during), 2);
    const after = recheck(during, [], '2026-01-07', new Set());
    assert.equal(after.findings[0]!.fixedOn, '2026-01-05');
  });

  it('a fixed finding is not reopened by a copy under docs', () => {
    const b = take([vault()]);
    const fixed = recheck(b, [], '2026-01-05', new Set());
    assert.equal(fixed.findings[0]!.status, 'fixed');
    const copy = vault({ file: 'docs/a.py', skippedPath: true });
    const next = recheck(fixed, [copy], '2026-01-06', new Set(['docs/a.py']));
    assert.equal(only(next).status, 'fixed');
    assert.equal(only(next).fixedOn, '2026-01-05');
  });

  it('a finding under an ignored path is never reported', () => {
    const ignored = vault({ file: 'node_modules/a.py', ignoredPath: true });
    const first = take([vault(), ignored]);
    assert.equal(only(first).file, 'src/a.py');
    const next = recheck(first, [vault(), ignored], '2026-01-05', new Set(['src/a.py', 'node_modules/a.py']));
    assert.equal(only(next).status, 'open');
    assert.equal(next.findings.some((f) => f.new), false);
  });
});

describe('moves and copies', () => {
  it('a move under docs/ keeps the finding open whether or not the original file is still tracked', () => {
    const b = take([vault()]);
    const moved = vault({ file: 'docs/a.py', skippedPath: true });
    for (const tracked of [new Set(['docs/a.py']), new Set(['docs/a.py', 'src/a.py'])]) {
      const f = only(recheck(b, [moved], '2026-01-05', tracked));
      assert.equal(f.status, 'open');
      assert.equal(f.id, b.findings[0]!.id);
      assert.equal(f.file, 'docs/a.py');
      assert.deepEqual(f.movedFrom, ['src/a.py']);
      assert.equal(f.fixedOn, undefined);
    }
  });

  it('a move into an ignored path keeps the finding open whether or not the original file is still tracked', () => {
    const b = take([vault()]);
    const moved = vault({ file: 'src/vendor/a.py', ignoredPath: true });
    for (const tracked of [new Set(['src/vendor/a.py']), new Set(['src/vendor/a.py', 'src/a.py'])]) {
      const f = only(recheck(b, [moved], '2026-01-05', tracked));
      assert.equal(f.status, 'open');
      assert.equal(f.file, 'src/vendor/a.py');
      assert.equal(f.fixedOn, undefined);
    }
  });

  it('a copy under tests/ keeps the finding open even while the original file is still tracked', () => {
    const b = take([vault()]);
    const copy = vault({ file: 'tests/a.py', skippedPath: true });
    const f = only(recheck(b, [copy], '2026-01-05', new Set(['src/a.py', 'tests/a.py'])));
    assert.equal(f.status, 'open');
    assert.equal(f.file, 'tests/a.py');
    assert.deepEqual(f.movedFrom, ['src/a.py']);
    assert.equal(f.fixedOn, undefined);
    // On the next check it pairs in the same file, by its new path.
    const again = only(recheck(recheck(b, [copy], '2026-01-05'), [copy], '2026-01-06'));
    assert.equal(again.status, 'open');
    assert.equal(again.id, b.findings[0]!.id);
  });

  it('a git mv keeps the finding, its id and its due date, with no new finding', () => {
    const b = take([vault({ severity: 'critical' })]);
    const moved = vault({ file: 'src/settings.py' });
    const next = recheck(b, [moved], '2026-01-20', new Set(['src/settings.py']));
    const f = only(next);
    assert.equal(f.id, b.findings[0]!.id);
    assert.equal(f.status, 'overdue');
    assert.equal(f.due, '2026-01-08');
    assert.equal(f.file, 'src/settings.py');
    assert.equal(next.history.at(-1)!.new, 0);
    assert.equal(next.history.at(-1)!.overdue, 1);
    valid(next);
  });

  it('a gitleaks finding rewritten to a new commit at the same file, rule and line keeps its dates', () => {
    const b = take([leak(COMMIT_A)]);
    const f = only(recheck(b, [leak(COMMIT_B)], '2026-01-05'));
    assert.equal(f.id, b.findings[0]!.id);
    assert.equal(f.firstSeen, '2026-01-01');
    assert.equal(f.identity, `${COMMIT_B}:config.py:github-pat:1`);
  });

  it('a dep-guard finding for a different package in the same file is a fix plus a new finding', () => {
    const b = take([depGuard('left-pad')]);
    const next = recheck(b, [depGuard('right-pad')], '2026-01-05');
    assert.equal(next.findings.length, 2);
    const old = next.findings.find((f) => f.identity.startsWith('left-pad'))!;
    const added = next.findings.find((f) => f.identity.startsWith('right-pad'))!;
    assert.equal(old.status, 'fixed');
    assert.equal(added.new, true);
    assert.equal(added.firstSeen, '2026-01-05');
  });

  it('ambiguous cross-file pairing is deterministic across two runs', () => {
    const b = take([vault({ file: 'src/a.py' }), vault({ file: 'src/b.py' })]);
    const raw = [vault({ file: 'lib/z.py', line: 1 }), vault({ file: 'lib/y.py', line: 9 })];
    const one = recheck(b, raw, '2026-01-05');
    const two = recheck(b, [...raw].reverse(), '2026-01-05');
    assert.deepEqual(one.findings.map((f) => [f.id, f.file]), two.findings.map((f) => [f.id, f.file]));
    assert.deepEqual(one.findings.map((f) => f.file), ['lib/y.py', 'lib/z.py']);
  });

  for (const to of ['vendor/a.py', 'dist/a.py', 'build/a.py', 'src/a.log']) {
    it(`a file renamed to ${to}, where vault-guard does not look, stays unverified, never fixed`, () => {
      const b = take([vault()], '2026-01-01', { head: COMMIT_A });
      const moved = (f: Finding) => (f.file === 'src/a.py' && f.seenHead === COMMIT_A ? { to } : null);
      const next = recheck(b, [], '2026-01-20', new Set([to]), { moved });
      const f = only(next);
      assert.equal(f.status, 'overdue');
      assert.equal(f.unverified, true);
      assert.equal(f.fixedOn, undefined);
      assert.equal(f.id, b.findings[0]!.id);
      assert.match(f.unverifiedReason!, new RegExp(`moved to ${to.replace('.', '\\.')}`));
      assert.ok(next.coverage.gaps.some((g) => g.kind === 'input' && g.reason.includes(to)));
      assert.equal(exitCodeFor(next), 2);
      valid(next);
    });
  }

  it('sets fileSince to the check head when a finding is created', () => {
    const b = take([vault()], '2026-01-01', { head: COMMIT_A });
    assert.equal(only(b).fileSince, COMMIT_A);
    valid(b);
  });

  it('sets fileSince again when a sighting reports the finding in a different file', () => {
    const b = take([vault()], '2026-01-01', { head: COMMIT_A });
    const moved = recheck(b, [vault({ file: 'src/b.py' })], '2026-01-05', new Set(['src/b.py']), { head: COMMIT_B });
    assert.equal(only(moved).file, 'src/b.py');
    assert.equal(only(moved).fileSince, COMMIT_B);
    const same = recheck(moved, [vault({ file: 'src/b.py' })], '2026-01-06', new Set(['src/b.py']), { head: 'c'.repeat(40) });
    assert.equal(only(same).fileSince, COMMIT_B);
    valid(same);
  });

  it('a renamed file the gate reports at its new path pairs there, even with the line edited', () => {
    const b = take([vault()], '2026-01-01', { head: COMMIT_A });
    const edited = vault({ file: 'src/b.py', identity: 'github-token|ghp_...(41c)', evidence: 'github-token ghp_...(41c)' });
    const next = recheck(b, [edited], '2026-01-05', new Set(['src/b.py']), { moved: () => ({ to: 'src/b.py' }) });
    assert.equal(only(next).id, b.findings[0]!.id);
    assert.equal(only(next).file, 'src/b.py');
    assert.equal(next.history.at(-1)!.new, 0);
  });

  it('a file that is gone where git cannot tell a move from a removal stays unverified', () => {
    const b = take([vault()]);
    const f = only(recheck(b, [], '2026-01-05', new Set(), { moved: () => 'unknown' }));
    assert.equal(f.status, 'open');
    assert.equal(f.unverified, true);
  });

  it('a tracked file missing from the working tree is unverified, not fixed', () => {
    const b = take([vault()]);
    const next = recheck(b, [], '2026-01-05', new Set(['src/a.py']), { moved: () => 'missing' });
    assert.equal(only(next).unverified, true);
    assert.notEqual(only(next).status, 'fixed');
    assert.ok(next.coverage.gaps.some((g) => g.kind === 'input' && /tracked but missing from the working tree/.test(g.reason)));
  });

  it('a copy under tests/ made while the original was still reported keeps the finding open once the original goes', () => {
    const b = take([vault()]);
    const copy = vault({ file: 'tests/a.py', skippedPath: true });
    const both = recheck(b, [vault(), copy], '2026-01-05', new Set(['src/a.py', 'tests/a.py']));
    assert.equal(only(both).file, 'src/a.py');
    assert.deepEqual(Object.values(both.unreportedSeen), ['2026-01-05']);
    const later = recheck(both, [copy], '2026-01-10', new Set(['tests/a.py']));
    assert.equal(only(later).status, 'overdue');
    assert.equal(only(later).file, 'tests/a.py');
    valid(later);
  });

  it('a fixture older than a finding first seen later cannot hold that finding open', () => {
    const fixtureKey = vault({ file: 'tests/fixtures/aws.py', skippedPath: true });
    const b = take([fixtureKey]);
    const appears = recheck(b, [fixtureKey, vault()], '2026-01-05', new Set(['src/a.py']));
    assert.equal(only(appears).firstSeen, '2026-01-05');
    const gone = only(recheck(appears, [fixtureKey], '2026-01-10', new Set()));
    assert.equal(gone.status, 'fixed');
  });

  it('a pre-existing fixture key of the same type does not keep a real fix open', () => {
    const fixtureKey = vault({ file: 'tests/fixtures/aws.py', skippedPath: true });
    const b = take([vault(), fixtureKey]);
    assert.deepEqual(Object.values(b.unreportedSeen), ['2026-01-01']);
    const next = recheck(b, [fixtureKey], '2026-01-05', new Set(['src/a.py', 'tests/fixtures/aws.py']));
    assert.equal(only(next).status, 'fixed');
    // The same key appearing there for the first time does keep it open.
    const fresh = take([vault()]);
    assert.equal(only(recheck(fresh, [fixtureKey], '2026-01-05')).status, 'open');
  });

  it('a vulnerable package in an existing examples/ lockfile does not keep a root upgrade open', () => {
    const example = osv('4.17.15', { file: 'examples/app/package-lock.json', skippedPath: true });
    const b = take([osv('4.17.20'), example]);
    const scanned = new Set(['package-lock.json', 'examples/app/package-lock.json']);
    const next = recheck(b, [example], '2026-01-05', new Set(['package.json', 'package-lock.json']), { osvScanned: scanned });
    assert.equal(only(next).status, 'fixed');
  });
});

describe('a copy of a finding still in the ledger keeps the first date', () => {
  const COPY = { file: 'src/b.py' };
  const at = (b: Baseline, file: string) => {
    const found = b.findings.filter((f) => f.file === file);
    assert.equal(found.length, 1, file);
    return found[0]!;
  };
  const dates = (f: Finding) => [f.firstSeen, f.due, f.status, f.datedFrom];

  it('copying a secret while the original is reported, then deleting the original, does not move the due date', () => {
    const b = take([vault()]);
    const a = only(b);
    const both = recheck(b, [vault(), vault(COPY)], '2026-01-06');
    const copy = at(both, 'src/b.py');
    assert.notEqual(copy.id, a.id);
    assert.deepEqual(dates(copy), ['2026-01-01', '2026-01-08', 'open', a.id]);
    assert.equal(copy.new, true);
    assert.equal(copy.lastSeen, '2026-01-06');
    // The original is as a check without the copy leaves it.
    assert.deepEqual(at(both, 'src/a.py'), only(recheck(b, [vault()], '2026-01-06')));
    valid(both);
    const gone = recheck(both, [vault(COPY)], '2026-01-07');
    assert.equal(at(gone, 'src/a.py').status, 'fixed');
    assert.deepEqual(dates(at(gone, 'src/b.py')), ['2026-01-01', '2026-01-08', 'open', a.id]);
    assert.equal(exitCodeFor(gone), 0);
    valid(gone);
    const late = recheck(gone, [vault(COPY)], '2026-01-09');
    assert.deepEqual(dates(at(late, 'src/b.py')), ['2026-01-01', '2026-01-08', 'overdue', a.id]);
    assert.equal(exitCodeFor(late), 1);
  });

  it('a copy that appears after the inherited due date is overdue on arrival, and the check exits 1', () => {
    const b = take([vault()]);
    const next = recheck(b, [vault(), vault(COPY)], '2026-01-20');
    assert.deepEqual(dates(at(next, 'src/b.py')), ['2026-01-01', '2026-01-08', 'overdue', only(b).id]);
    assert.equal(next.history.at(-1)!.overdue, 2);
    valid(next);
    // On its own as well, once the original is gone.
    const alone = recheck(next, [vault(COPY)], '2026-01-21');
    assert.equal(at(alone, 'src/a.py').status, 'fixed');
    assert.equal(alone.history.at(-1)!.overdue, 1);
    assert.equal(exitCodeFor(alone), 1);
  });

  // A ledger finding as an earlier check could have left it.
  const recorded = (f: Finding, firstSeen: string, severity: Severity): Finding => ({ ...f, firstSeen, severity, due: addDays(firstSeen, DUE_DAYS[severity]) });

  it("a copy's due date is the inherited first-seen date plus the days of the stricter severity, its own or the original's", () => {
    const stricter = recheck(take([vault({ severity: 'high' })]), [vault({ severity: 'high' }), vault({ ...COPY, severity: 'critical' })], '2026-01-06');
    assert.equal(at(stricter, 'src/a.py').due, '2026-01-31');
    assert.equal(at(stricter, 'src/b.py').severity, 'critical');
    assert.deepEqual(dates(at(stricter, 'src/b.py')), ['2026-01-01', '2026-01-08', 'open', at(stricter, 'src/a.py').id]);
    assert.ok(!('raisedFrom' in at(stricter, 'src/b.py')));
    valid(stricter);
    const laxer = recheck(take([vault()]), [vault(), vault({ ...COPY, severity: 'medium' })], '2026-01-06');
    assert.equal(at(laxer, 'src/a.py').due, '2026-01-08');
    assert.equal(at(laxer, 'src/b.py').severity, 'critical');
    assert.equal(at(laxer, 'src/b.py').raisedFrom, 'medium');
    assert.deepEqual(dates(at(laxer, 'src/b.py')), ['2026-01-01', '2026-01-08', 'open', at(laxer, 'src/a.py').id]);
    valid(laxer);
  });

  it('a copy reported at a laxer severity keeps the due date of the original once the original is deleted', () => {
    const lax = vault({ ...COPY, severity: 'low' });
    const critical = recheck(take([vault()]), [vault(), lax], '2026-01-06');
    // The ledger tightened the original to critical; the gate now says low for
    // both, which loosens neither.
    const once = recheck(take([vault({ severity: 'low' })]), [vault()], '2026-01-02');
    assert.equal(only(once).due, '2026-01-08');
    const tightenedFirst = recheck(once, [vault({ severity: 'low' }), lax], '2026-01-06');
    // Both arrive in one check: the original is tightened, the copy reported low.
    const sameCheck = recheck(take([vault({ severity: 'low' })]), [vault(), lax], '2026-01-06');
    for (const [name, both] of Object.entries({ critical, tightenedFirst, sameCheck })) {
      valid(both);
      const gone = recheck(both, [lax], '2026-01-07');
      assert.equal(at(gone, 'src/a.py').status, 'fixed', name);
      assert.equal(at(gone, 'src/b.py').due, '2026-01-08', name);
      assert.equal(at(gone, 'src/b.py').status, 'open', name);
      const late = recheck(gone, [lax], '2026-01-09');
      assert.equal(at(late, 'src/b.py').status, 'overdue', name);
      assert.equal(exitCodeFor(late), 1, name);
      valid(late);
    }
  });

  it('a copy of two findings is dated from the one due first, which need not be the one seen first', () => {
    const b = take([vault(), vault(COPY)]);
    const [one, two] = b.findings as [Finding, Finding];
    const low = [vault({ severity: 'low' }), vault({ ...COPY, severity: 'low' }), vault({ file: 'src/c.py', severity: 'low' })];
    for (const [x, y] of [[one, two], [two, one]] as const) {
      const early = recorded(x, '2026-01-01', 'low');
      const strict = recorded(y, '2026-01-05', 'critical');
      for (const findings of [[early, strict], [strict, early]]) {
        const next = recheck({ ...b, findings }, low, '2026-01-06');
        const copy = at(next, 'src/c.py');
        assert.deepEqual(dates(copy), ['2026-01-05', '2026-01-12', 'open', y.id]);
        assert.equal(copy.severity, 'critical');
        for (const deleted of [early, strict]) {
          const left = recheck(next, low.filter((r) => r.file !== deleted.file), '2026-01-07');
          assert.equal(at(left, deleted.file).status, 'fixed');
          assert.ok(at(left, 'src/c.py').due <= deleted.due, `${at(left, 'src/c.py').due} after ${deleted.due}`);
        }
      }
    }
  });

  it('a copy is never due later than any open finding it matches, whatever the severities and dates', () => {
    const b = take([vault(), vault(COPY)]);
    const [one, two] = b.findings as [Finding, Finding];
    const severities: Severity[] = ['critical', 'high', 'medium', 'low'];
    let cases = 0;
    for (const first of severities) {
      for (const second of severities) {
        for (const own of severities) {
          for (const [d1, d2] of [['2026-01-01', '2026-01-01'], ['2026-01-01', '2026-01-24'], ['2026-01-24', '2026-01-01']] as const) {
            const findings = [recorded(one, d1, first), recorded(two, d2, second)];
            // Reported again at the copy's severity, so some are tightened here.
            const raw = [vault({ severity: own }), vault({ ...COPY, severity: own }), vault({ file: 'src/c.py', severity: own })];
            const next = recheck({ ...b, findings }, raw, '2026-01-25');
            const copy = at(next, 'src/c.py');
            const name = `${first} ${d1}, ${second} ${d2}, copy ${own}`;
            for (const f of [...findings, at(next, 'src/a.py'), at(next, 'src/b.py')]) assert.ok(copy.due <= f.due, `${name}: ${copy.due} after ${f.due}`);
            assert.equal(copy.due, addDays(copy.firstSeen, DUE_DAYS[copy.severity]), name);
            assert.ok(severities.indexOf(copy.severity) <= severities.indexOf(own), name);
            cases++;
          }
        }
      }
    }
    assert.equal(cases, 192);
  });

  it('a finding already fixed before the check gives no date: the secret added again is a new finding', () => {
    const fixed = recheck(take([vault()]), [], '2026-01-03');
    assert.equal(only(fixed).status, 'fixed');
    const next = recheck(fixed, [vault(COPY)], '2026-01-06');
    assert.deepEqual(dates(at(next, 'src/b.py')), ['2026-01-06', '2026-01-13', 'open', undefined]);
    assert.ok(!('datedFrom' in at(next, 'src/b.py')));
    assert.equal(at(next, 'src/a.py').status, 'fixed');
    // The first is reported again in the same check: it reopens with its old
    // date, and still gives none, because it was fixed before the check.
    const reopened = recheck(fixed, [vault(), vault(COPY)], '2026-01-20');
    assert.deepEqual(dates(at(reopened, 'src/a.py')), ['2026-01-01', '2026-01-08', 'overdue', undefined]);
    assert.deepEqual(dates(at(reopened, 'src/b.py')), ['2026-01-20', '2026-01-27', 'open', undefined]);
    assert.ok(!('datedFrom' in at(reopened, 'src/b.py')));
    assert.equal(at(reopened, 'src/b.py').new, true);
  });

  it('a finding of another source, rule or identity, or dated after the check, gives no date', () => {
    const cases: Array<[string, RawFinding, RawFinding]> = [
      ['source', vault({ source: 'dep-guard', ruleId: 'shared/rule' }), vault({ ...COPY, ruleId: 'shared/rule' })],
      ['rule', vault(), vault({ ...COPY, ruleId: 'vault-guard/other-token' })],
      ['identity', vault(), vault({ ...COPY, identity: 'github-token|ghp_...(41c)' })],
    ];
    for (const [name, original, other] of cases) {
      const next = recheck(take([original]), [original, other], '2026-01-06');
      assert.deepEqual(dates(at(next, 'src/b.py')), ['2026-01-06', '2026-01-13', 'open', undefined], name);
      assert.ok(!('datedFrom' in at(next, 'src/b.py')), name);
    }
    // The CLI refuses a check dated before the last one; the date is still
    // never later than the check's own.
    const early = recheck(take([vault()]), [vault(), vault(COPY)], '2025-12-30');
    assert.deepEqual(dates(at(early, 'src/b.py')), ['2025-12-30', '2026-01-06', 'open', undefined]);
  });

  it('an unverified, a suppressed and an overdue finding each give their date', () => {
    const gap: Coverage = { sources: REQUIRED_SOURCES.filter((s) => s !== 'vault-guard'), gaps: [{ scanner: 'vault-guard', reason: 'gate-failed' }] };
    const b = take([vault()]);
    const { id } = only(b);
    const unverified = recheck(b, [], '2026-01-03', undefined, { coverage: gap });
    assert.equal(only(unverified).unverified, true);
    const suppressed = recheck(b, [], '2026-01-03', undefined, { controls: IGNORED });
    assert.ok(only(suppressed).suppressed);
    // Not reported before, so it pairs to the first copy; the second is new.
    for (const [name, before] of Object.entries({ unverified, suppressed })) {
      const next = recheck(before, [vault({ file: 'lib/a.py' }), vault({ file: 'lib/b.py' })], '2026-01-06');
      assert.equal(at(next, 'lib/a.py').id, id, name);
      assert.deepEqual(dates(at(next, 'lib/b.py')), ['2026-01-01', '2026-01-08', 'open', id], name);
      valid(next);
    }
    const overdue = recheck(b, [vault()], '2026-01-10');
    assert.equal(only(overdue).status, 'overdue');
    const next = recheck(overdue, [vault(), vault(COPY)], '2026-01-11');
    assert.deepEqual(dates(at(next, 'src/b.py')), ['2026-01-01', '2026-01-08', 'overdue', id]);
  });

  it('of two findings a copy could be dated from, the earliest due date wins, then the earliest first-seen date, then the lowest id', () => {
    const third = { file: 'src/c.py' };
    const raw = [vault(), vault(COPY), vault(third)];
    const b = take([vault(), vault(COPY)]);
    const [one, two] = b.findings as [Finding, Finding];
    const lowest = one.id < two.id ? one.id : two.id;
    for (const findings of [[one, two], [two, one]]) {
      const tie = recheck({ ...b, findings }, raw, '2026-01-06');
      assert.deepEqual(dates(at(tie, 'src/c.py')), ['2026-01-01', '2026-01-08', 'open', lowest]);
    }
    for (const [early, late] of [[one, two], [two, one]] as const) {
      const later = recorded(late, '2026-01-03', 'critical');
      for (const findings of [[early, later], [later, early]]) {
        const next = recheck({ ...b, findings }, raw, '2026-01-06');
        assert.deepEqual(dates(at(next, 'src/c.py')), ['2026-01-01', '2026-01-08', 'open', early.id]);
      }
      // Both due 2026-01-31, first seen 23 days apart.
      const high = recorded(early, '2026-01-01', 'high');
      const critical = recorded(late, '2026-01-24', 'critical');
      const low = raw.map((r) => ({ ...r, severity: 'low' as const }));
      for (const findings of [[high, critical], [critical, high]]) {
        const next = recheck({ ...b, findings }, low, '2026-01-25');
        assert.deepEqual(dates(at(next, 'src/c.py')), ['2026-01-01', '2026-01-31', 'open', early.id]);
      }
    }
  });

  it('a copy of a copy keeps the date of the first, after the first is fixed', () => {
    const two = recheck(take([vault()]), [vault(), vault(COPY)], '2026-01-03');
    const second = recheck(two, [vault(COPY)], '2026-01-04');
    assert.equal(at(second, 'src/a.py').status, 'fixed');
    const third = recheck(second, [vault(COPY), vault({ file: 'src/c.py' })], '2026-01-06');
    assert.deepEqual(dates(at(third, 'src/c.py')), ['2026-01-01', '2026-01-08', 'open', at(second, 'src/b.py').id]);
    valid(third);
  });

  it('vault-guard: the same type and masked value is the same finding, in another file or twice in one', () => {
    const b = take([vault()]);
    const next = recheck(b, [vault(), vault({ line: 9 }), vault(COPY)], '2026-01-06');
    assert.equal(next.findings.length, 3);
    for (const f of next.findings.slice(1)) assert.deepEqual(dates(f), ['2026-01-01', '2026-01-08', 'open', only(b).id]);
  });

  it('osv-scanner: the same package in a second lockfile is the same finding, at any version', () => {
    const b = take([osv('4.17.20')]);
    const next = recheck(b, [osv('4.17.20'), osv('4.17.15', { file: 'app/package-lock.json' })], '2026-01-06');
    assert.deepEqual(dates(at(next, 'app/package-lock.json')), ['2026-01-01', '2026-01-31', 'open', only(b).id]);
    const other = osv('1.2.5', { file: 'app/package-lock.json', identity: 'minimist@1.2.5', packageName: 'minimist' });
    assert.deepEqual(dates(at(recheck(b, [osv('4.17.20'), other], '2026-01-06'), 'app/package-lock.json')), ['2026-01-06', '2026-02-05', 'open', undefined]);
  });

  it('dep-guard: the same package under the same rule in a second manifest is the same finding', () => {
    const b = take([depGuard()]);
    const file = 'app/package.json';
    const next = recheck(b, [depGuard(), depGuard('left-pad', { file })], '2026-01-06');
    assert.deepEqual(dates(at(next, file)), ['2026-01-01', '2026-04-01', 'open', only(b).id]);
    const other = recheck(b, [depGuard(), depGuard('right-pad', { file })], '2026-01-06');
    assert.deepEqual(dates(at(other, file)), ['2026-01-06', '2026-04-06', 'open', undefined]);
  });

  it('gitleaks: the same rule, file and line in another commit is the same finding; another file is not', () => {
    const b = take([leak(COMMIT_A)]);
    const next = recheck(b, [leak(COMMIT_A), leak(COMMIT_B)], '2026-01-06');
    assert.equal(next.findings.length, 2);
    assert.deepEqual(dates(next.findings[1]!), ['2026-01-01', '2026-01-31', 'open', only(b).id]);
    // The commit that held the first is dropped from history.
    const rewritten = recheck(next, [leak(COMMIT_B)], '2026-01-07');
    assert.equal(rewritten.findings[0]!.status, 'fixed');
    assert.deepEqual(dates(rewritten.findings[1]!), ['2026-01-01', '2026-01-31', 'open', only(b).id]);
    const elsewhere = leak(COMMIT_B, { file: 'b.py', identity: `${COMMIT_B}:b.py:github-pat:1` });
    assert.deepEqual(dates(at(recheck(b, [leak(COMMIT_A), elsewhere], '2026-01-06'), 'b.py')), ['2026-01-06', '2026-02-05', 'open', undefined]);
  });
});

describe('suppression through a gate\'s own files', () => {
  const cases: Array<[string, () => RawFinding]> = [
    ['vault-guard', () => vault()],
    ['gitleaks', () => leak()],
    ['osv-scanner', () => osv('4.17.20')],
  ];
  for (const [name, make] of cases) {
    it(`a ${name} finding hidden by a new ignore file is suppressed, not fixed, and keeps its due date`, () => {
      const b = take([make()]);
      const next = recheck(b, [], '2026-03-01', new Set(), { controls: IGNORED, isAncestor: () => true });
      const f = only(next);
      assert.equal(f.status, 'overdue');
      assert.equal(f.due, b.findings[0]!.due);
      assert.equal(f.fixedOn, undefined);
      assert.equal(f.unverified, undefined);
      assert.deepEqual(f.suppressed?.since, '2026-03-01');
      assert.equal(f.suppressed!.by.length, 1);
      assert.equal(next.history.at(-1)!.suppressed, 1);
      assert.equal(next.history.at(-1)!.fixed, 0);
      assert.equal(exitCodeFor(next), 1);
      valid(next);
    });
  }

  it('the suppressed marker names the control files that changed', () => {
    const b = take([vault()]);
    const f = only(recheck(b, [], '2026-01-05', new Set(), { controls: IGNORED }));
    assert.deepEqual(f.suppressed!.by, ['.vault-guard.json']);
  });

  it('a finding missing under unchanged controls is fixed', () => {
    for (const make of [() => vault(), () => osv('4.17.20'), () => leak()]) {
      const b = take([make()], '2026-01-01', { controls: IGNORED });
      const f = only(recheck(b, [], '2026-01-05', new Set(), { controls: IGNORED }));
      assert.equal(f.status, 'fixed');
      assert.equal(f.suppressed, undefined);
    }
  });

  it('a suppressed finding that reappears reopens with its original dates', () => {
    const b = take([vault()]);
    const hidden = recheck(b, [], '2026-01-05', new Set(), { controls: IGNORED });
    const back = only(recheck(hidden, [vault()], '2026-01-06', new Set(['src/a.py'])));
    assert.equal(back.id, b.findings[0]!.id);
    assert.equal(back.firstSeen, '2026-01-01');
    assert.equal(back.due, '2026-01-08');
    assert.equal(back.suppressed, undefined);
    assert.equal(back.status, 'open');
  });

  it('a suppressed finding becomes fixed only when the controls return to the digest it was last seen under', () => {
    const b = take([vault()]);
    const hidden = recheck(b, [], '2026-01-05', new Set(), { controls: IGNORED });
    const stillHidden = only(recheck(hidden, [], '2026-01-06', new Set(), { controls: IGNORED }));
    assert.equal(stillHidden.status, 'open');
    assert.equal(stillHidden.suppressed!.since, '2026-01-05');
    const restored = only(recheck(hidden, [], '2026-01-06', new Set(), { controls: QUIET }));
    assert.equal(restored.status, 'fixed');
    assert.equal(restored.suppressed, undefined);
  });

  it('an ignore armed before the move still suppresses: controls changed since the first sighting', () => {
    // Step 1: the ignore names a path that does not exist yet; the finding is
    // still seen, so its last-seen digest moves to the armed controls.
    const b = take([vault()]);
    const armed = recheck(b, [vault()], '2026-01-03', new Set(['src/a.py']), { controls: IGNORED });
    assert.equal(only(armed).controlsAt, IGNORED['vault-guard'].digest);
    assert.equal(only(armed).controlsFirst, QUIET['vault-guard'].digest);
    // Step 2: the file moves to the ignored path; nothing reports it.
    const f = only(recheck(armed, [], '2026-01-20', new Set(['src/settings.py']), { controls: IGNORED }));
    assert.equal(f.status, 'overdue');
    assert.notEqual(f.status, 'fixed');
    assert.deepEqual(f.suppressed!.by, ['.vault-guard.json']);
  });

  it("an osv finding named in conductor's suppressed-by-osv-scanner.toml list is suppressed even when no control file changed", () => {
    const b = take([osv('1.2.5', { identity: 'minimist@1.2.5', packageName: 'minimist', advisories: ['GHSA-xvch-5gv4-984h'] })]);
    const filtered = 'GHSA-xvch-5gv4-984h (test reason, with a comma, and (parens)); counted by osv-scanner once per advisory per lockfile; expiry not reported by osv-scanner';
    const f = only(recheck(b, [], '2026-01-05', new Set(['package.json', 'package-lock.json']), { osvFiltered: filtered }));
    assert.equal(f.status, 'open');
    assert.deepEqual(f.suppressed!.by, ['osv-scanner.toml, as reported by conductor']);
  });

  it('a suppressed finding not yet due becomes overdue on a later check and exits 1', () => {
    const b = take([osv('4.17.20')]);
    const hidden = recheck(b, [], '2026-01-05', new Set(), { controls: IGNORED });
    assert.equal(exitCodeFor(hidden), 0);
    const later = recheck(hidden, [], '2026-02-15', new Set(), { controls: IGNORED });
    assert.equal(only(later).status, 'overdue');
    assert.ok(only(later).suppressed);
    assert.equal(exitCodeFor(later), 1);
  });

  it('a gate gap does not erase a suppression: the finding carries both markers', () => {
    const b = take([vault()]);
    const hidden = recheck(b, [], '2026-01-05', new Set(), { controls: IGNORED });
    const gap: Coverage = { sources: REQUIRED_SOURCES.filter((s) => s !== 'vault-guard'), gaps: [{ scanner: 'vault-guard', reason: 'gate-failed' }] };
    const f = only(recheck(hidden, [], '2026-01-06', new Set(), { coverage: gap, controls: QUIET }));
    assert.equal(f.unverified, true);
    assert.equal(f.suppressed!.since, '2026-01-05');
  });
});

describe('a vanished input', () => {
  const base = new Set(['package.json', 'package-lock.json']);

  it('an osv finding whose lockfile is no longer scanned stays unverified with a gap, not fixed', () => {
    const b = take([osv('4.17.15')], '2026-01-01', { tracked: base });
    const next = recheck(b, [], '2026-01-05', new Set(['package.json', 'package-lock.json.bak']), { osvScanned: new Set() });
    assert.equal(only(next).status, 'open');
    assert.equal(only(next).unverified, true);
    assert.ok(next.coverage.gaps.some((g) => g.kind === 'input' && g.reason === 'package-lock.json is no longer read'));
    assert.equal(exitCodeFor(next), 2);
  });

  it('a dep-guard finding whose directory lost its lockfile stays unverified', () => {
    const b = take([depGuard()], '2026-01-01', { tracked: base });
    assert.deepEqual(b.findings[0]!.inputs, ['package-lock.json']);
    const next = recheck(b, [], '2026-01-05', new Set(['package.json']));
    assert.equal(only(next).unverified, true);
    assert.equal(exitCodeFor(next), 2);
  });

  it('a dep-guard finding in a project that never had a lockfile needs nothing', () => {
    const b = take([depGuard()], '2026-01-01', { tracked: new Set(['package.json']) });
    assert.deepEqual(b.findings[0]!.inputs, []);
    assert.equal(only(recheck(b, [], '2026-01-05', new Set(['package.json']))).status, 'fixed');
  });

  it('a package that moved to a new lockfile in the same directory keeps its dates', () => {
    const b = take([osv('4.17.15')], '2026-01-01', { tracked: base });
    const migrated = osv('4.17.15', { file: 'pnpm-lock.yaml' });
    const next = recheck(b, [migrated], '2026-01-05', new Set(['package.json', 'pnpm-lock.yaml']), { osvScanned: new Set(['pnpm-lock.yaml']) });
    assert.equal(only(next).id, b.findings[0]!.id);
    assert.equal(only(next).firstSeen, '2026-01-01');
    assert.equal(only(next).file, 'pnpm-lock.yaml');
  });

  it('a package absent from the replacement lockfile is fixed', () => {
    const b = take([osv('4.17.15')], '2026-01-01', { tracked: base });
    const next = recheck(b, [], '2026-01-05', new Set(['package.json', 'pnpm-lock.yaml']), { osvScanned: new Set(['pnpm-lock.yaml']) });
    assert.equal(only(next).status, 'fixed');
  });

  it('deleting the whole project directory fixes its dependency findings', () => {
    const at = (file: string) => osv('4.17.15', { file });
    const b = take([at('apps/old/package-lock.json'), depGuard('x', { file: 'apps/old/package.json' })], '2026-01-01', {
      tracked: new Set(['apps/old/package.json', 'apps/old/package-lock.json']),
      osvScanned: new Set(['apps/old/package-lock.json']),
    });
    const next = recheck(b, [], '2026-01-05', new Set(['README.md']), { osvScanned: new Set() });
    assert.deepEqual(next.findings.map((f) => f.status), ['fixed', 'fixed']);
    assert.equal(exitCodeFor(next), 0);
  });

  it('an unparseable or absent lockfiles detail makes missing osv findings unverified', () => {
    const b = take([osv('4.17.15')], '2026-01-01', { tracked: base });
    const next = recheck(b, [], '2026-01-05', base, { osvScanned: null });
    assert.equal(only(next).unverified, true);
    assert.ok(next.coverage.gaps.some((g) => g.reason === 'conductor did not say which lockfiles osv-scanner read'));
  });

  it('conductor 0.14.0 with no lockfile anywhere: no osv finding, no gap, exit 0', () => {
    const report = readConductorReport(fixture('conductor-0.14.0-repo1-no-lockfile.sarif.json'));
    const cov = coverageFromReport(report, 0);
    assert.deepEqual(cov.gaps, []);
    assert.ok(cov.sources.includes('osv-scanner'));
    const b = createBaseline([], ctx({ date: '2026-01-01', coverage: cov }));
    assert.equal(exitCodeFor(b), 0);
    assert.equal(exitCodeFor(reconcile(b, [], ctx({ coverage: cov, osvScanned: new Set() }))), 0);
  });
});

describe('conductor diagnostics about a gate', () => {
  const report = () => readConductorReport(fixture('conductor-0.14.0-all-ran.sarif.json'));

  it('conductor/blocking-count-mismatch for vault-guard is a gap and the finding stays unverified, not fixed', () => {
    const cov = coverageFromReport(readConductorReport(fixture('conductor-0.14.0-blocking-count-mismatch.sarif.json')), 0);
    assert.deepEqual(cov.gaps, [{ scanner: 'vault-guard', reason: 'blocking-count-mismatch', kind: 'diagnostic' }]);
    assert.ok(!cov.sources.includes('vault-guard'));
    const b = take([vault()]);
    const next = recheck(b, [], '2026-01-05', new Set(), { coverage: cov });
    assert.equal(only(next).unverified, true);
    assert.equal(only(next).status, 'open');
    assert.equal(exitCodeFor(next), 2);
  });

  it('conductor/blocking-threshold-unknown is a gap; so is an unknown conductor/* result naming a source', () => {
    for (const rule of ['blocking-threshold-unknown', 'shape-moved-in-0.15']) {
      const r = report();
      r.diagnostics = [{ rule, product: 'osv-scanner', role: 'vulnerabilities' }];
      const unknownId = rule === 'shape-moved-in-0.15' ? { unknownId: true } : {};
      assert.deepEqual(coverageFromReport(r, 0).gaps, [{ scanner: 'osv-scanner', reason: rule, kind: 'diagnostic', ...unknownId }], rule);
    }
  });

  it('a conductor/* gap result with no product, or an unknown one, is a conductor gap', () => {
    const r = report();
    r.diagnostics = [
      { rule: 'gate-failed', product: '', role: '' },
      { rule: 'blocking-count-mismatch', product: 'semgrep', role: 'sast' },
    ];
    assert.deepEqual(coverageFromReport(r, 0).gaps, [
      { scanner: 'conductor', reason: 'gate-failed (no gate named)', kind: 'diagnostic' },
      { scanner: 'conductor', reason: 'blocking-count-mismatch (semgrep)', kind: 'diagnostic' },
    ]);
  });

  it('input-level and informational conductor results are not gaps', () => {
    const r = report();
    r.diagnostics = ['nothing-to-scan', 'requirements-not-scanned', 'lockfiles-empty', 'manifests-not-handed', 'lockfile-no-longer-scanned', 'option-overridden', 'base-comparison-unavailable'].map(
      (rule) => ({ rule, product: 'osv-scanner', role: 'vulnerabilities' }),
    );
    const cov = coverageFromReport(r, 0);
    assert.deepEqual(cov.gaps, []);
    assert.deepEqual(cov.sources, [...REQUIRED_SOURCES]);
  });

  it('a notification classified as informational, or outside conductor/, creates no gap', () => {
    const r = report();
    r.notifications = [
      { id: 'conductor/gate-not-enforced', product: 'intent-guard' },
      { id: 'conductor/version-skew', product: 'vault-guard' },
      { id: 'conductor/path-fallback', product: 'vault-guard' },
      { id: 'conductor/nothing-to-scan', product: 'osv-scanner' },
      { id: 'conductor/base-moved', product: null },
      { id: 'conductor/proposal-run', product: null },
      { id: 'intent-guard/no-contract', product: 'intent-guard' },
    ];
    assert.deepEqual(coverageFromReport(r, 0).gaps, []);
  });

  it('a conductor/* notification this tool does not know is a gap, as an unknown result is', () => {
    const r = report();
    r.notifications = [{ id: 'conductor/something-new', product: 'gitleaks' }];
    const cov = coverageFromReport(r, 0);
    assert.deepEqual(cov.gaps, [{ scanner: 'gitleaks', reason: 'something-new', kind: 'diagnostic', unknownId: true }]);
    assert.ok(!cov.sources.includes('gitleaks'));
  });

  it('an unknown conductor/* id that names intent-guard is a gap, as a result or a notification, whatever the run says of itself', () => {
    const id = 'brand-new-id-from-a-later-release';
    const gap = { scanner: 'intent-guard', reason: id, kind: 'diagnostic', unknownId: true };
    const asNote = report();
    asNote.executionSuccessful = true;
    asNote.notifications = [{ id: `conductor/${id}`, product: 'intent-guard' }];
    const asResult = report();
    asResult.executionSuccessful = true;
    asResult.diagnostics = [{ rule: id, product: 'intent-guard', role: 'intent' }];
    const twice = report();
    twice.diagnostics = asResult.diagnostics;
    twice.notifications = asNote.notifications;
    for (const [name, r] of Object.entries({ asNote, asResult, twice })) {
      const coverage = coverageFromReport(r, 0);
      assert.deepEqual(coverage.gaps, [gap], name);
      assert.deepEqual(coverage.sources, [...REQUIRED_SOURCES], name);
      assert.equal(exitCodeFor({ ...take([]), coverage }), 2, name);
      // It is about intent-guard, whose findings are not in the ledger.
      const next = recheck(take([vault()]), [], '2026-01-05', new Set(), { coverage });
      assert.equal(only(next).status, 'fixed', name);
      assert.equal(exitCodeFor(next), 2, name);
      valid(next);
    }
    // Beside a known failure, both are said.
    const both = report();
    both.executionSuccessful = false;
    both.diagnostics = [{ rule: 'gate-missing', product: 'intent-guard', role: 'intent' }];
    both.notifications = asNote.notifications;
    assert.deepEqual(coverageFromReport(both, 0).gaps, [gap, { scanner: 'intent-guard', reason: 'gate-missing' }]);
    // An id is unknown by where it came from, even under a name this tool
    // uses for a gap of its own.
    const clash = report();
    clash.notifications = [{ id: 'conductor/completion-unknown', product: 'intent-guard' }];
    assert.equal(coverageFromReport(clash, 0).gaps.length, 1);
  });

  it('a known id about intent-guard is no gap unless conductor says its own run did not complete', () => {
    const known = ['gate-missing', 'gate-failed', 'gate-output-unparseable', 'gate-did-not-complete', 'blocking-count-mismatch', 'blocking-threshold-unknown', 'nothing-scanned', 'gate-deferred', 'gate-excluded'];
    for (const rule of known) {
      const r = report();
      r.executionSuccessful = true;
      r.diagnostics = [{ rule, product: 'intent-guard', role: 'intent' }];
      r.notifications = [{ id: `conductor/${rule}`, product: 'intent-guard' }];
      assert.deepEqual(coverageFromReport(r, 0).gaps, [], rule);
    }
    // A malformed part of intent-guard's own run is not an id conductor wrote.
    const r = report();
    r.malformed = [{ rule: 'completion-unknown', product: 'intent-guard' }];
    assert.deepEqual(coverageFromReport(r, 0).gaps, []);
  });

  it('a notification or result that cannot be read is a gap whichever gate it names, intent-guard included', () => {
    for (const rule of ['unreadable-notification', 'unreadable-result'] as const) {
      for (const product of ['intent-guard', 'gitleaks']) {
        const r = report();
        r.executionSuccessful = true;
        // Twice: the same gap is listed once.
        r.malformed = [{ rule, product }, { rule, product }];
        const coverage = coverageFromReport(r, 0);
        assert.deepEqual(coverage.gaps, [{ scanner: product, reason: rule, kind: 'diagnostic' }], `${rule} ${product}`);
        assert.equal(exitCodeFor({ ...take([]), coverage }), 2);
      }
    }
  });

  it('a gap is marked as an unknown id by where the id came from, never by its text', () => {
    // Texts a later conductor could write: a new id, one that equals a gap
    // name of this tool, one with spaces.
    for (const rule of ['something-new', 'files-scanned-unknown', 'unreadable-notification', 'some thing (new)']) {
      for (const product of ['gitleaks', 'dep-guard', 'intent-guard', 'semgrep', null]) {
        const r = report();
        r.notifications = [{ id: `conductor/${rule}`, product }];
        assert.deepEqual(coverageFromReport(r, 0).gaps.map((g) => g.unknownId), [true], `${rule} ${product}`);
      }
    }
    // What this tool says of its own, under the same names, and ids it knows.
    const own = report();
    own.runs.find((x) => x.product === 'vault-guard')!.details.filesScanned = null;
    own.runs.find((x) => x.product === 'dep-guard')!.details = { online: true };
    own.malformed = [{ rule: 'unreadable-notification', product: 'gitleaks' }, { rule: 'completion-unknown', product: '' }];
    own.diagnostics = [{ rule: 'gate-failed', product: 'osv-scanner', role: '' }, { rule: 'blocking-count-mismatch', product: 'semgrep', role: '' }];
    const { gaps } = coverageFromReport(own, 1);
    assert.equal(gaps.length, 7);
    for (const g of gaps) assert.ok(!('unknownId' in g), g.reason);
  });

  it('a known gap about a required gate does not hide an unknown id about it, nor the other way round', () => {
    const known = { scanner: 'gitleaks', reason: 'gate-failed' };
    const unknown = { scanner: 'gitleaks', reason: 'something-new', kind: 'diagnostic', unknownId: true };
    const both = report();
    both.diagnostics = [{ rule: 'gate-failed', product: 'gitleaks', role: '' }];
    both.notifications = [{ id: 'conductor/something-new', product: 'gitleaks' }];
    assert.deepEqual(coverageFromReport(both, 0).gaps, [known, unknown]);
    const reversed = report();
    reversed.diagnostics = [
      { rule: 'something-new', product: 'gitleaks', role: '' },
      { rule: 'gate-failed', product: 'gitleaks', role: '' },
    ];
    const coverage = coverageFromReport(reversed, 0);
    assert.deepEqual(coverage.gaps, [unknown, known]);
    assert.ok(!coverage.sources.includes('gitleaks'));
    assert.equal(only(recheck(take([leak()]), [], '2026-01-05', new Set(), { coverage })).unverified, true);
  });

  it('conductor/nothing-scanned, a notification in 1.4.0, is a gap: the finding stays unverified, not fixed, exit 2', () => {
    const r = readConductorReport(fixture('conductor-1.4.0-crafted-nothing-scanned.sarif.json'));
    // The note alone, with a count on vault-guard's own run that says nothing.
    r.runs.find((x) => x.product === 'vault-guard')!.details.filesScanned = 3;
    const cov = coverageFromReport(r, 0);
    assert.deepEqual(cov.gaps, [{ scanner: 'vault-guard', reason: 'nothing-scanned', kind: 'diagnostic' }]);
    assert.ok(!cov.sources.includes('vault-guard'));
    const next = recheck(take([vault()]), [], '2026-01-05', new Set(), { coverage: cov });
    assert.equal(only(next).status, 'open');
    assert.equal(only(next).unverified, true);
    assert.equal(only(next).unverifiedReason, 'vault-guard did not run cleanly (nothing-scanned)');
    assert.equal(only(next).due, '2026-01-08');
    assert.equal(exitCodeFor(next), 2);
    valid(next);
  });

  it('conductor/nothing-scanned for dep-guard is a gap too', () => {
    const r = report();
    r.notifications = [{ id: 'conductor/nothing-scanned', product: 'dep-guard' }];
    const cov = coverageFromReport(r, 0);
    assert.deepEqual(cov.gaps, [{ scanner: 'dep-guard', reason: 'nothing-scanned', kind: 'diagnostic' }]);
    assert.equal(only(recheck(take([depGuard()]), [], '2026-01-05', new Set(), { coverage: cov })).unverified, true);
  });

  it('a vault-guard run that counts 0 files scanned is a gap even where conductor writes no note (before 1.2.0)', () => {
    const r = report();
    assert.deepEqual(coverageFromReport(r, 0).gaps, []);
    r.runs.find((x) => x.product === 'vault-guard')!.details.filesScanned = 0;
    assert.deepEqual(coverageFromReport(r, 0).gaps, [{ scanner: 'vault-guard', reason: 'nothing-scanned', kind: 'diagnostic' }]);
  });

  it('a vault-guard file count that is not a positive whole number, or is not there, is a gap', () => {
    for (const count of ['0', '3', -1, 1.5, null, true, undefined]) {
      const r = report();
      r.runs.find((x) => x.product === 'vault-guard')!.details.filesScanned = count;
      const coverage = coverageFromReport(r, 0);
      assert.deepEqual(coverage.gaps, [{ scanner: 'vault-guard', reason: 'files-scanned-unknown', kind: 'diagnostic' }], String(count));
      assert.equal(only(recheck(take([vault()]), [], '2026-01-05', new Set(), { coverage })).unverified, true);
    }
  });

  it('dep-guard online lookups cut off by the deadline are a gap: its finding stays unverified, not fixed, exit 2', () => {
    const online = (details: Record<string, unknown>) => {
      const r = report();
      r.runs.find((x) => x.product === 'dep-guard')!.details = { mode: 'audit', ...details };
      return coverageFromReport(r, 0);
    };
    const gap = (reason: string) => [{ scanner: 'dep-guard', reason, kind: 'diagnostic' }];
    for (const skipped of [1, 40, -1, '0', null, true]) {
      const coverage = online({ online: true, lookups: 60, 'skipped-by-deadline': skipped });
      assert.deepEqual(coverage.gaps, gap('online-lookups-cut-off'), String(skipped));
      const next = recheck(take([depGuard()]), [], '2026-01-05', undefined, { coverage, depGuardOnline: true });
      assert.equal(only(next).status, 'open');
      assert.equal(only(next).unverified, true);
      assert.equal(exitCodeFor(next), 2);
    }
    // Lookups were on, or may have been, and nothing says how many were cut off.
    for (const details of [{ online: true }, { 'online-flag': 'passed' }, { online: 'false' }, {}]) {
      assert.deepEqual(online(details).gaps, gap('online-lookups-unknown'), JSON.stringify(details));
    }
    for (const details of [{ online: true, 'skipped-by-deadline': 0 }, { online: false }, { 'online-flag': 'not passed' }]) {
      assert.deepEqual(online(details).gaps, [], JSON.stringify(details));
    }
  });

  it('a dep-guard finding last reported with online lookups on is not closed by a run with them off', () => {
    const b = take([depGuard()], '2026-01-01', { depGuardOnline: true });
    assert.equal(only(b).online, true);
    for (const now of [false, null]) {
      const next = recheck(b, [], '2026-01-05', undefined, { depGuardOnline: now });
      assert.equal(only(next).status, 'open');
      assert.equal(only(next).unverified, true);
      assert.equal(exitCodeFor(next), 2);
      assert.equal(next.coverage.gaps[0]!.scanner, 'dep-guard');
      valid(next);
      // Still held on the run after that, and closed once lookups are back.
      assert.equal(only(recheck(next, [], '2026-01-06')).unverified, true);
      assert.equal(only(recheck(next, [], '2026-01-06', undefined, { depGuardOnline: true })).status, 'fixed');
    }
    // Reported again with lookups off: an offline run can close it.
    const offline = recheck(b, [depGuard()], '2026-01-05');
    assert.equal(only(offline).online, undefined);
    assert.equal(only(recheck(offline, [], '2026-01-06')).status, 'fixed');
    // conductor did not say: what was recorded stands.
    assert.equal(only(recheck(b, [depGuard()], '2026-01-05', undefined, { depGuardOnline: null })).online, true);
    // Only dep-guard findings carry the mark.
    assert.equal(only(take([vault()], '2026-01-01', { depGuardOnline: true })).online, undefined);
  });

  it('a ledger with no online mark still reads, and its dep-guard finding closes as before', () => {
    const b = JSON.parse(JSON.stringify(take([depGuard()]))) as Baseline;
    assert.ok(!('online' in b.findings[0]!));
    assert.equal(only(recheck(validateBaseline(b), [], '2026-01-05')).status, 'fixed');
    const bad = JSON.parse(JSON.stringify(b));
    bad.findings[0].online = 'yes';
    assert.throws(() => validateBaseline(bad), /malformed online flag/);
  });

  it('a gate whose own run did not complete is a gap, by the gate-failed result, the note or the flag alone', () => {
    const name = 'conductor-1.4.0-crafted-gate-did-not-complete.sarif.json';
    const failed = readConductorReport(fixture(name));
    assert.deepEqual(coverageFromReport(failed, 0).gaps, [{ scanner: 'vault-guard', reason: 'gate-failed' }]);
    const alone = [{ scanner: 'vault-guard', reason: 'gate-did-not-complete' }];
    const note = readConductorReport(fixture(name));
    note.diagnostics = [];
    note.runs.find((x) => x.product === 'vault-guard')!.executionSuccessful = null;
    assert.deepEqual(coverageFromReport(note, 0).gaps, alone);
    const flag = readConductorReport(fixture(name));
    flag.diagnostics = [];
    flag.notifications = [];
    assert.deepEqual(coverageFromReport(flag, 0).gaps, alone);
    assert.equal(only(recheck(take([vault()]), [], '2026-01-05', new Set(), { coverage: coverageFromReport(flag, 0) })).unverified, true);
  });
});

describe('gitleaks history', () => {
  it('a missing gitleaks finding in a shallow clone stays unverified', () => {
    const b = take([leak()]);
    const next = recheck(b, [], '2026-01-05', new Set(), { shallow: true });
    assert.equal(only(next).unverified, true);
    assert.ok(next.coverage.gaps.some((g) => g.scanner === 'gitleaks' && /shallow/.test(g.reason)));
  });

  it('gitleaks no longer reporting a commit still in history is unverified, not fixed', () => {
    const b = take([leak()]);
    let asked = '';
    const next = recheck(b, [], '2026-01-05', new Set(), { isAncestor: (c) => ((asked = c), true) });
    assert.equal(asked, COMMIT_A);
    assert.equal(only(next).unverified, true);
    assert.equal(only(next).status, 'open');
    assert.equal(only(recheck(b, [], '2026-01-05', new Set(), { isAncestor: () => null })).unverified, true);
  });

  it('a gitleaks finding whose commit left history is fixed', () => {
    const b = take([leak()]);
    assert.equal(only(recheck(b, [], '2026-01-05', new Set(), { isAncestor: () => false })).status, 'fixed');
  });
});

describe('ledger content', () => {
  it('folds the non-ASCII ellipsis in vault-guard evidence to three dots', () => {
    const masked = vault({ identity: 'github-token|ghp_\u2026(40c)', evidence: 'github-token ghp_\u2026(40c)' });
    const b = take([masked]);
    assert.equal(b.findings[0]!.evidence, 'github-token ghp_...(40c)');
    const next = recheck(b, [vault({ identity: masked.identity, evidence: masked.evidence, line: 9 })], '2026-01-05');
    assert.equal(next.findings[0]!.id, b.findings[0]!.id);
    const edited = recheck(b, [vault({ identity: 'github-token|ghp_\u2026(41c)', evidence: 'github-token ghp_\u2026(41c)' })], '2026-01-05');
    for (const out of [b, next, edited]) assert.ok(!/[^\x00-\x7f]/.test(JSON.stringify(out)));
  });

  it('redacts a token-shaped vault-guard identity but keeps the masked form', () => {
    // Built at run time so no token-shaped literal sits in this file.
    const body = ['A1b2C3d4E5f6G7h8', 'I9j0K1l2M3n4O5p6Q7r8'].join('');
    const long = `github-token|${['ghp', body].join('_')}`;
    const b = take([vault({ identity: long }), vault({ file: 'src/b.py' })]);
    assert.ok(!JSON.stringify(b).includes(body));
    assert.equal(b.findings.find((f) => f.file === 'src/b.py')!.identity, 'github-token|ghp_...(40c)');
  });

  it('builds a plain ASCII ledger from the captured conductor report', () => {
    const report = readConductorReport(fixture('conductor-0.14.0-all-ran.sarif.json'));
    const { placed, unplaceable } = placeFindings(findingsFromReport(report), SCRATCH, new Set(['config.py', 'package-lock.json']));
    const b = createBaseline(placed, ctx({ date: '2026-10-26', coverage: coverageFromReport(report, unplaceable), conductor: report.conductorVersion }));
    assert.deepEqual(b.findings.map((f) => f.source).sort(), ['gitleaks', 'osv-scanner', 'vault-guard']);
    assert.deepEqual(b.coverage.gaps, []);
    assert.ok(!/[^\x00-\x7f]/.test(JSON.stringify(b)));
    assert.equal(exitCodeFor(b), 0);
    valid(b);
  });

  it('maps every source to an ASVS 4.0.3 requirement and a related SOC 2 criterion', () => {
    for (const s of REQUIRED_SOURCES) {
      const i = ruleInfoFor({ ...vault(), source: s, ruleId: `${s}/x` });
      assert.match(i.asvs, /^V\d+\.\d+\.\d+$/);
      assert.ok(i.soc2.length > 0);
      assert.equal(i.id, `${s}/x`);
    }
  });

  it('keeps only the control sets still referenced, plus the current ones', () => {
    const b = take([vault()]);
    const hidden = recheck(b, [], '2026-01-05', new Set(), { controls: IGNORED });
    assert.ok(hidden.controlSets[QUIET['vault-guard'].digest]);
    assert.ok(hidden.controlSets[IGNORED['vault-guard'].digest]);
    const fixed = recheck(hidden, [], '2026-01-06', new Set(), { controls: QUIET });
    assert.ok(!fixed.controlSets[IGNORED['gitleaks'].digest]);
    valid(fixed);
  });
});

describe('validateBaseline', () => {
  const fresh = () => JSON.parse(JSON.stringify(take([vault(), osv('4.17.20'), leak()])));
  const later = () => JSON.parse(JSON.stringify(recheck(take([vault()]), [vault()], '2026-01-05', new Set(['src/a.py']))));

  it('accepts a ledger it wrote', () => {
    const b = take([vault(), osv('4.17.20')]);
    assert.deepEqual(validateBaseline(JSON.parse(JSON.stringify(b))), b);
  });

  it('writes conductor-assess as the tool, on a new ledger and on an updated one', () => {
    const b = take([vault()]);
    assert.equal(b.tool, 'conductor-assess');
    const earlier = { ...b, tool: 'baseline-guard' as const };
    assert.equal(recheck(earlier, [vault()], '2026-01-05', new Set(['src/a.py'])).tool, 'conductor-assess');
  });

  it('accepts a ledger written under the earlier name, baseline-guard', () => {
    const b = fresh();
    b.tool = 'baseline-guard';
    assert.equal(validateBaseline(b).tool, 'baseline-guard');
  });

  it('refuses a ledger with any other tool name', () => {
    for (const tool of ['other-tool', 'Conductor-Assess', 'baseline-guard ', undefined]) {
      const b = fresh();
      b.tool = tool;
      assert.throws(() => validateBaseline(b), /wrong tool/, String(tool));
    }
  });

  it('refuses a schema 1 ledger with the assess --force message, before any field check', () => {
    const b = fresh();
    b.schema = 1;
    delete b.controlSets;
    assert.throws(() => validateBaseline(b), /schema 1, written by an earlier version.*assess --force/);
  });

  it('rejects a ledger whose due date was edited', () => {
    const b = fresh();
    b.findings[0].due = '2027-01-01';
    assert.throws(() => validateBaseline(b), /due date/);
  });

  it('refuses a firstSeen after the last check', () => {
    const b = fresh();
    b.findings[0].firstSeen = '2026-01-03';
    b.findings[0].due = addDays('2026-01-03', DUE_DAYS.critical);
    assert.throws(() => validateBaseline(b), /firstSeen.*after the last check/);
  });

  it('refuses a firstSeen before the baseline date', () => {
    const b = fresh();
    b.findings[0].firstSeen = '2025-12-25';
    b.findings[0].due = addDays('2025-12-25', DUE_DAYS.critical);
    assert.throws(() => validateBaseline(b), /firstSeen.*before the baseline/);
  });

  it('accepts a firstSeen on a later check date', () => {
    const b = take([vault()]);
    valid(recheck(b, [vault(), osv('4.17.20')], '2026-01-05', new Set(['src/a.py'])));
  });

  it("refuses a ledger whose findings have source 'pattern'", () => {
    const b = fresh();
    b.findings[0].source = 'pattern';
    assert.throws(() => validateBaseline(b), /assess --force/);
  });

  it('refuses a history that runs backwards', () => {
    const b = later();
    b.history.push({ ...b.history[1], date: '2026-01-02' });
    assert.throws(() => validateBaseline(b), /history runs backwards/);
  });

  it('refuses a first history entry that is not the baseline date', () => {
    const b = fresh();
    b.baselineDate = '2025-12-31';
    assert.throws(() => validateBaseline(b), /first history entry/);
  });

  it('refuses a fixedOn after the last check, and a lastSeen or suppressed date outside its bounds', () => {
    const fixed = JSON.parse(JSON.stringify(recheck(take([vault()]), [], '2026-01-05', new Set())));
    fixed.findings[0].fixedOn = '2026-02-01';
    assert.throws(() => validateBaseline(fixed), /fixedOn/);
    const seen = later();
    seen.findings[0].lastSeen = '2026-02-01';
    assert.throws(() => validateBaseline(seen), /lastSeen/);
    const hidden = JSON.parse(JSON.stringify(recheck(take([vault()]), [], '2026-01-05', new Set(), { controls: IGNORED })));
    hidden.findings[0].suppressed.since = '2025-12-01';
    assert.throws(() => validateBaseline(hidden), /suppressed/);
  });

  it('refuses a controlsAt or controlsFirst missing from controlSets, and suppressed on a fixed finding', () => {
    const b = fresh();
    b.findings[0].controlsAt = '0123456789abcdef';
    assert.throws(() => validateBaseline(b), /controlsAt/);
    const first = fresh();
    first.findings[0].controlsFirst = '0123456789abcdef';
    assert.throws(() => validateBaseline(first), /controlsFirst/);
    const fixed = JSON.parse(JSON.stringify(recheck(take([vault()]), [], '2026-01-05', new Set())));
    fixed.findings[0].suppressed = { since: '2026-01-05', by: ['.vault-guard.json'] };
    assert.throws(() => validateBaseline(fixed), /fixed but marked suppressed/);
  });

  it('refuses a gitleaks identity whose commit is not hex, and inputs that leave the repository', () => {
    const b = fresh();
    const g = b.findings.find((f: Finding) => f.source === 'gitleaks');
    g.identity = `--output=x:config.py:github-pat:1`;
    assert.throws(() => validateBaseline(b), /gitleaks identity/);
    const i = fresh();
    i.findings.find((f: Finding) => f.source === 'osv-scanner').inputs = ['../outside/package-lock.json'];
    assert.throws(() => validateBaseline(i), /inputs/);
    const h = fresh();
    h.history[0].head = 'HEAD';
    assert.throws(() => validateBaseline(h), /head/);
  });

  it('rejects a missing identity, a bad history entry and an unverified fixed finding', () => {
    const noId = fresh();
    delete noId.findings[0].identity;
    assert.throws(() => validateBaseline(noId), /identity/);
    const badHistory = fresh();
    badHistory.history[0].open = 'x';
    assert.throws(() => validateBaseline(badHistory), /history/);
    const noConductor = fresh();
    delete noConductor.history[0].conductor;
    assert.throws(() => validateBaseline(noConductor), /history/);
    const odd = JSON.parse(JSON.stringify(recheck(take([vault()]), [], '2026-01-05', new Set())));
    odd.findings[0].unverified = true;
    assert.throws(() => validateBaseline(odd), /unverified/);
  });

  it('reads a ledger with no replaced key, keeps the key through a check, and refuses a malformed one', () => {
    const plain = fresh();
    assert.ok(!('replaced' in plain));
    assert.equal(validateBaseline(plain).replaced, undefined);
    const replaced = [{ date: '2025-12-01', open: null, overdue: null }, { date: '2026-01-01', open: 2, overdue: 1 }];
    const b = createBaseline([vault()], ctx({ date: '2026-01-01' }), replaced);
    assert.deepEqual(b.replaced, replaced);
    valid(b);
    assert.deepEqual(recheck(b, [vault()], '2026-01-05', new Set(['src/a.py'])).replaced, replaced);
    for (const bad of [{}, 'x', null, [null], [{ date: 'soon', open: 1, overdue: 0 }], [{ date: '2026-01-01', open: -1, overdue: 0 }], [{ date: '2026-01-01', open: 1 }], [{ date: '2026-01-01', open: null, overdue: 0 }]]) {
      assert.throws(() => validateBaseline({ ...fresh(), replaced: bad }), /replaced is malformed/, JSON.stringify(bad));
    }
  });

  it('counts a replaced ledger on the day it is replaced, and keeps the replacements it recorded', () => {
    // vault() is critical, due 2026-01-08; leak() is due later.
    const old = take([vault(), leak()]);
    assert.deepEqual(old.findings.map((f) => f.status), ['open', 'open']);
    const { due } = old.findings[1]!;
    assert.ok(due > '2026-01-09');
    const first = replacing(old, '2026-01-09');
    assert.deepEqual(first, [{ date: '2026-01-09', open: 1, overdue: 1 }]);
    // An earlier --date does not make a finding recorded as overdue less so.
    const late = recheck(old, [vault(), leak()], '2026-01-09');
    assert.deepEqual(replacing(late, '2026-01-02'), [{ date: '2026-01-02', open: 1, overdue: 1 }]);
    // Fixed findings are not counted.
    assert.deepEqual(replacing(recheck(old, [], '2026-01-05'), '2026-01-05'), [{ date: '2026-01-05', open: 0, overdue: 0 }]);
    const again = createBaseline([vault()], ctx({ date: '2026-01-09' }), first);
    assert.deepEqual(replacing(again, '2026-01-10'), [...first, { date: '2026-01-10', open: 1, overdue: 0 }]);
    assert.deepEqual(replacing(null, '2026-01-10'), [{ date: '2026-01-10', open: null, overdue: null }]);
  });

  it('reads a ledger with or without datedFrom, and refuses a malformed one', () => {
    const plain = fresh();
    assert.ok(plain.findings.every((f: Finding) => !('datedFrom' in f)));
    // A ledger written before the key: read, and re-checked without adding it.
    const again = recheck(validateBaseline(plain), [vault(), osv('4.17.20'), leak()], '2026-01-05');
    assert.ok(again.findings.every((f) => !('datedFrom' in f)));
    const copied = JSON.parse(JSON.stringify(recheck(take([vault()]), [vault(), vault({ file: 'src/b.py' })], '2026-01-05')));
    assert.equal(copied.findings[1].datedFrom, copied.findings[0].id);
    assert.deepEqual(validateBaseline(copied), copied);
    for (const bad of [null, 7, true, '', [copied.findings[0].id], 'abc', 'A'.repeat(12), 'a'.repeat(13), `${'a'.repeat(12)}\n`, 'zzzzzzzzzzzz']) {
      const b = structuredClone(copied);
      b.findings[1].datedFrom = bad;
      assert.throws(() => validateBaseline(b), /malformed datedFrom/, JSON.stringify(bad));
    }
  });

  it('reads a ledger with raisedFrom, and refuses one that is not a severity', () => {
    const raised = JSON.parse(JSON.stringify(recheck(take([vault()]), [vault(), vault({ file: 'src/b.py', severity: 'low' })], '2026-01-05')));
    assert.equal(raised.findings[1].raisedFrom, 'low');
    assert.deepEqual(validateBaseline(raised), raised);
    for (const bad of [null, 7, true, '', 'info', ['low']]) {
      const b = structuredClone(raised);
      b.findings[1].raisedFrom = bad;
      assert.throws(() => validateBaseline(b), /malformed raisedFrom/, JSON.stringify(bad));
    }
  });

  it('refuses a raisedFrom without datedFrom, or one no laxer than the severity', () => {
    // The original is high; the copy was reported low and raised to high.
    const raised = JSON.parse(JSON.stringify(recheck(take([vault({ severity: 'high' })]), [vault({ severity: 'high' }), vault({ file: 'src/b.py', severity: 'low' })], '2026-01-05')));
    assert.deepEqual([raised.findings[1].severity, raised.findings[1].raisedFrom], ['high', 'low']);
    assert.deepEqual(validateBaseline(raised), raised);
    const medium = structuredClone(raised);
    medium.findings[1].raisedFrom = 'medium';
    assert.deepEqual(validateBaseline(medium), medium);
    const undated = structuredClone(raised);
    delete undated.findings[1].datedFrom;
    assert.throws(() => validateBaseline(undated), /a raisedFrom but no datedFrom/);
    for (const bad of ['critical', 'high']) {
      const b = structuredClone(raised);
      b.findings[1].raisedFrom = bad;
      assert.throws(() => validateBaseline(b), /raisedFrom that is not laxer than its severity/, bad);
    }
    // A later sighting only tightens the copy, so what it writes is still read.
    const tighter = JSON.parse(JSON.stringify(recheck(validateBaseline(raised), [vault({ severity: 'high' }), vault({ file: 'src/b.py', severity: 'critical' })], '2026-01-06')));
    assert.deepEqual([tighter.findings[1].severity, tighter.findings[1].raisedFrom], ['critical', 'low']);
    assert.deepEqual(validateBaseline(tighter), tighter);
  });

  it('rejects an unknown source', () => {
    const b = fresh();
    b.findings[0].source = 'semgrep';
    assert.throws(() => validateBaseline(b), /unknown source/);
  });

  it('accepts a finding with no fileSince, and a fileSince that is a full commit id', () => {
    const absent = fresh();
    delete absent.findings[0].fileSince;
    assert.equal(validateBaseline(absent).findings[0]!.fileSince, undefined);
    const present = fresh();
    present.findings[0].fileSince = COMMIT_A;
    assert.equal(validateBaseline(present).findings[0]!.fileSince, COMMIT_A);
  });

  it('refuses a fileSince that is not a full commit id', () => {
    for (const fileSince of ['abc', COMMIT_A.slice(0, 12), 'g'.repeat(40), 1, null]) {
      const b = fresh();
      b.findings[0].fileSince = fileSince;
      assert.throws(() => validateBaseline(b), /fileSince/, String(fileSince));
    }
  });
});

describe('exitCodeFor', () => {
  it('lets 2 outrank 1 and 1 outrank 0', () => {
    const open = take([vault()]);
    assert.equal(exitCodeFor(open), 0);
    const late = recheck(open, [vault()], '2026-02-01');
    assert.equal(exitCodeFor(late), 1);
    const gap = { ...late, coverage: { sources: [], gaps: [{ scanner: 'gitleaks', reason: 'gate-missing' }] } };
    assert.equal(exitCodeFor(gap), 2);
  });

  it('returns 2 for an unverified finding even with no gaps', () => {
    const b = take([vault()]);
    const hand: Baseline = { ...b, findings: [{ ...b.findings[0]!, unverified: true }] };
    assert.deepEqual(hand.coverage.gaps, []);
    assert.equal(exitCodeFor(hand), 2);
  });
});
