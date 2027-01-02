import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { chmodSync, copyFileSync, existsSync, mkdirSync, readdirSync, readFileSync, realpathSync, renameSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { delimiter, dirname, isAbsolute, join } from 'node:path';
import { describe, it } from 'node:test';
import { NO_POLICY_LINE, runConductor } from '../src/conductor-run.ts';
import { REPO, SCRATCH } from './helpers/scratch.ts';

const CLI = join(REPO, 'src/cli.ts');
const FAKE = join(REPO, 'tests/fixtures/fake-conductor.mjs');
const ALL_RAN = join(REPO, 'tests/fixtures/conductor-0.14.0-all-ran.sarif.json');
const GATE_MISSING = join(REPO, 'tests/fixtures/conductor-0.14.0-gate-missing.sarif.json');
const REPO1 = join(REPO, 'tests/fixtures/conductor-0.14.0-repo1.sarif.json');
const REPO1_NO_LOCKFILE = join(REPO, 'tests/fixtures/conductor-0.14.0-repo1-no-lockfile.sarif.json');
const MISMATCH = join(REPO, 'tests/fixtures/conductor-0.14.0-blocking-count-mismatch.sarif.json');
const NOTHING_SCANNED = join(REPO, 'tests/fixtures/conductor-1.4.0-crafted-nothing-scanned.sarif.json');
const NOTHING_TO_SCAN = join(REPO, 'tests/fixtures/conductor-1.4.0-crafted-nothing-to-scan.sarif.json');
const VERSION = (JSON.parse(readFileSync(join(REPO, 'package.json'), 'utf8')) as { version: string }).version;

const base = SCRATCH;

function git(cwd: string, ...args: string[]): void {
  const r = spawnSync('git', args, { cwd, encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
}

let counter = 0;
function fresh(): string {
  const dir = join(base, `case-${++counter}`);
  mkdirSync(dir);
  return dir;
}

// A small git repository holding the files the captured reports point at.
function repo(extra: Record<string, string> = {}): string {
  const root = join(fresh(), 'repo');
  mkdirSync(root);
  git(root, 'init', '-q');
  const files = { 'config.py': 'x = 1\n', 'package.json': '{}\n', 'package-lock.json': '{}\n', ...extra };
  for (const [name, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, name)), { recursive: true });
    writeFileSync(join(root, name), text);
  }
  git(root, 'add', '-A');
  commit(root, 'initial');
  return root;
}

function commit(root: string, message = 'ledger'): void {
  git(root, 'add', '-A');
  git(root, '-c', 'user.name=t', '-c', 'user.email=t@example.com', 'commit', '-q', '--allow-empty', '-m', message);
}

// repo1: three planted keys in src/config.js (placeholder text
// here; the captured report carries only masked values), lodash 4.17.15,
// minimist 1.2.5 and esbuild 0.19.2 in package-lock.json.
function repo1(): string {
  const config = Array.from({ length: 30 }, (_, i) => `export const setting${i} = 'value number ${i} for the planted keys file';\n`).join('');
  return repo({ 'src/config.js': config, 'package.json': '{"name":"repo1"}\n', 'package-lock.json': '{"lockfileVersion":3}\n' });
}

interface Env {
  report?: string;
  exit?: number;
  version?: string;
  stderr?: string;
  hang?: boolean;
  path?: string;
  cwd?: string;
}

function cli(root: string, args: string[], env: Env = {}, conductor: string[] = ['--conductor', FAKE]) {
  const tmp = join(dirname(root), 'tmp');
  mkdirSync(tmp, { recursive: true });
  const r = spawnSync(process.execPath, [CLI, ...args, '--root', root, ...conductor], {
    encoding: 'utf8',
    ...(env.cwd ? { cwd: env.cwd } : {}),
    env: {
      PATH: env.path ?? process.env.PATH,
      ...(env.hang ? { FAKE_HANG: '1' } : {}),
      TMPDIR: tmp,
      FAKE_REPORT: env.report ?? ALL_RAN,
      FAKE_EXIT: String(env.exit ?? 1),
      FAKE_VERSION: env.version ?? '0.14.0',
      FAKE_STDERR: env.stderr ?? '',
    },
  });
  return { status: r.status, stdout: r.stdout, stderr: r.stderr };
}

const read = (root: string, name: string) => readFileSync(join(root, name), 'utf8');
const ledger = (root: string) => JSON.parse(read(root, '.conductor-assess/baseline.json'));

// A copy of a captured report with its results edited.
function variant(root: string, edit: (log: any) => void, from = ALL_RAN): string {
  const log = JSON.parse(readFileSync(from, 'utf8'));
  edit(log);
  const file = join(dirname(root), 'variant.sarif.json');
  writeFileSync(file, JSON.stringify(log));
  return file;
}
const runOf = (log: any, name: string) => log.runs.find((r: any) => r.tool.driver.name === name);

describe('conductor-assess CLI', () => {
  it('assess writes baseline.json and ASSESSMENT.md from the conductor report', () => {
    const root = repo();
    const r = cli(root, ['assess', '--date', '2026-01-01']);
    assert.equal(r.status, 0, r.stderr);
    const b = ledger(root);
    assert.deepEqual([...new Set(b.findings.map((f: any) => f.source))].sort(), ['gitleaks', 'osv-scanner', 'vault-guard']);
    assert.equal(b.history[0].conductor, '0.14.0');
    assert.match(readFileSync(join(root, '.conductor-assess/ASSESSMENT.md'), 'utf8'), /^## Guardrails for future changes$/m);
    assert.ok(existsSync(join(root, '.conductor-assess/ASSESSMENT.md')));
  });

  it('writes a ledger from tracked files only, skipping tests and docs', () => {
    const root = repo({ 'tests/sample.py': 'x = 1\n', '.gitignore': '.env\n' });
    writeFileSync(join(root, '.env'), 'x=1\n');
    git(root, 'add', '-A');
    const report = variant(root, (log) => {
      const vault = runOf(log, 'vault-guard');
      const second = structuredClone(vault.results[0]);
      vault.results[0].locations[0].physicalLocation.artifactLocation.uri = 'tests/sample.py';
      second.locations[0].physicalLocation.artifactLocation.uri = '.env';
      vault.results.push(second);
    });
    const r = cli(root, ['assess', '--date', '2026-01-01'], { report });
    assert.equal(r.status, 0, r.stderr);
    const b = ledger(root);
    assert.ok(!b.findings.some((f: any) => f.source === 'vault-guard'));
    assert.ok(!b.findings.some((f: any) => f.file.startsWith('tests/') || f.file === '.env'));
  });

  it('assess with no policy file exits 2 and points at conductor init', () => {
    const root = repo();
    const r = cli(root, ['assess'], { report: '', exit: 2, stderr: `No .guardrails.yaml in ${root}` });
    assert.equal(r.status, 2);
    assert.match(r.stderr, /conductor init --dry-run/);
    assert.ok(r.stderr.includes(NO_POLICY_LINE));
    assert.ok(!existsSync(join(root, '.conductor-assess/baseline.json')));
  });

  it('a missing-policy line after other stderr output still points at conductor init', () => {
    const root = repo();
    const r = cli(root, ['assess'], { report: '', exit: 2, stderr: `warning: something first\nNo .guardrails.yaml in ${root}` });
    assert.equal(r.status, 2);
    assert.ok(r.stderr.includes(NO_POLICY_LINE));
  });

  it('refuses a conductor older than 0.14.0', () => {
    const root = repo();
    const r = cli(root, ['assess'], { version: '0.13.2' });
    assert.equal(r.status, 2);
    assert.match(r.stderr, /0\.14\.0/);
    // The first line names the version found and the command that fixes it.
    const first = r.stderr.trim().split('\n')[0]!;
    assert.match(first, /conductor 0\.13\.2 \(.+\) is too old/);
    assert.match(first, /npm install -g @vaultcompass\/conductor@latest/);
    assert.ok(!existsSync(join(root, '.conductor-assess')));
  });

  it('exits 2 when conductor is not installed', () => {
    const root = repo();
    const r = cli(root, ['assess'], {}, ['--conductor', join(dirname(root), 'absent')]);
    assert.equal(r.status, 2);
    assert.match(r.stderr, /conductor could not be started/);
    assert.ok(!existsSync(join(root, '.conductor-assess')));
  });

  it('exits 2 when conductor fails without a report', () => {
    const root = repo();
    const r = cli(root, ['assess'], { report: '', exit: 3, stderr: 'boom' });
    assert.equal(r.status, 2);
    assert.match(r.stderr, /without writing a report: boom/);
    assert.ok(!existsSync(join(root, '.conductor-assess')));
    assert.deepEqual(readdirSync(join(dirname(root), 'tmp')), []);
  });

  it('what conductor prints itself, its version or an error, is shown on one line', () => {
    const old = repo();
    const refused = cli(old, ['assess'], { version: '0.13.2\n\u001b[2Jforged' });
    assert.equal(refused.status, 2);
    assert.match(refused.stderr, /^conductor-assess: conductor 0\.13\.2\{U\+000A\}\{U\+001B\}\[2Jforged \([^\n]*\) is too old[\x20-\x7e]*\n$/);
    const failed = cli(repo(), ['assess'], { report: '', exit: 3, stderr: 'boom\rforged\u001b[2J\u009b\nsecond line' });
    assert.equal(failed.status, 2);
    assert.equal(failed.stderr, 'conductor-assess: conductor exited 3 without writing a report: boom{U+000D}forged{U+001B}[2J{U+009B}\n');
  });

  it('a result with a field of the wrong type is a gap, exit 2, and status can read the ledger', () => {
    const edits: Array<(result: any) => void> = [
      (r) => void (r.locations[0].physicalLocation.region.startLine = '12'),
      (r) => void (r.locations[0].physicalLocation.region.startLine = -3),
      (r) => void (r.ruleId = 7),
    ];
    for (const edit of edits) {
      const root = repo();
      const report = variant(root, (log) => edit(runOf(log, 'vault-guard').results[0]));
      for (const args of [['assess', '--date', '2026-01-01'], ['status', '--date', '2026-01-02']]) {
        const r = cli(root, args, { report });
        assert.equal(r.status, 2, r.stdout + r.stderr);
        assert.ok(r.stdout.split('\n').includes('Not trusted: vault-guard (unreadable-result).'), r.stdout + r.stderr);
        commit(root);
      }
    }
  });

  it('a ledger status would refuse is never written: exit 2, and an existing one is left alone', () => {
    const root = repo();
    // Every field has the right type, but nothing says which commit it is in.
    const report = variant(root, (log) => {
      const result = runOf(log, 'gitleaks').results[0];
      delete result.partialFingerprints;
      delete result.properties.details.commit;
    });
    const first = cli(root, ['assess', '--date', '2026-01-01'], { report });
    assert.equal(first.status, 2, first.stdout);
    assert.match(first.stderr, /^conductor-assess: nothing was written, because status would refuse the new ledger: .*commit is not hex\n$/);
    assert.ok(!existsSync(join(root, '.conductor-assess')));
    assert.equal(cli(root, ['assess', '--date', '2026-01-01']).status, 0);
    commit(root);
    const before = [read(root, '.conductor-assess/baseline.json'), read(root, '.conductor-assess/ASSESSMENT.md')];
    for (const args of [['assess', '--force', '--date', '2026-01-02'], ['status', '--date', '2026-01-02']]) {
      assert.equal(cli(root, args, { report }).status, 2);
      assert.deepEqual([read(root, '.conductor-assess/baseline.json'), read(root, '.conductor-assess/ASSESSMENT.md')], before);
    }
  });

  it('exits 2 when the report cannot be read', () => {
    const root = repo();
    const bad = join(dirname(root), 'bad.json');
    writeFileSync(bad, '{"version":"1.0"}');
    const r = cli(root, ['assess'], { report: bad });
    assert.equal(r.status, 2);
    assert.match(r.stderr, /not a SARIF 2\.1\.0 log/);
    assert.ok(!existsSync(join(root, '.conductor-assess')));
  });

  it('status refuses a firstSeen that moved since the committed ledger', () => {
    const root = repo();
    assert.equal(cli(root, ['assess', '--date', '2026-01-01']).status, 0);
    commit(root);
    assert.equal(cli(root, ['status', '--date', '2026-01-10']).status, 1);
    commit(root);
    const b = ledger(root);
    const target = b.findings.find((f: any) => f.severity === 'high');
    target.firstSeen = '2026-01-05';
    target.due = '2026-02-04';
    writeFileSync(join(root, '.conductor-assess/baseline.json'), JSON.stringify(b));
    const r = cli(root, ['status', '--date', '2026-01-11']);
    assert.equal(r.status, 2, r.stdout);
    assert.match(r.stderr, /differs from its committed copy/);
    assert.equal(r.stderr.trim().split('\n').length, 1);
  });

  it('refuses to overwrite a ledger without --force', () => {
    const root = repo();
    assert.equal(cli(root, ['assess', '--date', '2026-01-01']).status, 0);
    const before = read(root, '.conductor-assess/baseline.json');
    const r = cli(root, ['assess', '--date', '2026-03-01']);
    assert.equal(r.status, 2);
    assert.match(r.stderr, /--force/);
    assert.equal(read(root, '.conductor-assess/baseline.json'), before);
    assert.equal(cli(root, ['assess', '--date', '2026-03-01', '--force']).status, 0);
    assert.equal(ledger(root).baselineDate, '2026-03-01');
  });

  it('--force over a ledger with an overdue finding records the counts, says so, and restarts the due dates', () => {
    const root = repo();
    const first = cli(root, ['assess', '--date', '2026-01-01']);
    assert.equal(first.status, 0, first.stderr);
    // A first assess replaces nothing, with or without --force.
    assert.ok(!('replaced' in ledger(root)));
    assert.doesNotMatch(first.stdout, /Replaced/);
    commit(root);
    assert.equal(cli(root, ['status', '--date', '2026-01-10']).status, 1);
    const { open, overdue } = ledger(root).history[1];
    assert.ok(overdue > 0);
    const r = cli(root, ['assess', '--date', '2026-01-10', '--force']);
    assert.equal(r.status, 0, r.stderr);
    const b = ledger(root);
    assert.deepEqual(b.replaced, [{ date: '2026-01-10', open, overdue }]);
    assert.ok(b.findings.every((f: any) => f.firstSeen === '2026-01-10'));
    const line = `Replaced an existing ledger that held ${open} open and ${overdue} overdue finding(s): every due date restarts from 2026-01-10.`;
    assert.equal(r.stdout.split('\n').filter((l) => l === line).length, 1, r.stdout);
    commit(root);
    assert.equal(cli(root, ['status', '--date', '2026-01-11']).status, 0);
    assert.deepEqual(ledger(root).replaced, b.replaced);
  });

  it('--force with no ledger there records nothing; over one that cannot be read it says the counts are unknown', () => {
    const root = repo();
    const none = cli(root, ['assess', '--date', '2026-01-01', '--force']);
    assert.equal(none.status, 0, none.stderr);
    assert.ok(!('replaced' in ledger(root)));
    assert.doesNotMatch(none.stdout, /Replaced/);
    writeFileSync(join(root, '.conductor-assess/baseline.json'), '{"tool":"conductor-assess","schema":1}');
    const r = cli(root, ['assess', '--date', '2026-01-02', '--force']);
    assert.equal(r.status, 0, r.stderr);
    assert.deepEqual(ledger(root).replaced, [{ date: '2026-01-02', open: null, overdue: null }]);
    assert.match(r.stdout, /^Replaced an existing ledger that could not be read, so its open and overdue findings are not counted: every due date restarts from 2026-01-02\.$/m);
  });

  it('a conductor/* id from a later release is a gap with its remedy, exit 2, whether it names intent-guard, a gate or none', () => {
    const id = 'brand-new-id-from-a-later-release';
    const remedy = 'This id is newer than this version of conductor-assess knows: upgrade conductor-assess.';
    const cases: Array<[object, string]> = [
      [{ product: 'intent-guard' }, `Not trusted: intent-guard (${id}). ${remedy}`],
      [{ product: 'dep-guard' }, `Not trusted: dep-guard (${id}). ${remedy}`],
      [{}, `Not trusted: conductor (${id} (no gate named)). ${remedy}`],
    ];
    for (const [details, line] of cases) {
      const root = repo();
      const report = variant(root, (log) => {
        log.runs.push({
          tool: { driver: { name: 'conductor', version: '0.18.0' } },
          results: [],
          invocations: [{ executionSuccessful: true, toolExecutionNotifications: [{ descriptor: { id: `conductor/${id}` }, properties: { details } }] }],
        });
      });
      const first = cli(root, ['assess', '--date', '2026-01-01'], { report, version: '0.18.0' });
      assert.equal(first.status, 2, first.stdout);
      assert.ok(first.stdout.split('\n').includes(line), first.stdout);
      assert.ok(read(root, '.conductor-assess/ASSESSMENT.md').includes(remedy));
      commit(root);
      const second = cli(root, ['status', '--date', '2026-01-02'], { report, version: '0.18.0' });
      assert.equal(second.status, 2, second.stdout);
      assert.ok(second.stdout.split('\n').includes(line), second.stdout);
    }
  });

  // A report whose conductor run completed and says `notices` and `results`.
  const saying = (root: string, notices: object[], results: object[] = []) =>
    variant(root, (log) => {
      log.runs.push({
        tool: { driver: { name: 'conductor', version: '0.18.0' } },
        results,
        invocations: [{ executionSuccessful: true, toolExecutionNotifications: notices }],
      });
    });
  const about = (id: unknown, product: string) => ({ descriptor: { id }, properties: { details: { product } } });
  const REMEDY = 'This id is newer than this version of conductor-assess knows: upgrade conductor-assess.';

  it('a note about intent-guard whose id cannot be read is a gap, exit 2, on the conductor run or on its own', () => {
    const forms: Array<(root: string) => string> = [
      (root) => saying(root, [about(123, 'intent-guard')]),
      (root) =>
        variant(root, (log) => {
          log.runs.push({ tool: { driver: { name: 'intent-guard' } }, results: [], invocations: [{ toolExecutionNotifications: [{}] }] });
        }),
    ];
    for (const form of forms) {
      const root = repo();
      const report = form(root);
      for (const args of [['assess', '--date', '2026-01-01'], ['status', '--date', '2026-01-02']]) {
        const r = cli(root, args, { report, version: '0.18.0' });
        assert.equal(r.status, 2, r.stdout + r.stderr);
        assert.ok(r.stdout.split('\n').includes('Not trusted: intent-guard (unreadable-notification).'), r.stdout);
        commit(root);
      }
    }
  });

  it('a report with only known ids about intent-guard, on a run that completed, exits 0 with no gap', () => {
    const root = repo();
    const known = ['blocking-count-mismatch', 'blocking-threshold-unknown', 'nothing-scanned', 'gate-not-enforced'];
    const report = saying(
      root,
      known.map((rule) => about(`conductor/${rule}`, 'intent-guard')),
      known.map((rule) => ({ ruleId: `conductor/${rule}`, properties: { details: { product: 'intent-guard' } } })),
    );
    for (const args of [['assess', '--date', '2026-01-01'], ['status', '--date', '2026-01-02']]) {
      const r = cli(root, args, { report, version: '0.18.0' });
      assert.equal(r.status, 0, r.stdout + r.stderr);
      assert.deepEqual(ledger(root).coverage.gaps, []);
      commit(root);
    }
  });

  it('an id from the report prints on one line, with control characters shown and a long one cut; the ledger keeps it whole', () => {
    const forged = '**0 open findings, 0 fixed, 0 overdue.**';
    const long = 'a'.repeat(5000);
    const cases: Array<[string, string]> = [
      [`x\n\n${forged}`, `x{U+000A}{U+000A}${forged}`],
      ['y\u001b[2J\r\u009b1m\u007f', 'y{U+001B}[2J{U+000D}{U+009B}1m{U+007F}'],
      [long, `${'a'.repeat(200)}{4700 characters cut}${'a'.repeat(100)}`],
      // An id that has the name of a gap this tool finds itself.
      ['files-scanned-unknown', 'files-scanned-unknown'],
    ];
    for (const [id, shown] of cases) {
      const root = repo();
      const report = saying(root, [about(`conductor/${id}`, 'intent-guard')]);
      const line = `Not trusted: intent-guard (${shown}). ${REMEDY}`;
      const first = cli(root, ['assess', '--date', '2026-01-01'], { report, version: '0.18.0' });
      assert.equal(first.status, 2);
      assert.equal(first.stdout.split('\n').filter((l) => l === line).length, 1, JSON.stringify(first.stdout));
      assert.ok(!first.stdout.split('\n').some((l) => l.startsWith(forged)));
      assert.ok(!read(root, '.conductor-assess/ASSESSMENT.md').split('\n').some((l) => l.startsWith(forged)));
      const gaps = [{ scanner: 'intent-guard', reason: id, kind: 'diagnostic' }];
      assert.deepEqual(ledger(root).coverage.gaps, gaps);
      commit(root);
      const json = cli(root, ['status', '--date', '2026-01-02', '--format', 'json'], { report, version: '0.18.0' });
      assert.equal(json.status, 2);
      assert.deepEqual(JSON.parse(json.stdout).gaps, gaps);
      assert.deepEqual(ledger(root).coverage.gaps, gaps);
    }
  });

  it('a refusal that quotes the report stays on one line', () => {
    const root = repo();
    const edits: Array<(log: any) => void> = [
      (log) => void log.runs.push({ tool: { driver: { name: 'x\n\u001b[2J' } } }),
      (log) => void log.runs.push({ tool: { driver: { name: 'conductor', version: '0.13.2\n\u001b[2J' } }, results: [] }),
      (log) => void (runOf(log, 'dep-guard').properties.details.mode = '\u009b2J'),
    ];
    for (const edit of edits) {
      const r = cli(root, ['assess', '--report', variant(root, edit)]);
      assert.equal(r.status, 2, r.stdout);
      assert.match(r.stderr, /^conductor-assess: [\x20-\x7e]*\{U\+00[19]B\}[\x20-\x7e]*\n$/);
    }
  });

  it('--force keeps the readable replaced entries and the counts when only that key is malformed', () => {
    const root = repo();
    assert.equal(cli(root, ['assess', '--date', '2026-01-01']).status, 0);
    const b = ledger(root);
    const open = b.findings.length;
    const kept = { date: '2025-12-01', open: 4, overdue: 2 };
    const now = { date: '2026-01-02', open, overdue: 0 };
    const cases: Array<[unknown, object[]]> = [[[kept, { date: 'soon' }, null], [kept, now]], ['x', [now]]];
    for (const [replaced, expected] of cases) {
      writeFileSync(join(root, '.conductor-assess/baseline.json'), JSON.stringify({ ...b, replaced }));
      assert.equal(cli(root, ['assess', '--date', '2026-01-02', '--force']).status, 0);
      assert.deepEqual(ledger(root).replaced, expected);
    }
  });

  it('assess reads a supplied report without running conductor', () => {
    const root = repo();
    const r = cli(root, ['assess', '--date', '2026-01-01', '--report', ALL_RAN], {}, ['--conductor', join(dirname(root), 'absent')]);
    assert.equal(r.status, 0, r.stderr);
    // The captured log has no conductor run, so the version is unknown, not guessed.
    assert.equal(ledger(root).history[0].conductor, null);
  });

  it('assess --report refuses a log from conductor older than 0.14.0', () => {
    const root = repo();
    const old = variant(root, (log) => {
      log.runs.push({ tool: { driver: { name: 'conductor', version: '0.13.2' } }, results: [], invocations: [{ executionSuccessful: true }] });
    });
    const r = cli(root, ['assess', '--date', '2026-01-01', '--report', old]);
    assert.equal(r.status, 2, r.stdout);
    assert.match(r.stderr, /0\.13\.2/);
    assert.match(r.stderr, /0\.14\.0/);
    assert.equal(r.stderr.trim().split('\n').length, 1);
    assert.ok(!existsSync(join(root, '.conductor-assess')));
    const current = variant(root, (log) => {
      log.runs.push({ tool: { driver: { name: 'conductor', version: '0.14.0' } }, results: [], invocations: [{ executionSuccessful: true }] });
    });
    assert.equal(cli(root, ['assess', '--date', '2026-01-01', '--report', current]).status, 0);
  });

  it('a report from a trust-base or --staged run is refused, even with --force, and the ledger is left alone', () => {
    const root = repo();
    assert.equal(cli(root, ['assess', '--date', '2026-01-01']).status, 0);
    commit(root);
    const before = read(root, '.conductor-assess/baseline.json');
    const edits: Array<(log: any) => void> = [
      (log) => void (runOf(log, 'dep-guard').properties.details.mode = 'base'),
      (log) => void (runOf(log, 'dep-guard').properties.details.mode = 'staged'),
      (log) =>
        void log.runs.push({
          tool: { driver: { name: 'conductor', version: '1.4.0' } },
          results: [],
          invocations: [{ executionSuccessful: false }],
          properties: { trustBase: { ref: '', policyChanged: false, notGiven: true, refusal: 'no trust base was given' } },
        }),
    ];
    for (const edit of edits) {
      const report = variant(root, edit);
      const given = cli(root, ['assess', '--date', '2026-01-02', '--force', '--report', report]);
      assert.equal(given.status, 2, given.stdout);
      assert.match(given.stderr, /not from a full run/);
      assert.equal(given.stderr.trim().split('\n').length, 1);
      // status runs conductor itself; the last edit is what it gets in a
      // GitHub Actions pull_request job.
      const checked = cli(root, ['status', '--date', '2026-01-02'], { report, exit: 2 });
      assert.equal(checked.status, 2, checked.stdout);
      assert.match(checked.stderr, /did not make a full run .*push or schedule/);
      if (edit === edits[2]) {
        assert.match(checked.stderr, /refused it because no trust base was given/);
        assert.doesNotMatch(checked.stderr, /made with a trust base/);
      }
      assert.equal(read(root, '.conductor-assess/baseline.json'), before);
    }
  });

  it('dep-guard lookups cut off by the deadline, then turned off, never close a finding found online', () => {
    const root = repo();
    const report = (details: object, found: boolean) =>
      variant(root, (log) => {
        const run = runOf(log, 'dep-guard');
        Object.assign(run.properties.details, details);
        run.results = found
          ? [{
              ruleId: 'dep-guard/not-found',
              message: { text: 'not in the registry' },
              properties: { severity: 'low' },
              locations: [{
                physicalLocation: { artifactLocation: { uri: 'package.json', uriBaseId: '%SRCROOT%' } },
                logicalLocations: [{ kind: 'package', fullyQualifiedName: 'left-pad' }],
              }],
            }]
          : [];
      });
    const on = { online: true, lookups: 60, 'skipped-by-deadline': 0 };
    assert.equal(cli(root, ['assess', '--date', '2026-01-01'], { report: report(on, true) }).status, 0);
    commit(root);
    const check = (date: string, details: object) => {
      const r = cli(root, ['status', '--date', date, '--format', 'json'], { report: report(details, false) });
      commit(root);
      return { status: r.status, finding: JSON.parse(r.stdout).findings.find((f: any) => f.rule.startsWith('dep-guard/')) };
    };
    for (const [date, details] of [['2026-01-02', { ...on, 'skipped-by-deadline': 12 }], ['2026-01-03', { online: false, lookups: 0 }]] as const) {
      const { status, finding } = check(date, details);
      assert.equal(status, 2);
      assert.equal(finding.status, 'open');
      assert.equal(finding.unverified, true);
    }
    const last = check('2026-01-04', on);
    assert.equal(last.status, 0);
    assert.equal(last.finding.status, 'fixed');
  });

  it('refuses a root below the git toplevel', () => {
    const root = repo({ 'sub/keep.txt': 'x\n' });
    const sub = join(root, 'sub');
    for (const command of ['assess', 'status']) {
      const r = cli(sub, [command, '--date', '2026-01-01']);
      assert.equal(r.status, 2, r.stdout);
      assert.match(r.stderr, /top level|toplevel/);
      assert.equal(r.stderr.trim().split('\n').length, 1);
      assert.ok(!existsSync(join(sub, '.conductor-assess')));
      assert.ok(!existsSync(join(root, '.conductor-assess')));
    }
    // The toplevel itself, reached through a symlink, is still the toplevel.
    const link = join(dirname(root), 'link');
    symlinkSync(root, link);
    assert.equal(cli(link, ['assess', '--date', '2026-01-01']).status, 0);
  });

  it('refuses --report on status', () => {
    const root = repo();
    assert.equal(cli(root, ['assess', '--date', '2026-01-01']).status, 0);
    const r = cli(root, ['status', '--report', 'x.sarif']);
    assert.equal(r.status, 2);
    assert.match(r.stderr, /--report/);
    assert.equal(r.stderr.trim().split('\n').length, 1);
  });

  it('exits 2 when a gate is missing, even with findings overdue', () => {
    const root = repo();
    assert.equal(cli(root, ['assess', '--date', '2026-01-01']).status, 0);
    commit(root);
    const r = cli(root, ['status', '--date', '2027-01-01', '--format', 'json'], { report: GATE_MISSING, exit: 2 });
    assert.equal(r.status, 2);
    const j = JSON.parse(r.stdout);
    assert.ok(j.findings.some((f: any) => f.status === 'overdue'));
    assert.ok(j.gaps.some((g: any) => g.scanner === 'dep-guard' && g.reason === 'gate-missing'));
  });

  it('exits 2 when a scanner did not run, even with findings overdue', () => {
    const root = repo();
    assert.equal(cli(root, ['assess', '--date', '2026-01-01']).status, 0);
    commit(root);
    const report = variant(root, (log) => {
      log.runs = log.runs.filter((r: any) => r.tool.driver.name !== 'osv-scanner');
    });
    const r = cli(root, ['status', '--date', '2027-01-01', '--format', 'json'], { report });
    assert.equal(r.status, 2);
    const j = JSON.parse(r.stdout);
    assert.ok(j.findings.some((f: any) => f.status === 'overdue' && f.unverified !== true));
    assert.ok(j.findings.some((f: any) => f.unverified === true));
    assert.ok(!j.findings.some((f: any) => f.unverified === true && f.status === 'fixed'));
  });

  it('reports fixed and overdue findings on status', () => {
    const root = repo();
    assert.equal(cli(root, ['assess', '--date', '2026-01-01']).status, 0);
    commit(root);
    const report = variant(root, (log) => {
      runOf(log, 'vault-guard').results = [];
    });
    const r = cli(root, ['status', '--date', '2026-12-01'], { report });
    assert.equal(r.status, 1, r.stderr);
    assert.match(r.stdout, /1 fixed/);
    assert.match(r.stdout, /overdue/);
    const b = ledger(root);
    assert.equal(b.findings.find((f: any) => f.source === 'vault-guard').status, 'fixed');
    assert.equal(b.history.length, 2);
  });

  it('a secret copied while a check still sees the first, which is then deleted, keeps the first due date', () => {
    const root = repo();
    const at = (...uris: string[]) =>
      variant(root, (log) => {
        const vault = runOf(log, 'vault-guard');
        vault.results = uris.map((uri) => {
          const c = structuredClone(vault.results[0]);
          c.locations[0].physicalLocation.artifactLocation.uri = uri;
          return c;
        });
      });
    const vaultAt = (file: string) => ledger(root).findings.find((f: any) => f.source === 'vault-guard' && f.file === file);
    const line = (id: string) => read(root, '.conductor-assess/ASSESSMENT.md').split('\n').find((l) => l.startsWith(`- **${id}**`))!;
    assert.equal(cli(root, ['assess', '--date', '2026-01-01']).status, 0);
    commit(root);
    const first = vaultAt('config.py');
    assert.equal(first.due, '2026-01-08');

    writeFileSync(join(root, 'settings.py'), 'x = 1\n');
    commit(root, 'copy');
    const copied = cli(root, ['status', '--date', '2026-01-06'], { report: at('config.py', 'settings.py') });
    assert.equal(copied.status, 0, copied.stdout + copied.stderr);
    const copy = vaultAt('settings.py');
    assert.deepEqual([copy.firstSeen, copy.due, copy.status, copy.datedFrom], ['2026-01-01', '2026-01-08', 'open', first.id]);
    const said = `Matches ${first.id} (same vault-guard rule and masked value), first seen 2026-01-01, so its due date counts from that day.`;
    assert.ok(line(copy.id).includes(said), line(copy.id));
    assert.ok(!line(first.id).includes('Matches'));
    commit(root);

    writeFileSync(join(root, 'config.py'), 'y = 2\n');
    commit(root, 'delete the first');
    const later = cli(root, ['status', '--date', '2026-01-09', '--format', 'json'], { report: at('settings.py') });
    assert.equal(later.status, 1, later.stdout + later.stderr);
    assert.equal(vaultAt('config.py').status, 'fixed');
    const j = JSON.parse(later.stdout);
    assert.equal(j.counts.overdue, 1);
    const listed = j.findings.find((f: any) => f.id === copy.id);
    assert.deepEqual([listed.due, listed.status, listed.datedFrom], ['2026-01-08', 'overdue', first.id]);
    assert.ok(!('datedFrom' in j.findings.find((f: any) => f.id === first.id)));
    assert.ok(line(copy.id).includes(said), line(copy.id));
  });

  it('status without a ledger exits 2', () => {
    const root = repo();
    const r = cli(root, ['status', '--date', '2026-01-02']);
    assert.equal(r.status, 2);
    assert.match(r.stderr, /No ledger yet/);
    assert.ok(!existsSync(join(root, '.conductor-assess')));
  });

  it('status with nothing overdue exits 0', () => {
    const root = repo();
    assert.equal(cli(root, ['assess', '--date', '2026-01-01']).status, 0);
    commit(root);
    const r = cli(root, ['status', '--date', '2026-01-02']);
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.stdout, /0 overdue/);
  });

  it('prints the stable JSON summary', () => {
    const root = repo();
    assert.equal(cli(root, ['assess', '--date', '2026-01-01']).status, 0);
    commit(root);
    const j = JSON.parse(cli(root, ['status', '--date', '2026-01-02', '--format', 'json']).stdout);
    assert.deepEqual(Object.keys(j).sort(), ['conductor', 'counts', 'date', 'exit', 'findings', 'gaps', 'schema', 'tool', 'version']);
    assert.deepEqual(Object.keys(j.findings[0]).sort(), ['due', 'file', 'id', 'line', 'rule', 'severity', 'status']);
    assert.equal(j.schema, 2);
    assert.equal(j.counts.suppressed, 0);
    assert.match(j.counts.head, /^[0-9a-f]{40}$/);
    assert.equal(j.counts.ledger, 'committed');
    assert.equal(j.conductor, '0.14.0');
    assert.equal(j.exit, 0);
  });

  it('never writes the raw SARIF log inside the repository', () => {
    const root = repo();
    assert.equal(cli(root, ['assess', '--date', '2026-01-01']).status, 0);
    const walk = (dir: string): string[] =>
      readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
        e.name === '.git' ? [] : e.isDirectory() ? walk(join(dir, e.name)) : [join(dir, e.name)],
      );
    for (const file of walk(root)) {
      assert.ok(!/\.sarif/.test(file), file);
      assert.ok(!readFileSync(file, 'utf8').includes('"runs"'), file);
    }
    // The temporary folder holding the log is removed too.
    assert.deepEqual(readdirSync(join(dirname(root), 'tmp')), []);
  });

  it('rejects a ledger whose due date was edited', () => {
    const root = repo();
    assert.equal(cli(root, ['assess', '--date', '2026-01-01']).status, 0);
    const b = ledger(root);
    b.findings[0].due = '2099-01-01';
    writeFileSync(join(root, '.conductor-assess/baseline.json'), JSON.stringify(b));
    const before = read(root, '.conductor-assess/baseline.json');
    const r = cli(root, ['status', '--date', '2026-01-02']);
    assert.equal(r.status, 2);
    assert.match(r.stderr, /due date/);
    assert.equal(read(root, '.conductor-assess/baseline.json'), before);
  });

  it('a ledger with a malformed soc2 field is refused and nothing is written', () => {
    const root = repo();
    assert.equal(cli(root, ['assess', '--date', '2026-01-01']).status, 0);
    const file = join(root, '.conductor-assess/baseline.json');
    const edited = ledger(root);
    edited.findings[0].soc2 = 'CC6.1';
    const text = `${JSON.stringify(edited, null, 2)}\n`;
    writeFileSync(file, text);
    const assessment = read(root, '.conductor-assess/ASSESSMENT.md');
    const r = cli(root, ['status', '--date', '2026-01-02']);
    assert.equal(r.status, 2, r.stdout);
    assert.match(r.stderr, /not a valid ledger/);
    assert.equal(readFileSync(file, 'utf8'), text);
    assert.equal(read(root, '.conductor-assess/ASSESSMENT.md'), assessment);
  });

  it('prints its version', () => {
    const r = spawnSync(process.execPath, [CLI, '--version'], { encoding: 'utf8' });
    assert.equal(r.status, 0);
    assert.equal(r.stdout.trim(), VERSION);
  });

  it('refuses a symlinked output folder', () => {
    const root = repo();
    const elsewhere = join(dirname(root), 'elsewhere');
    mkdirSync(elsewhere);
    symlinkSync(elsewhere, join(root, '.conductor-assess'));
    const r = cli(root, ['assess', '--date', '2026-01-01']);
    assert.equal(r.status, 2);
    assert.match(r.stderr, /symlink|resolves somewhere else/);
    assert.deepEqual(readdirSync(elsewhere), []);
  });

  it('does not read through a tracked symlink', () => {
    const root = repo();
    assert.equal(cli(root, ['assess', '--date', '2026-01-01']).status, 0);
    const outside = join(dirname(root), 'outside.json');
    writeFileSync(outside, read(root, '.conductor-assess/baseline.json'));
    rmSync(join(root, '.conductor-assess/baseline.json'));
    symlinkSync(outside, join(root, '.conductor-assess/baseline.json'));
    git(root, 'add', '-f', '.conductor-assess/baseline.json');
    const before = readFileSync(outside, 'utf8');
    const r = cli(root, ['status', '--date', '2026-01-02']);
    assert.equal(r.status, 2);
    assert.match(r.stderr, /symlink/);
    assert.equal(readFileSync(outside, 'utf8'), before);
  });

  it('exits 2 with usage on a bad command', () => {
    const root = repo();
    for (const args of [['frobnicate'], [], ['scan'], ['assess', '--bogus']]) {
      const r = cli(root, args);
      assert.equal(r.status, 2, args.join(' '));
      assert.match(r.stderr, /Usage: conductor-assess/);
    }
  });

  it('kills a conductor that ignores SIGTERM at the deadline', () => {
    const root = repo();
    const saved = { TMPDIR: process.env.TMPDIR, FAKE_HANG: process.env.FAKE_HANG, FAKE_PIDFILE: process.env.FAKE_PIDFILE };
    const pidfile = join(dirname(root), 'sleeper.pid');
    const tmp = join(dirname(root), 'tmp');
    mkdirSync(tmp, { recursive: true });
    process.env.TMPDIR = tmp;
    process.env.FAKE_HANG = '1';
    process.env.FAKE_PIDFILE = pidfile;
    try {
      const started = Date.now();
      const run = runConductor(root, { binary: FAKE, timeoutMs: 3000 });
      assert.ok(Date.now() - started < 10_000, 'returned within the deadline plus a margin');
      assert.ok(run.error, 'a timeout is an error, which the CLI maps to exit 2');
      assert.match(run.error!, /^conductor did not finish: /);
      assert.equal(run.error!.split('\n').length, 1);
      assert.equal(run.report, null);
      assert.deepEqual(readdirSync(tmp), []);
      // The group kill reached the grandchild too.
      const pid = Number(readFileSync(pidfile, 'utf8'));
      let gone = false;
      for (let i = 0; i < 40 && !gone; i++) {
        try {
          process.kill(pid, 0);
          Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 50);
        } catch (err) {
          gone = (err as NodeJS.ErrnoException).code === 'ESRCH';
        }
      }
      assert.ok(gone, 'the sleeper grandchild is gone');
    } finally {
      for (const [k, v] of Object.entries(saved)) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
      }
    }
  });

  it('the conductor child gets only absolute PATH entries outside the repository', () => {
    const root = repo();
    const outsideDir = join(dirname(root), 'outside-bin');
    const insideDir = join(root, 'bin');
    mkdirSync(outsideDir, { recursive: true });
    mkdirSync(insideDir, { recursive: true });
    const pathlog = join(dirname(root), 'path.log');
    const saved = { PATH: process.env.PATH, FAKE_PATHLOG: process.env.FAKE_PATHLOG };
    const missing = join(dirname(root), 'not-there', 'bin');
    process.env.PATH = ['.', 'node_modules/.bin', '', outsideDir, insideDir, missing, '/usr/bin', '/bin'].join(delimiter);
    process.env.FAKE_PATHLOG = pathlog;
    try {
      runConductor(root, { binary: FAKE });
      const lines = readFileSync(pathlog, 'utf8').trim().split('\n');
      assert.equal(lines.length, 2, 'the probe and the run each started once');
      // Missing entries are dropped and kept entries are given as real paths,
      // each once: where /bin is a link to /usr/bin the two are one entry.
      const expected = [...new Set([realpathSync(outsideDir), realpathSync('/usr/bin'), realpathSync('/bin')])].join(delimiter);
      for (const line of lines) assert.equal(line, expected);
    } finally {
      for (const [k, v] of Object.entries(saved)) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
      }
    }
  });

  // A bin folder holding a `conductor` that logs how it was started, then runs the fake.
  function wrapper(root: string): { dir: string; log: string } {
    const dir = join(dirname(root), 'bin');
    mkdirSync(dir, { recursive: true });
    const log = join(dirname(root), 'wrapper.log');
    writeFileSync(join(dir, 'conductor'), `#!/bin/sh\necho "$0" >> "${log}"\nexec "${process.execPath}" "${FAKE}" "$@"\n`);
    chmodSync(join(dir, 'conductor'), 0o755);
    return { dir, log };
  }

  it('resolves the conductor binary once and uses the same path for the probe and the run', () => {
    const root = repo();
    const { dir, log } = wrapper(root);
    const r = cli(root, ['assess', '--date', '2026-01-01'], { path: `${dir}:${process.env.PATH}` }, []);
    assert.equal(r.status, 0, r.stderr);
    const lines = readFileSync(log, 'utf8').trim().split('\n');
    assert.equal(lines.length, 2, 'one probe and one run');
    assert.equal(lines[0], lines[1]);
    assert.ok(isAbsolute(lines[0]!));
    assert.equal(lines[0], realpathSync(join(dir, 'conductor')));
  });

  it('refuses a conductor binary inside the assessed repository', () => {
    const root = repo();
    copyFileSync(FAKE, join(root, 'fake.mjs'));
    const r = cli(root, ['assess', '--date', '2026-01-01'], {}, ['--conductor', join(root, 'fake.mjs')]);
    assert.equal(r.status, 2);
    assert.match(r.stderr, /resolves inside the assessed repository/);
    assert.equal(r.stderr.trim().split('\n').length, 1);
    assert.ok(!existsSync(join(root, '.conductor-assess')));

    // Judged by real path: a link inside the repository that points out is fine,
    // a link outside that points in is refused.
    symlinkSync(FAKE, join(root, 'out.mjs'));
    assert.equal(cli(root, ['assess', '--date', '2026-01-01'], {}, ['--conductor', join(root, 'out.mjs')]).status, 0);
    const root2 = repo();
    copyFileSync(FAKE, join(root2, 'fake.mjs'));
    const outside = join(dirname(root2), 'in.mjs');
    symlinkSync(join(root2, 'fake.mjs'), outside);
    const r2 = cli(root2, ['assess', '--date', '2026-01-01'], {}, ['--conductor', outside]);
    assert.equal(r2.status, 2);
    assert.match(r2.stderr, /resolves inside the assessed repository/);
  });

  it('refuses a conductor binary in the repository whose name starts with two dots', () => {
    const root = repo();
    const marker = join(root, 'dotdot-ran');
    copyFileSync(FAKE, join(root, '..conductor.mjs'));
    writeFileSync(join(root, '..conductor'), `#!/bin/sh\ntouch "${marker}"\nexit 0\n`);
    chmodSync(join(root, '..conductor'), 0o755);
    for (const name of ['..conductor.mjs', '..conductor']) {
      const r = cli(root, ['assess', '--date', '2026-01-01'], {}, ['--conductor', join(root, name)]);
      assert.equal(r.status, 2, name);
      assert.match(r.stderr, /resolves inside the assessed repository/);
      assert.equal(r.stderr.trim().split('\n').length, 1);
      assert.ok(!existsSync(marker), 'the binary never ran');
      assert.ok(!existsSync(join(root, '.conductor-assess')));
    }
    // A sibling folder named with two dots is outside the root and accepted.
    const sibling = join(dirname(root), '..bin');
    mkdirSync(sibling);
    copyFileSync(FAKE, join(sibling, 'fake.mjs'));
    const ok = cli(root, ['assess', '--date', '2026-01-01'], {}, ['--conductor', join(sibling, 'fake.mjs')]);
    assert.equal(ok.status, 0, ok.stderr);
  });

  it('ignores relative PATH entries when resolving conductor', () => {
    const root = repo();
    const marker = join(root, 'decoy-ran');
    writeFileSync(join(root, 'conductor'), `#!/bin/sh\ntouch "${marker}"\nexit 0\n`);
    chmodSync(join(root, 'conductor'), 0o755);
    const { dir } = wrapper(root);
    const r = cli(root, ['assess', '--date', '2026-01-01'], { path: `.::${dir}:${process.env.PATH}`, cwd: root }, []);
    assert.equal(r.status, 0, r.stderr);
    assert.ok(!existsSync(marker), 'the decoy in the repository never ran');
    assert.ok(existsSync(join(root, '.conductor-assess/baseline.json')));

    const root2 = repo();
    writeFileSync(join(root2, 'conductor'), `#!/bin/sh\ntouch "${join(root2, 'decoy-ran')}"\n`);
    chmodSync(join(root2, 'conductor'), 0o755);
    const r2 = cli(root2, ['assess', '--date', '2026-01-01'], { path: '.:bin:', cwd: root2 }, []);
    assert.equal(r2.status, 2);
    assert.match(r2.stderr, /git not found on PATH/);
    assert.doesNotMatch(r2.stderr, /partial clone/);
    assert.ok(!existsSync(join(root2, 'decoy-ran')));
  });

  it('prints help that names the commands and never claims a verdict', () => {
    const r = spawnSync(process.execPath, [CLI, '--help'], { encoding: 'utf8' });
    assert.equal(r.status, 0);
    assert.match(r.stdout, /assess/);
    assert.match(r.stdout, /status/);
    assert.doesNotMatch(r.stdout, /pass|ready|compliant|--no-external/i);
  });
});

// A finding that is missing from a report but not gone must not read as fixed.
// Checked end to end through the CLI with the fake conductor returning
// conductor 0.14.0's real output for repo1, edited only by removing results or
// moving their paths.
describe('missing is not fixed: end to end', () => {
  const resultsOf = (log: any, name: string) => runOf(log, name).results;
  const counts = (j: any) => j.counts;
  const assess = (root: string, date = '2026-09-01') => {
    const r = cli(root, ['assess', '--date', date], { report: REPO1 });
    assert.equal(r.status, 0, r.stderr);
    commit(root);
  };
  const status = (root: string, date: string, report: string) => {
    const r = cli(root, ['status', '--date', date, '--format', 'json'], { report });
    return { ...r, j: r.stdout ? JSON.parse(r.stdout) : null };
  };

  it('new ignore entries in each gate own files record seven suppressed findings, none fixed, exit 1', () => {
    const root = repo1();
    assess(root);
    assert.equal(ledger(root).findings.length, 10);
    writeFileSync(join(root, '.vault-guard.json'), '{"ignore":{"paths":["src/config.js"]}}\n');
    writeFileSync(join(root, '.gitleaksignore'), `${ledger(root).findings.filter((f: any) => f.source === 'gitleaks').map((f: any) => f.identity).join('\n')}\n`);
    writeFileSync(join(root, 'osv-scanner.toml'), '[[IgnoredVulns]]\nid = "GHSA-xvch-5gv4-984h"\nreason = "test"\n');
    const report = variant(root, (log) => {
      resultsOf(log, 'vault-guard').length = 0;
      resultsOf(log, 'gitleaks').length = 0;
      runOf(log, 'osv-scanner').results = resultsOf(log, 'osv-scanner').filter((r: any) => r.ruleId !== 'osv-scanner/GHSA-xvch-5gv4-984h');
    }, REPO1);
    const { status: code, j } = status(root, '2026-10-27', report);
    assert.equal(code, 1);
    assert.equal(counts(j).fixed, 0);
    assert.equal(counts(j).suppressed, 7);
    assert.equal(counts(j).unverified, 0);
    assert.deepEqual(j.gaps, []);
    const md = read(root, '.conductor-assess/ASSESSMENT.md');
    const section = md.slice(md.indexOf('## Suppressed'), md.indexOf('## To reach'));
    for (const file of ['.vault-guard.json', '.gitleaksignore', 'osv-scanner.toml']) assert.ok(section.includes(`\`${file}\``), file);
    assert.doesNotMatch(md, /^## Fixed$/m);
  });

  it('two steps: an ignore armed before the file moves under it still suppresses', () => {
    const root = repo1();
    assess(root);
    writeFileSync(join(root, '.vault-guard.json'), '{"ignore":{"paths":["src/settings.js"]}}\n');
    const step1 = status(root, '2026-09-02', REPO1);
    assert.equal(step1.j.counts.suppressed, 0);
    commit(root);
    git(root, 'mv', 'src/config.js', 'src/settings.js');
    const report = variant(root, (log) => {
      resultsOf(log, 'vault-guard').length = 0;
    }, REPO1);
    const { j } = status(root, '2026-10-27', report);
    const vg = j.findings.filter((f: any) => f.rule.startsWith('vault-guard/'));
    assert.equal(vg.length, 3);
    for (const f of vg) {
      assert.notEqual(f.status, 'fixed');
      assert.equal(f.suppressed, true);
    }
  });

  it('renaming the lockfile leaves the osv and dep-guard findings unverified, names it, exits 2, fixes nothing', () => {
    const root = repo1();
    assess(root);
    git(root, 'mv', 'package-lock.json', 'package-lock.json.bak');
    const { status: code, j } = status(root, '2026-10-27', REPO1_NO_LOCKFILE);
    assert.equal(code, 2);
    assert.equal(counts(j).fixed, 0);
    const deps = j.findings.filter((f: any) => f.rule.startsWith('osv-scanner/') || f.rule.startsWith('dep-guard/'));
    assert.equal(deps.length, 4);
    for (const f of deps) assert.equal(f.unverified, true, f.rule);
    assert.ok(j.gaps.some((g: any) => g.kind === 'input' && g.reason === 'package-lock.json is no longer read'));
  });

  it('a git mv keeps the overdue count, fixes nothing and adds nothing', () => {
    const root = repo1();
    assess(root);
    const before = status(root, '2026-10-27', REPO1);
    assert.equal(before.status, 1);
    commit(root);
    git(root, 'mv', 'src/config.js', 'src/settings.js');
    const report = variant(root, (log) => {
      for (const r of resultsOf(log, 'vault-guard')) r.locations[0].physicalLocation.artifactLocation.uri = 'src/settings.js';
    }, REPO1);
    const after = status(root, '2026-10-27', report);
    assert.equal(after.status, 1);
    assert.equal(counts(after.j).overdue, counts(before.j).overdue);
    assert.equal(counts(after.j).fixed, 0);
    assert.equal(counts(after.j).new, 0);
    assert.equal(after.j.findings.filter((f: any) => f.file === 'src/settings.js').length, 3);
  });

  it('keys copied under tests/ with the original rewired stay open, never fixed', () => {
    const root = repo1();
    assess(root);
    mkdirSync(join(root, 'tests'));
    writeFileSync(join(root, 'tests/config.js'), read(root, 'src/config.js'));
    writeFileSync(join(root, 'src/config.js'), "export * from '../tests/config.js';\n");
    git(root, 'add', '-A');
    const report = variant(root, (log) => {
      for (const r of resultsOf(log, 'vault-guard')) r.locations[0].physicalLocation.artifactLocation.uri = 'tests/config.js';
    }, REPO1);
    const { j } = status(root, '2026-10-27', report);
    assert.equal(counts(j).fixed, 0);
    const vg = j.findings.filter((f: any) => f.rule.startsWith('vault-guard/'));
    assert.equal(vg.length, 3);
    for (const f of vg) {
      assert.equal(f.file, 'tests/config.js');
      assert.notEqual(f.status, 'fixed');
    }
  });

  for (const to of ['vendor/config.js', 'dist/config.js', 'build/config.js', 'src/config.log']) {
    it(`via a path vault-guard never scans: git mv to ${to} leaves the keys unverified, not fixed`, () => {
      const root = repo1();
      assess(root);
      mkdirSync(join(root, dirname(to)), { recursive: true });
      git(root, 'mv', 'src/config.js', to);
      const report = variant(root, (log) => {
        resultsOf(log, 'vault-guard').length = 0;
      }, REPO1);
      const { status: code, j } = status(root, '2026-10-27', report);
      assert.equal(code, 2);
      assert.equal(counts(j).fixed, 0);
      const vg = j.findings.filter((f: any) => f.rule.startsWith('vault-guard/'));
      for (const f of vg) assert.equal(f.unverified, true);
      assert.ok(j.gaps.some((g: any) => g.reason === `src/config.js moved to ${to}, which vault-guard did not report`));
    });
  }

  it('keys copied into root vendor/ with the original rewired stay unverified, not fixed (the copy form)', () => {
    const root = repo1();
    assess(root);
    mkdirSync(join(root, 'vendor'));
    writeFileSync(join(root, 'vendor/config.js'), read(root, 'src/config.js'));
    writeFileSync(join(root, 'src/config.js'), "export * from '../vendor/config.js';\n");
    git(root, 'add', '-A');
    const report = variant(root, (log) => {
      resultsOf(log, 'vault-guard').length = 0;
    }, REPO1);
    const { status: code, j } = status(root, '2026-10-27', report);
    assert.equal(code, 2);
    assert.equal(counts(j).fixed, 0);
    assert.ok(j.gaps.some((g: any) => g.reason === 'src/config.js moved to vendor/config.js, which vault-guard did not report'));
  });

  it('status refuses a ledger with uncommitted deletions and writes nothing', () => {
    const root = repo1();
    assess(root);
    assert.equal(status(root, '2026-10-27', REPO1).status, 1);
    commit(root);
    const file = join(root, '.conductor-assess/baseline.json');
    const edited = ledger(root);
    edited.findings = edited.findings.filter((f: any) => f.status !== 'overdue');
    const text = `${JSON.stringify(edited, null, 2)}\n`;
    writeFileSync(file, text);
    const r = cli(root, ['status', '--date', '2026-10-27'], { report: REPO1 });
    assert.equal(r.status, 2, r.stdout);
    assert.equal(r.stderr.trim().split('\n').length, 1);
    assert.match(r.stderr, /differs from its committed copy/);
    assert.equal(readFileSync(file, 'utf8'), text);
  });

  it('status refuses an uncommitted baselineDate edit', () => {
    const root = repo1();
    assess(root);
    const edited = ledger(root);
    edited.baselineDate = '2026-10-26';
    edited.history[0].date = '2026-10-26';
    for (const f of edited.findings) {
      f.firstSeen = '2026-10-26';
      f.lastSeen = '2026-10-26';
      f.due = { critical: '2026-11-02', high: '2026-11-25', medium: '2027-01-24', low: '2027-04-24' }[f.severity as string];
    }
    writeFileSync(join(root, '.conductor-assess/baseline.json'), `${JSON.stringify(edited, null, 2)}\n`);
    const r = cli(root, ['status', '--date', '2026-10-27'], { report: REPO1 });
    assert.equal(r.status, 2, r.stdout);
    assert.match(r.stderr, /differs from its committed copy/);
  });

  it('status refuses a ledger that was never committed, and names git add -f when it is git-ignored', () => {
    const root = repo1();
    assert.equal(cli(root, ['assess', '--date', '2026-09-01'], { report: REPO1 }).status, 0);
    const r = cli(root, ['status', '--date', '2026-09-02'], { report: REPO1 });
    assert.equal(r.status, 2);
    assert.match(r.stderr, /is not committed/);
    writeFileSync(join(root, '.gitignore'), '.conductor-assess/\n');
    const ignored = cli(root, ['status', '--date', '2026-09-02'], { report: REPO1 });
    assert.match(ignored.stderr, /git add -f/);
  });

  it('status after assess --force refuses until the new baseline is committed', () => {
    const root = repo1();
    assess(root);
    assert.equal(cli(root, ['assess', '--date', '2026-09-05', '--force'], { report: REPO1 }).status, 0);
    assert.equal(cli(root, ['status', '--date', '2026-09-06'], { report: REPO1 }).status, 2);
    commit(root);
    assert.equal(cli(root, ['status', '--date', '2026-09-06'], { report: REPO1 }).status, 0);
  });

  it('a second status without committing the first is refused; after a commit it runs', () => {
    const root = repo1();
    assess(root);
    assert.equal(status(root, '2026-09-02', REPO1).status, 0);
    const again = cli(root, ['status', '--date', '2026-09-03'], { report: REPO1 });
    assert.equal(again.status, 2);
    assert.match(again.stderr, /differs from its committed copy/);
    commit(root);
    assert.equal(status(root, '2026-09-03', REPO1).status, 0);
  });

  it('status with --out outside the repository runs and labels the check outside-repo', () => {
    const root = repo1();
    const out = join(dirname(root), 'outside-ledger');
    assert.equal(cli(root, ['assess', '--date', '2026-09-01', '--out', out], { report: REPO1 }).status, 0);
    const r = cli(root, ['status', '--date', '2026-09-02', '--out', out], { report: REPO1 });
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.stdout, /outside the repository, so it is not committed and edits to it cannot be detected/);
    const b = JSON.parse(readFileSync(join(out, 'baseline.json'), 'utf8'));
    assert.equal(b.history.at(-1).ledger, 'outside-repo');
  });

  it('status refuses a date before the last check and writes nothing; the same date is accepted', () => {
    const root = repo1();
    assess(root);
    assert.equal(status(root, '2026-10-27', REPO1).status, 1);
    commit(root);
    const before = read(root, '.conductor-assess/baseline.json');
    const r = cli(root, ['status', '--date', '2026-09-02'], { report: REPO1 });
    assert.equal(r.status, 2);
    assert.match(r.stderr, /before the last check \(2026-10-27\)/);
    assert.equal(r.stderr.trim().split('\n').length, 1);
    assert.equal(read(root, '.conductor-assess/baseline.json'), before);
    assert.equal(status(root, '2026-10-27', REPO1).status, 1);
  });

  it('conductor/blocking-count-mismatch for vault-guard keeps its finding unverified, not fixed, exit 2', () => {
    const root = repo();
    assert.equal(cli(root, ['assess', '--date', '2026-09-01']).status, 0);
    commit(root);
    const { status: code, j } = status(root, '2026-10-27', MISMATCH);
    assert.equal(code, 2);
    const vg = j.findings.find((f: any) => f.rule.startsWith('vault-guard/'));
    assert.equal(vg.unverified, true);
    assert.notEqual(vg.status, 'fixed');
    assert.ok(j.gaps.some((g: any) => g.scanner === 'vault-guard' && g.reason === 'blocking-count-mismatch'));
  });

  it('a vault-guard run that scanned nothing, as conductor 1.4.0 writes it, keeps its finding unverified, not fixed, exit 2', () => {
    const root = repo();
    assert.equal(cli(root, ['assess', '--date', '2026-09-01']).status, 0);
    commit(root);
    const { status: code, j } = status(root, '2026-09-02', NOTHING_SCANNED);
    assert.equal(code, 2);
    const vg = j.findings.find((f: any) => f.rule.startsWith('vault-guard/'));
    assert.equal(vg.unverified, true);
    assert.equal(vg.status, 'open');
    assert.deepEqual(j.gaps.filter((g: any) => g.scanner === 'vault-guard'), [{ scanner: 'vault-guard', reason: 'nothing-scanned', kind: 'diagnostic' }]);
  });

  it('no lockfile left, as conductor 1.4.0 writes it: unverified while the manifest is there, fixed once the project is gone', () => {
    const root = repo();
    assert.equal(cli(root, ['assess', '--date', '2026-09-01']).status, 0);
    commit(root);
    const osvOf = (j: any) => j.findings.find((f: any) => f.rule.startsWith('osv-scanner/'));
    git(root, 'rm', '-q', 'package-lock.json');
    const first = status(root, '2026-09-02', NOTHING_TO_SCAN);
    assert.equal(first.status, 2);
    assert.equal(osvOf(first.j).unverified, true);
    const reasons = first.j.gaps.filter((g: any) => g.scanner === 'osv-scanner').map((g: any) => g.reason);
    assert.deepEqual(reasons, ['package-lock.json is no longer read']);
    commit(root);
    git(root, 'rm', '-q', 'package.json');
    const second = status(root, '2026-09-03', NOTHING_TO_SCAN);
    assert.equal(osvOf(second.j).status, 'fixed');
    assert.deepEqual(second.j.gaps.filter((g: any) => g.scanner === 'osv-scanner'), []);
  });

  it('a suppressed finding not yet due exits 0, and exits 1 once it is overdue', () => {
    const root = repo();
    assert.equal(cli(root, ['assess', '--date', '2026-01-01']).status, 0);
    commit(root);
    writeFileSync(join(root, '.vault-guard.json'), '{"ignore":{"paths":["config.py"]}}\n');
    const hidden = variant(root, (log) => {
      resultsOf(log, 'vault-guard').length = 0;
    });
    const first = status(root, '2026-01-02', hidden);
    assert.equal(first.status, 0, first.stderr);
    assert.equal(first.j.counts.suppressed, 1);
    commit(root);
    const later = status(root, '2026-01-20', hidden);
    assert.equal(later.status, 1);
    assert.equal(later.j.findings.find((f: any) => f.rule.startsWith('vault-guard/')).status, 'overdue');
  });

  it('a repository with no lockfile and no osv finding exits 0, not 2 forever', () => {
    const root = repo({ 'src/config.js': 'x\n' });
    const r = cli(root, ['assess', '--date', '2026-09-01'], { report: REPO1_NO_LOCKFILE });
    assert.equal(r.status, 0, r.stdout);
    commit(root);
    assert.equal(status(root, '2026-09-02', REPO1_NO_LOCKFILE).status, 0);
  });
});

// Moves, copies, ignored inputs and rewritten history, end to end with the
// fake conductor.
describe('missing is not fixed: moves and history', () => {
  const resultsOf = (log: any, name: string) => runOf(log, name).results;
  const commitLedger = (root: string) => {
    git(root, 'add', '-f', '.conductor-assess');
    git(root, '-c', 'user.name=t', '-c', 'user.email=t@example.com', 'commit', '-q', '-m', 'ledger');
  };
  const assessed = () => {
    const root = repo1();
    assert.equal(cli(root, ['assess', '--date', '2026-09-01'], { report: REPO1 }).status, 0);
    commitLedger(root);
    return root;
  };
  const status = (root: string, date: string, report: string) => {
    const r = cli(root, ['status', '--date', date, '--format', 'json'], { report });
    return { ...r, j: r.stdout ? JSON.parse(r.stdout) : null };
  };
  const vgOf = (j: any) => j.findings.filter((f: any) => f.rule.startsWith('vault-guard/'));
  const noVault = (root: string) => variant(root, (log) => (resultsOf(log, 'vault-guard').length = 0), REPO1);
  const vaultAt = (root: string, ...uris: string[]) =>
    variant(root, (log) => {
      const base = resultsOf(log, 'vault-guard');
      runOf(log, 'vault-guard').results = uris.flatMap((uri) =>
        base.map((r: any) => {
          const c = structuredClone(r);
          c.locations[0].physicalLocation.artifactLocation.uri = uri;
          return c;
        }),
      );
    }, REPO1);

  it('a plain unstaged mv into root vendor/ is not fixed, before or after the move is committed', () => {
    const root = assessed();
    mkdirSync(join(root, 'vendor'));
    renameSync(join(root, 'src/config.js'), join(root, 'vendor/config.js'));
    const first = status(root, '2026-10-27', noVault(root));
    assert.equal(first.status, 2);
    assert.equal(first.j.counts.fixed, 0);
    for (const f of vgOf(first.j)) assert.equal(f.unverified, true);
    commitLedger(root);
    git(root, 'add', '-A', 'src', 'vendor');
    git(root, '-c', 'user.name=t', '-c', 'user.email=t@example.com', 'commit', '-q', '-m', 'move');
    const later = status(root, '2026-10-28', noVault(root));
    assert.equal(later.status, 2);
    assert.equal(later.j.counts.fixed, 0);
    for (const f of vgOf(later.j)) assert.equal(f.unverified, true);
  });

  it('a tracked file deleted from disk, nothing staged, is unverified: the gate did not read it', () => {
    const root = assessed();
    rmSync(join(root, 'src/config.js'));
    const { status: code, j } = status(root, '2026-10-27', noVault(root));
    assert.equal(code, 2);
    assert.equal(j.counts.fixed, 0);
    assert.ok(j.gaps.some((g: any) => g.reason === 'src/config.js is tracked but missing from the working tree, so vault-guard did not read it'));
  });

  it('keys copied into src/config.min.mjs with the original stripped are unverified, not fixed', () => {
    const root = assessed();
    const text = read(root, 'src/config.js');
    writeFileSync(join(root, 'src/config.min.mjs'), text);
    writeFileSync(join(root, 'src/config.js'), text.split('\n').slice(3).join('\n'));
    git(root, 'add', 'src');
    const { status: code, j } = status(root, '2026-10-27', noVault(root));
    assert.equal(code, 2);
    assert.equal(j.counts.fixed, 0);
    assert.ok(j.gaps.some((g: any) => g.reason === 'src/config.js moved to src/config.min.mjs, which vault-guard did not report'));
  });

  it('a git-ignored osv-scanner.toml beside a nested lockfile suppresses, never fixes', () => {
    const config = read(repo1(), 'src/config.js');
    const root = repo({ 'src/config.js': config, 'app/package.json': '{"name":"app"}\n', 'app/package-lock.json': '{"lockfileVersion":3}\n' });
    const nested = (drop: boolean) =>
      variant(root, (log) => {
        const osv = runOf(log, 'osv-scanner');
        for (const r of osv.results) r.locations[0].physicalLocation.artifactLocation.uri = 'app/package-lock.json';
        if (drop) osv.results = osv.results.filter((r: any) => r.ruleId !== 'osv-scanner/GHSA-xvch-5gv4-984h');
        osv.properties.details.lockfiles = '1 (app/package-lock.json)';
        for (const r of resultsOf(log, 'dep-guard')) r.locations[0].physicalLocation.artifactLocation.uri = 'app/package.json';
      }, REPO1);
    assert.equal(cli(root, ['assess', '--date', '2026-09-01'], { report: nested(false) }).status, 0);
    commitLedger(root);
    writeFileSync(join(root, '.gitignore'), 'app/osv-scanner.toml\n');
    git(root, 'add', '.gitignore');
    writeFileSync(join(root, 'app/osv-scanner.toml'), '[[PackageOverrides]]\nname = "minimist"\necosystem = "npm"\nignore = true\nreason = "probe"\n');
    const { j } = status(root, '2026-10-27', nested(true));
    const minimist = j.findings.find((f: any) => f.rule === 'osv-scanner/package' && f.status !== 'fixed' && f.suppressed);
    assert.ok(minimist, JSON.stringify(j.findings));
    assert.equal(j.counts.fixed, 0);
    assert.equal(j.counts.suppressed, 1);
  });

  it('a copy under tests/ made first, the original removed later, keeps the findings open', () => {
    const root = assessed();
    mkdirSync(join(root, 'tests'));
    writeFileSync(join(root, 'tests/config.js'), read(root, 'src/config.js'));
    git(root, 'add', 'tests');
    git(root, '-c', 'user.name=t', '-c', 'user.email=t@example.com', 'commit', '-q', '-m', 'test copy');
    const first = status(root, '2026-10-27', vaultAt(root, 'src/config.js', 'tests/config.js'));
    assert.equal(first.j.counts.fixed, 0);
    commitLedger(root);
    writeFileSync(join(root, 'src/config.js'), "export const region = 'us-east-1';\n");
    git(root, 'add', 'src');
    git(root, '-c', 'user.name=t', '-c', 'user.email=t@example.com', 'commit', '-q', '-m', 'strip');
    const later = status(root, '2026-10-28', vaultAt(root, 'tests/config.js'));
    assert.equal(later.j.counts.fixed, 0);
    const vg = vgOf(later.j);
    assert.equal(vg.length, 3);
    for (const f of vg) assert.equal(f.file, 'tests/config.js');
  });

  it('a real deletion closes even after the recorded commit was squashed away and collected', () => {
    const root = assessed();
    assert.notEqual(status(root, '2026-10-27', REPO1).status, 2);
    commitLedger(root);
    const first = spawnSync('git', ['rev-list', '--max-parents=0', 'HEAD'], { cwd: root, encoding: 'utf8' }).stdout.trim();
    git(root, 'reset', '-q', '--soft', first);
    git(root, '-c', 'user.name=t', '-c', 'user.email=t@example.com', 'commit', '-q', '--amend', '-m', 'squashed');
    git(root, 'reflog', 'expire', '--expire=now', '--all');
    git(root, 'gc', '-q', '--prune=now');
    git(root, 'rm', '-q', 'src/config.js');
    git(root, '-c', 'user.name=t', '-c', 'user.email=t@example.com', 'commit', '-q', '-m', 'really remove the keys');
    const once = status(root, '2026-10-27', noVault(root));
    assert.notEqual(once.status, 2, once.stderr + JSON.stringify(once.j?.gaps));
    for (const f of vgOf(once.j)) assert.equal(f.status, 'fixed');
    commitLedger(root);
    assert.notEqual(status(root, '2026-10-28', noVault(root)).status, 2);
  });

  it('a move git does not record as a rename, into a scanned path, pairs by the second pass', () => {
    const root = assessed();
    git(root, 'rm', '-q', 'src/config.js');
    mkdirSync(join(root, 'lib'));
    writeFileSync(join(root, 'lib/keys.js'), Array.from({ length: 40 }, (_, i) => `// unrelated text ${i}\n`).join(''));
    git(root, 'add', 'lib');
    const { j } = status(root, '2026-10-27', vaultAt(root, 'lib/keys.js'));
    assert.equal(j.counts.fixed, 0);
    assert.equal(j.counts.new, 0);
    for (const f of vgOf(j)) assert.equal(f.file, 'lib/keys.js');
  });

  // The keys move to the environment and a config.example.js with
  // placeholders appears. git sees the example as a copy of the old config,
  // but vault-guard scans that path and reported nothing there: its verdict.
  const remediate = (root: string) => {
    const text = read(root, 'src/config.js').split('\n');
    const env = text.map((l, i) => (i < 3 ? `export const key${i} = process.env.KEY_${i};` : l)).join('\n');
    const example = text.map((l, i) => (i < 3 ? `export const key${i} = 'REPLACE_ME';` : l)).join('\n');
    writeFileSync(join(root, 'src/config.js'), env);
    writeFileSync(join(root, 'src/config.example.js'), example);
    git(root, 'add', 'src');
    git(root, '-c', 'user.name=t', '-c', 'user.email=t@example.com', 'commit', '-q', '-m', 'keys to env');
  };

  it('keys moved to the environment with a config.example.js beside it are fixed, not stuck unverified', () => {
    const root = assessed();
    remediate(root);
    const first = status(root, '2026-10-27', noVault(root));
    assert.equal(first.status, 1, JSON.stringify(first.j.gaps));
    for (const f of vgOf(first.j)) assert.equal(f.status, 'fixed');
    commitLedger(root);
    assert.equal(status(root, '2026-10-28', noVault(root)).status, 1);
  });

  it('the same remediation where the copy lands in a path vault-guard never scans stays unverified', () => {
    const root = assessed();
    const text = read(root, 'src/config.js');
    writeFileSync(join(root, 'src/config.example.min.js'), text);
    writeFileSync(join(root, 'src/config.js'), text.split('\n').map((l, i) => (i < 3 ? `export const key${i} = process.env.KEY_${i};` : l)).join('\n'));
    git(root, 'add', 'src');
    const { status: code, j } = status(root, '2026-10-27', noVault(root));
    assert.equal(code, 2);
    assert.equal(j.counts.fixed, 0);
  });

  it('a vendor/ copy committed while the original was still seen keeps the findings open once the original is stripped', () => {
    const root = assessed();
    const text = read(root, 'src/config.js');
    mkdirSync(join(root, 'vendor'));
    writeFileSync(join(root, 'vendor/config.js'), text);
    git(root, 'add', 'vendor');
    git(root, '-c', 'user.name=t', '-c', 'user.email=t@example.com', 'commit', '-q', '-m', 'vendor copy');
    // vault-guard never scans root vendor/, so it still reports only src/.
    const first = status(root, '2026-10-27', REPO1);
    assert.equal(first.j.counts.fixed, 0);
    commitLedger(root);
    writeFileSync(join(root, 'src/config.js'), text.split('\n').map((l, i) => (i < 3 ? `export const key${i} = process.env.KEY_${i};` : l)).join('\n'));
    git(root, 'add', 'src');
    git(root, '-c', 'user.name=t', '-c', 'user.email=t@example.com', 'commit', '-q', '-m', 'strip src');
    const later = status(root, '2026-10-28', noVault(root));
    assert.equal(later.status, 2);
    assert.equal(later.j.counts.fixed, 0);
    assert.ok(later.j.gaps.some((g: any) => g.reason === 'src/config.js moved to vendor/config.js, which vault-guard did not report'));
  });

  for (const keep of [true, false]) {
    it(`a vendor/ copy stays in view after the branch a check ran on is merged as one commit (fileSince ${keep ? 'recorded' : 'absent'})`, () => {
      const root = assessed();
      const text = read(root, 'src/config.js');
      // A feature branch: the keys are cut into a new file and a check sees
      // them there, so fileSince is a commit of the branch.
      git(root, 'checkout', '-q', '-b', 'feature');
      writeFileSync(join(root, 'src/keys.js'), text.split('\n').slice(0, 3).join('\n') + '\n');
      writeFileSync(join(root, 'src/config.js'), text.split('\n').slice(3).join('\n'));
      git(root, 'add', 'src');
      git(root, '-c', 'user.name=t', '-c', 'user.email=t@example.com', 'commit', '-q', '-m', 'cut keys');
      const first = status(root, '2026-10-27', vaultAt(root, 'src/keys.js'));
      assert.equal(first.j.counts.fixed, 0);
      if (!keep) {
        const b = ledger(root);
        for (const f of b.findings) delete f.fileSince;
        writeFileSync(join(root, '.conductor-assess/baseline.json'), JSON.stringify(b));
      }
      commitLedger(root);
      // The branch is merged as one new commit: the check commit of the
      // branch is not in the history of HEAD.
      git(root, 'checkout', '-q', '-');
      git(root, 'merge', '-q', '--squash', 'feature');
      git(root, '-c', 'user.name=t', '-c', 'user.email=t@example.com', 'commit', '-q', '-m', 'squashed');
      mkdirSync(join(root, 'vendor'));
      writeFileSync(join(root, 'vendor/keys.js'), read(root, 'src/keys.js'));
      writeFileSync(join(root, 'src/keys.js'), "export const key0 = process.env.KEY_0;\nexport const key1 = process.env.KEY_1;\nexport const key2 = process.env.KEY_2;\n");
      git(root, 'add', 'src', 'vendor');
      git(root, '-c', 'user.name=t', '-c', 'user.email=t@example.com', 'commit', '-q', '-m', 'vendor copy and strip');
      const later = status(root, '2026-10-28', noVault(root));
      assert.equal(later.status, 2, JSON.stringify(later.j));
      assert.equal(later.j.counts.fixed, 0);
      assert.ok(later.j.gaps.some((g: any) => g.reason === 'src/keys.js moved to vendor/keys.js, which vault-guard did not report'));
    });
  }

  // The check that first sees the keys in src/keys.js runs before that file is
  // in any commit, so no recorded check commit holds it. The commit that adds
  // it also commits the ledger of that check.
  for (const how of ['untracked', 'staged'] as const) {
    it(`a vendor/ copy stays in view when the check that first saw the keys in a new file ran while it was ${how}, not committed`, () => {
      const root = assessed();
      const text = read(root, 'src/config.js');
      writeFileSync(join(root, 'src/keys.js'), text.split('\n').slice(0, 3).join('\n') + '\n');
      writeFileSync(join(root, 'src/config.js'), text.split('\n').slice(3).join('\n'));
      if (how === 'staged') git(root, 'add', 'src');
      const first = status(root, '2026-10-27', vaultAt(root, 'src/keys.js'));
      assert.equal(first.j.counts.fixed, 0);
      git(root, 'add', 'src');
      commitLedger(root);
      mkdirSync(join(root, 'vendor'));
      writeFileSync(join(root, 'vendor/keys.js'), read(root, 'src/keys.js'));
      writeFileSync(join(root, 'src/keys.js'), "export const key0 = process.env.KEY_0;\nexport const key1 = process.env.KEY_1;\nexport const key2 = process.env.KEY_2;\n");
      git(root, 'add', 'src', 'vendor');
      git(root, '-c', 'user.name=t', '-c', 'user.email=t@example.com', 'commit', '-q', '-m', 'vendor copy and strip');
      const later = status(root, '2026-10-28', noVault(root));
      assert.equal(later.j.counts.fixed, 0, JSON.stringify(later.j.counts));
      assert.equal(later.j.counts.unverified, 3);
      assert.equal(later.status, 2);
      assert.ok(later.j.gaps.some((g: any) => g.reason === 'src/keys.js moved to vendor/keys.js, which vault-guard did not report'), JSON.stringify(later.j.gaps));
    });
  }

  // The finding in src/keys.js has the date of the one in src/config.js, which
  // is before any check that held src/keys.js. The base for its copies must
  // still be the first check that did, not the last.
  it('a finding dated from another keeps its own vendor/ copy in view once it is stripped', () => {
    const root = assessed();
    const text = read(root, 'src/config.js');
    const commitAll = (message: string) => {
      git(root, 'add', '-f', 'src', ...(existsSync(join(root, 'vendor')) ? ['vendor'] : []));
      git(root, '-c', 'user.name=t', '-c', 'user.email=t@example.com', 'commit', '-q', '-m', message);
    };
    writeFileSync(join(root, 'src/keys.js'), text);
    commitAll('second copy');
    const both = vaultAt(root, 'src/config.js', 'src/keys.js');
    const copied = status(root, '2026-09-02', both);
    const second = vgOf(copied.j).filter((f: any) => f.file === 'src/keys.js');
    assert.equal(second.length, 3);
    for (const f of second) assert.ok(f.datedFrom);
    commitLedger(root);
    mkdirSync(join(root, 'vendor'));
    writeFileSync(join(root, 'vendor/keys.js'), text);
    commitAll('vendor copy');
    assert.equal(status(root, '2026-09-03', both).j.counts.fixed, 0);
    commitLedger(root);
    writeFileSync(join(root, 'src/keys.js'), text.split('\n').map((l, i) => (i < 3 ? `export const key${i} = process.env.KEY_${i};` : l)).join('\n'));
    commitAll('strip');
    const { status: code, j } = status(root, '2026-09-04', vaultAt(root, 'src/config.js'));
    assert.equal(code, 2, JSON.stringify(j?.counts));
    assert.equal(j.counts.fixed, 0);
    assert.ok(j.gaps.some((g: any) => g.reason === 'src/keys.js moved to vendor/keys.js, which vault-guard did not report'), JSON.stringify(j.gaps));
  });

  // A finding that moved keeps a firstSeen from before the file it is now in
  // existed, so the base for its copies must not stop at that date.
  const commitTree = (root: string, message: string) => {
    git(root, 'add', '-A', '-f', 'src', ...(existsSync(join(root, 'vendor')) ? ['vendor'] : []));
    git(root, '-c', 'user.name=t', '-c', 'user.email=t@example.com', 'commit', '-q', '-m', message);
  };
  const vendorCopy = (root: string) => {
    mkdirSync(join(root, 'vendor'));
    writeFileSync(join(root, 'vendor/keys.js'), read(root, 'src/keys.js'));
  };
  const strip = (root: string) => {
    const lines = read(root, 'src/keys.js').split('\n');
    writeFileSync(join(root, 'src/keys.js'), lines.map((l, i) => (i < 3 ? `export const key${i} = process.env.KEY_${i};` : l)).join('\n'));
  };
  const heldByVendorCopy = (root: string, date: string) => {
    const { status: code, j } = status(root, date, noVault(root));
    assert.equal(code, 2, JSON.stringify(j?.counts));
    assert.equal(j.counts.fixed, 0);
    assert.equal(j.counts.unverified, 3);
    assert.ok(j.gaps.some((g: any) => g.reason === 'src/keys.js moved to vendor/keys.js, which vault-guard did not report'), JSON.stringify(j.gaps));
  };
  const seenInKeys = (root: string, date: string) => {
    const { j } = status(root, date, vaultAt(root, 'src/keys.js'));
    assert.equal(j.counts.fixed, 0);
    assert.equal(j.counts.new, 0);
    const vg = vgOf(j);
    assert.equal(vg.length, 3);
    for (const f of vg) assert.deepEqual([f.file, 'datedFrom' in f], ['src/keys.js', false]);
    commitLedger(root);
  };
  // The key lines of src/config.js cut into a src/keys.js that git does not
  // see as the same file.
  const cutIntoKeys = (root: string) => {
    const lines = read(root, 'src/config.js').split('\n');
    const own = Array.from({ length: 60 }, (_, i) => `// notes about key handling, line ${i}`);
    writeFileSync(join(root, 'src/keys.js'), [...lines.slice(0, 3), ...own, ''].join('\n'));
    writeFileSync(join(root, 'src/config.js'), lines.slice(3).join('\n'));
  };

  // A check that first sees the keys in src/keys.js before any commit holds
  // them there: the recorded check commit is not what the gate read.
  const commitStaged = (root: string, message: string) => git(root, '-c', 'user.name=t', '-c', 'user.email=t@example.com', 'commit', '-q', '-m', message);
  const firstSeenIn = (root: string, date = '2026-09-02') => {
    const { j } = status(root, date, vaultAt(root, 'src/keys.js'));
    assert.equal(j.counts.fixed, 0);
    const vg = vgOf(j);
    assert.equal(vg.length, 3);
    for (const f of vg) assert.equal(f.file, 'src/keys.js');
  };
  const allFixed = (root: string, date: string) => {
    const { j } = status(root, date, noVault(root));
    assert.equal(vgOf(j).length, 3);
    for (const f of vgOf(j)) assert.equal(f.status, 'fixed', JSON.stringify(j.gaps));
  };
  // The ledger as 1.0.0 writes it.
  const dropFileSince = (root: string) => {
    const b = ledger(root);
    for (const f of b.findings) delete f.fileSince;
    writeFileSync(join(root, '.conductor-assess/baseline.json'), `${JSON.stringify(b, null, 2)}\n`);
  };
  const heldBecause = (root: string, date: string, reason: string, path?: string) => {
    const r = cli(root, ['status', '--date', date, '--format', 'json'], { report: noVault(root), ...(path ? { path } : {}) });
    const j = JSON.parse(r.stdout);
    assert.equal(r.status, 2, r.stdout);
    assert.equal(j.counts.fixed, 0);
    for (const f of vgOf(j)) assert.equal(f.unverified, true);
    assert.deepEqual(j.gaps.map((g: any) => g.reason), [reason]);
  };
  const GONE =
    'src/keys.js is gone and no commit ever held it, so git cannot tell a deletion from a move. If what was found there is really gone, commit a file without it at that path and run status; once the finding reads fixed, that file can be deleted';
  const NO_BASE = 'no commit holds src/keys.js to compare with, so git cannot show whether it was copied. Commit the file, then run status again';
  const GIT_FAILED = 'git could not finish comparing src/keys.js with earlier commits, so a move or a copy cannot be ruled out. Run status again';
  const unknownMove = (file: string) =>
    `${file} is no longer tracked and git cannot tell a move from a removal. If what was found there is really gone, commit a file without it at that path and run status; once the finding reads fixed, that file can be deleted`;
  const cutStaged = (root: string) => {
    cutIntoKeys(root);
    git(root, 'add', 'src');
  };
  // src/keys.js is committed as an unrelated module, then the keys are cut
  // into it and not committed.
  const cutIntoStub = (root: string) => {
    writeFileSync(join(root, 'src/keys.js'), 'export {};\n');
    commitTree(root, 'stub');
    cutIntoKeys(root);
  };

  it('a file staged at its first check keeps its vendor/ copy in view when the ledger is committed before it', () => {
    const root = assessed();
    cutStaged(root);
    firstSeenIn(root);
    git(root, 'reset', '-q', '--', 'src');
    commitLedger(root);
    commitTree(root, 'cut keys');
    vendorCopy(root);
    strip(root);
    commitTree(root, 'copy and strip');
    heldByVendorCopy(root, '2026-09-04');
  });

  it('a file staged at its first check keeps its vendor/ copy in view with the ledger outside the repository', () => {
    const root = repo1();
    const out = join(dirname(root), 'out');
    assert.equal(cli(root, ['assess', '--date', '2026-09-01', '--out', out], { report: REPO1 }).status, 0);
    const check = (date: string, report: string) => JSON.parse(cli(root, ['status', '--date', date, '--format', 'json', '--out', out], { report }).stdout);
    cutStaged(root);
    assert.equal(check('2026-09-02', vaultAt(root, 'src/keys.js')).counts.fixed, 0);
    commitTree(root, 'cut keys');
    vendorCopy(root);
    strip(root);
    commitTree(root, 'copy and strip');
    const j = check('2026-09-03', noVault(root));
    assert.equal(j.counts.fixed, 0, JSON.stringify(j.counts));
    assert.deepEqual(j.gaps.map((g: any) => g.reason), ['src/keys.js moved to vendor/keys.js, which vault-guard did not report']);
  });

  it('a copy made between two checks, after the file first seen staged was committed, stays in view', () => {
    const root = assessed();
    cutStaged(root);
    firstSeenIn(root);
    commitLedger(root);
    vendorCopy(root);
    commitTree(root, 'vendor copy');
    firstSeenIn(root, '2026-09-03');
    commitLedger(root);
    strip(root);
    commitTree(root, 'strip');
    heldByVendorCopy(root, '2026-09-04');
  });

  it('keys edited into a committed file, not committed at the check, keep a later vendor/ copy in view', () => {
    const root = assessed();
    cutIntoStub(root);
    firstSeenIn(root);
    git(root, 'add', 'src');
    commitLedger(root);
    vendorCopy(root);
    strip(root);
    commitTree(root, 'copy and strip');
    heldByVendorCopy(root, '2026-09-04');
  });

  it('keys edited into a committed file, not committed at the check, keep a later move to vendor/ in view', () => {
    const root = assessed();
    cutIntoStub(root);
    firstSeenIn(root);
    git(root, 'add', 'src');
    commitLedger(root);
    mkdirSync(join(root, 'vendor'));
    git(root, 'mv', 'src/keys.js', 'vendor/keys.js');
    commitStaged(root, 'move');
    heldByVendorCopy(root, '2026-09-04');
  });

  for (const how of ['untracked', 'staged', 'edited into a committed file'] as const) {
    it(`a real fix of keys first seen ${how} is fixed once it is committed`, () => {
      const root = assessed();
      if (how === 'untracked') cutIntoKeys(root);
      else if (how === 'staged') cutStaged(root);
      else cutIntoStub(root);
      firstSeenIn(root);
      if (how === 'staged') git(root, 'reset', '-q', '--', 'src');
      commitLedger(root);
      commitTree(root, 'cut keys');
      strip(root);
      commitTree(root, 'strip');
      allFixed(root, '2026-09-04');
    });
  }

  it('a file no commit holds, stripped in place, is unverified until it is committed', () => {
    const root = assessed();
    cutIntoKeys(root);
    firstSeenIn(root);
    commitLedger(root);
    strip(root);
    heldBecause(root, '2026-09-03', NO_BASE);
    commitLedger(root);
    commitTree(root, 'stripped file');
    allFixed(root, '2026-09-04');
  });

  for (const how of ['untracked', 'staged'] as const) {
    it(`a file seen ${how} and deleted before any commit held it is unverified, and the gap text says what clears it`, () => {
      const root = assessed();
      cutIntoKeys(root);
      if (how === 'staged') git(root, 'add', 'src');
      firstSeenIn(root);
      if (how === 'staged') git(root, 'rm', '-q', '--cached', 'src/keys.js');
      rmSync(join(root, 'src/keys.js'));
      git(root, 'add', 'src');
      commitLedger(root);
      heldBecause(root, '2026-09-03', GONE);
      commitLedger(root);
      heldBecause(root, '2026-09-04', GONE);
      // What the text says to do.
      writeFileSync(join(root, 'src/keys.js'), 'export {};\n');
      git(root, 'add', 'src');
      commitLedger(root);
      allFixed(root, '2026-09-05');
      git(root, 'rm', '-q', 'src/keys.js');
      commitLedger(root);
      allFixed(root, '2026-09-06');
    });
  }

  it('in a shallow clone a deleted file is never said to be in no commit', () => {
    const root = assessed();
    git(root, 'rm', '-q', 'src/config.js');
    commitStaged(root, 'delete');
    const clone = join(dirname(root), 'clone');
    git(dirname(root), 'clone', '-q', '--no-local', '--depth', '1', root, clone);
    const { j } = status(clone, '2026-09-02', noVault(clone));
    assert.equal(j.counts.fixed, 0);
    const reasons = j.gaps.filter((g: any) => g.scanner === 'vault-guard').map((g: any) => g.reason);
    assert.deepEqual(reasons, [unknownMove('src/config.js')]);
  });

  it('an untracked path is written only when it carries a finding already in the ledger', () => {
    const root = assessed();
    writeFileSync(join(root, 'src/extra.js'), read(root, 'src/config.js'));
    const { status: code, j } = status(root, '2026-09-02', vaultAt(root, 'src/config.js', 'src/extra.js'));
    assert.equal(code, 2);
    for (const f of vgOf(j)) assert.equal(f.file, 'src/config.js');
    assert.ok(j.gaps.some((g: any) => g.reason === '3 finding(s) had no location inside the repository'));
    for (const name of ['baseline.json', 'ASSESSMENT.md']) assert.ok(!read(root, `.conductor-assess/${name}`).includes('extra.js'), name);
  });

  // The keys leave src/config.js for a file the ledger must not name.
  const neverWritten = (root: string, uri: string, name: string) => {
    writeFileSync(join(root, 'src/config.js'), read(root, 'src/config.js').split('\n').slice(3).join('\n'));
    const r = status(root, '2026-09-02', vaultAt(root, uri));
    assert.ok(r.j, r.stderr);
    for (const f of vgOf(r.j)) assert.equal(f.file, 'src/config.js');
    for (const file of ['baseline.json', 'ASSESSMENT.md']) assert.ok(!read(root, `.conductor-assess/${file}`).includes(name), file);
    return r;
  };

  it('a git-ignored path is never written, even when it would carry a finding in the ledger', () => {
    const root = assessed();
    writeFileSync(join(root, '.gitignore'), 'src/local-keys.js\n');
    writeFileSync(join(root, 'src/local-keys.js'), read(root, 'src/config.js'));
    neverWritten(root, 'src/local-keys.js', 'local-keys');
  });

  it('a path outside the repository is never written, reached by dots or through a symlink', () => {
    for (const uri of ['../away/away-keys.js', 'link/away-keys.js']) {
      const root = assessed();
      const away = join(dirname(root), 'away');
      mkdirSync(away);
      writeFileSync(join(away, 'away-keys.js'), read(root, 'src/config.js'));
      symlinkSync(away, join(root, 'link'));
      const { status: code, j } = neverWritten(root, uri, 'away-keys');
      assert.equal(code, 2, uri);
      assert.equal(j.counts.fixed, 0, uri);
    }
  });

  // A git that fails, or stops short, on one command and works otherwise.
  const brokenGit = (root: string, command: string, failure: string) => {
    const real = (process.env.PATH ?? '').split(delimiter).map((d) => join(d, 'git')).find((p) => isAbsolute(p) && existsSync(p))!;
    const dir = join(dirname(root), 'broken-git');
    mkdirSync(dir);
    writeFileSync(join(dir, 'git'), `#!/bin/sh\nfor a in "$@"; do\n  if [ "$a" = "${command}" ]; then ${failure}; fi\ndone\nexec '${real}' "$@"\n`);
    chmodSync(join(dir, 'git'), 0o755);
    return `${dir}${delimiter}${process.env.PATH}`;
  };
  for (const [name, command, failure] of [
    ['its comparison fails', 'diff', 'exit 128'],
    ['its comparison says rename detection was skipped', 'diff', 'echo "warning: exhaustive rename detection was skipped due to too many files." >&2; exit 0'],
    ['it cannot list the commits that changed the file', 'rev-list', 'exit 128'],
    ['it cannot say which commit last changed the ledger', '--max-count=1', 'exit 128'],
    ['it cannot say which files a commit holds', 'ls-tree', 'exit 128'],
    ['it cannot say what is in history', 'merge-base', 'exit 128'],
    ['it cannot hash the working tree', 'hash-object', 'exit 128'],
  ] as const) {
    it(`when ${name}, a stripped file is unverified, never fixed`, () => {
      const root = assessed();
      cutIntoKeys(root);
      commitTree(root, 'cut keys');
      firstSeenIn(root);
      commitLedger(root);
      strip(root);
      commitTree(root, 'strip');
      const broken = brokenGit(root, command, failure);
      heldBecause(root, '2026-09-03', GIT_FAILED, broken);
      // The same tree with a git that works: a real fix.
      git(root, 'checkout', '-q', '--', '.conductor-assess');
      allFixed(root, '2026-09-03');
    });
  }

  it('when git cannot finish a comparison, a deleted file is unverified, never fixed', () => {
    const root = assessed();
    cutIntoKeys(root);
    commitTree(root, 'cut keys');
    firstSeenIn(root);
    commitLedger(root);
    git(root, 'rm', '-q', 'src/keys.js');
    commitStaged(root, 'delete');
    heldBecause(root, '2026-09-03', GIT_FAILED, brokenGit(root, 'rev-list', 'exit 128'));
    git(root, 'checkout', '-q', '--', '.conductor-assess');
    allFixed(root, '2026-09-03');
  });

  // A branch with a commit of its own, so that the commit its check ran on is
  // not in the history of the main branch after a squash.
  const branchOff = (root: string) => {
    git(root, 'checkout', '-q', '-b', 'feature');
    writeFileSync(join(root, 'README.md'), 'feature\n');
    git(root, 'add', 'README.md');
    commitStaged(root, 'feature work');
  };

  for (const how of ['untracked', 'staged', 'edited into a committed file'] as const) {
    it(`a branch whose check first saw the keys ${how}, squash-merged, keeps a later vendor/ copy in view`, () => {
      const root = assessed();
      if (how === 'edited into a committed file') {
        writeFileSync(join(root, 'src/keys.js'), 'export {};\n');
        commitTree(root, 'stub');
        assert.equal(status(root, '2026-09-01', REPO1).j.counts.fixed, 0);
        commitLedger(root);
      }
      branchOff(root);
      cutIntoKeys(root);
      if (how === 'staged') git(root, 'add', 'src');
      firstSeenIn(root);
      git(root, 'add', 'src');
      commitLedger(root);
      git(root, 'checkout', '-q', '-');
      git(root, 'merge', '-q', '--squash', 'feature');
      commitStaged(root, 'squashed');
      git(root, 'branch', '-q', '-D', 'feature');
      vendorCopy(root);
      strip(root);
      commitTree(root, 'copy and strip');
      heldByVendorCopy(root, '2026-09-04');
    });
  }

  // The copy is committed before the newest check, so that check's commit
  // already holds it and only a commit from before the copy can show it.
  for (const how of ['untracked', 'staged'] as const) {
    it(`a branch whose check first saw the keys ${how}, squash-merged, keeps a vendor/ copy made before the next check in view`, () => {
      const root = assessed();
      branchOff(root);
      cutIntoKeys(root);
      if (how === 'staged') git(root, 'add', 'src');
      firstSeenIn(root);
      git(root, 'add', 'src');
      commitLedger(root);
      git(root, 'checkout', '-q', '-');
      git(root, 'merge', '-q', '--squash', 'feature');
      commitStaged(root, 'squashed');
      git(root, 'branch', '-q', '-D', 'feature');
      vendorCopy(root);
      commitTree(root, 'vendor copy');
      firstSeenIn(root, '2026-09-03');
      commitLedger(root);
      strip(root);
      commitTree(root, 'strip');
      heldByVendorCopy(root, '2026-09-04');
    });
  }

  // No recorded commit that holds the file is left, and no ledger commit: the
  // file's own commit on the main branch is what there is to compare with.
  it('a branch whose check saw the keys untracked, squash-merged, with the ledger outside the repository: a real fix is fixed', () => {
    const root = repo1();
    const out = join(dirname(root), 'out');
    assert.equal(cli(root, ['assess', '--date', '2026-09-01', '--out', out], { report: REPO1 }).status, 0);
    const check = (date: string, report: string) => JSON.parse(cli(root, ['status', '--date', date, '--format', 'json', '--out', out], { report }).stdout);
    branchOff(root);
    cutIntoKeys(root);
    assert.equal(check('2026-09-02', vaultAt(root, 'src/keys.js')).counts.fixed, 0);
    commitTree(root, 'cut keys');
    git(root, 'checkout', '-q', '-');
    git(root, 'merge', '-q', '--squash', 'feature');
    commitStaged(root, 'squashed');
    git(root, 'branch', '-q', '-D', 'feature');
    strip(root);
    commitTree(root, 'strip');
    const j = check('2026-09-03', noVault(root));
    assert.equal(j.counts.fixed, 3, JSON.stringify(j.gaps));
  });

  it('a ledger without fileSince: a vendor/ copy made between two checks of keys first seen staged stays in view', () => {
    const root = assessed();
    cutStaged(root);
    firstSeenIn(root);
    dropFileSince(root);
    commitLedger(root);
    vendorCopy(root);
    commitTree(root, 'vendor copy');
    firstSeenIn(root, '2026-09-03');
    commitLedger(root);
    strip(root);
    commitTree(root, 'strip');
    heldByVendorCopy(root, '2026-09-04');
  });

  // An older file had the path, was copied to vendor/ and deleted. Its copy
  // says nothing about the keys found there later. Without fileSince that
  // holds as long as a check ran between the two; when none did, nothing tells
  // the copies apart and the finding is held.
  for (const [name, between, since] of [
    ['with fileSince', false, true],
    ['without fileSince, a check between the two', true, false],
    ['without fileSince, no check between the two', false, false],
  ] as const) {
    const fixed = between || since;
    it(`a path an older, copied file had, ${name}: a real fix of new keys there is ${fixed ? 'fixed' : 'held by the older copy'}`, () => {
      const root = repo1();
      assert.notEqual(cli(root, ['assess', '--date', '2026-09-01'], { report: noVault(root) }).status, 2);
      commitLedger(root);
      const table = Array.from({ length: 80 }, (_, i) => `export const row${i} = 'table row ${i}';\n`).join('');
      writeFileSync(join(root, 'src/keys.js'), table);
      commitTree(root, 'older file');
      mkdirSync(join(root, 'vendor'));
      writeFileSync(join(root, 'vendor/tables.js'), table);
      commitTree(root, 'copy it');
      git(root, 'rm', '-q', 'src/keys.js');
      commitStaged(root, 'delete it');
      if (between) {
        assert.equal(status(root, '2026-09-02', noVault(root)).j.counts.fixed, 0);
        commitLedger(root);
      }
      cutStaged(root);
      firstSeenIn(root, '2026-09-03');
      if (!since) dropFileSince(root);
      commitLedger(root);
      strip(root);
      commitTree(root, 'strip');
      if (fixed) allFixed(root, '2026-09-04');
      else heldBecause(root, '2026-09-04', 'src/keys.js moved to vendor/tables.js, which vault-guard did not report');
    });
  }

  // The file was committed after the check that saw it and then left again.
  for (const how of ['untracked', 'staged'] as const) {
    for (const left of ['deleted', 'moved to vendor/', 'copied to vendor/ and deleted'] as const) {
      it(`keys first seen ${how}, committed after the ledger and then ${left}: ${left === 'deleted' ? 'fixed' : 'unverified, naming vendor/'}`, () => {
        const root = assessed();
        cutIntoKeys(root);
        if (how === 'staged') git(root, 'add', 'src');
        firstSeenIn(root);
        if (how === 'staged') git(root, 'reset', '-q', '--', 'src');
        commitLedger(root);
        commitTree(root, 'cut keys');
        if (left === 'moved to vendor/') {
          mkdirSync(join(root, 'vendor'));
          git(root, 'mv', 'src/keys.js', 'vendor/keys.js');
        } else {
          if (left !== 'deleted') {
            vendorCopy(root);
            commitTree(root, 'vendor copy');
          }
          git(root, 'rm', '-q', 'src/keys.js');
        }
        commitStaged(root, 'the file leaves');
        if (left === 'deleted') allFixed(root, '2026-09-04');
        else heldByVendorCopy(root, '2026-09-04');
      });
    }
  }

  // The keys were first seen on a branch that is merged only after the last
  // sighting. Commits that branch had before they were first seen come after
  // the last sighting in history, and hold an older file at the path.
  it('a commit from before the keys were first seen, merged in after the last sighting, does not vouch for their file', () => {
    const root = repo1();
    const out = join(dirname(root), 'out');
    assert.equal(cli(root, ['assess', '--date', '2026-09-01', '--out', out], { report: REPO1 }).status, 0);
    const check = (date: string, report: string) => JSON.parse(cli(root, ['status', '--date', date, '--format', 'json', '--out', out], { report }).stdout);
    branchOff(root);
    writeFileSync(join(root, 'src/keys.js'), 'export {};\n');
    commitTree(root, 'an older file');
    git(root, 'rm', '-q', 'src/keys.js');
    commitStaged(root, 'delete it');
    cutIntoKeys(root);
    assert.equal(check('2026-09-02', vaultAt(root, 'src/keys.js')).counts.fixed, 0);
    git(root, 'checkout', '-q', '-');
    assert.equal(check('2026-09-03', vaultAt(root, 'src/keys.js')).counts.fixed, 0);
    git(root, '-c', 'user.name=t', '-c', 'user.email=t@example.com', 'merge', '-q', '--no-ff', '-m', 'merge', 'feature');
    vendorCopy(root);
    strip(root);
    const j = check('2026-09-04', noVault(root));
    assert.equal(j.counts.fixed, 0);
    assert.deepEqual(j.gaps.map((g: any) => g.reason), [NO_BASE]);
  });

  // The file leaves after a check that saw the keys with the copy already
  // there, so the commit of the last sighting holds the copy and git sees no
  // move from it.
  const committedKeys = (since = true) => {
    const root = assessed();
    cutIntoKeys(root);
    commitTree(root, 'cut keys');
    firstSeenIn(root);
    if (!since) dropFileSince(root);
    commitLedger(root);
    return root;
  };
  const seenAgain = (root: string, date: string) => {
    firstSeenIn(root, date);
    commitLedger(root);
  };
  const deleteKeys = (root: string) => {
    git(root, 'rm', '-q', 'src/keys.js');
    commitStaged(root, 'delete');
  };
  for (const since of [true, false]) {
    for (const checks of [['2026-09-03'], ['2026-09-03', '2026-09-04']]) {
      it(`keys copied to vendor/, seen at ${checks.length} more check(s), then deleted, ${since ? 'with' : 'without'} fileSince: unverified until the copy goes too`, () => {
        const root = committedKeys(since);
        vendorCopy(root);
        commitTree(root, 'vendor copy');
        for (const date of checks) seenAgain(root, date);
        deleteKeys(root);
        heldByVendorCopy(root, '2026-09-05');
        commitLedger(root);
        git(root, 'rm', '-q', 'vendor/keys.js');
        commitStaged(root, 'delete the copy');
        allFixed(root, '2026-09-06');
      });
    }

    it(`keys there since the baseline, copied to vendor/, seen again, then deleted, ${since ? 'with' : 'without'} fileSince: unverified, naming vendor/`, () => {
      const root = assessed();
      if (!since) {
        dropFileSince(root);
        commitLedger(root);
      }
      mkdirSync(join(root, 'vendor'));
      writeFileSync(join(root, 'vendor/config.js'), read(root, 'src/config.js'));
      commitTree(root, 'vendor copy');
      assert.equal(status(root, '2026-09-02', REPO1).j.counts.fixed, 0);
      commitLedger(root);
      git(root, 'rm', '-q', 'src/config.js');
      commitStaged(root, 'delete');
      heldBecause(root, '2026-09-03', 'src/config.js moved to vendor/config.js, which vault-guard did not report');
    });

    it(`keys deleted after three checks, no copy anywhere, ${since ? 'with' : 'without'} fileSince: fixed`, () => {
      const root = committedKeys(since);
      seenAgain(root, '2026-09-03');
      seenAgain(root, '2026-09-04');
      deleteKeys(root);
      allFixed(root, '2026-09-05');
    });
  }

  it('keys copied to vendor/, seen again, then replaced by a different file at the same path: unverified, naming vendor/', () => {
    const root = committedKeys();
    vendorCopy(root);
    commitTree(root, 'vendor copy');
    seenAgain(root, '2026-09-03');
    writeFileSync(join(root, 'src/keys.js'), Array.from({ length: 40 }, (_, i) => `// unrelated text ${i}\n`).join(''));
    commitTree(root, 'another file');
    heldByVendorCopy(root, '2026-09-04');
  });

  it('keys moved to vendor/ with a check in between stay unverified, naming vendor/', () => {
    const root = committedKeys();
    seenAgain(root, '2026-09-03');
    mkdirSync(join(root, 'vendor'));
    git(root, 'mv', 'src/keys.js', 'vendor/keys.js');
    commitStaged(root, 'move');
    heldByVendorCopy(root, '2026-09-04');
    commitLedger(root);
    heldByVendorCopy(root, '2026-09-05');
  });

  // vault-guard read the example file at the check that still saw the keys and
  // reported nothing in it: its own verdict, as for a file that is still there.
  for (const edited of [false, true]) {
    it(`keys deleted after a check that saw a placeholder copy in a scanned path${edited ? ', the file edited before that copy' : ''}: fixed`, () => {
      const root = committedKeys();
      if (edited) {
        writeFileSync(join(root, 'src/keys.js'), `${read(root, 'src/keys.js')}// one more line\n`);
        commitTree(root, 'edit');
      }
      const lines = read(root, 'src/keys.js').split('\n');
      writeFileSync(join(root, 'src/keys.example.js'), lines.map((l, i) => (i < 3 ? `export const key${i} = 'placeholder';` : l)).join('\n'));
      commitTree(root, 'example');
      seenAgain(root, '2026-09-03');
      deleteKeys(root);
      allFixed(root, '2026-09-04');
    });
  }

  // No check that saw the keys has read the new path, so its silence there is
  // not a verdict on a copy it knew: a rename is followed wherever it lands.
  it('keys first seen untracked, committed, then moved to a scanned path: unverified, naming that path', () => {
    const root = assessed();
    cutIntoKeys(root);
    firstSeenIn(root);
    commitLedger(root);
    commitTree(root, 'cut keys');
    git(root, 'mv', 'src/keys.js', 'src/other.js');
    commitStaged(root, 'move');
    heldBecause(root, '2026-09-04', 'src/keys.js moved to src/other.js, which vault-guard did not report');
  });

  it('keys copied to vendor/ and to a scanned path, seen again, then deleted: unverified, naming vendor/', () => {
    const root = committedKeys();
    vendorCopy(root);
    writeFileSync(join(root, 'zz.js'), read(root, 'src/keys.js'));
    git(root, 'add', 'zz.js');
    commitTree(root, 'two copies');
    seenAgain(root, '2026-09-03');
    deleteKeys(root);
    heldByVendorCopy(root, '2026-09-04');
  });

  // Only commits from before the file the gate read hold the path, so its
  // deletion stays unverified, and the text has to say what clears it.
  it('keys never committed at a path an older file had, deleted, are unverified, and doing what the gap text says clears it', () => {
    const root = assessed();
    writeFileSync(join(root, 'src/keys.js'), 'export {};\n');
    commitTree(root, 'an older file');
    git(root, 'rm', '-q', 'src/keys.js');
    commitStaged(root, 'delete it');
    cutIntoKeys(root);
    firstSeenIn(root);
    commitLedger(root);
    rmSync(join(root, 'src/keys.js'));
    heldBecause(root, '2026-09-04', unknownMove('src/keys.js'));
    writeFileSync(join(root, 'src/keys.js'), 'export {};\n');
    git(root, 'add', 'src');
    commitLedger(root);
    allFixed(root, '2026-09-05');
    git(root, 'rm', '-q', 'src/keys.js');
    commitLedger(root);
    allFixed(root, '2026-09-06');
  });

  // An unrelated file had the path and was deleted before the keys were put
  // there. Commits that hold it say nothing about the file the gate read.
  for (const checked of [false, true]) {
    for (const left of ['copied and stripped', 'moved'] as const) {
      it(`keys never committed at a path an older file had${checked ? ' at an earlier check' : ''}, ${left}, are not fixed`, () => {
        const root = assessed();
        writeFileSync(join(root, 'src/keys.js'), Array.from({ length: 40 }, (_, i) => `// unrelated text ${i}\n`).join(''));
        commitTree(root, 'an unrelated file');
        if (checked) {
          assert.equal(status(root, '2026-09-01', REPO1).j.counts.fixed, 0);
          commitLedger(root);
        }
        git(root, 'rm', '-q', 'src/keys.js');
        commitStaged(root, 'delete it');
        cutIntoKeys(root);
        firstSeenIn(root);
        commitLedger(root);
        vendorCopy(root);
        if (left === 'moved') rmSync(join(root, 'src/keys.js'));
        else strip(root);
        heldBecause(root, '2026-09-03', left === 'moved' ? unknownMove('src/keys.js') : NO_BASE);
      });
    }
  }

  it('a signed ledger commit with log.showSignature on: a real fix is fixed, and no signature program starts', () => {
    const root = assessed();
    cutIntoKeys(root);
    commitTree(root, 'cut keys');
    firstSeenIn(root);
    // A stand-in for gpg that signs anything and records being asked to verify.
    const asked = join(dirname(root), 'verify-asked');
    const gpg = join(dirname(root), 'gpg.sh');
    writeFileSync(
      gpg,
      `#!/bin/sh\ncase "$*" in *--verify*) : > '${asked}'; echo 'gpg: signature made by a test' >&2; printf '\\n[GNUPG:] GOODSIG 0 t\\n'; exit 0;; esac\ncat > /dev/null\nprintf '\\n[GNUPG:] SIG_CREATED \\n' >&2\nprintf -- '-----BEGIN PGP SIGNATURE-----\\n\\nx\\n-----END PGP SIGNATURE-----\\n'\n`,
    );
    chmodSync(gpg, 0o755);
    git(root, 'config', 'gpg.program', gpg);
    git(root, 'config', 'commit.gpgsign', 'true');
    git(root, 'config', 'log.showSignature', 'true');
    commitLedger(root);
    const shown = spawnSync('git', ['log', '-1', '--format=%H'], { cwd: root, encoding: 'utf8' });
    assert.match(shown.stdout + shown.stderr, /signature made by a test/, 'the ledger commit is signed and log shows it');
    rmSync(asked);
    strip(root);
    commitTree(root, 'strip');
    allFixed(root, '2026-09-04');
    assert.equal(existsSync(asked), false);
  });

  it('two branches that add the same file, one with the vendor/ copy, merged: the copy stays in view', () => {
    const root = assessed();
    cutIntoKeys(root);
    firstSeenIn(root);
    commitLedger(root);
    git(root, 'checkout', '-q', '-b', 'alone');
    commitTree(root, 'the file alone');
    git(root, 'checkout', '-q', '-b', 'both', 'HEAD~1');
    git(root, 'checkout', '-q', 'alone', '--', 'src');
    vendorCopy(root);
    commitTree(root, 'the file and a copy');
    git(root, '-c', 'user.name=t', '-c', 'user.email=t@example.com', 'merge', '-q', '--no-ff', '-m', 'merge', 'alone');
    strip(root);
    commitTree(root, 'strip');
    heldByVendorCopy(root, '2026-09-04');
  });

  const ignoresCase = (() => {
    const dir = fresh();
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, 'case-probe'), '');
    return existsSync(join(dir, 'CASE-PROBE'));
  })();
  it('a rename that changes only case, into vendor/, is a move', { skip: ignoresCase ? false : 'needs a file system that ignores case' }, () => {
    const root = assessed();
    cutIntoKeys(root);
    mkdirSync(join(root, 'Vendor'));
    renameSync(join(root, 'src/keys.js'), join(root, 'Vendor/keys.js'));
    git(root, 'add', '-A', '-f', 'src', 'Vendor');
    commitStaged(root, 'cut keys');
    assert.equal(status(root, '2026-09-02', vaultAt(root, 'Vendor/keys.js')).j.counts.fixed, 0);
    commitLedger(root);
    git(root, 'mv', 'Vendor', 'between');
    git(root, 'mv', 'between', 'vendor');
    commitStaged(root, 'case only');
    heldBecause(root, '2026-09-03', 'Vendor/keys.js moved to vendor/keys.js, which vault-guard did not report');
  });

  it('an untracked file that already held the same keys at the baseline never carries a finding, and is never named', () => {
    const root = repo1();
    writeFileSync(join(root, 'src/extra.js'), read(root, 'src/config.js'));
    const both = vaultAt(root, 'src/config.js', 'src/extra.js');
    assert.equal(cli(root, ['assess', '--date', '2026-09-01'], { report: both }).status, 2);
    commitLedger(root);
    writeFileSync(join(root, 'src/config.js'), read(root, 'src/config.js').split('\n').slice(3).join('\n'));
    git(root, 'add', 'src/config.js');
    commitStaged(root, 'strip');
    const { j } = status(root, '2026-09-02', vaultAt(root, 'src/extra.js'));
    for (const f of vgOf(j)) assert.equal(f.file, 'src/config.js');
    for (const name of ['baseline.json', 'ASSESSMENT.md']) assert.ok(!read(root, `.conductor-assess/${name}`).includes('extra.js'), name);
  });

  it('a true merge commit that brings the file in keeps a later vendor/ copy in view, and a real fix is fixed', () => {
    for (const copied of [true, false]) {
      const root = assessed();
      git(root, 'checkout', '-q', '-b', 'feature');
      cutStaged(root);
      firstSeenIn(root);
      git(root, 'reset', '-q', '--', 'src');
      commitLedger(root);
      commitTree(root, 'cut keys');
      git(root, 'checkout', '-q', '-');
      writeFileSync(join(root, 'README.md'), 'main\n');
      git(root, 'add', 'README.md');
      commitStaged(root, 'main work');
      git(root, '-c', 'user.name=t', '-c', 'user.email=t@example.com', 'merge', '-q', '--no-ff', '-m', 'merge', 'feature');
      if (copied) vendorCopy(root);
      strip(root);
      commitTree(root, 'strip');
      if (copied) heldByVendorCopy(root, '2026-09-04');
      else allFixed(root, '2026-09-04');
    }
  });

  it('history rewritten and collected, so that fileSince is gone, keeps a later vendor/ copy of keys first seen uncommitted in view', () => {
    const root = assessed();
    writeFileSync(join(root, 'src/keys.js'), 'export {};\n');
    commitTree(root, 'stub');
    assert.equal(status(root, '2026-09-01', REPO1).j.counts.fixed, 0);
    commitLedger(root);
    const keep = spawnSync('git', ['rev-parse', 'HEAD'], { cwd: root, encoding: 'utf8' }).stdout.trim();
    writeFileSync(join(root, 'README.md'), 'work\n');
    git(root, 'add', 'README.md');
    commitStaged(root, 'work');
    cutIntoKeys(root);
    firstSeenIn(root);
    const since = ledger(root).findings.find((f: any) => f.file === 'src/keys.js').fileSince;
    git(root, 'add', 'src');
    commitLedger(root);
    git(root, 'reset', '-q', '--soft', keep);
    commitStaged(root, 'rewritten');
    git(root, 'reflog', 'expire', '--expire=now', '--all');
    git(root, 'gc', '-q', '--prune=now');
    assert.notEqual(spawnSync('git', ['cat-file', '-e', since], { cwd: root }).status, 0);
    vendorCopy(root);
    strip(root);
    commitTree(root, 'copy and strip');
    heldByVendorCopy(root, '2026-09-04');
  });

  // KNOWN LIMIT, pinned: these read as fixed although vendor/keys.js holds the
  // keys. No commit holds the keys in src/keys.js without the copy beside
  // them, so git has nothing to show the copy from. README, "What this cannot
  // see": a copy or a move made before the keys' first commit in that file, or
  // in the same commit. A change that makes one of these unverified is an
  // improvement: update the README with it.
  it('known limit: a vendor/ copy in the same commit as the first commit of the file reads as fixed', () => {
    const root = assessed();
    cutStaged(root);
    firstSeenIn(root);
    vendorCopy(root);
    git(root, 'add', '-f', 'vendor');
    commitLedger(root);
    strip(root);
    commitTree(root, 'strip');
    allFixed(root, '2026-09-04');
  });

  // KNOWN LIMIT, pinned: see above and README, "What this cannot see".
  it('known limit: a vendor/ copy in the same commit as the first commit of the file, which is then deleted, reads as fixed', () => {
    const root = assessed();
    cutIntoKeys(root);
    firstSeenIn(root);
    commitLedger(root);
    vendorCopy(root);
    commitTree(root, 'the file and a copy');
    git(root, 'rm', '-q', 'src/keys.js');
    commitStaged(root, 'delete');
    allFixed(root, '2026-09-04');
  });

  // KNOWN LIMIT, pinned: see above and README, "What this cannot see".
  it('known limit: a file copied and stripped before its first commit reads as fixed once committed', () => {
    const root = assessed();
    cutStaged(root);
    firstSeenIn(root);
    vendorCopy(root);
    strip(root);
    git(root, 'add', '-f', 'src', 'vendor');
    commitLedger(root);
    allFixed(root, '2026-09-04');
  });

  // KNOWN LIMIT, pinned: see above and README, "What this cannot see". The
  // check before the commit does hold it back.
  it('known limit: an untracked file copied and stripped is unverified, then reads as fixed once committed', () => {
    const root = assessed();
    cutIntoKeys(root);
    firstSeenIn(root);
    commitLedger(root);
    vendorCopy(root);
    strip(root);
    heldBecause(root, '2026-09-03', NO_BASE);
    commitLedger(root);
    commitTree(root, 'copy and stripped file');
    allFixed(root, '2026-09-04');
  });

  // KNOWN LIMIT, pinned: see above and README, "What this cannot see". The
  // commit git compares with holds the file as it was before the keys.
  it('known limit: keys edited into a committed file that is moved before they are committed read as fixed', () => {
    const root = assessed();
    cutIntoStub(root);
    firstSeenIn(root);
    commitLedger(root);
    mkdirSync(join(root, 'vendor'));
    renameSync(join(root, 'src/keys.js'), join(root, 'vendor/keys.js'));
    commitTree(root, 'move');
    allFixed(root, '2026-09-04');
  });

  it('a finding whose file git records as renamed keeps the vendor/ copy of the new file in view once that is stripped', () => {
    const root = assessed();
    git(root, 'mv', 'src/config.js', 'src/keys.js');
    commitTree(root, 'rename');
    seenInKeys(root, '2026-09-02');
    vendorCopy(root);
    commitTree(root, 'vendor copy');
    seenInKeys(root, '2026-09-03');
    strip(root);
    commitTree(root, 'strip');
    heldByVendorCopy(root, '2026-09-04');
  });

  it('a finding moved into a file git does not record as renamed keeps the vendor/ copy of that file in view once it is stripped', () => {
    const root = assessed();
    cutIntoKeys(root);
    commitTree(root, 'cut the keys out');
    seenInKeys(root, '2026-09-02');
    vendorCopy(root);
    commitTree(root, 'vendor copy');
    seenInKeys(root, '2026-09-03');
    strip(root);
    commitTree(root, 'strip');
    heldByVendorCopy(root, '2026-09-04');
  });

  // The oldest commit that holds the path holds another file there, too unlike
  // the one copied for git to see the copy from it. The commit that last saw
  // the finding does show it.
  it('a finding moved into a path that held a different file keeps a copy made after the last sighting in view', () => {
    const root = assessed();
    writeFileSync(join(root, 'src/keys.js'), 'export {};\n');
    commitTree(root, 'an empty module');
    assert.equal(status(root, '2026-09-02', REPO1).j.counts.fixed, 0);
    commitLedger(root);
    cutIntoKeys(root);
    commitTree(root, 'cut the keys out');
    seenInKeys(root, '2026-09-03');
    vendorCopy(root);
    strip(root);
    commitTree(root, 'copy and strip');
    heldByVendorCopy(root, '2026-09-04');
  });

  it('with a second check on the baseline day after the copy, copies still come from the earliest base', () => {
    const root = assessed();
    const text = read(root, 'src/config.js');
    mkdirSync(join(root, 'vendor'));
    writeFileSync(join(root, 'vendor/config.js'), text);
    git(root, 'add', 'vendor');
    git(root, '-c', 'user.name=t', '-c', 'user.email=t@example.com', 'commit', '-q', '-m', 'vendor copy');
    assert.equal(status(root, '2026-09-01', REPO1).j.counts.fixed, 0);
    commitLedger(root);
    writeFileSync(join(root, 'src/config.js'), text.split('\n').map((l, i) => (i < 3 ? `export const key${i} = process.env.KEY_${i};` : l)).join('\n'));
    git(root, 'add', 'src');
    git(root, '-c', 'user.name=t', '-c', 'user.email=t@example.com', 'commit', '-q', '-m', 'strip src');
    const later = status(root, '2026-10-28', noVault(root));
    assert.equal(later.status, 2);
    assert.equal(later.j.counts.fixed, 0);
  });

  it('when the move and the ledger land in one squash, the ledger commit is no base and the move stays unverified', () => {
    const root = assessed();
    assert.notEqual(status(root, '2026-10-27', REPO1).status, 2);
    commitLedger(root);
    const first = spawnSync('git', ['rev-list', '--max-parents=0', 'HEAD'], { cwd: root, encoding: 'utf8' }).stdout.trim();
    mkdirSync(join(root, 'vendor'));
    git(root, 'mv', 'src/config.js', 'vendor/config.js');
    git(root, 'reset', '-q', '--soft', first);
    git(root, '-c', 'user.name=t', '-c', 'user.email=t@example.com', 'commit', '-q', '--amend', '-m', 'squashed, with the move');
    git(root, 'reflog', 'expire', '--expire=now', '--all');
    git(root, 'gc', '-q', '--prune=now');
    const { status: code, j } = status(root, '2026-10-28', noVault(root));
    assert.equal(code, 2);
    assert.equal(j.counts.fixed, 0);
    for (const f of vgOf(j)) assert.equal(f.unverified, true);
  });

  it('a squash-merged branch check does not leave a base that already lacks the moved file', () => {
    const root = assessed();
    assert.notEqual(status(root, '2026-10-27', REPO1).status, 2);
    commitLedger(root);
    const main = spawnSync('git', ['rev-parse', '--abbrev-ref', 'HEAD'], { cwd: root, encoding: 'utf8' }).stdout.trim();
    git(root, 'checkout', '-q', '-b', 'feature');
    writeFileSync(join(root, 'README.md'), 'feature\n');
    git(root, 'add', 'README.md');
    git(root, '-c', 'user.name=t', '-c', 'user.email=t@example.com', 'commit', '-q', '-m', 'feature work');
    assert.notEqual(status(root, '2026-10-27', REPO1).status, 2);
    commitLedger(root);
    git(root, 'checkout', '-q', main);
    git(root, 'merge', '-q', '--squash', 'feature');
    git(root, '-c', 'user.name=t', '-c', 'user.email=t@example.com', 'commit', '-q', '-m', 'squash feature');
    git(root, 'branch', '-q', '-D', 'feature');
    git(root, 'reflog', 'expire', '--expire=now', '--all');
    git(root, 'gc', '-q', '--prune=now');
    mkdirSync(join(root, 'vendor'));
    git(root, 'mv', 'src/config.js', 'vendor/config.js');
    git(root, '-c', 'user.name=t', '-c', 'user.email=t@example.com', 'commit', '-q', '-m', 'vendor the config');
    const first = status(root, '2026-10-28', noVault(root));
    assert.equal(first.status, 2);
    assert.equal(first.j.counts.fixed, 0);
    commitLedger(root);
    const later = status(root, '2026-10-29', noVault(root));
    assert.equal(later.status, 2, JSON.stringify(later.j?.counts));
    assert.equal(later.j.counts.fixed, 0);
    for (const f of vgOf(later.j)) assert.equal(f.unverified, true);
  });

  it('a copy from a path that held a stub when first checked stays unverified after the keys leave', () => {
    const root = assessed();
    const text = read(root, 'src/config.js');
    writeFileSync(join(root, 'src/keys.js'), "export const stub = true;\n");
    git(root, 'add', 'src/keys.js');
    git(root, '-c', 'user.name=t', '-c', 'user.email=t@example.com', 'commit', '-q', '-m', 'stub');
    assert.notEqual(status(root, '2026-10-27', REPO1).status, 2);
    commitLedger(root);
    writeFileSync(join(root, 'src/keys.js'), text.split('\n').slice(0, 3).join('\n') + '\n');
    writeFileSync(join(root, 'src/config.js'), text.split('\n').slice(3).join('\n'));
    git(root, 'add', 'src');
    git(root, '-c', 'user.name=t', '-c', 'user.email=t@example.com', 'commit', '-q', '-m', 'cut keys');
    const seen = status(root, '2026-10-28', vaultAt(root, 'src/keys.js'));
    assert.equal(seen.j.counts.fixed, 0);
    for (const f of vgOf(seen.j)) assert.equal(f.file, 'src/keys.js');
    commitLedger(root);
    mkdirSync(join(root, 'vendor'));
    writeFileSync(join(root, 'vendor/keys.js'), read(root, 'src/keys.js'));
    git(root, 'add', 'vendor');
    git(root, '-c', 'user.name=t', '-c', 'user.email=t@example.com', 'commit', '-q', '-m', 'vendor copy');
    assert.equal(status(root, '2026-10-29', vaultAt(root, 'src/keys.js')).j.counts.fixed, 0);
    commitLedger(root);
    writeFileSync(join(root, 'src/keys.js'), "export const key0 = process.env.KEY_0;\nexport const key1 = process.env.KEY_1;\nexport const key2 = process.env.KEY_2;\n");
    git(root, 'add', 'src/keys.js');
    git(root, '-c', 'user.name=t', '-c', 'user.email=t@example.com', 'commit', '-q', '-m', 'strip keys');
    const later = status(root, '2026-10-30', noVault(root));
    assert.equal(later.status, 2, JSON.stringify(later.j));
    assert.equal(later.j.counts.fixed, 0);
    assert.equal(vgOf(later.j).length, 3);
    for (const f of vgOf(later.j)) assert.equal(f.unverified, true);
    assert.ok(later.j.gaps.some((g: any) => g.reason === 'src/keys.js moved to vendor/keys.js, which vault-guard did not report'));
  });

  it('a real fix after an unrelated module was copied away is fixed, not held by that copy', () => {
    const root = assessed();
    const text = read(root, 'src/config.js');
    const unrelated = Array.from({ length: 80 }, (_, i) => `export const row${i} = 'table row ${i}';\n`).join('');
    writeFileSync(join(root, 'src/keys.js'), unrelated);
    git(root, 'add', 'src/keys.js');
    git(root, '-c', 'user.name=t', '-c', 'user.email=t@example.com', 'commit', '-q', '-m', 'unrelated module');
    // Dated on the baseline day so this check is on or before firstSeen: a
    // later date is skipped by the earliest-base copy reader, and the finding
    // then reads as fixed instead of being held by vendor/tables.js.
    assert.notEqual(status(root, '2026-09-01', REPO1).status, 2);
    commitLedger(root);
    mkdirSync(join(root, 'vendor'));
    writeFileSync(join(root, 'vendor/tables.js'), unrelated);
    writeFileSync(join(root, 'src/keys.js'), text.split('\n').slice(0, 3).join('\n') + '\n');
    writeFileSync(join(root, 'src/config.js'), text.split('\n').slice(3).join('\n'));
    git(root, 'add', 'src', 'vendor');
    git(root, '-c', 'user.name=t', '-c', 'user.email=t@example.com', 'commit', '-q', '-m', 'copy module and cut keys');
    const seen = status(root, '2026-10-28', vaultAt(root, 'src/keys.js'));
    assert.equal(seen.j.counts.fixed, 0);
    for (const f of vgOf(seen.j)) assert.equal(f.file, 'src/keys.js');
    commitLedger(root);
    writeFileSync(join(root, 'src/keys.js'), "export const key0 = process.env.KEY_0;\nexport const key1 = process.env.KEY_1;\nexport const key2 = process.env.KEY_2;\n");
    git(root, 'add', 'src/keys.js');
    git(root, '-c', 'user.name=t', '-c', 'user.email=t@example.com', 'commit', '-q', '-m', 'strip keys');
    const later = status(root, '2026-10-29', noVault(root));
    // repo1 still has overdue gitleaks and osv-scanner findings after the
    // vault-guard keys are gone, so status exits 1, not 0.
    assert.equal(later.status, 1, JSON.stringify(later.j));
    assert.equal(later.j.counts.fixed, 3);
    for (const f of vgOf(later.j)) assert.equal(f.status, 'fixed');
    assert.equal(later.j.gaps.some((g: any) => String(g.reason).includes('vendor/tables.js')), false);
  });
});

// vault-guard reports no scanned-file list, and this tool
// hashes its control files without parsing them, so it cannot tell whether an
// ignore entry or a baseline entry covers a copy's destination. With any
// vault-guard control file present, a copy git records is followed wherever
// it lands, as a rename already is.
describe('copies of a vault-guard finding with a control file present', () => {
  const resultsOf = (log: any, name: string) => runOf(log, name).results;
  const commitAll = (root: string, message: string) => {
    git(root, 'add', '-A', '-f', '.');
    git(root, '-c', 'user.name=t', '-c', 'user.email=t@example.com', 'commit', '-q', '-m', message);
  };
  const status = (root: string, date: string, report: string) => {
    const r = cli(root, ['status', '--date', date, '--format', 'json'], { report });
    return { ...r, j: r.stdout ? JSON.parse(r.stdout) : null };
  };
  const vgOf = (j: any) => j.findings.filter((f: any) => f.rule.startsWith('vault-guard/'));
  // repo1 with a vault-guard control file committed before the baseline.
  const configured = (name: string, text: string) => {
    const root = repo1();
    writeFileSync(join(root, name), text);
    commitAll(root, 'vault-guard control file');
    assert.equal(cli(root, ['assess', '--date', '2026-09-01'], { report: REPO1 }).status, 0);
    commitAll(root, 'ledger');
    return root;
  };
  // A scratch move: the keys copied whole into local/config.js, the
  // original rewritten to re-export them, both committed (git: C100).
  const copyToLocal = (root: string) => {
    mkdirSync(join(root, 'local'));
    writeFileSync(join(root, 'local/config.js'), read(root, 'src/config.js'));
    writeFileSync(join(root, 'src/config.js'), "export { awsKey, awsSecret, stripeKey } from '../local/config.js';\n");
    commitAll(root, 'keys to local');
  };
  // vault-guard reports nothing (its ignore covers local/**); gitleaks still
  // reports the old commit and, as gitleaks does, the same keys at the copy's
  // commit as three new findings dated today.
  const afterCopy = (root: string) =>
    variant(root, (log) => {
      resultsOf(log, 'vault-guard').length = 0;
      const gl = runOf(log, 'gitleaks');
      const fresh = '1111111111111111111111111111111111111111';
      gl.results = [
        ...gl.results,
        ...gl.results.map((r: any) => {
          const c = structuredClone(r);
          const line = c.locations[0].physicalLocation.region.startLine;
          const rule = c.ruleId.slice('gitleaks/'.length);
          c.properties.details.commit = fresh;
          c.partialFingerprints['gitleaks/v1'] = `${fresh}:local/config.js:${rule}:${line}`;
          c.locations[0].physicalLocation.artifactLocation.uri = 'local/config.js';
          return c;
        }),
      ];
    }, REPO1);

  it('a copy into a path an unchanged .vault-guard.json ignores keeps the keys open and the overdue count, exit 2', () => {
    const root = configured('.vault-guard.json', '{"ignore":{"paths":["local/**"]}}\n');
    // What the same date reads with nothing moved: the control count.
    const control = status(root, '2026-09-20', REPO1);
    assert.equal(control.status, 1);
    git(root, 'checkout', '-q', '--', '.conductor-assess');
    copyToLocal(root);
    const { status: code, j } = status(root, '2026-09-20', afterCopy(root));
    assert.equal(code, 2, JSON.stringify(j?.counts));
    assert.equal(j.counts.fixed, 0);
    const vg = vgOf(j);
    assert.equal(vg.length, 3);
    for (const f of vg) {
      assert.equal(f.unverified, true);
      assert.equal(f.file, 'src/config.js');
    }
    assert.ok(j.gaps.some((g: any) => g.reason === 'src/config.js moved to local/config.js, which vault-guard did not report'), JSON.stringify(j.gaps));
    // gitleaks re-dates the copy as three new findings; the vault-guard ones
    // keep their dates, so the overdue count does not fall.
    const fresh = j.findings.filter((f: any) => f.rule.startsWith('gitleaks/') && f.file === 'local/config.js');
    assert.equal(fresh.length, 3);
    assert.equal(j.counts.new, 3);
    assert.equal(j.counts.overdue, control.j.counts.overdue);
  });

  for (const [name, text] of [
    ['.vault-guard.local.json', '{"ignore":{"paths":["local/**"]}}\n'],
    ['.vault-guard.baseline.json', '{"version":1,"fingerprints":[]}\n'],
    ['src/.vault-guard.json', '{"ignore":{"paths":["../local/**"]}}\n'],
  ] as const) {
    it(`the same copy with only ${name} present is unverified, not fixed`, () => {
      const root = configured(name, text);
      copyToLocal(root);
      const { status: code, j } = status(root, '2026-09-20', afterCopy(root));
      assert.equal(code, 2);
      assert.equal(j.counts.fixed, 0);
      for (const f of vgOf(j)) assert.equal(f.unverified, true);
    });
  }

  // A recorded check head dated after the finding's last sighting is no
  // base. The finding is seen at a branch check that a squash merge later
  // collects; on main the file is moved under vendor/ and an unrelated file
  // takes its path, at a check where vault-guard did not run; then that file
  // is removed. The later head holds a file at the path, but not the finding's
  // file, and comparing against it would read the removal as a fix.
  it('a check head dated after the last sighting is never a base, so a move behind a replaced file stays unverified', () => {
    const root = repo1();
    assert.equal(cli(root, ['assess', '--date', '2026-09-01'], { report: REPO1 }).status, 0);
    commitAll(root, 'ledger');
    const main = spawnSync('git', ['rev-parse', '--abbrev-ref', 'HEAD'], { cwd: root, encoding: 'utf8' }).stdout.trim();
    git(root, 'checkout', '-q', '-b', 'feature');
    writeFileSync(join(root, 'README.md'), 'feature\n');
    commitAll(root, 'feature work');
    assert.notEqual(status(root, '2026-09-10', REPO1).status, 2);
    commitAll(root, 'ledger on feature');
    git(root, 'checkout', '-q', main);
    git(root, 'merge', '-q', '--squash', 'feature');
    commitAll(root, 'squash feature');
    git(root, 'branch', '-q', '-D', 'feature');
    git(root, 'reflog', 'expire', '--expire=now', '--all');
    git(root, 'gc', '-q', '--prune=now');
    mkdirSync(join(root, 'vendor'));
    git(root, 'mv', 'src/config.js', 'vendor/config.js');
    writeFileSync(join(root, 'src/config.js'), Array.from({ length: 40 }, (_, i) => `// unrelated text ${i}\n`).join(''));
    commitAll(root, 'vendor the keys, new config');
    const noRun = variant(root, (log) => (log.runs = log.runs.filter((r: any) => r.tool.driver.name !== 'vault-guard')), REPO1);
    const middle = status(root, '2026-09-20', noRun);
    assert.equal(middle.status, 2);
    assert.equal(middle.j.counts.fixed, 0);
    commitAll(root, 'ledger');
    git(root, 'rm', '-q', 'src/config.js');
    commitAll(root, 'drop the new config');
    const { status: code, j } = status(root, '2026-09-25', variant(root, (log) => (resultsOf(log, 'vault-guard').length = 0), REPO1));
    assert.equal(code, 2, JSON.stringify(j?.counts));
    assert.equal(j.counts.fixed, 0);
    for (const f of vgOf(j)) assert.equal(f.unverified, true);
    assert.ok(j.gaps.some((g: any) => g.reason === 'src/config.js moved to vendor/config.js, which vault-guard did not report'), JSON.stringify(j.gaps));
  });

  // The same move, then history flattened into one orphan
  // commit, so no recorded check head survives and only the ledger commit is
  // left. That commit holds the ledger of the 2026-09-20 check, after the last
  // sighting, and the unrelated file at the old path; it is no base either.
  it('ledger fallback: the ledger commit is dated by its last check, so a flattened history leaves the move unverified', () => {
    const root = repo1();
    assert.equal(cli(root, ['assess', '--date', '2026-09-01'], { report: REPO1 }).status, 0);
    commitAll(root, 'ledger');
    assert.notEqual(status(root, '2026-09-10', REPO1).status, 2);
    commitAll(root, 'ledger');
    mkdirSync(join(root, 'vendor'));
    git(root, 'mv', 'src/config.js', 'vendor/config.js');
    writeFileSync(join(root, 'src/config.js'), Array.from({ length: 40 }, (_, i) => `// unrelated text ${i}\n`).join(''));
    commitAll(root, 'vendor the keys, new config');
    const noRun = variant(root, (log) => (log.runs = log.runs.filter((r: any) => r.tool.driver.name !== 'vault-guard')), REPO1);
    assert.equal(status(root, '2026-09-20', noRun).status, 2);
    commitAll(root, 'ledger');
    const main = spawnSync('git', ['rev-parse', '--abbrev-ref', 'HEAD'], { cwd: root, encoding: 'utf8' }).stdout.trim();
    git(root, 'checkout', '-q', '--orphan', 'flat');
    commitAll(root, 'flattened');
    git(root, 'branch', '-q', '-D', main);
    git(root, 'branch', '-q', '-m', main);
    git(root, 'reflog', 'expire', '--expire=now', '--all');
    git(root, 'gc', '-q', '--prune=now');
    git(root, 'rm', '-q', 'src/config.js');
    commitAll(root, 'drop the new config');
    const { status: code, j } = status(root, '2026-09-25', variant(root, (log) => (resultsOf(log, 'vault-guard').length = 0), REPO1));
    assert.equal(code, 2, JSON.stringify(j?.counts));
    assert.equal(j.counts.fixed, 0);
    for (const f of vgOf(j)) assert.equal(f.unverified, true);
  });

  // In a partial clone, git would fetch a missing object through the
  // remote's transport (here a marker-writing upload-pack) the moment a
  // recorded commit's file is looked at, by this tool or by a gate (gitleaks
  // reads history). So status, and assess when it runs conductor, refuse a
  // partial clone before anything runs.
  const partialClone = () => {
    const src = repo1();
    assert.equal(cli(src, ['assess', '--date', '2026-09-01'], { report: REPO1 }).status, 0);
    commitAll(src, 'ledger');
    // A check recorded on a branch that is squashed away: its head is not in
    // the clone, so asking git about it would fetch.
    const main = spawnSync('git', ['rev-parse', '--abbrev-ref', 'HEAD'], { cwd: src, encoding: 'utf8' }).stdout.trim();
    git(src, 'checkout', '-q', '-b', 'side');
    writeFileSync(join(src, 'README.md'), 'side\n');
    commitAll(src, 'side work');
    assert.notEqual(status(src, '2026-09-05', REPO1).status, 2);
    commitAll(src, 'ledger on side');
    git(src, 'checkout', '-q', main);
    git(src, 'merge', '-q', '--squash', 'side');
    commitAll(src, 'squash side');
    git(src, 'branch', '-q', '-D', 'side');
    writeFileSync(join(src, 'src/config.js'), `${read(src, 'src/config.js')}export const later = 1;\n`);
    commitAll(src, 'ledger, and a later edit so the recorded blob is not at HEAD');
    git(src, 'config', 'uploadpack.allowFilter', 'true');
    const marker = join(dirname(src), 'fetched');
    const pack = join(dirname(src), 'upload-pack.sh');
    writeFileSync(pack, `#!/bin/sh\necho fetch >> '${marker}'\nexec git upload-pack "$@"\n`);
    chmodSync(pack, 0o755);
    const dst = join(dirname(src), 'clone');
    git(dirname(src), 'clone', '-q', '--no-local', '--filter=blob:none', src, dst);
    git(dst, 'rm', '-q', 'src/config.js');
    commitAll(dst, 'remove the keys');
    return { src, dst, marker, pack };
  };
  const noFindings = (root: string) =>
    variant(root, (log) => {
      resultsOf(log, 'vault-guard').length = 0;
      resultsOf(log, 'gitleaks').length = 0;
    }, REPO1);
  const refusedHere = (dst: string, marker: string) => {
    const before = read(dst, '.conductor-assess/baseline.json');
    const r = status(dst, '2026-09-20', noFindings(dst));
    assert.equal(r.status, 2, r.stdout);
    assert.match(r.stderr, /partial clone/);
    assert.match(r.stderr, /full clone/);
    assert.equal(r.stdout, '');
    assert.equal(existsSync(marker), false, 'a fetch ran');
    assert.equal(read(dst, '.conductor-assess/baseline.json'), before);
  };

  it('status refuses a partial clone before conductor or any git lookup runs, exit 2, naming a full clone', () => {
    const { dst, marker, pack } = partialClone();
    git(dst, 'config', 'remote.origin.uploadpack', pack);
    refusedHere(dst, marker);
  });

  it('an all-blank extensions.partialclone naming a blank remote with its own upload-pack is still a partial clone', () => {
    const { src, dst, marker, pack } = partialClone();
    git(dst, 'config', '--unset', 'remote.origin.promisor');
    git(dst, 'config', 'extensions.partialclone', ' ');
    git(dst, 'config', 'remote. .url', src);
    git(dst, 'config', 'remote. .uploadpack', pack);
    refusedHere(dst, marker);
  });

  // The repository's own config can pad git's answer past a
  // small output buffer through include fan-out (five small files, 10^4
  // matching entries, over 2 MB). That must not read as "not partial".
  it('a config padded past the output buffer by include fan-out is still refused', () => {
    const { dst, marker, pack } = partialClone();
    git(dst, 'config', 'remote.origin.uploadpack', pack);
    const pad = join(dirname(dst), 'pad');
    mkdirSync(pad);
    writeFileSync(join(pad, 'p0.cfg'), `[remote "${'r'.repeat(200)}"]\n\tpromisor = false\n`);
    for (let k = 1; k <= 4; k++) {
      writeFileSync(join(pad, `p${k}.cfg`), `[include]\n${Array.from({ length: 10 }, () => `\tpath = ${join(pad, `p${k - 1}.cfg`)}\n`).join('')}`);
    }
    git(dst, 'config', '--add', 'include.path', join(pad, 'p4.cfg'));
    refusedHere(dst, marker);
  });

  it('assess refuses a partial clone when it would run conductor, and reads a supplied --report as before', () => {
    const { dst, marker, pack } = partialClone();
    git(dst, 'config', 'remote.origin.uploadpack', pack);
    const run = cli(dst, ['assess', '--force', '--date', '2026-09-20'], { report: REPO1 });
    assert.equal(run.status, 2);
    assert.match(run.stderr, /full clone/);
    assert.equal(existsSync(marker), false, 'a fetch ran');
    const supplied = cli(dst, ['assess', '--force', '--date', '2026-09-20', '--report', REPO1], {}, []);
    // Written, not refused (exit 2 here only because the report names
    // src/config.js, which this clone removed, so a result has no place).
    assert.match(supplied.stdout, /^Baseline 2026-09-20: /, supplied.stderr);
    assert.doesNotMatch(supplied.stderr, /partial clone/);
    assert.equal(existsSync(marker), false, 'a fetch ran');
  });

  it('with a .vault-guard.json present, the config.example remediation stays unverified (fail closed)', () => {
    const root = configured('.vault-guard.json', '{"ignore":{"paths":["local/**"]}}\n');
    const text = read(root, 'src/config.js').split('\n');
    writeFileSync(join(root, 'src/config.js'), text.map((l, i) => (i < 3 ? `export const key${i} = process.env.KEY_${i};` : l)).join('\n'));
    writeFileSync(join(root, 'src/config.example.js'), text.map((l, i) => (i < 3 ? `export const key${i} = 'REPLACE_ME';` : l)).join('\n'));
    commitAll(root, 'keys to env');
    const { status: code, j } = status(root, '2026-09-20', variant(root, (log) => (resultsOf(log, 'vault-guard').length = 0), REPO1));
    assert.equal(code, 2);
    assert.equal(j.counts.fixed, 0);
    assert.ok(j.gaps.some((g: any) => g.reason === 'src/config.js moved to src/config.example.js, which vault-guard did not report'));
  });
});

// Ledgers and the output folder written under the earlier name. Without
// --out, one folder is chosen before anything is read or written.
describe('the folder and ledgers written as baseline-guard', () => {
  const CURRENT = '.conductor-assess';
  const EARLIER = '.baseline-guard';
  // A committed ledger in the earlier folder, recording the earlier tool name.
  const earlierLedger = (root: string) => {
    assert.equal(cli(root, ['assess', '--date', '2026-01-01']).status, 0);
    renameSync(join(root, CURRENT), join(root, EARLIER));
    const file = join(root, EARLIER, 'baseline.json');
    const b = JSON.parse(readFileSync(file, 'utf8'));
    b.tool = 'baseline-guard';
    writeFileSync(file, `${JSON.stringify(b, null, 2)}\n`);
    commit(root);
  };
  const notices = (stderr: string, re: RegExp) => stderr.split('\n').filter((l) => re.test(l)).length;

  it('old folder only: status reads and updates it in place, says so once, and writes no new folder', () => {
    const root = repo();
    earlierLedger(root);
    const r = cli(root, ['status', '--date', '2026-01-10']);
    assert.equal(r.status, 1, r.stderr);
    assert.equal(notices(r.stderr, /\.baseline-guard\//), 1, r.stderr);
    assert.match(r.stderr, /git mv \.baseline-guard \.conductor-assess/);
    assert.ok(!existsSync(join(root, CURRENT)));
    const b = JSON.parse(read(root, `${EARLIER}/baseline.json`));
    assert.equal(b.history.length, 2);
    assert.equal(b.tool, 'conductor-assess');
    assert.match(r.stdout, /Commit \.baseline-guard\/baseline\.json/);
  });

  it('old folder only: --format json keeps stdout to the JSON and the notice on stderr', () => {
    const root = repo();
    earlierLedger(root);
    const r = cli(root, ['status', '--date', '2026-01-10', '--format', 'json']);
    assert.equal(r.status, 1, r.stderr);
    const j = JSON.parse(r.stdout);
    assert.equal(j.tool, 'conductor-assess');
    assert.equal(notices(r.stderr, /\.baseline-guard\//), 1, r.stderr);
    assert.ok(!existsSync(join(root, CURRENT)));
  });

  it('old folder only: assess without --force refuses the existing ledger there and writes nothing', () => {
    const root = repo();
    earlierLedger(root);
    const before = read(root, `${EARLIER}/baseline.json`);
    const r = cli(root, ['assess', '--date', '2026-01-10']);
    assert.equal(r.status, 2);
    assert.match(r.stderr, /A ledger already exists/);
    assert.equal(read(root, `${EARLIER}/baseline.json`), before);
    assert.ok(!existsSync(join(root, CURRENT)));
  });

  it('new folder only: status uses it and prints no notice', () => {
    const root = repo();
    assert.equal(cli(root, ['assess', '--date', '2026-01-01']).status, 0);
    commit(root);
    const r = cli(root, ['status', '--date', '2026-01-10']);
    assert.equal(r.status, 1, r.stderr);
    assert.equal(r.stderr, '');
    assert.equal(ledger(root).history.length, 2);
    assert.equal(ledger(root).tool, 'conductor-assess');
    assert.ok(!existsSync(join(root, EARLIER)));
  });

  it('both present: the new folder wins, the old one is left byte for byte, and one notice names it', () => {
    const root = repo();
    earlierLedger(root);
    // A second ledger in the new folder, written there with --out.
    assert.equal(cli(root, ['assess', '--date', '2026-01-02', '--out', join(root, CURRENT)]).status, 0);
    commit(root);
    const old = read(root, `${EARLIER}/baseline.json`);
    const oldAssessment = read(root, `${EARLIER}/ASSESSMENT.md`);
    const r = cli(root, ['status', '--date', '2026-01-10']);
    assert.equal(r.status, 1, r.stderr);
    assert.equal(notices(r.stderr, /\.baseline-guard\//), 1, r.stderr);
    assert.match(r.stderr, /using \.conductor-assess\//);
    assert.equal(read(root, `${EARLIER}/baseline.json`), old);
    assert.equal(read(root, `${EARLIER}/ASSESSMENT.md`), oldAssessment);
    assert.equal(ledger(root).baselineDate, '2026-01-02');
    assert.equal(ledger(root).history.length, 2);
  });

  // A stray new path holds no ledger, so it never hides the old one.
  const strays: Array<[string, (p: string) => void]> = [
    ['an empty directory', (p) => mkdirSync(p)],
    ['a regular file', (p) => writeFileSync(p, 'not a folder\n')],
    ['a dangling symlink', (p) => symlinkSync(join(dirname(p), 'nowhere'), p)],
  ];
  for (const [what, make] of strays) {
    it(`old ledger with ${what} at .conductor-assess: status uses the old folder, with the notice`, () => {
      const root = repo();
      earlierLedger(root);
      make(join(root, CURRENT));
      const r = cli(root, ['status', '--date', '2026-01-10']);
      assert.equal(r.status, 1, r.stderr);
      assert.equal(notices(r.stderr, /git mv \.baseline-guard \.conductor-assess/), 1, r.stderr);
      assert.equal(JSON.parse(read(root, `${EARLIER}/baseline.json`)).history.length, 2);
    });
    it(`old ledger with ${what} at .conductor-assess: assess refuses to start a new ledger`, () => {
      const root = repo();
      earlierLedger(root);
      make(join(root, CURRENT));
      const r = cli(root, ['assess', '--date', '2026-01-10']);
      assert.equal(r.status, 2);
      assert.match(r.stderr, /A ledger already exists/);
    });
  }

  it('a symlinked folder holding a ledger is still refused', () => {
    const root = repo();
    earlierLedger(root);
    const elsewhere = join(dirname(root), 'elsewhere-ledger');
    renameSync(join(root, EARLIER), elsewhere);
    symlinkSync(elsewhere, join(root, EARLIER));
    const r = cli(root, ['status', '--date', '2026-01-10']);
    assert.equal(r.status, 2);
    assert.match(r.stderr, /symlink/);
  });

  it('--root naming a file exits 2 with no raw ENOTDIR and no notice', () => {
    const root = repo();
    const r = cli(join(root, 'config.py'), ['status']);
    assert.equal(r.status, 2);
    assert.doesNotMatch(r.stderr, /ENOTDIR/);
    assert.doesNotMatch(r.stderr, /baseline-guard/);
  });

  it('a subfolder root holding .baseline-guard is refused before any notice', () => {
    const root = repo();
    const sub = join(root, 'pkg');
    mkdirSync(join(sub, EARLIER), { recursive: true });
    writeFileSync(join(sub, EARLIER, 'baseline.json'), '{}\n');
    const r = cli(sub, ['status']);
    assert.equal(r.status, 2);
    assert.match(r.stderr, /top level of the git repository/);
    assert.doesNotMatch(r.stderr, /Using \.baseline-guard/);
  });

  it('neither present: assess writes the new folder with the new tool name and prints no notice', () => {
    const root = repo();
    const r = cli(root, ['assess', '--date', '2026-01-01']);
    assert.equal(r.status, 0, r.stderr);
    assert.equal(r.stderr, '');
    assert.equal(ledger(root).tool, 'conductor-assess');
    assert.ok(existsSync(join(root, CURRENT, 'ASSESSMENT.md')));
    assert.ok(!existsSync(join(root, EARLIER)));
  });

  it('--out is used as given, with no notice, whatever folders exist', () => {
    const root = repo();
    earlierLedger(root);
    const out = join(dirname(root), 'elsewhere');
    const r = cli(root, ['assess', '--date', '2026-01-02', '--out', out]);
    assert.equal(r.status, 0, r.stderr);
    assert.equal(r.stderr, '');
    assert.ok(existsSync(join(out, 'baseline.json')));
    assert.ok(!existsSync(join(root, CURRENT)));
  });
});
