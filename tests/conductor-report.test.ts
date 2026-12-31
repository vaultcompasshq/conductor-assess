import assert from 'node:assert/strict';
import { readdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { describe, it } from 'node:test';
import { SCRATCH, scratchDir } from './helpers/scratch.ts';
import { fileURLToPath } from 'node:url';
import {
  depGuardOnlineFrom,
  DIAGNOSTIC_CLASSES,
  diagnosticClass,
  filteredBy,
  findingsFromReport,
  gapSignals,
  osvFilteredFrom,
  osvScannedFrom,
  parseLockfiles,
  readConductorReport,
  redact,
  ReportError,
} from '../src/conductor-report.ts';

const FIXTURES = join(dirname(fileURLToPath(import.meta.url)), 'fixtures');
const TMP = scratchDir('bg-report-');

function fixture(name: string): string {
  return join(FIXTURES, name);
}

let counter = 0;
function tmpText(text: string): string {
  const file = join(TMP, `log-${counter++}.json`);
  writeFileSync(file, text);
  return file;
}

function tmpJson(value: unknown): string {
  return tmpText(JSON.stringify(value));
}

function sarif(runs: unknown[]): string {
  return tmpJson({ version: '2.1.0', runs });
}

const findings = findingsFromReport(readConductorReport(fixture('conductor-0.14.0-all-ran.sarif.json')));

describe('readConductorReport', () => {
  it('reads one run per product and the conductor version', () => {
    const r = readConductorReport(fixture('conductor-0.14.0-all-ran.sarif.json'));
    assert.deepEqual(r.runs.map((x) => x.product).sort(), ['dep-guard', 'gitleaks', 'osv-scanner', 'vault-guard']);
    assert.equal(r.diagnostics.length, 0);
  });

  it('reads gate-missing from the conductor run with its product', () => {
    const r = readConductorReport(fixture('conductor-0.14.0-gate-missing.sarif.json'));
    assert.deepEqual(r.diagnostics, [{ rule: 'gate-missing', product: 'dep-guard', role: 'dependencies' }]);
    assert.equal(r.executionSuccessful, false);
    assert.equal(r.conductorVersion, '0.14.0');
  });

  it('refuses a log that is not SARIF 2.1.0', () => {
    assert.throws(() => readConductorReport(tmpJson({ version: '2.0.0', runs: [] })), ReportError);
  });

  it('refuses a file that is not JSON', () => {
    assert.throws(() => readConductorReport(tmpText('not json')), ReportError);
  });

  it('says a missing file could not be read, not that it is not JSON', () => {
    assert.throws(
      () => readConductorReport(join(TMP, 'absent.json')),
      (err: Error) => err instanceof ReportError && !/JSON/.test(err.message),
    );
  });

  it('refuses results that are not a list and skips entries that are not objects', () => {
    const bad = (results: unknown) => sarif([{ tool: { driver: { name: 'gitleaks' } }, results }]);
    assert.throws(() => readConductorReport(bad('x')), ReportError);
    const r = readConductorReport(bad([null, 3, 'x']));
    assert.deepEqual(findingsFromReport(r), []);
  });

  it('refuses a run with no results list: absent is not "found nothing"', () => {
    for (const results of [undefined, null]) {
      assert.throws(() => readConductorReport(sarif([{ tool: { driver: { name: 'gitleaks' } }, results }])), /gitleaks run whose results are not a list/);
    }
  });

  it('a part of the log it cannot read is a gap, for the gate it is about or for the whole run', () => {
    const conductor = (invocation: unknown, results: unknown[] = [], version = '0.14.0') => ({ tool: { driver: { name: 'conductor', version } }, results, invocations: [invocation] });
    const gate = (name: string, over = {}) => ({ tool: { driver: { name } }, results: [], ...over });
    const malformed = (...runs: unknown[]) => {
      const r = readConductorReport(sarif(runs));
      for (const m of r.malformed) assert.ok(gapSignals(r).some((s) => s.rule === m.rule && s.product === m.product));
      return r.malformed;
    };
    const done = { executionSuccessful: true };
    const note = (n: unknown) => ({ ...done, toolExecutionNotifications: [n] });
    const lost = 'unreadable-notification';
    assert.deepEqual(malformed(conductor(done), gate('gitleaks')), []);
    assert.deepEqual(malformed(conductor(note({ properties: { details: { product: 'gitleaks' } } }))), [{ rule: lost, product: 'gitleaks' }]);
    assert.deepEqual(malformed(conductor(note(null))), [{ rule: lost, product: '' }]);
    assert.deepEqual(malformed(conductor({ ...done, toolExecutionNotifications: 'x' })), [{ rule: lost, product: '' }]);
    assert.deepEqual(malformed(gate('vault-guard', { invocations: [note({ descriptor: {} })] })), [{ rule: lost, product: 'vault-guard' }]);
    assert.deepEqual(malformed(gate('gitleaks', { results: [null] })), [{ rule: 'unreadable-result', product: 'gitleaks' }]);
    assert.deepEqual(malformed(conductor(done, [{ properties: {} }])), [{ rule: 'unreadable-result', product: '' }]);
    // conductor's own run always says whether it completed.
    for (const flag of [undefined, null, 'true']) {
      assert.deepEqual(malformed(conductor({ executionSuccessful: flag })), [{ rule: 'completion-unknown', product: '' }]);
    }
    // A gate's own run says so from 1.0.0.
    assert.deepEqual(malformed(gate('gitleaks'), conductor(done, [], '1.4.0')), [{ rule: 'completion-unknown', product: 'gitleaks' }]);
    assert.deepEqual(malformed(gate('gitleaks'), gate('dep-guard', { invocations: [done] })), [{ rule: 'completion-unknown', product: 'gitleaks' }]);
    assert.deepEqual(malformed(gate('gitleaks'), gate('dep-guard')), []);
  });

  it('an unreadable result that names intent-guard is about the whole run on the conductor run, and about intent-guard on its own', () => {
    const naming = { properties: { details: { product: 'intent-guard' } } };
    const gap = (name: string, result: unknown) => {
      const r = readConductorReport(sarif([{ tool: { driver: { name } }, results: [result], invocations: [{ executionSuccessful: true }] }]));
      return r.malformed;
    };
    assert.deepEqual(gap('conductor', naming), [{ rule: 'unreadable-result', product: '' }]);
    assert.deepEqual(gap('intent-guard', { ...naming, ruleId: 7 }), [{ rule: 'unreadable-result', product: 'intent-guard' }]);
  });

  it('a gate result with a field of the wrong type is unreadable: left out, and a gap for its gate', () => {
    const at = (physicalLocation: unknown, logicalLocations?: unknown) => ({ locations: [{ physicalLocation, logicalLocations }] });
    const read = (name: string, result: object) => {
      const r = readConductorReport(sarif([{ tool: { driver: { name } }, results: [{ ruleId: `${name}/x`, ...result }] }]));
      return { malformed: r.malformed, found: findingsFromReport(r).length };
    };
    const bad: Array<[string, object]> = [
      ...['12', -3, 1.5, true, {}].map((startLine): [string, object] => ['vault-guard', at({ region: { startLine } })]),
      ['vault-guard', { ruleId: 7 }],
      ['vault-guard', { message: 'x' }],
      ['vault-guard', { properties: [] }],
      ['vault-guard', { properties: { severity: 7 } }],
      ['vault-guard', { properties: { details: 'x' } }],
      ['vault-guard', { properties: { details: { type: 7 } } }],
      ['vault-guard', { properties: { details: { value: 7 } } }],
      ['vault-guard', { locations: {} }],
      ['vault-guard', { locations: ['x'] }],
      ['vault-guard', at('x')],
      ['vault-guard', at({ region: 3 })],
      ['vault-guard', at({ artifactLocation: 'a.py' })],
      ['vault-guard', at({ artifactLocation: { uri: 7 } })],
      ['gitleaks', { properties: { details: { commit: 7 } } }],
      ['gitleaks', { partialFingerprints: { 'gitleaks/v1': 7 } }],
      ['gitleaks', { partialFingerprints: 'x' }],
      ['osv-scanner', { properties: { details: { version: 7 } } }],
      ['dep-guard', { message: { text: 7 } }],
      ['dep-guard', at({}, 'x')],
      ['dep-guard', at({}, [null])],
      ['dep-guard', at({}, [{ kind: 'package', fullyQualifiedName: 7 }])],
    ];
    for (const [name, result] of bad) {
      assert.deepEqual(read(name, result), { malformed: [{ rule: 'unreadable-result', product: name }], found: 0 }, `${name} ${JSON.stringify(result)}`);
    }
    // Absent, or null, is not a wrong type; nor is a detail this tool does not read.
    for (const result of [{}, at({ region: { startLine: null } }), at({ region: { startLine: 0 } }), { properties: { details: { version: 7 } } }]) {
      assert.deepEqual(read('vault-guard', result), { malformed: [], found: 1 }, JSON.stringify(result));
    }
  });

  it('says when a log is not from a full run, and finds nothing of the kind in the fixtures', () => {
    const partial = (name: string, properties: unknown, invocation = {}) =>
      readConductorReport(sarif([{ tool: { driver: { name } }, results: [], invocations: [{ executionSuccessful: true, ...invocation }], properties }])).partial;
    assert.match(partial('conductor', { trustBase: { ref: 'origin/main', policyChanged: false } })!, /trust base/);
    assert.equal(partial('conductor', { trustBase: null }), null);
    assert.match(partial('osv-scanner', { details: { lockfiles: '0', 'baseline-ref': 'origin/main' } })!, /base/);
    assert.match(partial('dep-guard', { details: { mode: 'base' } })!, /"base" mode/);
    assert.match(partial('dep-guard', { details: { mode: 'staged' } })!, /--staged/);
    for (const mode of ['audit', null, undefined]) assert.equal(partial('dep-guard', { details: { mode } }), null);
    const empty = { toolExecutionNotifications: [{ descriptor: { id: 'conductor/nothing-scanned' }, properties: { details: { product: 'vault-guard', reason: 'staged-set-empty' } } }] };
    assert.match(partial('conductor', {}, empty)!, /--staged/);
    for (const name of readdirSync(FIXTURES).filter((f) => f.endsWith('.sarif.json'))) {
      const r = readConductorReport(fixture(name));
      assert.equal(r.partial, null, name);
      assert.deepEqual(r.malformed, [], name);
    }
  });

  it('reads whether dep-guard asked the registries', () => {
    const online = (details: unknown) => depGuardOnlineFrom(readConductorReport(sarif([{ tool: { driver: { name: 'dep-guard' } }, results: [], properties: { details } }])));
    assert.equal(online({ online: true }), true);
    assert.equal(online({ 'online-flag': 'passed' }), true);
    assert.equal(online({ online: false }), false);
    assert.equal(online({ 'online-flag': 'not passed' }), null);
    assert.equal(online({}), null);
  });

  it('reads gate-failed, gate-output-unparseable, a notification and a missing execution flag', () => {
    const gate = (name: string, product: string, role: string) => ({
      ruleId: `conductor/${name}`,
      properties: { details: { product, role } },
    });
    const log = sarif([
      {
        tool: { driver: { name: 'conductor' } },
        results: [gate('gate-failed', 'gitleaks', 'secrets-history'), gate('gate-output-unparseable', 'osv-scanner', 'vulnerabilities')],
        invocations: [
          { toolExecutionNotifications: [{ descriptor: { id: 'conductor/gate-deferred' }, properties: { details: { product: 'dep-guard' } } }, { descriptor: { id: 'conductor/gate-excluded' } }] },
        ],
      },
    ]);
    const r = readConductorReport(log);
    assert.deepEqual(r.diagnostics, [
      { rule: 'gate-failed', product: 'gitleaks', role: 'secrets-history' },
      { rule: 'gate-output-unparseable', product: 'osv-scanner', role: 'vulnerabilities' },
    ]);
    assert.deepEqual(r.notifications, [
      { id: 'conductor/gate-deferred', product: 'dep-guard' },
      { id: 'conductor/gate-excluded', product: null },
    ]);
    assert.equal(r.executionSuccessful, null);
    assert.equal(r.conductorVersion, null);
  });

  it('reads every conductor/* result, not only the three gate problems', () => {
    const r = readConductorReport(fixture('conductor-0.14.0-blocking-count-mismatch.sarif.json'));
    assert.deepEqual(r.diagnostics, [{ rule: 'blocking-count-mismatch', product: 'vault-guard', role: 'secrets' }]);
    const nolock = readConductorReport(fixture('conductor-0.14.0-repo1-no-lockfile.sarif.json'));
    assert.deepEqual(nolock.diagnostics, [{ rule: 'nothing-to-scan', product: 'osv-scanner', role: 'vulnerabilities' }]);
  });

  it('classifies every conductor/* id conductor 0.14.0 can emit, and an unknown id as a gap', () => {
    for (const id of ['gate-missing', 'gate-failed', 'gate-output-unparseable', 'blocking-count-mismatch', 'blocking-threshold-unknown']) {
      assert.equal(diagnosticClass(id), 'gap', id);
    }
    for (const id of ['nothing-to-scan', 'lockfiles-empty', 'requirements-not-scanned', 'manifests-not-handed', 'lockfile-no-longer-scanned']) {
      assert.equal(diagnosticClass(id), 'input', id);
    }
    for (const id of ['option-overridden', 'base-comparison-unavailable', 'requirements-direct-only', 'requirements-not-pinned']) {
      assert.equal(diagnosticClass(id), 'info', id);
    }
    for (const id of ['blocking-mismatch', 'something-new-in-0.15', '']) assert.equal(diagnosticClass(id), 'gap', id);
  });

  it('lists every conductor/* id conductor 1.4.0 can write, each with its class', () => {
    // conductor 1.4.0 src/rule-ids.ts, the 31 ids in the conductor/ namespace.
    const ids = {
      gap: ['gate-missing', 'gate-failed', 'gate-output-unparseable', 'blocking-count-mismatch', 'blocking-threshold-unknown', 'gate-did-not-complete', 'nothing-scanned'],
      input: ['nothing-to-scan', 'lockfiles-empty', 'lockfile-no-longer-scanned', 'manifests-not-handed', 'requirements-not-scanned'],
      info: [
        'option-overridden',
        'base-comparison-unavailable',
        'requirements-direct-only',
        'requirements-not-pinned',
        'gate-deferred',
        'gate-excluded',
        'gate-not-enforced',
        'tree-unchanged',
        'base-moved',
        'control-change-proposed',
        'preview-under-proposed-rules',
        'trust-base-refused',
        'proposal-run',
        'trust-base-not-passed',
        'gate-program-refused',
        'node-modules-skipped',
        'version-skew',
        'path-fallback',
        'option-is-gate-own',
      ],
    };
    assert.equal(ids.gap.length + ids.input.length + ids.info.length, 31);
    assert.deepEqual(Object.keys(DIAGNOSTIC_CLASSES).sort(), [...ids.gap, ...ids.input, ...ids.info].sort());
    for (const [cls, list] of Object.entries(ids)) for (const id of list) assert.equal(DIAGNOSTIC_CLASSES[id], cls, id);
  });

  it("reads a gate's own run: whether it completed, and a note there as being about that gate", () => {
    const r = readConductorReport(fixture('conductor-1.4.0-crafted-gate-did-not-complete.sarif.json'));
    assert.equal(runOf(r, 'vault-guard').executionSuccessful, false);
    assert.equal(runOf(r, 'gitleaks').executionSuccessful, true);
    assert.deepEqual(r.notifications, [{ id: 'conductor/gate-did-not-complete', product: 'vault-guard' }]);
    assert.equal(r.conductorVersion, '1.4.0');
    const old = readConductorReport(fixture('conductor-0.14.0-all-ran.sarif.json'));
    assert.equal(runOf(old, 'vault-guard').executionSuccessful, null, '0.14.0 writes no invocation on a gate run');
  });

  it('with no lockfile, conductor 1.4.0 says nothing-to-scan as a notification: nothing was scanned', () => {
    const r = readConductorReport(fixture('conductor-1.4.0-crafted-nothing-to-scan.sarif.json'));
    assert.deepEqual(r.diagnostics, []);
    assert.deepEqual([...osvScannedFrom(r, new Set(['package.json']))!], []);
    r.notifications = [{ id: 'conductor/nothing-to-scan', product: 'dep-guard' }];
    assert.equal(osvScannedFrom(r, new Set(['package.json'])), null, 'about another gate: conductor did not say');
  });

  it('reads run-level details, the lockfiles osv-scanner was handed and the advisories osv-scanner.toml filtered', () => {
    const r = readConductorReport(fixture('conductor-0.14.0-all-ran.sarif.json'));
    const tracked = new Set(['package-lock.json', 'config.py']);
    assert.deepEqual([...osvScannedFrom(r, tracked)!], ['package-lock.json']);
    assert.equal(osvFilteredFrom(r), null);
    const filtered = 'GHSA-xvch-5gv4-984h (review probe, with a comma, and (parens)); counted by osv-scanner once per advisory per lockfile; expiry not reported by osv-scanner';
    runOf(r, 'osv-scanner').details['suppressed-by-osv-scanner.toml'] = filtered;
    assert.equal(osvFilteredFrom(r), filtered);
    assert.equal(filteredBy(filtered, 'GHSA-xvch-5gv4-984h'), true);
    assert.equal(filteredBy(filtered, 'GHSA-xvch-5gv4-984'), false);
    assert.equal(filteredBy(filtered, 'xvch-5gv4-984h'), false);
    assert.equal(filteredBy(null, 'GHSA-xvch-5gv4-984h'), false);
  });

  it('with no lockfile, conductor writes no osv details and a nothing-to-scan result: nothing was scanned', () => {
    const r = readConductorReport(fixture('conductor-0.14.0-repo1-no-lockfile.sarif.json'));
    assert.deepEqual(runOf(r, 'osv-scanner').details, {});
    assert.deepEqual([...osvScannedFrom(r, new Set(['package.json']))!], []);
    r.diagnostics = [];
    assert.equal(osvScannedFrom(r, new Set(['package.json'])), null, 'absent details and no diagnostic: conductor did not say');
  });

  it('the lockfiles list parses only when the count matches and every entry is tracked', () => {
    const t = new Set(['package-lock.json', 'a/yarn.lock', 'x, package-lock.json, y/package-lock.json', 'b c/pnpm-lock.yaml']);
    assert.deepEqual([...parseLockfiles('2 (package-lock.json, a/yarn.lock [no packages read])', t)!], ['package-lock.json']);
    assert.deepEqual([...parseLockfiles('0', t)!], []);
    assert.deepEqual([...parseLockfiles('1 (b c/pnpm-lock.yaml)', t)!], ['b c/pnpm-lock.yaml']);
    // A tracked directory name holding ", " cannot pose as the root lockfile.
    assert.equal(parseLockfiles('1 (x, package-lock.json, y/package-lock.json)', t), null);
    // Even when every piece of the split is itself a tracked path, the count
    // gives it away.
    const all = new Set([...t, 'x', 'y/package-lock.json']);
    assert.equal(parseLockfiles('1 (x, package-lock.json, y/package-lock.json)', all), null);
    assert.equal(parseLockfiles('2 (package-lock.json)', t), null);
    assert.equal(parseLockfiles('1 (untracked/package-lock.json)', t), null);
    for (const bad of [undefined, 3, '', 'one (package-lock.json)', '1 package-lock.json', '1 ()']) assert.equal(parseLockfiles(bad, t), null, String(bad));
  });
});

const runOf = (r: ReturnType<typeof readConductorReport>, product: string) => r.runs.find((x) => x.product === product)!;

describe('findingsFromReport', () => {
  it('maps a gitleaks result to a history finding keyed by its fingerprint', () => {
    const f = findings.find((x) => x.source === 'gitleaks')!;
    assert.equal(f.file, 'config.py');
    assert.equal(f.line, 1);
    assert.match(f.identity, /^[0-9a-f]{40}:config\.py:github-pat:1$/);
    assert.match(f.evidence, /^github-pat in commit [0-9a-f]{12}$/);
  });

  it('groups osv results into one finding per package version per manifest at the worst severity', () => {
    const osv = findings.filter((f) => f.source === 'osv-scanner');
    assert.equal(osv.length, 1);
    assert.equal(osv[0]!.ruleId, 'osv-scanner/package');
    assert.equal(osv[0]!.evidence, 'lodash@4.17.20');
    assert.equal(osv[0]!.severity, 'high');
    assert.equal(osv[0]!.line, 0);
    assert.ok(osv[0]!.advisories!.includes('GHSA-35jh-r3h4-6jhm'));
  });

  it('maps a vault-guard result to its type and masked value', () => {
    const f = findings.find((x) => x.source === 'vault-guard')!;
    assert.equal(f.file, 'config.py');
    assert.equal(f.line, 1);
    assert.equal(f.severity, 'critical');
    assert.match(f.identity, /^github-token\|ghp_.+\(40c\)$/);
    assert.equal(f.evidence, f.identity.replace('|', ' '));
  });

  it('maps a dep-guard result to its package and message', () => {
    // Synthetic: the captured dep-guard run is empty, so this result is written
    // by hand to the shape conductor writes for a dep-guard finding.
    const log = sarif([
      {
        tool: { driver: { name: 'dep-guard' } },
        results: [
          {
            ruleId: 'dep-guard/too-new',
            message: { text: 'released 2 days ago' },
            properties: { severity: 'medium' },
            locations: [
              {
                physicalLocation: { artifactLocation: { uri: 'package-lock.json', uriBaseId: '%SRCROOT%' } },
                logicalLocations: [{ kind: 'package', fullyQualifiedName: 'left-pad' }],
              },
            ],
          },
        ],
      },
    ]);
    const [f] = findingsFromReport(readConductorReport(log));
    assert.equal(f!.source, 'dep-guard');
    assert.equal(f!.identity, 'left-pad|dep-guard/too-new');
    assert.equal(f!.evidence, 'left-pad: released 2 days ago');
    assert.equal(f!.packageName, 'left-pad');
    assert.equal(f!.file, 'package-lock.json');
    assert.equal(f!.severity, 'medium');
  });

  it('finds the same findings in the gate-missing fixture', () => {
    const f = findingsFromReport(readConductorReport(fixture('conductor-0.14.0-gate-missing.sarif.json')));
    assert.deepEqual(f.map((x) => x.source).sort(), ['gitleaks', 'osv-scanner', 'vault-guard']);
  });

  it('groups osv results across two manifests separately', () => {
    const osv = (uri: string, id: string) => ({
      ruleId: `osv-scanner/${id}`,
      properties: { severity: 'low', details: { version: '1.0.0' } },
      locations: [
        {
          physicalLocation: { artifactLocation: { uri, uriBaseId: '%SRCROOT%' } },
          logicalLocations: [{ kind: 'package', fullyQualifiedName: 'pkg' }],
        },
      ],
    });
    const log = sarif([
      { tool: { driver: { name: 'osv-scanner' } }, results: [osv('a/package-lock.json', 'GHSA-1'), osv('b/package-lock.json', 'GHSA-1'), osv('a/package-lock.json', 'GHSA-2')] },
    ]);
    const f = findingsFromReport(readConductorReport(log));
    assert.deepEqual(f.map((x) => [x.file, x.advisories]), [
      ['a/package-lock.json', ['GHSA-1', 'GHSA-2']],
      ['b/package-lock.json', ['GHSA-1']],
    ]);
  });

  it('maps a missing or unknown severity to high', () => {
    const one = (properties: unknown) =>
      sarif([{ tool: { driver: { name: 'vault-guard' } }, results: [{ ruleId: 'vault-guard/x', properties, locations: [] }] }]);
    assert.equal(findingsFromReport(readConductorReport(one(undefined)))[0]!.severity, 'high');
    assert.equal(findingsFromReport(readConductorReport(one({ severity: 'bogus' })))[0]!.severity, 'high');
  });

  it('maps info severity to low', () => {
    const log = sarif([
      {
        tool: { driver: { name: 'vault-guard' } },
        results: [
          {
            ruleId: 'vault-guard/generic',
            message: { text: 'possible secret' },
            properties: { severity: 'info', details: { type: 'generic', value: 'abc...(8c)' } },
            locations: [{ physicalLocation: { artifactLocation: { uri: 'a.py', uriBaseId: '%SRCROOT%' } } }],
          },
        ],
      },
    ]);
    const [f] = findingsFromReport(readConductorReport(log));
    assert.equal(f!.severity, 'low');
  });

  it('ignores intent-guard and conductor-assess runs', () => {
    const result = {
      ruleId: 'x/y',
      message: { text: 'm' },
      properties: { severity: 'high' },
      locations: [{ physicalLocation: { artifactLocation: { uri: 'a.py', uriBaseId: '%SRCROOT%' } } }],
    };
    const log = sarif([
      { tool: { driver: { name: 'intent-guard' } }, results: [result] },
      { tool: { driver: { name: 'conductor-assess' } }, results: [result] },
    ]);
    assert.deepEqual(findingsFromReport(readConductorReport(log)), []);
  });

  it('masks long secret-like tokens in evidence', () => {
    assert.equal(redact('key = abcdefghijklmnopqrstuvwxyz0123'), 'key = [redacted]');
  });
});
