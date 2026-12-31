import assert from 'node:assert/strict';
import { existsSync, mkdirSync, symlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import type { Baseline, Finding } from '../src/baseline.ts';
import { readPolicyFacts, renderHandoff } from '../src/handoff.ts';
import { scratchDir } from './helpers/scratch.ts';

function finding(over: Partial<Finding>): Finding {
  return {
    id: 'aaaaaaaaaaaa',
    rule: 'osv-scanner/package',
    title: 'Vulnerable package',
    severity: 'high',
    asvs: 'V14.2.1',
    soc2: ['CC7.1'],
    fix: 'Upgrade.',
    source: 'osv-scanner',
    file: 'package-lock.json',
    line: 1,
    identity: 'left-pad@1.0.0',
    evidence: 'x',
    firstSeen: '2026-01-01',
    due: '2026-01-31',
    status: 'open',
    ...over,
  };
}

function ledger(findings: Finding[]): Baseline {
  return {
    tool: 'conductor-assess',
    schema: 1,
    baselineDate: '2026-01-01',
    coverage: { sources: ['dep-guard', 'vault-guard', 'gitleaks', 'osv-scanner'], gaps: [] },
    findings,
    history: [{ date: '2026-01-01', conductor: '0.14.0', open: findings.length, overdue: 0, fixed: 0, unverified: 0, new: 0 }],
  };
}

function checked(md: string): string {
  assert.doesNotMatch(md, /\b(pass|passed|ready|readiness|compliant)\b/i);
  assert.doesNotMatch(md, /[^\x00-\x7f]/);
  return md;
}

const none = { exists: false };
const exists = { exists: true };
const withOsv = ledger([finding({})]);
const empty = ledger([]);

describe('guardrails handoff', () => {
  it('points at conductor init and never writes a policy file', () => {
    const root = scratchDir('handoff-');
    const md = checked(renderHandoff(withOsv, none));
    assert.match(md, /^## Guardrails for future changes/);
    assert.match(md, /conductor init --dry-run\n\s+conductor init --hook/);
    readPolicyFacts(root);
    assert.ok(!existsSync(join(root, '.guardrails.yaml')));
  });

  it('recommends present-on-base: report when osv items are open', () => {
    const md = checked(renderHandoff(withOsv, none));
    assert.match(md, /Keep present-on-base: report \(what init writes\) so the 1 known item\(s\) here/);
    assert.doesNotMatch(checked(renderHandoff(empty, none)), /present-on-base/);
  });

  it('lists a required gate that conductor did not run, whatever the policy text says', () => {
    const root = scratchDir('policy-');
    writeFileSync(
      join(root, '.guardrails.yaml'),
      'gates:\n  secrets-history:\n    enabled: False\n  vulnerabilities: { product: osv-scanner, enabled: false }\n',
    );
    const b = ledger([finding({})]);
    b.coverage.sources = ['dep-guard', 'vault-guard', 'osv-scanner'];
    const md = checked(renderHandoff(b, readPolicyFacts(root)));
    assert.match(md, /secrets-history \(gitleaks\) did not run in conductor's report; check that \.guardrails\.yaml enables it\./);
    assert.doesNotMatch(md, /Every required gate/);
    assert.doesNotMatch(md, /enabled in/);
  });

  it('never claims every gate is enabled when coverage has a gap', () => {
    const b = ledger([finding({})]);
    b.coverage.gaps = [{ scanner: 'osv-scanner', reason: 'conductor/gate-missing' }];
    const md = checked(renderHandoff(b, exists));
    assert.match(md, /vulnerabilities \(osv-scanner\) did not run/);
    assert.doesNotMatch(md, /every required gate (is|are) enabled/i);
  });

  it('does not call a gate that ran without one input, or whose output conductor distrusts, a disabled role', () => {
    const b = ledger([finding({})]);
    b.coverage.gaps = [
      { scanner: 'osv-scanner', reason: 'package-lock.json is no longer read', kind: 'input' },
      { scanner: 'vault-guard', reason: 'blocking-count-mismatch', kind: 'diagnostic' },
    ];
    b.coverage.sources = ['dep-guard', 'gitleaks', 'osv-scanner'];
    const md = checked(renderHandoff(b, exists));
    assert.doesNotMatch(md, /did not run/);
    assert.match(md, /vulnerabilities \(osv-scanner\) ran, but not every finding it carried could be confirmed/);
    assert.match(md, /secrets \(vault-guard\) ran, but not every finding it carried could be confirmed/);
    assert.doesNotMatch(md, /Every required gate/);
  });

  it('keeps the osv present-on-base advice when a policy exists', () => {
    const md = checked(renderHandoff(withOsv, exists));
    assert.match(md, /^Keep present-on-base: report \(what init writes\) so the 1 known item\(s\) here do not block every pull request\.$/m);
  });

  it('mentions the adoption ramp when findings are open', () => {
    const md = checked(renderHandoff(withOsv, exists));
    assert.match(md, /Use enforce: false for that gate while the ledger is worked down/);
    assert.doesNotMatch(checked(renderHandoff(empty, exists)), /enforce: false for that gate/);
  });

  it('marks intent-guard optional', () => {
    assert.match(checked(renderHandoff(withOsv, none)), /Optional\. Leave enforce: false until a frozen contract exists\./);
  });
});

describe('readPolicyFacts', () => {
  const policy = (text: string) => {
    const root = scratchDir('policy-');
    writeFileSync(join(root, '.guardrails.yaml'), text);
    return root;
  };

  it('reports no policy when the file is absent', () => {
    assert.deepEqual(readPolicyFacts(scratchDir('policy-')), { exists: false });
  });

  it('reads only whether a regular in-repository file exists', () => {
    assert.deepEqual(readPolicyFacts(policy('gates:\n  secrets:\n')), { exists: true });
  });

  it('does not follow a symlinked policy file outside the repository', () => {
    const root = scratchDir('policy-');
    const outside = policy('gates:\n  secrets:\n');
    symlinkSync(join(outside, '.guardrails.yaml'), join(root, '.guardrails.yaml'));
    const facts = readPolicyFacts(root);
    assert.deepEqual(facts, { exists: true, unreadable: true });
    const md = checked(renderHandoff(withOsv, facts));
    assert.match(md, /could not be read safely\. Check it is a regular file inside the repository and under 256 KB\./);
    assert.doesNotMatch(md, /did not run/);
  });

  it('does not read a policy file over 256 KB', () => {
    const root = policy(`gates:\n  secrets:\n${'#'.repeat(256 * 1024)}\n`);
    const facts = readPolicyFacts(root);
    assert.deepEqual(facts, { exists: true, unreadable: true });
    assert.match(renderHandoff(withOsv, facts), /could not be read safely/);
  });

  it('treats a directory named .guardrails.yaml as unreadable', () => {
    const root = scratchDir('policy-');
    mkdirSync(join(root, '.guardrails.yaml'));
    assert.deepEqual(readPolicyFacts(root), { exists: true, unreadable: true });
  });
});
