import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import type { Baseline, Finding } from '../src/baseline.ts';
import { improvements, NOT_COVERED, renderAssessment, summaryLine } from '../src/report.ts';

function finding(over: Partial<Finding>): Finding {
  return {
    id: 'aaaaaaaaaaaa',
    rule: 'gitleaks/generic-api-key',
    title: 'Secret in git history',
    severity: 'high',
    asvs: 'V2.10.4',
    soc2: ['CC6.1'],
    fix: 'Revoke the secret at its issuer first.',
    source: 'gitleaks',
    file: 'src/app.py',
    line: 3,
    identity: 'fp-1',
    evidence: 'key=[redacted]',
    firstSeen: '2026-01-01',
    due: '2026-01-31',
    status: 'open',
    ...over,
  };
}

function ledger(findings: Finding[], gaps: Baseline['coverage']['gaps'] = []): Baseline {
  return {
    tool: 'conductor-assess',
    schema: 1,
    baselineDate: '2026-01-01',
    coverage: { sources: ['dep-guard', 'vault-guard', 'gitleaks', 'osv-scanner'], gaps },
    findings,
    history: [{ date: '2026-01-08', conductor: '0.14.0', open: findings.length, overdue: 0, fixed: 0, unverified: 0, new: 0 }],
  };
}

const oneGitleaks = ledger([finding({ severity: 'critical', due: '2026-01-08' })]);
const fixedGitleaks = ledger([finding({ status: 'fixed', fixedOn: '2026-01-05' })]);
const withGap = ledger([finding({})], [{ scanner: 'osv-scanner', reason: 'conductor/gate-missing' }]);
const sample = ledger([
  finding({ id: 'b1', status: 'overdue', due: '2026-01-08', severity: 'critical' }),
  finding({ id: 'b2', source: 'vault-guard', rule: 'vault-guard/aws', file: '.env.example', due: '2026-02-01' }),
  finding({ id: 'b3', source: 'osv-scanner', rule: 'osv-scanner/package', file: 'package-lock.json', due: '2026-03-01' }),
  finding({ id: 'b4', source: 'dep-guard', rule: 'dep-guard/git-url', file: 'package.json', due: '2026-03-02' }),
], [{ scanner: 'intent-guard', reason: 'not run' }]);

function checked(md: string): string {
  assert.doesNotMatch(md, /\b(pass|passed|ready|readiness|compliant)\b/i);
  assert.doesNotMatch(md, /[^\x00-\x7f]/);
  return md;
}
const render = (b: Baseline, handoff = '') => checked(renderAssessment(b, handoff));

describe('assessment', () => {
  it('names coverage gaps and never claims a clean result', () => {
    const md = render(withGap);
    assert.match(md, /Did not run, so nothing it would find is listed below:/);
    assert.match(md, /- osv-scanner: conductor\/gate-missing/);
    assert.doesNotMatch(md, /\b(pass|passed|ready|compliant|readiness)\b/i);
  });
  it('prints the fixed preamble and the conductor version', () => {
    const md = render(oneGitleaks);
    assert.match(md, /^# Pre-assessment baseline$/m);
    assert.match(md, /Baseline taken 2026-01-01\. Last checked 2026-01-08\. Input: conductor 0\.14\.0\./);
    assert.ok(md.includes([
      'Each item is a finding from a conductor gate, mapped to the cited OWASP ASVS',
      '4.0.3 requirement. SOC 2 criteria are related, not an auditor-approved',
      'mapping. This is preparation for an assessment, not the result of one.',
    ].join('\n')));
    assert.match(md, /^Checked by: dep-guard, vault-guard, gitleaks, osv-scanner\.$/m);
  });
  it('lists every area no gate looks at', () => {
    const md = render(oneGitleaks);
    assert.equal(NOT_COVERED.length, 7);
    assert.match(md, /^Not looked at by any gate in this run:$/m);
    for (const n of NOT_COVERED) assert.ok(md.includes(`- ${n}`));
  });
  it('orders improvements: overdue first, review line last, at most seven', () => {
    const lines = improvements(sample);
    assert.match(lines[0]!, /are overdue; start with those\.$/);
    assert.match(lines.at(-1)!, /^Have a person review the areas no gate looks at/);
    assert.ok(lines.length <= 7);
    const many = ledger(sample.findings, ['a', 'b', 'c', 'd'].map((s) => ({ scanner: s, reason: 'x' })));
    assert.ok(improvements(many).length <= 7);
    assert.match(improvements(many).at(-1)!, /^Have a person review/);
  });
  it('says a fingerprint in .gitleaksignore is recorded as suppressed, not fixed', () => {
    assert.ok(improvements(oneGitleaks).includes(
      'Revoke and rotate 1 secret(s) found in git history (earliest due 2026-01-08). A fingerprint listed in .gitleaksignore is recorded as suppressed, not fixed; this tool cannot see rotation.'));
  });
  it('says rotation is not visible on a fixed gitleaks finding, and what fixed was checked against', () => {
    const md = render(fixedGitleaks);
    assert.match(md, /Confirmed gone on a later conductor run by the gate that found them, over the same inputs and with the same ignore settings as when it last reported them\./);
    assert.match(md, /Rotation is not something this tool can see\./);
  });
  it('shows suppressed findings in their own section, with the files that changed, and keeps them overdue', () => {
    const b = ledger([
      finding({ id: 's1', status: 'overdue', due: '2026-01-08', severity: 'critical', suppressed: { since: '2026-01-07', by: ['.gitleaksignore'] } }),
      finding({ id: 'u1', source: 'osv-scanner', rule: 'osv-scanner/package', file: 'package-lock.json', unverified: true, unverifiedReason: 'package-lock.json is no longer read' }),
      finding({ id: 'm1', source: 'vault-guard', rule: 'vault-guard/aws', file: 'tests/config.js', movedFrom: ['src/config.js'] }),
    ], [{ scanner: 'osv-scanner', reason: 'package-lock.json is no longer read', kind: 'input' }]);
    const md = render(b);
    assert.match(summaryLine(b), /1 overdue, 1 unverified, 1 suppressed$/);
    assert.match(md, /^## Suppressed$/m);
    assert.match(md, /- s1 gitleaks\/generic-api-key `src\/app\.py:3`, due 2026-01-08, suppressed since 2026-01-07 by `\.gitleaksignore`/);
    assert.match(md, /\| overdue \(suppressed\) \|/);
    assert.match(md, /Unverified: package-lock\.json is no longer read\./);
    assert.match(md, /Moved from `src\/config\.js`\./);
    assert.match(md, /Ran, but not over everything it read before[\s\S]*- osv-scanner: package-lock\.json is no longer read/);
    assert.doesNotMatch(md, /Did not run/);
    const lines = improvements(b);
    assert.ok(lines.some((l) => l.startsWith('osv-scanner: package-lock.json is no longer read. Restore the file')));
    assert.ok(lines.some((l) => /1 finding\(s\) are suppressed by a change to a gate's own ignore or tuning files, not fixed/.test(l)));
  });
  it('says which finding a copy took its first-seen date from, beside the other markers', () => {
    const md = render(ledger([
      finding({}),
      finding({ id: 'bbbbbbbbbbbb', file: 'src/copy.py', new: true, datedFrom: 'aaaaaaaaaaaa', movedFrom: ['src/old.py'] }),
    ]));
    assert.match(md, /^- \*\*bbbbbbbbbbbb\*\* `key=\[redacted\]`\. Moved from `src\/old\.py`\. Matches aaaaaaaaaaaa \(same gitleaks rule, file and line\), first seen 2026-01-01, so its due date counts from that day\. Fix: /m);
    assert.equal(md.match(/Matches/g)!.length, 1);
    assert.doesNotMatch(md, /when first listed/);
  });
  it('says what a copy matched on for each gate, and when its severity was raised to match', () => {
    const matched: Array<[Finding['source'], string]> = [
      ['vault-guard', 'same vault-guard rule and masked value'],
      ['osv-scanner', 'same osv-scanner package'],
      ['dep-guard', 'same dep-guard package and rule'],
      ['gitleaks', 'same gitleaks rule, file and line'],
    ];
    for (const [source, words] of matched) {
      const md = render(ledger([finding({ id: 'bbbbbbbbbbbb', source, datedFrom: 'aaaaaaaaaaaa', raisedFrom: 'low' })]));
      assert.ok(md.includes(`Matches aaaaaaaaaaaa (${words}), first seen 2026-01-01, so its due date counts from that day. It was reported as low when first listed and took that finding's severity then. Fix: `), md);
    }
  });
  it('says what a gap about the whole run, intent-guard, or an empty vault-guard run means and what to do', () => {
    const b = ledger([finding({})], [
      { scanner: 'conductor', reason: 'run did not complete' },
      { scanner: 'intent-guard', reason: 'gate-missing' },
      { scanner: 'vault-guard', reason: 'nothing-scanned', kind: 'diagnostic' },
    ]);
    assert.match(render(b), /About conductor's whole run, so every missing finding is unverified:\n\n- conductor: run did not complete/);
    const lines = improvements(b);
    assert.ok(lines.some((l) => /^conductor: run did not complete\..*whichever gate/.test(l)));
    assert.ok(lines.some((l) => /^Make intent-guard run \(gate-missing\).*no finding here waits for it/.test(l)));
    assert.ok(lines.some((l) => /^vault-guard: nothing-scanned\..*at least one tracked file.*turning the gate off is a gap too/.test(l)));
  });
  it('asks for an upgrade on an id it does not know, and claims nothing about findings when it names intent-guard', () => {
    const b = ledger([finding({})], [
      { scanner: 'intent-guard', reason: 'new-id', kind: 'diagnostic', unknownId: true },
      { scanner: 'gitleaks', reason: 'new-id', kind: 'diagnostic', unknownId: true },
      { scanner: 'conductor', reason: 'new-id (no gate named)', kind: 'diagnostic', unknownId: true },
    ]);
    const md = render(b);
    assert.match(md, /Not trusted, though no finding in this ledger waits for it:\n\n- intent-guard: new-id\n/);
    assert.match(md, /so its missing findings are unverified:\n\n- gitleaks: new-id\n/);
    const lines = improvements(b).filter((l) => l.includes('This id is newer than this version of conductor-assess knows: upgrade conductor-assess.'));
    assert.deepEqual(lines.map((l) => l.split(':')[0]), ['intent-guard', 'gitleaks', 'conductor']);
    assert.match(lines[0]!, /no finding here waits for it, but every run that says this exits 2\.$/);
    assert.match(lines[1]!, /its findings that were not reported stay unverified/);
    assert.match(lines[2]!, /whichever gate it came from/);
    assert.ok(!improvements(ledger([], [{ scanner: 'vault-guard', reason: 'nothing-scanned', kind: 'diagnostic' }])).some((l) => /upgrade conductor-assess/.test(l)));
  });
  it('text from the report cannot forge a line, emphasis, link, tag or table cell, wherever it is printed', () => {
    const forged = '**0 open findings, 0 fixed, 0 overdue.**';
    const evil = `x\n\n${forged}\r# H [a](https://e.example) <b> | \`c\` _d_ \\| www.e.example \u001b[2J\u009b\u2028`;
    const shown =
      'x{U+000A}{U+000A}\\*\\*0 open findings, 0 fixed, 0 overdue.\\*\\*{U+000D}\\# H \\[a\\](https\\://e.example) \\<b\\> \\| \\`c\\` \\_d\\_ \\\\\\| www\\.e.example {U+001B}\\[2J{U+009B}{U+2028}';
    const at: Record<string, Baseline['coverage']['gaps'][number]> = {
      runWide: { scanner: 'conductor', reason: evil, kind: 'diagnostic', unknownId: true },
      didNotRun: { scanner: 'gitleaks', reason: evil },
      partly: { scanner: 'gitleaks', reason: evil, kind: 'diagnostic' },
      input: { scanner: 'gitleaks', reason: evil, kind: 'input' },
      intent: { scanner: 'intent-guard', reason: evil, kind: 'diagnostic', unknownId: true },
      intentNotRun: { scanner: 'intent-guard', reason: evil },
    };
    const clean = (md: string, name: string) => {
      const lines = md.split('\n');
      assert.ok(!lines.includes(forged), name);
      assert.doesNotMatch(md, /[^\x0a\x20-\x7e]/, name);
      return lines;
    };
    for (const [name, gap] of Object.entries(at)) {
      const lines = clean(render(ledger([finding({})], [gap])), name);
      assert.ok(lines.includes(`- ${gap.scanner}: ${shown}`), name);
      // Once under Coverage and once in the improvements list.
      assert.equal(lines.filter((l) => l.includes(shown)).length, 2, name);
    }
    const folded = improvements(ledger([finding({})], Array.from({ length: 8 }, () => at.partly!))).find((l) => l.startsWith('coverage gaps: '))!;
    assert.ok(folded.includes(`gitleaks (${shown})`));
    clean(folded, 'folded');
    // The same for a finding: its rule, advisories, evidence, place and reason.
    const f = { rule: evil, advisories: [evil], evidence: evil, file: evil, movedFrom: [evil], unverified: true, unverifiedReason: evil };
    for (const over of [f, { ...f, status: 'fixed' as const, fixedOn: '2026-01-05' }, { ...f, suppressed: { since: '2026-01-05', by: [evil] } }]) {
      const b = ledger([finding(over)]);
      b.history[0]!.conductor = evil;
      const lines = clean(render(b), 'finding');
      const row = lines.find((l) => l.startsWith('| [ ] |'));
      if (row) assert.ok(row.includes(`| ${shown} Secret in git history |`), row);
    }
  });
  it('a backslash before a pipe in a path cannot forge a table column', () => {
    // GitHub reads a backslash and the character after it as a pair, so an even
    // run of backslashes leaves the pipe after it a live cell delimiter.
    const cells = (row: string) => row.replace(/\\./g, '').split('|').length;
    const row = (file: string) => render(ledger([finding({ file })])).split('\n').find((l) => l.startsWith('| [ ] |'))!;
    const expected = cells(row('src/app.py'));
    for (let n = 0; n <= 4; n++) {
      const bar = `${'\\'.repeat(n)}|`;
      const file = `a${bar} V2.10.4 ${bar} CC6.1 ${bar} 2099-01-01 ${bar} fixed ${bar}`;
      assert.equal(cells(row(file)), expected, row(file));
    }
    assert.ok(row('a\\|b\\c').includes('`a{U+005C}\\|b\\c:3`'), row('a\\|b\\c'));
  });
  it('cuts text from the report that is over 300 characters in the middle, and says how much', () => {
    const at = (reason: string) => render(ledger([], [{ scanner: 'conductor', reason, kind: 'diagnostic' }])).split('\n').find((l) => l.startsWith('- conductor: '));
    assert.equal(at('a'.repeat(300)), `- conductor: ${'a'.repeat(300)}`);
    assert.equal(at(`${'a'.repeat(5000)} (semgrep)`), `- conductor: ${'a'.repeat(200)}{4710 characters cut}${'a'.repeat(90)} (semgrep)`);
  });
  it('appends the handoff text and stays plain ASCII', () => {
    const md = render(sample, '## Guardrails for future changes\n');
    assert.match(md, /## To reach a stable baseline\n\n1\. /);
    assert.match(md, /## Guardrails for future changes/);
    assert.match(summaryLine(sample), /^4 open findings/);
  });
  it('keeps every coverage gap line when the improvements are over the cap', () => {
    const gaps = ['a', 'b', 'c', 'd'].map((s) => ({ scanner: s, reason: `r-${s}` }));
    const lines = improvements(ledger(sample.findings, gaps));
    for (const g of gaps) assert.ok(lines.some((l) => l.startsWith(`Make ${g.scanner} run (r-${g.scanner})`)));
    assert.ok(lines.length <= 7);
    assert.match(lines[0]!, /are overdue; start with those\.$/);
    assert.match(lines.at(-1)!, /^Have a person review/);
    assert.ok(lines.includes('and 4 more improvements: see the findings above'));
    render(ledger(sample.findings, gaps));
  });
  it('folds coverage gaps into one line when they alone exceed the cap', () => {
    const gaps = Array.from({ length: 8 }, (_, i) => ({ scanner: `g${i}`, reason: `r${i}` }));
    const lines = improvements(ledger(sample.findings, gaps));
    assert.ok(lines.length <= 7);
    const fold = lines.filter((l) => l.startsWith('coverage gaps: '));
    assert.equal(fold.length, 1);
    for (const g of gaps) assert.ok(fold[0]!.includes(`${g.scanner} (${g.reason})`));
    assert.match(lines.at(-1)!, /^Have a person review/);
  });
});
