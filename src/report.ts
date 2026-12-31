import { SEVERITIES } from './rules.ts';
import { isRunWide, type Baseline, type Finding } from './baseline.ts';
import { markdownCode, markdownText } from './display.ts';

// What to do about a conductor/* id this tool does not know.
export const UNKNOWN_ID_REMEDY = 'This id is newer than this version of conductor-assess knows: upgrade conductor-assess.';

// What no gate in this run looks at. Printed on every report so a
// short list of findings is never read as a statement about these areas.
export const NOT_COVERED: readonly string[] = [
  'Authorization and business logic (who may read or change what)',
  'Fail-open behaviour (timeouts or errors that let a request through)',
  'Error detail returned to clients, CORS, TLS verification and debug settings',
  'Completeness of data deletion (erasure that misses personal data)',
  'Runtime configuration, infrastructure and cloud settings',
  'Rate limiting, lockout and session management',
  'Organisational controls (policies, access reviews, vendors)',
];

// What a copy has in common with the finding it took its date from: what
// crossKey compares, which is not the secret itself.
const MATCHED_ON: Record<Finding['source'], string> = {
  'vault-guard': 'same vault-guard rule and masked value',
  'osv-scanner': 'same osv-scanner package',
  'dep-guard': 'same dep-guard package and rule',
  gitleaks: 'same gitleaks rule, file and line',
};

function location(f: Finding): string {
  return f.line > 0 ? `${f.file}:${f.line}` : f.file;
}

export function summaryLine(b: Baseline): string {
  const active = b.findings.filter((f) => f.status !== 'fixed');
  const parts = SEVERITIES.map((s) => {
    const n = active.filter((f) => f.severity === s).length;
    return n ? `${n} ${s}` : '';
  }).filter(Boolean);
  const fixed = b.findings.length - active.length;
  const overdue = active.filter((f) => f.status === 'overdue').length;
  const unverified = b.findings.filter((f) => f.unverified).length;
  const suppressed = active.filter((f) => f.suppressed).length;
  return [
    `${active.length} open finding${active.length === 1 ? '' : 's'}${parts.length ? ` (${parts.join(', ')})` : ''}`,
    `${fixed} fixed`,
    `${overdue} overdue`,
    ...(unverified ? [`${unverified} unverified`] : []),
    ...(suppressed ? [`${suppressed} suppressed`] : []),
  ].join(', ');
}

const notRun = (g: Baseline['coverage']['gaps'][number]) => (g.kind ?? 'not-run') === 'not-run';

function gapLine(g: Baseline['coverage']['gaps'][number]): string {
  const remedy = g.unknownId ? ` ${UNKNOWN_ID_REMEDY}` : '';
  const reason = markdownText(g.reason);
  if (isRunWide(g)) {
    return `conductor: ${reason}.${remedy} Until that is resolved, no finding that was not reported is closed, whichever gate it came from.`;
  }
  if (g.scanner === 'intent-guard' && g.kind === 'diagnostic') {
    return `intent-guard: ${reason}.${remedy} Its findings are not in this ledger, so no finding here waits for it, but every run that says this exits 2.`;
  }
  if (g.scanner === 'intent-guard') {
    return `Make intent-guard run (${reason}), or turn it off in .guardrails.yaml. Its findings are not in this ledger, so no finding here waits for it, but conductor's run does not count as complete until then.`;
  }
  if (g.scanner === 'vault-guard' && g.reason === 'nothing-scanned') {
    return `vault-guard: ${reason}. It looked at no file, so its findings that were not reported stay unverified, never fixed, and every run exits 2. That lasts until there is at least one tracked file it scans; turning the gate off is a gap too.`;
  }
  if (g.kind === 'input') {
    return `${g.scanner}: ${reason}. Restore the file, or let the gate read its replacement, then run conductor-assess status again. Until then the findings it carried stay unverified, never fixed.`;
  }
  if (g.kind === 'diagnostic') {
    return `${g.scanner}: ${reason}.${remedy} Until that is resolved, its findings that were not reported stay unverified, never fixed.`;
  }
  return `Make ${g.scanner} run (${reason}), then run conductor-assess status again. Until it runs, nothing it would find is listed and its findings stay unverified.`;
}

const MAX_IMPROVEMENTS = 7;

// What is left before the baseline is stable, never a claim that it
// is. Overdue first, the review line always last, seven lines at most; when
// the middle would overflow, the lowest-priority lines are the ones dropped.
export function improvements(b: Baseline): string[] {
  const active = b.findings.filter((f) => f.status !== 'fixed');
  const from = (source: Finding['source']) => active.filter((f) => f.source === source);
  const earliest = (fs: Finding[]) => fs.map((f) => f.due).sort()[0]!;

  const gapLines = b.coverage.gaps.map(gapLine);
  const found: string[] = [];
  const suppressed = active.filter((f) => f.suppressed);
  if (suppressed.length) {
    found.push(
      `${suppressed.length} finding(s) are suppressed by a change to a gate's own ignore or tuning files, not fixed (earliest due ${earliest(suppressed)}). They stay open until the gate reports them again or those files are back to how they were when the findings were seen.`,
    );
  }
  const history = from('gitleaks');
  if (history.length) {
    found.push(
      `Revoke and rotate ${history.length} secret(s) found in git history (earliest due ${earliest(history)}). A fingerprint listed in .gitleaksignore is recorded as suppressed, not fixed; this tool cannot see rotation.`,
    );
  }
  const tracked = from('vault-guard');
  if (tracked.length) {
    found.push(
      `Remove ${tracked.length} secret(s) from tracked files and load them from the environment (earliest due ${earliest(tracked)}).`,
    );
  }
  const vulnerable = from('osv-scanner');
  if (vulnerable.length) {
    found.push(
      `Upgrade ${vulnerable.length} package(s) with known vulnerabilities to a fixed version at least seven days old (earliest due ${earliest(vulnerable)}).`,
    );
  }
  const deps = from('dep-guard');
  if (deps.length) {
    found.push(`Review ${deps.length} dependency finding(s) from dep-guard (earliest due ${earliest(deps)}).`);
  }

  const overdue = active.filter((f) => f.status === 'overdue').length;
  const first = overdue ? [`${overdue} finding(s) are overdue; start with those.`] : [];
  const last = 'Have a person review the areas no gate looks at (listed under Coverage) before an assessor does.';

  // Gap lines are never dropped. If they leave no room, fold them into one.
  let gaps = gapLines;
  if (first.length + gaps.length + 1 + (found.length ? 1 : 0) > MAX_IMPROVEMENTS && gaps.length > 1) {
    gaps = [`coverage gaps: ${b.coverage.gaps.map((g) => `${g.scanner} (${markdownText(g.reason)})`).join(', ')}`];
  }
  const room = MAX_IMPROVEMENTS - first.length - gaps.length - 1;
  let kept = found;
  if (found.length > room) {
    kept = found.slice(0, Math.max(room - 1, 0));
    kept.push(`and ${found.length - kept.length} more improvements: see the findings above`);
  }
  return [...first, ...gaps, ...kept, last];
}

// `handoff` is the guardrails section, produced elsewhere; an empty
// string leaves it out.
export function renderAssessment(b: Baseline, handoff: string): string {
  const last = b.history[b.history.length - 1];
  const out: string[] = [
    '# Pre-assessment baseline',
    '',
    `Baseline taken ${b.baselineDate}. Last checked ${last?.date ?? b.baselineDate}. Input: conductor ${markdownText(last?.conductor ?? 'unknown')}.`,
    '',
    `**${summaryLine(b)}.**`,
    '',
    'Each item is a finding from a conductor gate, mapped to the cited OWASP ASVS',
    '4.0.3 requirement. SOC 2 criteria are related, not an auditor-approved',
    'mapping. This is preparation for an assessment, not the result of one.',
    '',
    '## Coverage',
    '',
    `Checked by: ${b.coverage.sources.join(', ') || 'no gate'}.`,
  ];
  const runWide = b.coverage.gaps.filter(isRunWide);
  const didNotRun = b.coverage.gaps.filter((g) => !isRunWide(g) && notRun(g));
  const partly = b.coverage.gaps.filter((g) => !isRunWide(g) && !notRun(g) && g.scanner !== 'intent-guard');
  const intent = b.coverage.gaps.filter((g) => !notRun(g) && g.scanner === 'intent-guard');
  if (runWide.length) {
    out.push('', "About conductor's whole run, so every missing finding is unverified:", '');
    for (const g of runWide) out.push(`- ${g.scanner}: ${markdownText(g.reason)}`);
  }
  if (didNotRun.length) {
    out.push('', 'Did not run, so nothing it would find is listed below:', '');
    for (const g of didNotRun) out.push(`- ${g.scanner}: ${markdownText(g.reason)}`);
  }
  if (partly.length) {
    out.push('', 'Ran, but not over everything it read before, so its missing findings are unverified:', '');
    for (const g of partly) out.push(`- ${g.scanner}: ${markdownText(g.reason)}`);
  }
  if (intent.length) {
    out.push('', 'Not trusted, though no finding in this ledger waits for it:', '');
    for (const g of intent) out.push(`- ${g.scanner}: ${markdownText(g.reason)}`);
  }
  out.push('', 'Not looked at by any gate in this run:', '');
  for (const n of NOT_COVERED) out.push(`- ${n}`);

  for (const severity of SEVERITIES) {
    const items = b.findings.filter((f) => f.severity === severity && f.status !== 'fixed');
    if (!items.length) continue;
    out.push('', `## ${severity[0]!.toUpperCase()}${severity.slice(1)}`, '');
    out.push('| | ID | Rule | Where | ASVS | SOC 2 | Due | Status |', '|---|---|---|---|---|---|---|---|');
    for (const f of items) {
      const status = `${f.status}${f.suppressed ? ' (suppressed)' : ''}${f.unverified ? ' (unverified)' : ''}${f.new ? ' (new)' : ''}`;
      out.push(
        `| [ ] | ${f.id} | ${markdownText(f.rule)} ${markdownText(f.title)} | \`${markdownCode(location(f))}\` | ${f.asvs} | ${f.soc2.join(', ')} | ${f.due} | ${status} |`,
      );
    }
    out.push('');
    for (const f of items) {
      const advisories = f.advisories?.length ? ` (${f.advisories.map(markdownText).join(', ')})` : '';
      const moved = f.movedFrom?.length ? ` Moved from ${f.movedFrom.map((p) => `\`${markdownCode(p)}\``).join(', ')}.` : '';
      const raised = f.raisedFrom ? ` It was reported as ${f.raisedFrom} when first listed and took that finding's severity then.` : '';
      const dated = f.datedFrom ? ` Matches ${f.datedFrom} (${MATCHED_ON[f.source]}), first seen ${f.firstSeen}, so its due date counts from that day.${raised}` : '';
      const why = f.unverified && f.unverifiedReason ? ` Unverified: ${markdownText(f.unverifiedReason)}.` : '';
      out.push(`- **${f.id}** \`${markdownCode(f.evidence)}\`${advisories}.${moved}${dated}${why} Fix: ${f.fix}`);
    }
  }

  const suppressed = b.findings.filter((f) => f.suppressed && f.status !== 'fixed');
  if (suppressed.length) {
    out.push(
      '',
      '## Suppressed',
      '',
      "Not reported on the last check, but the gate's own ignore or tuning files changed since it",
      'reported them, so they are not counted as fixed. They keep their due dates and stay listed',
      'above until the gate reports them again or those files are back to how they were.',
      '',
    );
    for (const f of suppressed) {
      out.push(`- ${f.id} ${markdownText(f.rule)} \`${markdownCode(location(f))}\`, due ${f.due}, suppressed since ${f.suppressed!.since} by ${f.suppressed!.by.map((p) => `\`${markdownCode(p)}\``).join(', ')}`);
    }
  }

  const fixed = b.findings.filter((f) => f.status === 'fixed');
  if (fixed.length) {
    out.push(
      '',
      '## Fixed',
      '',
      'Confirmed gone on a later conductor run by the gate that found them, over the same inputs and with the same ignore settings as when it last reported them.',
    );
    if (fixed.some((f) => f.source === 'gitleaks')) out.push('Rotation is not something this tool can see.');
    out.push('');
    for (const f of fixed) out.push(`- [x] ${f.id} ${markdownText(f.rule)} \`${markdownCode(location(f))}\`, fixed ${f.fixedOn}`);
  }

  out.push('', '## To reach a stable baseline', '');
  improvements(b).forEach((line, i) => out.push(`${i + 1}. ${line}`));
  if (handoff.trim()) out.push('', handoff.trimEnd());
  return `${out.join('\n')}\n`;
}
