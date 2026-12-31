import { lstatSync, realpathSync } from 'node:fs';
import { join } from 'node:path';
import type { Baseline } from './baseline.ts';

// `unreadable` is set when a policy file exists but cannot be relied on: a link
// out of the repository, a non-file, or one over the size limit.
export interface PolicyFacts {
  exists: boolean;
  unreadable?: boolean;
}

const POLICY = '.guardrails.yaml';
const MAX_POLICY_BYTES = 256 * 1024;

interface Role {
  role: string;
  product: string;
  stage: string;
  why: string;
}

const ROLES: readonly Role[] = [
  { role: 'secrets', product: 'vault-guard', stage: 'commit', why: 'Stops a new secret at commit time.' },
  { role: 'dependencies', product: 'dep-guard', stage: 'commit', why: 'Checks every dependency a change adds.' },
  { role: 'secrets-history', product: 'gitleaks', stage: 'ci', why: 'Scans the history a pull request adds.' },
  { role: 'vulnerabilities', product: 'osv-scanner', stage: 'ci', why: '' },
  { role: 'intent', product: 'intent-guard', stage: 'ci', why: 'Optional. Leave enforce: false until a frozen contract exists.' },
];
const REQUIRED = ROLES.filter((r) => r.role !== 'intent');

// Only whether the policy file is there and safe to rely on. The file is
// untrusted: a link out of the repository, a non-file or a large file is not
// read at all, and its text is never parsed. Which gates ran comes from
// conductor's report (the ledger's coverage), not from this file.
export function readPolicyFacts(root: string): PolicyFacts {
  const path = join(root, POLICY);
  let st;
  try {
    st = lstatSync(path);
  } catch {
    return { exists: false };
  }
  const unreadable: PolicyFacts = { exists: true, unreadable: true };
  if (!st.isFile() || st.size > MAX_POLICY_BYTES) return unreadable;
  try {
    if (realpathSync(path) !== join(realpathSync(root), POLICY)) return unreadable;
  } catch {
    return unreadable;
  }
  return { exists: true };
}

export function renderHandoff(b: Baseline, policy: PolicyFacts): string {
  const open = b.findings.filter((f) => f.status !== 'fixed');
  const osvOpen = open.filter((f) => f.source === 'osv-scanner').length;
  const out: string[] = [
    '## Guardrails for future changes',
    '',
    'This ledger tracks what is already here. conductor\'s gates keep new work from',
    'adding to it. Start from conductor\'s own policy file rather than writing one:',
    '',
    '    conductor init --dry-run',
    '    conductor init --hook',
    '',
  ];
  const osvAdvice = (n: number) =>
    `Keep present-on-base: report (what init writes) so the ${n} known item(s) here do not block every pull request.`;
  if (policy.exists) {
    if (policy.unreadable) {
      out.push(
        `${POLICY} exists but could not be read safely. Check it is a regular file inside the repository and under 256 KB.`,
      );
    } else {
      const ran = new Set(b.coverage.sources);
      // Only a gate that did not run is a role to enable. One that ran but
      // missed an input, or whose output conductor distrusts, is listed under
      // Coverage instead.
      const notRun = new Set(b.coverage.gaps.filter((g) => (g.kind ?? 'not-run') === 'not-run').map((g) => g.scanner));
      const otherGap = new Set(b.coverage.gaps.filter((g) => (g.kind ?? 'not-run') !== 'not-run').map((g) => g.scanner));
      const missing = REQUIRED.filter((r) => notRun.has(r.product) || (!ran.has(r.product as never) && !otherGap.has(r.product)));
      const distrusted = REQUIRED.filter((r) => !missing.includes(r) && otherGap.has(r.product));
      for (const r of missing) {
        out.push(`${r.role} (${r.product}) did not run in conductor's report; check that ${POLICY} enables it.`);
      }
      for (const r of distrusted) {
        out.push(`${r.role} (${r.product}) ran, but not every finding it carried could be confirmed; see Coverage above.`);
      }
      if (!missing.length && !distrusted.length) out.push("Every required gate ran in conductor's report.");
    }
    if (osvOpen) out.push(osvAdvice(osvOpen));
  } else {
    out.push(
      'Recommended gates for this repository:',
      '',
      '| Role | Product | Stage | Why |',
      '|---|---|---|---|',
    );
    for (const r of ROLES) {
      let why = r.why;
      if (r.role === 'vulnerabilities') {
        why = 'Checks the packages a change adds or updates.';
        if (osvOpen) why += ` ${osvAdvice(osvOpen)}`;
      }
      out.push(`| ${r.role} | ${r.product} | ${r.stage} | ${why} |`);
    }
  }
  if (open.length) {
    out.push(
      '',
      'An enforced gate also fails a push run on the findings listed here until they',
      'are fixed. Use enforce: false for that gate while the ledger is worked down',
      '(conductor\'s adoption ramp).',
    );
  }
  return `${out.join('\n')}\n`;
}
