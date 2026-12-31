import type { RawFinding } from './conductor-report.ts';
import type { RuleInfo } from './rules.ts';

// One reviewed table. SOC 2 criteria are related, never mapped. Check any
// change to this table against the ASVS 4.0.3 text.
const TABLE: Record<RawFinding['source'], Omit<RuleInfo, 'id' | 'severity'>> = {
  gitleaks: {
    title: 'Secret in git history',
    asvs: 'V2.10.4',
    soc2: ['CC6.1'],
    fix: 'Revoke the secret at its issuer first; removing it from history does not un-leak it.',
  },
  'vault-guard': {
    title: 'Secret in a tracked file',
    asvs: 'V2.10.4',
    soc2: ['CC6.1'],
    fix: 'Remove it from the file, rotate it, and load it from the environment.',
  },
  'osv-scanner': {
    title: 'Dependency with a known vulnerability',
    asvs: 'V14.2.1',
    soc2: ['CC7.1'],
    fix: 'Upgrade to a fixed version that is at least seven days old.',
  },
  'dep-guard': {
    title: 'Dependency source or integrity risk',
    asvs: 'V14.2.4',
    soc2: ['CC7.1'],
    fix: "Read dep-guard's finding; replace or re-pin the dependency from the registry.",
  },
};

export function ruleInfoFor(f: RawFinding): RuleInfo {
  const row = TABLE[f.source];
  return { id: f.ruleId, severity: f.severity, ...row, soc2: [...row.soc2] };
}
