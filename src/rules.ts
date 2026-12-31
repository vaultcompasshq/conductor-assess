export type Severity = 'critical' | 'high' | 'medium' | 'low';

export const SEVERITIES: readonly Severity[] = ['critical', 'high', 'medium', 'low'];

// Days from first sighting to the due date. Per-finding overrides are future
// work.
export const DUE_DAYS: Record<Severity, number> = {
  critical: 7,
  high: 30,
  medium: 90,
  low: 180,
};

export interface RuleInfo {
  id: string;
  title: string;
  severity: Severity;
  // OWASP ASVS 4.0.3 requirement, the version CASA's Tier 2 procedure uses.
  asvs: string;
  // SOC 2 criteria the finding is evidence against. "Related", not a mapping
  // an auditor has signed off on.
  soc2: string[];
  fix: string;
}
