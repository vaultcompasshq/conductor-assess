import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { oneLine } from './display.ts';
import { SEVERITIES, type Severity } from './rules.ts';

export type Source = 'dep-guard' | 'vault-guard' | 'gitleaks' | 'osv-scanner';

export const REQUIRED_SOURCES: readonly Source[] = ['dep-guard', 'vault-guard', 'gitleaks', 'osv-scanner'];

export class ReportError extends Error {}

// The parts of a SARIF result this tool reads. Nothing else
// is looked at, and nothing is invented when a field is absent.
export interface SarifResult {
  ruleId?: string;
  message?: { text?: string };
  properties?: { severity?: string; details?: Record<string, unknown> };
  partialFingerprints?: Record<string, string>;
  locations?: Array<{
    physicalLocation?: {
      artifactLocation?: { uri?: string; uriBaseId?: string };
      region?: { startLine?: number };
    };
    logicalLocations?: Array<{ kind?: string; fullyQualifiedName?: string }>;
  }>;
}

// Every conductor/* result in conductor's own run, by name without the
// "conductor/" prefix, with the gate it names.
export interface ConductorDiagnostic {
  rule: string;
  product: string;
  role: string;
}

export interface ConductorReport {
  conductorVersion: string | null;
  // `details` is the run's properties.details bag (empty when absent).
  // `executionSuccessful` is null when the run does not say: conductor before
  // 1.0.0 writes no invocation on a gate's own run.
  runs: Array<{
    product: string;
    version: string | null;
    results: SarifResult[];
    details: Record<string, unknown>;
    executionSuccessful: boolean | null;
  }>;
  diagnostics: ConductorDiagnostic[];
  // From conductor's own run, and from each gate's run under that gate's name.
  notifications: Array<{ id: string; product: string | null }>;
  executionSuccessful: boolean | null;
  // Parts of the log that are not in the shape conductor writes, so something
  // it said may have been lost: a gap for the gate named, or for the whole run
  // when `product` is empty.
  malformed: Array<{ rule: OwnGap; product: string }>;
  // Why the log is not from a full run over the whole tree (a trust base, or
  // --staged), or null when nothing in it says so.
  partial: string | null;
}

// What a conductor/* id about a gate means for the ledger, whether conductor
// writes it as a SARIF result or as a tool execution notification: conductor
// has moved an id from one to the other (nothing-to-scan, in 0.18.0), and what
// it means did not change. Classified from the source of conductor 0.14.0,
// 1.4.0 and 1.6.0 (rule-ids.ts, gate-runner.ts, osv-coverage.ts, osv-baseline.ts,
// normalize.ts, output-sarif.ts) and from 0.14.0's real output:
//
// - gap: the gate's output cannot be relied on for this run, so the whole
//   source is a coverage gap and none of its missing findings can be fixed.
// - input: a statement about one input (a lockfile, a requirements file, a
//   manifest), never about the whole source. The lockfiles list conductor
//   writes in the osv-scanner run already reflects it; a missing finding
//   whose own input was not read stays unverified through that list.
// - info: no effect on what the gate looked at, or said again by something
//   that is read (see the comments in the table).
//
// Anything not in this table, including any future id, is a gap: an id this
// tool has not classified fails closed, in either form.
export const DIAGNOSTIC_CLASSES: Readonly<Record<string, 'gap' | 'input' | 'info'>> = {
  'gate-missing': 'gap',
  'gate-failed': 'gap',
  'gate-output-unparseable': 'gap',
  'blocking-count-mismatch': 'gap',
  'blocking-threshold-unknown': 'gap',
  // Written on the gate's own run, with executionSuccessful false (1.0.0 and
  // later), beside a gate-failed or gate-output-unparseable result.
  'gate-did-not-complete': 'gap',
  // dep-guard or vault-guard exited clean and examined nothing (1.2.0 and
  // later), so its silence says nothing about any finding. Deleting the only
  // flagged file can cause it too, but the report cannot tell that from a
  // gate that was kept from looking, so it is always a gap.
  'nothing-scanned': 'gap',
  'nothing-to-scan': 'input',
  'lockfiles-empty': 'input',
  'requirements-not-scanned': 'input',
  'manifests-not-handed': 'input',
  'lockfile-no-longer-scanned': 'input',
  'option-overridden': 'info',
  'base-comparison-unavailable': 'info',
  // The first is a gate run note that never reaches the SARIF log; the second
  // is written only on a run with a trust base.
  'requirements-direct-only': 'info',
  'requirements-not-pinned': 'info',
  // The gate was not started, so it has no run in the log, and a required
  // gate with no run is a gap already.
  'gate-deferred': 'info',
  'gate-excluded': 'info',
  'tree-unchanged': 'info',
  // The gate was not run, and conductor writes a gate-failed result beside
  // the note.
  'gate-program-refused': 'info',
  'version-skew': 'info',
  // No gate ran. It names none; every gate is a gap through its gate-failed
  // result or its missing run.
  'trust-base-refused': 'info',
  // About the exit code, a setting, or which copy of a gate ran. The gate
  // looked at what it would have looked at anyway.
  'gate-not-enforced': 'info',
  'option-is-gate-own': 'info',
  'node-modules-skipped': 'info',
  'path-fallback': 'info',
  // Written only on a pull-request run (one with a trust base), which status
  // never makes: which rules and base commit that run used. The findings are
  // the gates' own.
  'base-moved': 'info',
  'proposal-run': 'info',
  'control-change-proposed': 'info',
  'preview-under-proposed-rules': 'info',
  'trust-base-not-passed': 'info',
};

export function diagnosticClass(rule: string): 'gap' | 'input' | 'info' {
  return Object.hasOwn(DIAGNOSTIC_CLASSES, rule) ? DIAGNOSTIC_CLASSES[rule]! : 'gap';
}

const classified = (rule: string) => Object.hasOwn(DIAGNOSTIC_CLASSES, rule);

// The gap names this tool gives to what it reads itself. conductor writes none
// of them, so they are in no class above and are gaps through the default.
export type OwnGap =
  | 'unreadable-result'
  | 'unreadable-notification'
  | 'completion-unknown'
  | 'files-scanned-unknown'
  | 'online-lookups-cut-off'
  | 'online-lookups-unknown';

export interface GapSignal {
  rule: string;
  product: string;
  // True when conductor wrote the id and DIAGNOSTIC_CLASSES does not hold it.
  // Set by where the signal came from, never by its name: conductor could
  // write an id that has the name of one of this tool's own gaps.
  unknown: boolean;
  // True when conductor wrote a result or notification whose id could not be
  // read, so what it says is as little known as an unknown id.
  unreadable: boolean;
}

// Everything in the report that makes a gate's silence worthless: the gap ids,
// results first (they carry the reason conductor counts), then notifications,
// then the facts a gate's own run states, then what is malformed. A run whose
// executionSuccessful is false did not complete.
export function gapSignals(report: ConductorReport): GapSignal[] {
  const written = (rule: string, product: string): GapSignal => ({ rule, product, unknown: !classified(rule), unreadable: false });
  const own = (rule: string, product: string): GapSignal => ({ rule, product, unknown: false, unreadable: false });
  const signals: GapSignal[] = report.diagnostics.map((d) => written(d.rule, d.product));
  for (const n of report.notifications) {
    if (n.id.startsWith('conductor/')) signals.push(written(n.id.slice('conductor/'.length), n.product ?? ''));
  }
  for (const run of report.runs) {
    if (run.executionSuccessful === false) signals.push(own('gate-did-not-complete', run.product));
    const rule = run.product === 'vault-guard' ? filesScannedGap(run.details) : run.product === 'dep-guard' ? onlineGap(run.details) : null;
    if (rule) signals.push(own(rule, run.product));
  }
  for (const m of report.malformed) {
    signals.push({ ...own(m.rule, m.product), unreadable: m.rule === 'unreadable-result' || m.rule === 'unreadable-notification' });
  }
  return signals.filter((s) => diagnosticClass(s.rule) === 'gap');
}

// A vault-guard run that counts 0 files examined nothing: conductor 0.14.0
// already carries that count, and writes the nothing-scanned note only from
// 1.2.0. conductor 0.14.0 to 1.4.0 copies the count unchecked and writes null
// when vault-guard sent none, so anything but a positive whole number, a
// missing count included, does not say that vault-guard looked at a file.
function filesScannedGap(details: Record<string, unknown>): OwnGap | 'nothing-scanned' | null {
  const count = details.filesScanned;
  if (count === 0) return 'nothing-scanned';
  return Number.isInteger(count) && (count as number) > 0 ? null : 'files-scanned-unknown';
}

// dep-guard's online lookups have a deadline. Lookups it cut off report
// nothing, and `skipped-by-deadline` is the only place the log says so: no
// result, no notification, and the run still counts as completed. conductor
// 0.14.0 to 1.4.0 always writes `online` (a boolean, with the count beside it
// when dep-guard sent one) or, when dep-guard sent no usable online summary,
// `online-flag` alone: "passed" or "not passed". An online run with no count,
// or a run that says neither, may have been cut off. "not passed" is no gap:
// it is what an offline dep-guard without the summary gives, although
// dep-guard's own config can still have turned lookups on (README, "What this
// cannot see").
function onlineGap(details: Record<string, unknown>): OwnGap | null {
  const skipped = details['skipped-by-deadline'];
  if (skipped !== undefined) return skipped === 0 ? null : 'online-lookups-cut-off';
  if (details.online === false || (details.online === undefined && details['online-flag'] === 'not passed')) return null;
  return 'online-lookups-unknown';
}

// Whether dep-guard asked the registries: null when the log cannot say.
export function depGuardOnlineFrom(report: ConductorReport): boolean | null {
  const details = runDetails(report, 'dep-guard');
  if (details?.online === true || details?.['online-flag'] === 'passed') return true;
  return details?.online === false ? false : null;
}

// The lockfiles the umbrella handed osv-scanner, from conductor's display
// string "N (a, b [no packages read])". A file marked "[no packages read]" was
// not scanned. Tracked names may contain ", ", so the parse is trusted only
// when it yields exactly N entries and every entry is a tracked path;
// anything else is null, which callers treat as "conductor did not say".
export function parseLockfiles(detail: unknown, tracked: ReadonlySet<string>): Set<string> | null {
  if (typeof detail !== 'string') return null;
  if (detail === '0') return new Set();
  const m = /^([1-9]\d*) \((.+)\)$/s.exec(detail);
  if (!m) return null;
  const entries = m[2]!.split(', ');
  if (entries.length !== Number(m[1])) return null;
  const scanned = new Set<string>();
  for (const entry of entries) {
    const empty = entry.endsWith(' [no packages read]');
    const file = empty ? entry.slice(0, -' [no packages read]'.length) : entry;
    if (!tracked.has(file)) return null;
    if (!empty) scanned.add(file);
  }
  return scanned;
}

function runDetails(report: ConductorReport, product: string): Record<string, unknown> | null {
  return report.runs.find((r) => r.product === product)?.details ?? null;
}

// The lockfiles osv-scanner read. With no lockfile at all conductor writes no
// details for the osv-scanner run and says conductor/nothing-to-scan instead,
// as a result up to 0.17.0 and as a notification from 0.18.0. Either means
// nothing was read. Null: conductor did not say.
export function osvScannedFrom(report: ConductorReport, tracked: ReadonlySet<string>): Set<string> | null {
  const details = runDetails(report, 'osv-scanner');
  if (details && 'lockfiles' in details) return parseLockfiles(details.lockfiles, tracked);
  const nothing =
    report.diagnostics.some((d) => d.rule === 'nothing-to-scan' && d.product === 'osv-scanner') ||
    report.notifications.some((n) => n.id === 'conductor/nothing-to-scan' && n.product === 'osv-scanner');
  return nothing ? new Set() : null;
}

// osv-scanner's own list of advisories its osv-scanner.toml filtered, as
// conductor carries it: a display string whose reasons are free text from the
// repository. Null when absent, which means nothing, never "nothing filtered".
export function osvFilteredFrom(report: ConductorReport): string | null {
  const value = runDetails(report, 'osv-scanner')?.['suppressed-by-osv-scanner.toml'];
  return typeof value === 'string' ? value : null;
}

// Whether an advisory id appears in that string as a whole token. Not split:
// reasons may hold commas and parentheses. Over-matching only over-suppresses.
export function filteredBy(filtered: string | null, advisory: string): boolean {
  if (!filtered || !advisory) return false;
  const id = advisory.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return new RegExp(`(^|[^A-Za-z0-9._:-])${id}($|[^A-Za-z0-9._:-])`).test(filtered);
}

export interface RawFinding {
  ruleId: string;
  source: Source;
  severity: Severity;
  file: string;
  absolute: boolean;
  line: number;
  identity: string;
  evidence: string;
  advisories?: string[];
  packageName?: string;
  skippedPath?: boolean;
  // Under vendored or generated code, or a lockfile for vault-guard. Kept only
  // so a finding moved here stays open; never reported.
  ignoredPath?: boolean;
  // vault-guard, in a file git neither tracks nor ignores. Counted as a
  // finding with no place, and kept only so a finding moved here stays open.
  untrackedPath?: boolean;
}

// Long unbroken tokens are what keys and passwords look like. Evidence is
// copied into the ledger and checklist, which may be committed, so mask them.
const SECRET_LIKE = /[A-Za-z0-9_\-+/=]{24,}/g;
const MAX_EVIDENCE = 160;

export function redact(text: string): string {
  return text.replace(SECRET_LIKE, '[redacted]');
}

function evidenceOf(text: string): string {
  return redact(text).slice(0, MAX_EVIDENCE);
}

function asObject(value: unknown): Record<string, any> {
  return value !== null && typeof value === 'object' && !Array.isArray(value) ? (value as Record<string, any>) : {};
}

function asString(value: unknown): string | null {
  return typeof value === 'string' ? value : null;
}

// The details a finding is made from, per gate. A gate's other details are not
// read, so their type is not judged.
const DETAILS_READ: Readonly<Record<Source, readonly string[]>> = {
  gitleaks: ['commit'],
  'vault-guard': ['type', 'value'],
  'osv-scanner': ['version'],
  'dep-guard': [],
};

// Whether every field findingsFromReport reads from a gate's result is absent
// (or null) or of the type SARIF and conductor give it. A finding made from
// any other result could have the wrong place or identity, or a line the
// ledger refuses.
function readableResult(result: Record<string, any>, product: string): boolean {
  const absent = (v: unknown) => v === undefined || v === null;
  const text = (v: unknown) => absent(v) || typeof v === 'string';
  const isObject = (v: unknown) => v !== null && typeof v === 'object' && !Array.isArray(v);
  const object = (v: unknown) => absent(v) || isObject(v);
  const list = (v: unknown) => absent(v) || Array.isArray(v);

  const { ruleId, message, properties, partialFingerprints, locations } = result;
  if (!text(ruleId) || !object(message) || !text(message?.text)) return false;
  if (!object(properties) || !text(properties?.severity) || !object(properties?.details)) return false;
  if (isSource(product) && !DETAILS_READ[product].every((key) => text(properties?.details?.[key]))) return false;
  if (!object(partialFingerprints) || !text(partialFingerprints?.['gitleaks/v1'])) return false;
  if (!list(locations) || !object(locations?.[0])) return false;
  const { physicalLocation: physical, logicalLocations: logical } = asObject(locations?.[0]);
  if (!object(physical) || !object(physical?.artifactLocation) || !text(physical?.artifactLocation?.uri)) return false;
  const line = physical?.region?.startLine;
  if (!object(physical?.region) || !(absent(line) || (Number.isInteger(line) && line >= 0))) return false;
  return list(logical) && (logical ?? []).every((l: any) => isObject(l) && text(l.kind) && text(l.fullyQualifiedName));
}

export function readConductorReport(path: string): ConductorReport {
  let text: string;
  try {
    text = readFileSync(path, 'utf8');
  } catch (err) {
    throw new ReportError(`conductor's report could not be read: ${(err as Error).message}`);
  }
  let log: Record<string, any>;
  try {
    log = asObject(JSON.parse(text));
  } catch (err) {
    // Node quotes the text it could not parse.
    throw new ReportError(`conductor's report is not JSON: ${oneLine((err as Error).message)}`);
  }
  if (log.version !== '2.1.0' || !Array.isArray(log.runs)) {
    throw new ReportError("conductor's report is not a SARIF 2.1.0 log");
  }

  const report: ConductorReport = {
    conductorVersion: null,
    runs: [],
    diagnostics: [],
    notifications: [],
    executionSuccessful: null,
    malformed: [],
    partial: null,
  };
  for (const raw of log.runs as unknown[]) {
    const run = asObject(raw);
    const driver = asObject(asObject(run.tool).driver);
    const product = asString(driver.name);
    if (!product) throw new ReportError("conductor's report has a run with no tool name");
    // conductor writes the list on every run, empty when there is nothing to
    // report. Reading an absent one as empty would read as "found nothing".
    if (!Array.isArray(run.results)) {
      throw new ReportError(`conductor's report has a ${oneLine(product)} run whose results are not a list`);
    }
    const owner = product === 'conductor' ? '' : product;
    // conductor's own results are read below, by id, and make no finding.
    const results = (run.results as unknown[]).filter(
      (r) => r !== null && typeof r === 'object' && !Array.isArray(r) && (product === 'conductor' || readableResult(r, product)),
    ) as SarifResult[];
    if (results.length !== run.results.length) report.malformed.push({ rule: 'unreadable-result', product: owner });
    const invocation = asObject(Array.isArray(run.invocations) ? run.invocations[0] : undefined);
    const executionSuccessful = typeof invocation.executionSuccessful === 'boolean' ? invocation.executionSuccessful : null;
    const listed = invocation.toolExecutionNotifications ?? [];
    if (!Array.isArray(listed)) report.malformed.push({ rule: 'unreadable-notification', product: owner });
    for (const notice of Array.isArray(listed) ? listed : []) {
      const id = asString(asObject(asObject(notice).descriptor).id);
      const said = asObject(asObject(asObject(notice).properties).details);
      // A note on a gate's own run is about that gate, whatever it names.
      const about = product === 'conductor' ? asString(said.product) : product;
      if (id) report.notifications.push({ id, product: about });
      else report.malformed.push({ rule: 'unreadable-notification', product: about ?? '' });
      if (id === 'conductor/nothing-scanned' && said.reason === 'staged-set-empty') report.partial ??= 'it was made with --staged';
    }
    report.partial ??= partialRun(product, asObject(run.properties));
    if (product !== 'conductor') {
      report.runs.push({
        product,
        version: asString(driver.version),
        results,
        details: { ...asObject(asObject(run.properties).details) },
        executionSuccessful,
      });
      continue;
    }
    report.conductorVersion = asString(driver.version);
    report.executionSuccessful = executionSuccessful ?? report.executionSuccessful;
    // conductor writes the flag whenever it writes its own run.
    if (executionSuccessful === null) report.malformed.push({ rule: 'completion-unknown', product: '' });
    // Every conductor/* result, not a fixed few: what each means is decided
    // by DIAGNOSTIC_CLASSES, and an id it does not know is a gap.
    for (const result of results) {
      const id = asString(result.ruleId);
      if (!id) report.malformed.push({ rule: 'unreadable-result', product: '' });
      if (!id?.startsWith('conductor/')) continue;
      const details = asObject(result.properties?.details);
      report.diagnostics.push({ rule: id.slice('conductor/'.length), product: asString(details.product) ?? '', role: asString(details.role) ?? '' });
    }
  }
  // From 1.0.0 every gate's run carries the flag too. A log with no conductor
  // run names no version, but one gate run that has it says enough.
  const flagged = (report.conductorVersion !== null && !report.conductorVersion.startsWith('0.')) || report.runs.some((r) => r.executionSuccessful !== null);
  if (flagged) {
    for (const r of report.runs) if (r.executionSuccessful === null) report.malformed.push({ rule: 'completion-unknown', product: r.product });
  }
  return report;
}

// What in a run says that conductor did not look at the whole tree under the
// repository's own policy, the same in conductor 0.14.0, 1.4.0 and 1.6.0. A trust
// base is named in the conductor run, which is there only when conductor had
// something to say; osv-scanner's comparison and dep-guard's mode ("audit" on
// a full run, "base" or "staged" otherwise) say it on their own runs. A
// --staged log with neither a dep-guard run nor an empty index says nothing.
function partialRun(product: string, properties: Record<string, any>): string | null {
  const details = asObject(properties.details);
  if (product === 'conductor' && (properties.trustBase ?? null) !== null) {
    // conductor writes the same key when it refused a pull-request run that was
    // given no base.
    return asObject(properties.trustBase).notGiven === true
      ? 'conductor refused it because no trust base was given'
      : 'it was made with a trust base, as on a pull request';
  }
  if (product === 'osv-scanner' && (details['baseline-ref'] ?? null) !== null) return 'osv-scanner compared against a base, as on a pull request';
  if (product === 'dep-guard' && (details.mode ?? null) !== null && details.mode !== 'audit') {
    return details.mode === 'staged' ? 'it was made with --staged' : `dep-guard ran in ${oneLine(JSON.stringify(details.mode))} mode, not over the whole tree`;
  }
  return null;
}

function severityOf(result: SarifResult): Severity {
  const value = result.properties?.severity;
  if (value === 'info') return 'low';
  // Unscored must not be quietly deferred, so an absent or unknown severity is high.
  return SEVERITIES.find((s) => s === value) ?? 'high';
}

function locationOf(result: SarifResult): { file: string; absolute: boolean; line: number } {
  const physical = result.locations?.[0]?.physicalLocation;
  const uri = physical?.artifactLocation?.uri;
  const line = physical?.region?.startLine ?? 0;
  if (!uri) return { file: '', absolute: false, line };
  if (uri.startsWith('file://')) {
    try {
      return { file: fileURLToPath(uri), absolute: true, line };
    } catch {
      // An unparsable uri is treated as no location; placeFindings counts it as a gap.
      return { file: '', absolute: false, line };
    }
  }
  return { file: uri, absolute: false, line };
}

function packageOf(result: SarifResult): string {
  const logical = result.locations?.[0]?.logicalLocations?.find((l) => l.kind === 'package');
  return logical?.fullyQualifiedName ?? '';
}

function suffix(ruleId: string): string {
  return ruleId.slice(ruleId.indexOf('/') + 1);
}

function isSource(product: string): product is Source {
  return (REQUIRED_SOURCES as readonly string[]).includes(product);
}

export function findingsFromReport(report: ConductorReport): RawFinding[] {
  const out: RawFinding[] = [];
  const osvGroups = new Map<string, RawFinding>();

  for (const run of report.runs) {
    if (!isSource(run.product)) continue;
    const source = run.product;
    for (const result of run.results) {
      const ruleId = result.ruleId ?? `${source}/unknown`;
      const severity = severityOf(result);
      const loc = locationOf(result);
      const details = asObject(result.properties?.details);
      const base = { ruleId, source, severity, ...loc };

      if (source === 'gitleaks') {
        const rule = suffix(ruleId);
        const commit = asString(details.commit) ?? '';
        const identity = result.partialFingerprints?.['gitleaks/v1'] ?? `${commit}:${loc.file}:${rule}:${loc.line}`;
        out.push({ ...base, identity, evidence: evidenceOf(`${rule} in commit ${commit.slice(0, 12)}`) });
      } else if (source === 'vault-guard') {
        const type = asString(details.type) ?? suffix(ruleId);
        const value = asString(details.value) ?? '';
        out.push({ ...base, identity: `${type}|${value}`, evidence: evidenceOf(`${type} ${value}`) });
      } else if (source === 'osv-scanner') {
        const name = packageOf(result);
        const version = asString(details.version) ?? '';
        const key = `${name}|${version}|${physicalUri(result)}`;
        const advisory = suffix(ruleId);
        const group = osvGroups.get(key);
        if (group) {
          if (SEVERITIES.indexOf(severity) < SEVERITIES.indexOf(group.severity)) group.severity = severity;
          if (!group.advisories!.includes(advisory)) group.advisories!.push(advisory);
        } else {
          const finding: RawFinding = {
            ...base,
            ruleId: 'osv-scanner/package',
            line: 0,
            identity: `${name}@${version}`,
            evidence: evidenceOf(`${name}@${version}`),
            advisories: [advisory],
            packageName: name,
          };
          osvGroups.set(key, finding);
          out.push(finding);
        }
      } else {
        const name = packageOf(result);
        out.push({
          ...base,
          identity: `${name}|${ruleId}`,
          evidence: evidenceOf(`${name}: ${result.message?.text ?? ''}`),
          packageName: name,
        });
      }
    }
  }
  for (const group of osvGroups.values()) group.advisories!.sort();
  return out;
}

function physicalUri(result: SarifResult): string {
  return result.locations?.[0]?.physicalLocation?.artifactLocation?.uri ?? '';
}
