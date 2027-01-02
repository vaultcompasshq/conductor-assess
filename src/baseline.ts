import { createHash } from 'node:crypto';
import { posix } from 'node:path';
import { DUE_DAYS, SEVERITIES, type Severity } from './rules.ts';
import {
  filteredBy,
  gapSignals,
  REQUIRED_SOURCES,
  redact,
  type ConductorReport,
  type GapSignal,
  type RawFinding,
  type Source,
} from './conductor-report.ts';
import { changedControls, type ControlFiles, type ControlSet } from './controls.ts';
import { ruleInfoFor } from './mapping.ts';

// The gates whose findings a ledger holds. Other sources are future work.
export type LedgerSource = Source;
export type Status = 'open' | 'overdue' | 'fixed';
export const SCHEMA = 2;

// The tool name a ledger records. A ledger written under the earlier name,
// baseline-guard, is read the same way; every ledger written from now on,
// an updated one included, records the current name.
export const TOOL = 'conductor-assess';
export const EARLIER_TOOL = 'baseline-guard';

export interface Finding {
  id: string;
  rule: string;
  title: string;
  severity: Severity;
  asvs: string;
  soc2: string[];
  fix: string;
  source: LedgerSource;
  file: string;
  line: number;
  // What the finding is, per source. Evidence is redacted and cut for
  // display, so pairing and move checks use this, never the evidence.
  identity: string;
  evidence: string;
  advisories?: string[];
  firstSeen: string;
  due: string;
  status: Status;
  fixedOn?: string;
  // The last check that saw the finding, and the HEAD commit it ran on (git's
  // rename detection starts there).
  lastSeen: string;
  seenHead?: string;
  // The check head of the first check that saw the finding in its current
  // file. Copies are read from that commit and its descendants. Absent on a
  // ledger written before this key existed.
  fileSince?: string;
  // The digest of its gate's control files when it was first seen and when it
  // was last seen. A missing finding whose gate's control files differ from
  // either is suppressed, never fixed.
  controlsFirst: string;
  controlsAt: string;
  // osv-scanner and dep-guard: the lockfiles the gate read when it last
  // reported the finding. A missing finding whose input is no longer read is
  // unverified, never fixed.
  inputs?: string[];
  // dep-guard: true when its online lookups were on when it last reported the
  // finding. A run without them does not close it. Absent in a ledger written
  // before this key was recorded, and then not checked.
  online?: boolean;
  // Earlier paths, when the same finding was found again somewhere else.
  movedFrom?: string[];
  // Not reported, and the gate's own suppression or tuning changed since it
  // last reported it (or conductor named it as filtered). Keeps its due date.
  suppressed?: { since: string; by: string[] };
  // Not reported, but the gate did not look at it the same way; carried
  // forward rather than confirmed.
  unverified?: boolean;
  unverifiedReason?: string;
  // True when the finding first appeared after the baseline was taken.
  new?: boolean;
  // The id of the finding this one took its firstSeen from: it appeared while
  // that finding, the same by crossKey, was in the ledger and not fixed. Only
  // the report and the JSON read it; no check depends on it.
  datedFrom?: string;
  // With datedFrom: the severity the gate gave this finding when it appeared,
  // when that was laxer than the one it took from the other finding.
  raisedFrom?: Severity;
}

// `kind` tells a gate that did not run (or whose output conductor distrusts)
// from one that ran without one of its inputs. Missing reads as "not-run".
export type GapKind = 'not-run' | 'diagnostic' | 'input' | 'unplaceable';

export interface Gap {
  scanner: string;
  reason: string;
  kind?: GapKind;
  // True when the gap stands only because this tool does not know conductor's
  // id, so upgrading it is the remedy. In memory only, for the run that found
  // it: storedCoverage leaves it out of the ledger and the JSON.
  unknownId?: true;
}

export interface Coverage {
  sources: LedgerSource[];
  gaps: Gap[];
}

export interface CheckRecord {
  date: string;
  conductor: string | null;
  open: number;
  overdue: number;
  fixed: number;
  unverified: number;
  suppressed: number;
  new: number;
  head: string | null;
  // "committed": the ledger lives in the repository and the check started
  // from its committed copy. "outside-repo": --out outside the repository,
  // so edits to the ledger cannot be detected.
  ledger: 'committed' | 'outside-repo';
}

export interface Baseline {
  tool: typeof TOOL | typeof EARLIER_TOOL;
  schema: 2;
  baselineDate: string;
  coverage: Coverage;
  findings: Finding[];
  history: CheckRecord[];
  // Control-file digest to the path-to-hash map it stands for, so a report can
  // name which file changed. Kept for the digests still referenced.
  controlSets: Record<string, ControlFiles>;
  // IDs (never values) of the results seen at the last check under a path the
  // ledger does not report, each with the date it was first seen there. Such
  // a result can carry a missing finding only if it appeared after the finding
  // did, so a fixture that predates a finding never holds a real fix open,
  // while a copy made at any time after it does.
  unreportedSeen: Record<string, string>;
  // Set when assess --force took this baseline over an existing ledger, which
  // restarted every due date; oldest first. Absent on a ledger that replaced
  // none, or one written before this key was recorded.
  replaced?: Replacement[];
}

// One forced replacement: when, and the open and overdue findings the replaced
// ledger held then, counted apart as in a history entry. Both null when that
// ledger could not be read.
export interface Replacement {
  date: string;
  open: number | null;
  overdue: number | null;
}

// Whether git records a finding's file as moved since the check that last saw
// it: the new path, null for no move, "missing" when the file is still tracked
// but not in the working tree (so the gate did not read it), "unknown" when
// git cannot say and the file is gone, "never-committed" when in addition no
// commit ever held it, "no-base" when the file is there and no commit holds it
// to compare with, "git-failed" when a git call failed or stopped short. Never
// asked in a partial clone: the CLI refuses one before anything runs.
export type MoveFact = { to: string } | null | 'unknown' | 'missing' | 'never-committed' | 'no-base' | 'git-failed';

// Why a finding with one of these facts is not closed. What clears the first:
// any commit that holds a file at the path is something to compare with.
// How to clear a vault-guard finding whose file is gone for good.
const CLEARS = 'If what was found there is really gone, commit a file without it at that path and run status; once the finding reads fixed, that file can be deleted';
const NOT_COMPARED: Readonly<Record<'never-committed' | 'no-base' | 'git-failed', (file: string) => string>> = {
  'never-committed': (file) => `${file} is gone and no commit ever held it, so git cannot tell a deletion from a move. ${CLEARS}`,
  'no-base': (file) => `no commit holds ${file} to compare with, so git cannot show whether it was copied. Commit the file, then run status again`,
  'git-failed': (file) => `git could not finish comparing ${file} with earlier commits, so a move or a copy cannot be ruled out. Run status again`,
};

// Everything a check knows besides conductor's results, gathered by the CLI
// so reconcile stays a pure function.
export interface CheckContext {
  date: string;
  conductor: string | null;
  coverage: Coverage;
  head: string | null;
  tracked: ReadonlySet<string>;
  unplaceable: Partial<Record<LedgerSource, number>>;
  controls: Record<LedgerSource, ControlSet>;
  // Whether dep-guard asked the registries; null when conductor did not say.
  depGuardOnline: boolean | null;
  osvScanned: ReadonlySet<string> | null;
  osvFiltered: string | null;
  shallow: boolean;
  isAncestor: (commit: string) => boolean | null;
  moved: (f: Finding) => MoveFact;
  ledger: CheckRecord['ledger'];
}

export type AssessContext = Pick<CheckContext, 'date' | 'conductor' | 'coverage' | 'head' | 'tracked' | 'controls' | 'depGuardOnline' | 'ledger'>;

const unreported = (f: RawFinding) => f.skippedPath || f.ignoredPath || f.untrackedPath;

const DATE = /^\d{4}-\d{2}-\d{2}$/;
const FINDING_ID = /^[0-9a-f]{12}$/;
const HEX_COMMIT = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;

export function addDays(date: string, days: number): string {
  const d = new Date(`${date}T00:00:00Z`);
  d.setUTCDate(d.getUTCDate() + days);
  return d.toISOString().slice(0, 10);
}

function normalize(text: string): string {
  return text.replace(/\s+/g, ' ');
}

// vault-guard masks a value with a non-ASCII ellipsis. The ledger and the
// assessment stay plain ASCII, so fold it to three dots before writing.
// Identity is folded only, not redacted (a package name or a fingerprint must
// stay exact), except vault-guard's, which pairs by rule and file anyway.
function ascii(text: string): string {
  return text.replace(/\u2026/g, '...');
}

function cleaned(raw: RawFinding[]): RawFinding[] {
  return raw.map((f) => ({
    ...f,
    identity: f.source === 'vault-guard' ? redact(ascii(f.identity)) : ascii(f.identity),
    evidence: ascii(f.evidence),
  }));
}

type Identified = RawFinding & { id: string };

// The ID ignores the line number so moving code does not churn it; repeats of
// the same identity in one file are told apart by occurrence order.
export function assignIds(raw: RawFinding[]): Identified[] {
  const seen = new Map<string, number>();
  return raw.map((f) => {
    const key = `${f.ruleId}|${f.file}|${normalize(f.identity)}`;
    const n = seen.get(key) ?? 0;
    seen.set(key, n + 1);
    const id = createHash('sha256').update(`${key}|${n}`).digest('hex').slice(0, 12);
    return { ...f, id };
  });
}

function packageOf(identity: string): string {
  const at = identity.lastIndexOf('@');
  return at > 0 ? identity.slice(0, at) : identity;
}

// Pass 1: what a finding still is after its line was edited, in the same file.
// A dependency is the same package at any version; a dep-guard finding is its
// package and rule (so a different package in the same manifest is a fix plus
// a new finding, not a re-labelled one).
function sameFileKey(source: Source, rule: string, file: string, identity: string): string {
  if (source === 'osv-scanner') return `${rule}|${file}|${packageOf(identity)}`;
  if (source === 'dep-guard') return `${rule}|${file}|${identity}`;
  return `${rule}|${file}`;
}

// Passes 2 and 3: what a finding is wherever it sits. vault-guard: type and
// masked value. osv-scanner: the package. dep-guard: package and rule.
// gitleaks: rule, file and line with the commit taken out, so a rebase that
// keeps the secret does not re-date it.
function crossKey(source: Source, rule: string, identity: string): string {
  if (source === 'osv-scanner') return `${rule}|${packageOf(identity)}`;
  if (source === 'gitleaks') return `${rule}|${identity.slice(identity.indexOf(':') + 1)}`;
  return `${rule}|${normalize(identity)}`;
}

export function commitOf(identity: string): string {
  return identity.slice(0, Math.max(identity.indexOf(':'), 0));
}

const stricter = (a: Severity, b: Severity): Severity => (SEVERITIES.indexOf(a) < SEVERITIES.indexOf(b) ? a : b);

// A re-check can only tighten a finding: take conductor's severity when it is
// stricter than the ledger's, and restart nothing but the due date, which is
// firstSeen plus the stricter severity's days. It is never loosened.
function tightened(f: Finding, current: Severity, date: string): Pick<Finding, 'severity' | 'due' | 'status'> {
  const severity = stricter(current, f.severity);
  const due = severity === f.severity ? f.due : addDays(f.firstSeen, DUE_DAYS[severity]);
  return { severity, due, status: dueStatus(due, date) };
}

// The lockfiles dep-guard reads, and the manifest each kind belongs beside.
// A lockfile kind with no manifest here gets no excuse when it disappears.
const DEP_GUARD_LOCKFILES = ['package-lock.json', 'npm-shrinkwrap.json', 'pnpm-lock.yaml', 'yarn.lock', 'bun.lock', 'bun.lockb'];
export const MANIFESTS: Readonly<Record<string, readonly string[]>> = {
  'package-lock.json': ['package.json'],
  'npm-shrinkwrap.json': ['package.json'],
  'pnpm-lock.yaml': ['package.json'],
  'yarn.lock': ['package.json'],
  'bun.lock': ['package.json'],
  'bun.lockb': ['package.json'],
  'poetry.lock': ['pyproject.toml'],
  'uv.lock': ['pyproject.toml'],
  'pdm.lock': ['pyproject.toml'],
  'pylock.toml': ['pyproject.toml'],
  'Pipfile.lock': ['Pipfile'],
  'Cargo.lock': ['Cargo.toml'],
  'Gemfile.lock': ['Gemfile'],
  'gems.locked': ['gems.rb'],
  'composer.lock': ['composer.json'],
  'mix.lock': ['mix.exs'],
  'pubspec.lock': ['pubspec.yaml'],
  'Package.resolved': ['Package.swift'],
  'gradle.lockfile': ['build.gradle', 'build.gradle.kts'],
  'buildscript-gradle.lockfile': ['build.gradle', 'build.gradle.kts'],
};

function sameManifest(a: string, b: string): boolean {
  const left = MANIFESTS[posix.basename(a)];
  const right = MANIFESTS[posix.basename(b)];
  return !!left && !!right && left.join('|') === right.join('|');
}

// The inputs a sighting records: osv-scanner reads the lockfile it reported
// in; dep-guard reads the tracked lockfiles beside the finding.
function inputsFor(source: Source, file: string, tracked: ReadonlySet<string>): string[] | undefined {
  if (source === 'osv-scanner') return [file];
  if (source === 'dep-guard') {
    const dir = posix.dirname(file);
    return DEP_GUARD_LOCKFILES.map((name) => posix.join(dir, name)).filter((p) => tracked.has(p));
  }
  return undefined;
}

// Whether an input a finding was last seen with is no longer read: true, false
// (still read, or its loss is excused), or "unknown" (conductor did not say).
// Excused: another lockfile of the same kind is now read in the same
// directory (a package-manager migration; the pairing passes already ran, so
// a package that moved there kept its dates), or the directory's manifest is
// gone too (the project was deleted).
function inputGone(source: Source, input: string, ctx: CheckContext): boolean | 'unknown' {
  let read: ReadonlySet<string>;
  if (source === 'osv-scanner') {
    if (ctx.osvScanned === null) return 'unknown';
    read = ctx.osvScanned;
  } else {
    read = ctx.tracked;
  }
  if (read.has(input)) return false;
  const dir = posix.dirname(input);
  const manifests = MANIFESTS[posix.basename(input)];
  if (!manifests) return true;
  for (const p of read) {
    if (p !== input && posix.dirname(p) === dir && sameManifest(p, input)) return false;
  }
  return manifests.some((m) => ctx.tracked.has(posix.join(dir, m)));
}

// `firstSeen` is the check date unless the finding is a copy of one already in
// the ledger, whose severity in `f` is then the one datedBy chose. The due
// date is always firstSeen plus the days of the finding's severity, as in
// tightened and validateBaseline.
function toFinding(f: Identified, ctx: AssessContext, firstSeen = ctx.date): Finding {
  const info = ruleInfoFor(f);
  const due = addDays(firstSeen, DUE_DAYS[info.severity]);
  const inputs = inputsFor(f.source, f.file, ctx.tracked);
  const digest = ctx.controls[f.source].digest;
  return {
    id: f.id,
    rule: info.id,
    title: info.title,
    severity: info.severity,
    asvs: info.asvs,
    soc2: info.soc2,
    fix: info.fix,
    source: f.source,
    file: f.file,
    line: f.line,
    identity: f.identity,
    evidence: f.evidence,
    ...(f.advisories ? { advisories: f.advisories } : {}),
    firstSeen,
    due,
    status: dueStatus(due, ctx.date),
    lastSeen: ctx.date,
    ...(ctx.head ? { seenHead: ctx.head, fileSince: ctx.head } : {}),
    controlsFirst: digest,
    controlsAt: digest,
    ...(inputs ? { inputs } : {}),
    ...(f.source === 'dep-guard' && ctx.depGuardOnline === true ? { online: true } : {}),
  };
}

// A gap about conductor's run and not about one gate: nothing says which
// gates it touches, so while it stands no missing finding is fixed. Results
// that could not be placed are counted per gate instead (`unplaceable`).
export function isRunWide(g: Gap): boolean {
  return g.scanner === 'conductor' && g.kind !== 'unplaceable';
}

// Coverage as the ledger and the JSON hold it, without the in-memory mark.
export function storedCoverage(coverage: Coverage): Coverage {
  return { ...coverage, gaps: coverage.gaps.map(({ unknownId: _u, ...gap }) => gap) };
}

// Gap rules: a required gate named by any conductor/* result or notification
// that DIAGNOSTIC_CLASSES calls a gap (missing, failed, unparseable, not
// completed, nothing scanned, a blocking count conductor distrusts, or an id
// this tool does not know), or whose own run says as much (gapSignals); a
// required gate with no run in the log; conductor's own run not completing;
// findings whose location could not be placed.
const NOT_RUN = new Set(['gate-missing', 'gate-failed', 'gate-output-unparseable', 'gate-did-not-complete']);

function gapFrom(s: GapSignal, scanner: string, reason = s.rule): Gap {
  return { scanner, reason, kind: 'diagnostic', ...(s.unknown ? { unknownId: true } : {}) };
}

export function coverageFromReport(report: ConductorReport, unplaceable: number): Coverage {
  const sources: LedgerSource[] = [];
  const gaps: Gap[] = [];
  const gapDiagnostics = gapSignals(report);
  for (const product of REQUIRED_SOURCES) {
    // The first signal, and the first of the other sort (an id this tool knows
    // or one it does not) under another name, so neither hides the other.
    const problems = gapDiagnostics.filter((g) => g.product === product);
    const first = problems[0];
    if (first) {
      const other = problems.find((g) => g.unknown !== first.unknown && g.rule !== first.rule);
      for (const g of other ? [first, other] : [first]) {
        gaps.push(NOT_RUN.has(g.rule) ? { scanner: product, reason: g.rule } : gapFrom(g, product));
      }
    } else if (report.runs.some((r) => r.product === product)) {
      sources.push(product);
    } else {
      const note = report.notifications.find((n) => n.product === product);
      gaps.push({ scanner: product, reason: note?.id ?? 'not in the report (disabled in .guardrails.yaml, deferred or excluded)' });
    }
  }
  // A gap-class id naming no gate, or a gate this tool does not know, is
  // about conductor itself. intent-guard is known and its findings are not in
  // the ledger, so a known id about it is a gap only when conductor's own run
  // did not complete (below): one such as blocking-count-mismatch puts only
  // intent-guard's own findings in doubt, on a run that completed. An id this
  // tool does not know, or a result or notification whose id it cannot read,
  // says nothing it can judge, so it is a gap about intent-guard whatever the
  // run says of itself; it holds back no finding.
  for (const d of gapDiagnostics) {
    if ((REQUIRED_SOURCES as readonly string[]).includes(d.product)) continue;
    if (d.product === 'intent-guard') {
      if ((d.unknown || d.unreadable) && !gaps.some((g) => g.scanner === d.product && g.reason === d.rule)) {
        gaps.push(gapFrom(d, d.product));
      }
      continue;
    }
    gaps.push(gapFrom(d, 'conductor', `${d.rule} (${d.product || 'no gate named'})`));
  }
  // conductor's own run is unsuccessful when a gate could not run, and then it
  // names that gate. intent-guard's findings are not in the ledger, so its
  // failure is a gap of its own that holds back no finding. When no known gate
  // is named as not having run, nothing says what was missed, whatever other
  // gap there is.
  if (report.executionSuccessful === false) {
    const failed = gapDiagnostics.filter((d) => NOT_RUN.has(d.rule));
    const intent = failed.find((d) => d.product === 'intent-guard');
    if (intent) gaps.push({ scanner: 'intent-guard', reason: intent.rule });
    if (!intent && !failed.some((d) => (REQUIRED_SOURCES as readonly string[]).includes(d.product))) {
      gaps.push({ scanner: 'conductor', reason: 'run did not complete' });
    }
  }
  if (unplaceable > 0) {
    gaps.push({ scanner: 'conductor', reason: `${unplaceable} finding(s) had no location inside the repository`, kind: 'unplaceable' });
  }
  return { sources, gaps };
}

function record(ctx: Pick<CheckContext, 'date' | 'conductor' | 'head' | 'ledger'>, findings: Finding[]): CheckRecord {
  const count = (s: Status) => findings.filter((f) => f.status === s).length;
  return {
    date: ctx.date,
    conductor: ctx.conductor,
    open: count('open'),
    overdue: count('overdue'),
    fixed: count('fixed'),
    unverified: findings.filter((f) => f.unverified).length,
    suppressed: findings.filter((f) => f.suppressed && f.status !== 'fixed').length,
    new: findings.filter((f) => f.new && f.status !== 'fixed').length,
    head: ctx.head,
    ledger: ctx.ledger,
  };
}

function dueStatus(due: string, date: string): Status {
  return date > due ? 'overdue' : 'open';
}

function bySource(controls: Record<LedgerSource, ControlSet>): Record<string, ControlFiles> {
  const sets: Record<string, ControlFiles> = {};
  for (const s of REQUIRED_SOURCES) sets[controls[s].digest] = controls[s].files;
  return sets;
}

export function createBaseline(raw: RawFinding[], ctx: AssessContext, replaced: Replacement[] = []): Baseline {
  const clean = cleaned(raw);
  const findings = assignIds(clean.filter((f) => !unreported(f))).map((f) => toFinding(f, ctx));
  return {
    tool: TOOL,
    schema: SCHEMA,
    baselineDate: ctx.date,
    coverage: ctx.coverage,
    findings,
    history: [record(ctx, findings)],
    controlSets: bySource(ctx.controls),
    unreportedSeen: seenSince(assignIds(clean.filter(unreported)), {}, ctx.date),
    ...(replaced.length ? { replaced } : {}),
  };
}

// What a ledger that replaces `previous` on `date` records: the replacements
// `previous` recorded itself, then this one, so replacing twice does not lose
// the first. A finding counts as overdue when the old ledger says so or when
// it is by `date`, because the last check may be older than the due date.
// Null: the old ledger could not be read, so nothing is known of its findings.
export function replacing(previous: Baseline | null, date: string): Replacement[] {
  if (!previous) return [{ date, open: null, overdue: null }];
  const active = previous.findings.filter((f) => f.status !== 'fixed');
  const overdue = active.filter((f) => f.status === 'overdue' || dueStatus(f.due, date) === 'overdue').length;
  return [...(previous.replaced ?? []), { date, open: active.length - overdue, overdue }];
}

// Each current unreported result id with the date it was first seen there.
function seenSince(results: Identified[], previous: Record<string, string>, date: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const id of results.map((r) => r.id).sort()) out[id] = Object.hasOwn(previous, id) ? previous[id]! : date;
  return out;
}

function withoutMarkers(f: Finding): Finding {
  const { fixedOn: _f, unverified: _u, unverifiedReason: _r, suppressed: _s, ...keep } = f;
  return keep;
}

// A finding the gate reports again (by id, or paired to a current result):
// open or overdue, both markers cleared, firstSeen and due kept.
function sighted(f: Finding, r: Identified, ctx: CheckContext): Finding {
  const rest = withoutMarkers(f);
  const inputs = inputsFor(f.source, r.file, ctx.tracked);
  const { seenHead: _h, inputs: _i, online: was, fileSince: prevSince, ...keep } = rest;
  // Reported with lookups off, so a run with them off can close it. When
  // conductor did not say, what was recorded stands.
  const online = f.source === 'dep-guard' && (ctx.depGuardOnline ?? was ?? false);
  // A move starts a new file: copies must not be read from checks that saw
  // a different file at this path. With no head, drop the old key so the
  // copy reader falls back to the earlier behaviour.
  const fileSince = r.file !== f.file ? (ctx.head ?? undefined) : prevSince;
  return {
    ...keep,
    file: r.file,
    ...(r.file !== f.file ? { movedFrom: [...(f.movedFrom ?? []), f.file] } : {}),
    line: r.line,
    identity: r.identity,
    evidence: r.evidence,
    ...(r.advisories ? { advisories: r.advisories } : {}),
    ...tightened(f, r.severity, ctx.date),
    lastSeen: ctx.date,
    ...(ctx.head ? { seenHead: ctx.head } : {}),
    ...(fileSince ? { fileSince } : {}),
    controlsAt: ctx.controls[f.source].digest,
    ...(inputs ? { inputs } : {}),
    ...(online ? { online } : {}),
  };
}

const datingKey = (source: Source, rule: string, identity: string) => `${source}|${crossKey(source, rule, identity)}`;

interface DatingSource {
  id: string;
  firstSeen: string;
  severity: Severity;
}

// The findings a new one can take its date from, by datingKey: those in the
// ledger before this check and not fixed then. `after` is the same list as
// this check leaves it, in the same order, and gives only the severity: a
// check that tightens an original tightens its copy too.
function datingSources(before: Finding[], after: Finding[], date: string): Map<string, DatingSource[]> {
  const out = new Map<string, DatingSource[]>();
  before.forEach((f, i) => {
    if (f.status === 'fixed' || f.firstSeen > date) return;
    const key = datingKey(f.source, f.rule, f.identity);
    out.set(key, [...(out.get(key) ?? []), { id: f.id, firstSeen: f.firstSeen, severity: after[i]!.severity }]);
  });
  return out;
}

// What a copy takes from the findings it matches, so that it is never due
// later than any of them: with each, the stricter of the two severities, and
// the first-seen date plus that severity's days. The one due first is taken,
// then the one first seen earliest, then the lowest id. Without this, copying
// a secret while the original is still reported and then deleting the original
// would move the due date with nothing fixed.
function datedBy(matches: DatingSource[], own: Severity): DatingSource | undefined {
  const rank = (s: DatingSource) => `${addDays(s.firstSeen, DUE_DAYS[s.severity])}|${s.firstSeen}|${s.id}`;
  return matches.map((s) => ({ ...s, severity: stricter(own, s.severity) })).sort((a, b) => (rank(a) < rank(b) ? -1 : 1))[0];
}

// Fixed means the problem went away, not that the gate stopped looking. A
// finding closes as fixed only when (1) the check started from the committed
// ledger and (2) is dated no earlier than the last check (both enforced by the
// CLI), (3) its gate ran with no conductor diagnostic about it, and nothing
// was wrong with conductor's run as a whole, (4) over the same inputs it read
// when it last reported the finding (for dep-guard, the registries too, when
// its online lookups were on then), (5) with the same
// suppression and tuning files as at its first and its last sighting, and (6)
// nothing the gate reports anywhere in the tree, nor any rename git records,
// nor (vault-guard) any copy the CLI's move reader follows, carries the
// finding. When (3), (4) or (6) fails the finding is unverified;
// when (5) fails it is suppressed. Neither is ever fixed, and both keep
// firstSeen and due. Markers are additive: only a sighting or a fix clears
// suppressed.
export function reconcile(baseline: Baseline, raw: RawFinding[], ctx: CheckContext): Baseline {
  const clean = cleaned(raw);
  const reported = assignIds(clean.filter((f) => !unreported(f)));
  const unreportedNow = assignIds(clean.filter(unreported));
  const current = new Map(reported.map((f) => [f.id, f]));
  const claimed = new Set<string>();
  const claimedUnreported = new Set<string>();
  const previousUnreported = baseline.unreportedSeen;
  // Pass 3 may claim an unreported result only if it appeared after the
  // finding did: new at this check, first seen on a later date, or first seen
  // the same day at a check after the baseline. A result present when the
  // baseline was taken never carries a finding of the baseline.
  const appearedAfter = (r: Identified, f: Finding) => {
    if (!Object.hasOwn(previousUnreported, r.id)) return true;
    const since = previousUnreported[r.id]!;
    return since > f.firstSeen || (since === f.firstSeen && since !== baseline.baselineDate);
  };

  const out: Array<Finding | undefined> = baseline.findings.map(() => undefined);
  const missing: number[] = [];
  baseline.findings.forEach((f, i) => {
    const seen = current.get(f.id);
    if (seen) {
      claimed.add(seen.id);
      out[i] = sighted(f, seen, ctx);
    } else if (f.status === 'fixed') {
      // A fixed finding stays fixed whatever this run could see.
      out[i] = withoutMarkersButFixed(f);
    } else {
      missing.push(i);
    }
  });

  // Candidates in a fixed order, so an ambiguous pairing is the same on
  // every run.
  const order = (a: Identified, b: Identified) => (a.file === b.file ? a.line - b.line || (a.id < b.id ? -1 : 1) : a.file < b.file ? -1 : 1);
  const index = (list: Identified[], key: (r: Identified) => string) => {
    const m = new Map<string, Identified[]>();
    for (const r of [...list].sort(order)) m.set(key(r), [...(m.get(key(r)) ?? []), r]);
    return m;
  };
  const take = (m: Map<string, Identified[]>, key: string, taken: Set<string>, allowed: (r: Identified) => boolean = () => true) => {
    const r = (m.get(key) ?? []).find((c) => !taken.has(c.id) && allowed(c));
    if (r) taken.add(r.id);
    return r;
  };

  const moves = new Map<number, MoveFact>();
  const moveOf = (i: number) => {
    if (!moves.has(i)) moves.set(i, baseline.findings[i]!.source === 'gitleaks' ? null : ctx.moved(baseline.findings[i]!));
    return moves.get(i)!;
  };

  // Pass 1: the same file (or the file git says it was renamed to), against
  // reported results and against results under a path the ledger does not
  // report, for a finding already carried there by an earlier pass 3.
  const sameFileReported = index(reported, (r) => sameFileKey(r.source, r.ruleId, r.file, r.identity));
  const sameFileUnreported = index(unreportedNow, (r) => sameFileKey(r.source, r.ruleId, r.file, r.identity));
  // Pass 2: any other file, against reported results.
  const crossReported = index(reported, (r) => crossKey(r.source, r.ruleId, r.identity));
  // Pass 3: any other file, against results under a skipped or ignored path,
  // or in an untracked file git does not ignore (still a gap of its own),
  // that appeared after the finding did (appearedAfter), whether or not the
  // original file is still tracked. A copy made under tests/, docs/ or
  // vendor/ keeps the finding open, even one made while the original was
  // still reported; an older fixture of the same shape does not.
  const crossUnreported = index(unreportedNow, (r) => crossKey(r.source, r.ruleId, r.identity));

  const still: number[] = [];
  for (const i of missing) {
    const f = baseline.findings[i]!;
    const mv = moveOf(i);
    const files = [f.file, ...(mv && typeof mv === 'object' ? [mv.to] : [])];
    let r: Identified | undefined;
    for (const file of files) {
      const key = sameFileKey(f.source, f.rule, file, f.identity);
      r = take(sameFileReported, key, claimed) ?? take(sameFileUnreported, key, claimedUnreported);
      if (r) break;
    }
    if (r) out[i] = sighted(f, r, ctx);
    else still.push(i);
  }
  const afterPass2: number[] = [];
  for (const i of still) {
    const f = baseline.findings[i]!;
    const r = take(crossReported, crossKey(f.source, f.rule, f.identity), claimed);
    if (r) out[i] = sighted(f, r, ctx);
    else afterPass2.push(i);
  }
  const unpaired: number[] = [];
  for (const i of afterPass2) {
    const f = baseline.findings[i]!;
    const r = take(crossUnreported, crossKey(f.source, f.rule, f.identity), claimedUnreported, (c) => appearedAfter(c, f));
    if (r) out[i] = sighted(f, r, ctx);
    else unpaired.push(i);
  }

  const extraGaps: Gap[] = [];
  const ran = new Set(ctx.coverage.sources);
  const runWide = ctx.coverage.gaps.find(isRunWide);
  for (const i of unpaired) {
    const f = baseline.findings[i]!;
    const reasons: string[] = [];
    // The gate did not run, or conductor distrusts its output.
    if (!ran.has(f.source)) {
      const gap = ctx.coverage.gaps.find((g) => g.scanner === f.source);
      reasons.push(`${f.source} did not run cleanly (${gap?.reason ?? 'not in the report'})`);
    }
    // Something is wrong with the run and conductor does not tie it to a gate.
    if (runWide) reasons.push(`conductor's run could not be relied on (${runWide.reason})`);
    // Some of its results could not be placed.
    const lost = ctx.unplaceable[f.source] ?? 0;
    if (lost > 0) reasons.push(`${lost} ${f.source} result(s) had no place in the repository`);
    // git records the file as moved, and the gate did not report it there.
    const mv = moveOf(i);
    if (mv === 'unknown') {
      const why = `${f.file} is no longer tracked and git cannot tell a move from a removal${f.source === 'vault-guard' ? `. ${CLEARS}` : ''}`;
      reasons.push(why);
      extraGaps.push({ scanner: f.source, reason: why, kind: 'input' });
    } else if (mv === 'missing') {
      // The gates read the working tree; vault-guard deliberately skips a
      // tracked file that is gone from disk, so its silence says nothing.
      const why = `${f.file} is tracked but missing from the working tree, so ${f.source} did not read it`;
      reasons.push(why);
      extraGaps.push({ scanner: f.source, reason: why, kind: 'input' });
    } else if (typeof mv === 'string') {
      const why = NOT_COMPARED[mv](f.file);
      reasons.push(why);
      extraGaps.push({ scanner: f.source, reason: why, kind: 'diagnostic' });
    } else if (mv) {
      const why = `${f.file} moved to ${mv.to}, which ${f.source} did not report`;
      reasons.push(why);
      extraGaps.push({ scanner: f.source, reason: why, kind: 'input' });
    }
    // An input it was last seen with is no longer read.
    for (const input of f.inputs ?? []) {
      const gone = inputGone(f.source, input, ctx);
      if (gone === 'unknown') {
        const why = 'conductor did not say which lockfiles osv-scanner read';
        reasons.push(why);
        extraGaps.push({ scanner: f.source, reason: why, kind: 'input' });
      } else if (gone) {
        const why = `${input} is no longer read`;
        reasons.push(why);
        extraGaps.push({ scanner: f.source, reason: why, kind: 'input' });
      }
    }
    // dep-guard asked the registries when it last reported it, and not now.
    // Not added when dep-guard is a gap already: that gap says more.
    if (f.source === 'dep-guard' && f.online && ctx.depGuardOnline !== true && ran.has(f.source)) {
      const why = 'dep-guard ran without the online lookups it had when it last reported some findings';
      reasons.push(why);
      extraGaps.push({ scanner: f.source, reason: why, kind: 'diagnostic' });
    }
    // conductor says osv-scanner's own osv-scanner.toml filtered it.
    const filtered = f.source === 'osv-scanner' && (f.advisories ?? []).some((a) => filteredBy(ctx.osvFiltered, a));
    // The gate's control files differ from those at its first or its last
    // sighting (comparing both closes "arm the ignore first, move later").
    const now = ctx.controls[f.source];
    const controlsMoved = now.digest !== f.controlsAt || now.digest !== f.controlsFirst;
    const changed = controlsMoved
      ? [...new Set([...changedControls(baseline.controlSets[f.controlsAt], now.files), ...changedControls(baseline.controlSets[f.controlsFirst], now.files)])].sort()
      : [];
    // gitleaks reads history. A shallow clone hides it, and a commit still in
    // history that gitleaks stopped reporting was not fixed (a gitleaks config
    // this tool cannot hash, such as an [extend] path, lands here too, so this
    // check must stay).
    if (f.source === 'gitleaks') {
      if (ctx.shallow) {
        const why = 'shallow clone, history incomplete';
        reasons.push(`gitleaks: ${why}`);
        extraGaps.push({ scanner: 'gitleaks', reason: why, kind: 'diagnostic' });
      } else if (!controlsMoved) {
        const inHistory = ctx.isAncestor(commitOf(f.identity));
        if (inHistory !== false) {
          const why = inHistory === null ? 'git could not say whether a reported commit is still in history' : 'gitleaks no longer reports a commit still in history';
          reasons.push(why);
          extraGaps.push({ scanner: 'gitleaks', reason: why, kind: 'diagnostic' });
        }
      }
    }

    const suppressedNow = filtered || controlsMoved;
    if (!suppressedNow && reasons.length === 0) {
      // All six conditions hold.
      out[i] = { ...withoutMarkers(f), status: 'fixed', fixedOn: ctx.date };
      continue;
    }
    const by = [...(filtered ? ['osv-scanner.toml, as reported by conductor'] : []), ...(controlsMoved ? (changed.length ? changed : ['control files']) : [])];
    const suppressed = suppressedNow ? { since: f.suppressed?.since ?? ctx.date, by } : f.suppressed;
    out[i] = {
      ...withoutMarkers(f),
      status: dueStatus(f.due, ctx.date),
      ...(suppressed ? { suppressed } : {}),
      ...(reasons.length ? { unverified: true, unverifiedReason: reasons[0]! } : {}),
    };
  }

  const findings = out as Finding[];
  // A current result nothing paired is a new finding, dated from this check
  // unless it is a copy of one the ledger already held.
  const sources = datingSources(baseline.findings, findings, ctx.date);
  for (const r of reported) {
    if (claimed.has(r.id)) continue;
    const from = datedBy(sources.get(datingKey(r.source, r.ruleId, r.identity)) ?? [], r.severity);
    if (!from) {
      findings.push({ ...toFinding(r, ctx), new: true });
      continue;
    }
    findings.push({
      ...toFinding({ ...r, severity: from.severity }, ctx, from.firstSeen),
      new: true,
      datedFrom: from.id,
      ...(from.severity !== r.severity ? { raisedFrom: r.severity } : {}),
    });
  }

  const gaps = [...ctx.coverage.gaps];
  for (const g of extraGaps) if (!gaps.some((x) => x.scanner === g.scanner && x.reason === g.reason)) gaps.push(g);

  // Keep the control sets still referenced, plus this check's.
  const controlSets: Record<string, ControlFiles> = {};
  for (const f of findings) {
    for (const d of [f.controlsAt, f.controlsFirst]) if (baseline.controlSets[d]) controlSets[d] = baseline.controlSets[d]!;
  }
  Object.assign(controlSets, bySource(ctx.controls));

  return {
    ...baseline,
    tool: TOOL,
    schema: SCHEMA,
    coverage: { sources: ctx.coverage.sources, gaps },
    findings,
    history: [...baseline.history, record(ctx, findings)],
    controlSets,
    unreportedSeen: seenSince(unreportedNow, previousUnreported, ctx.date),
  };
}

function withoutMarkersButFixed(f: Finding): Finding {
  const { unverified: _u, unverifiedReason: _r, suppressed: _s, ...keep } = f;
  return keep;
}

// 2 outranks 1: a ledger that could not be fully checked is not a clean 0 or a
// plain overdue 1. An unverified finding is never fixed. A suppressed finding
// keeps its due date, so a suppressed overdue finding still exits 1.
export function exitCodeFor(b: Baseline): 0 | 1 | 2 {
  if (b.coverage.gaps.length > 0 || b.findings.some((f) => f.unverified)) return 2;
  return b.findings.some((f) => f.status === 'overdue') ? 1 : 0;
}

const isReplacement = (r: Partial<Replacement> | null): r is Replacement => {
  const count = (n: unknown) => Number.isInteger(n) && (n as number) >= 0;
  return typeof r?.date === 'string' && DATE.test(r.date) && ((r.open === null && r.overdue === null) || (count(r.open) && count(r.overdue)));
};

// The ledger assess --force is about to replace: valid but for `replaced`,
// whose malformed entries are dropped. That key only records earlier
// replacements, so it does not stop the rest from being counted. Throws when
// anything else is wrong.
export function readReplaced(data: unknown): Baseline {
  const { replaced, ...rest } = (data ?? {}) as Partial<Baseline>;
  return { ...validateBaseline(rest), replaced: Array.isArray(replaced) ? replaced.filter(isReplacement) : [] };
}

const strings = (v: unknown): v is string[] => Array.isArray(v) && v.every((x) => typeof x === 'string');

// Repo-relative, forward slashes, no "..", no absolute or drive path.
function canonicalPath(p: unknown): boolean {
  if (typeof p !== 'string' || p === '' || p.includes('\\') || p.includes('\0')) return false;
  if (p.startsWith('/') || /^[A-Za-z]:/.test(p)) return false;
  return posix.normalize(p) === p && !p.split('/').includes('..') && p !== '.';
}

// The ledger lives in the repository, so anything could have edited it.
export function validateBaseline(data: unknown): Baseline {
  const fail = (why: string): never => {
    throw new Error(`baseline.json is not a valid ledger: ${why}`);
  };
  const b = data as Partial<Baseline> | null;
  if (!b || typeof b !== 'object') fail('not an object');
  if (b!.tool !== TOOL && b!.tool !== EARLIER_TOOL) fail('wrong tool or schema version');
  if (Array.isArray(b!.findings) && b!.findings.some((f) => (f?.source as string) === 'pattern')) {
    throw new Error(
      "baseline.json was written by an earlier version that did not read conductor's report; take a new baseline with conductor-assess assess --force.",
    );
  }
  if ((b!.schema as number) === 1) {
    throw new Error('baseline.json uses ledger schema 1, written by an earlier version; take a new baseline with conductor-assess assess --force.');
  }
  if (b!.schema !== SCHEMA) fail('wrong tool or schema version');
  if (typeof b!.baselineDate !== 'string' || !DATE.test(b!.baselineDate)) fail('bad baselineDate');
  if (!Array.isArray(b!.findings) || !Array.isArray(b!.history)) fail('findings or history missing');
  const cov = b!.coverage;
  if (!cov || !Array.isArray(cov.sources) || !Array.isArray(cov.gaps)) fail('coverage missing');
  for (const g of cov!.gaps) {
    if (typeof g?.scanner !== 'string' || typeof g.reason !== 'string') fail('a coverage gap is malformed');
    if (g.kind !== undefined && !['not-run', 'diagnostic', 'input', 'unplaceable'].includes(g.kind)) fail('a coverage gap has an unknown kind');
  }
  const sets = b!.controlSets;
  if (!sets || typeof sets !== 'object' || Array.isArray(sets)) fail('controlSets missing');
  for (const [digest, files] of Object.entries(sets!)) {
    if (!/^[0-9a-f]{16}$/.test(digest) || !files || typeof files !== 'object' || Array.isArray(files)) fail('a control set is malformed');
    for (const [p, v] of Object.entries(files)) {
      if (!canonicalPath(p) || typeof v !== 'string' || !/^(sha256:[0-9a-f]{64}|link:[0-9a-f]{64}|absent|unreadable)$/.test(v)) fail('a control set is malformed');
    }
  }
  const seen = b!.unreportedSeen as unknown;
  if (!seen || typeof seen !== 'object' || Array.isArray(seen)) fail('unreportedSeen missing or malformed');
  const unreportedDates = Object.entries(seen as Record<string, unknown>);
  if (!unreportedDates.every(([id, d]) => FINDING_ID.test(id) && typeof d === 'string' && DATE.test(d))) fail('unreportedSeen missing or malformed');

  if (b!.replaced !== undefined && !(Array.isArray(b!.replaced) && b!.replaced.every(isReplacement))) fail('replaced is malformed');

  // History: well-formed entries, never running backwards, starting at the
  // baseline date.
  const history = b!.history!;
  if (history.length === 0) fail('history is empty');
  for (const h of history) {
    const counts = [h?.open, h?.overdue, h?.fixed, h?.unverified, h?.suppressed, h?.new];
    if (typeof h?.date !== 'string' || !DATE.test(h.date)) fail('a history entry has a bad date');
    if (h.conductor !== null && typeof h.conductor !== 'string') fail('a history entry has a bad conductor version');
    if (!counts.every((n) => Number.isInteger(n) && (n as number) >= 0)) fail('a history entry has bad counts');
    if (h.head !== null && !(typeof h.head === 'string' && HEX_COMMIT.test(h.head))) fail('a history entry has a bad head commit');
    if (h.ledger !== 'committed' && h.ledger !== 'outside-repo') fail('a history entry has a bad ledger label');
  }
  for (let i = 1; i < history.length; i++) {
    if (history[i]!.date < history[i - 1]!.date) fail(`history runs backwards (${history[i]!.date} after ${history[i - 1]!.date}; --date edited?)`);
  }
  if (history[0]!.date !== b!.baselineDate) fail('the first history entry is not the baseline date (baselineDate edited?)');
  const lastCheck = history[history.length - 1]!.date;
  if (!unreportedDates.every(([, d]) => (d as string) >= b!.baselineDate! && (d as string) <= lastCheck)) fail('unreportedSeen has a date outside the baseline and the last check');

  const ids = new Set<string>();
  const within = (d: unknown, f: Finding) => typeof d === 'string' && DATE.test(d) && d >= f.firstSeen && d <= lastCheck;
  for (const f of b!.findings!) {
    if (typeof f?.id !== 'string' || ids.has(f.id)) fail('missing or duplicate finding id');
    ids.add(f.id);
    if (typeof f.rule !== 'string' || typeof f.file !== 'string' || typeof f.evidence !== 'string') fail(`finding ${f.id} is incomplete`);
    if (typeof f.identity !== 'string' || f.identity === '') fail(`finding ${f.id} has no identity`);
    if (typeof f.title !== 'string' || typeof f.fix !== 'string' || typeof f.asvs !== 'string') fail(`finding ${f.id} has a malformed title, fix or asvs`);
    if (!strings(f.soc2)) fail(`finding ${f.id} has a malformed soc2 field`);
    if (!Number.isInteger(f.line) || f.line < 0) fail(`finding ${f.id} has a bad line`);
    if (f.advisories !== undefined && !strings(f.advisories)) fail(`finding ${f.id} has malformed advisories`);
    if (f.new !== undefined && typeof f.new !== 'boolean') fail(`finding ${f.id} has a malformed new flag`);
    if (f.datedFrom !== undefined && !(typeof f.datedFrom === 'string' && FINDING_ID.test(f.datedFrom))) fail(`finding ${f.id} has a malformed datedFrom`);
    if (f.raisedFrom !== undefined) {
      if (!SEVERITIES.includes(f.raisedFrom)) fail(`finding ${f.id} has a malformed raisedFrom`);
      if (f.datedFrom === undefined) fail(`finding ${f.id} has a raisedFrom but no datedFrom`);
      // SEVERITIES is strictest first, and a listed finding is only tightened.
      if (SEVERITIES.indexOf(f.raisedFrom) <= SEVERITIES.indexOf(f.severity)) fail(`finding ${f.id} has a raisedFrom that is not laxer than its severity`);
    }
    if (f.unverified !== undefined && typeof f.unverified !== 'boolean') fail(`finding ${f.id} has a malformed unverified flag`);
    if (f.unverifiedReason !== undefined && typeof f.unverifiedReason !== 'string') fail(`finding ${f.id} has a malformed unverified reason`);
    if (f.unverified && f.status === 'fixed') fail(`finding ${f.id} is fixed but marked unverified`);
    if (!SEVERITIES.includes(f.severity)) fail(`finding ${f.id} has an unknown severity`);
    if (!['open', 'overdue', 'fixed'].includes(f.status)) fail(`finding ${f.id} has an unknown status`);
    if (!DATE.test(f.firstSeen) || !DATE.test(f.due)) fail(`finding ${f.id} has a bad date`);
    if (f.firstSeen < b!.baselineDate!) fail(`finding ${f.id} has a firstSeen before the baseline date (firstSeen edited?)`);
    if (f.firstSeen > lastCheck) fail(`finding ${f.id} has a firstSeen after the last check (firstSeen edited?)`);
    if (f.due !== addDays(f.firstSeen, DUE_DAYS[f.severity])) fail(`finding ${f.id} has a due date that does not match its severity (due date edited?)`);
    if (!REQUIRED_SOURCES.includes(f.source)) fail(`finding ${f.id} has an unknown source`);
    if (f.fixedOn !== undefined && !within(f.fixedOn, f)) fail(`finding ${f.id} has a fixedOn outside its firstSeen and the last check`);
    if (!within(f.lastSeen, f)) fail(`finding ${f.id} has a lastSeen outside its firstSeen and the last check`);
    if (f.seenHead !== undefined && !(typeof f.seenHead === 'string' && HEX_COMMIT.test(f.seenHead))) fail(`finding ${f.id} has a bad seenHead`);
    if (f.fileSince !== undefined && !(typeof f.fileSince === 'string' && HEX_COMMIT.test(f.fileSince))) fail(`finding ${f.id} has a bad fileSince`);
    if (typeof f.controlsAt !== 'string' || !Object.hasOwn(sets!, f.controlsAt)) fail(`finding ${f.id} has a controlsAt that is not in controlSets`);
    if (typeof f.controlsFirst !== 'string' || !Object.hasOwn(sets!, f.controlsFirst)) fail(`finding ${f.id} has a controlsFirst that is not in controlSets`);
    if (f.inputs !== undefined && !(Array.isArray(f.inputs) && f.inputs.every(canonicalPath))) fail(`finding ${f.id} has a malformed inputs list`);
    if (f.online !== undefined && typeof f.online !== 'boolean') fail(`finding ${f.id} has a malformed online flag`);
    if (f.movedFrom !== undefined && !(Array.isArray(f.movedFrom) && f.movedFrom.every(canonicalPath))) fail(`finding ${f.id} has a malformed movedFrom list`);
    if (f.suppressed !== undefined) {
      if (f.status === 'fixed') fail(`finding ${f.id} is fixed but marked suppressed`);
      const s = f.suppressed as Partial<NonNullable<Finding['suppressed']>> | null;
      if (!s || typeof s !== 'object' || !within(s.since, f) || !strings(s.by) || s.by.length === 0) fail(`finding ${f.id} has a malformed suppressed marker`);
    }
    // The commit in a gitleaks identity reaches git as an argument; it must be
    // plain hex before anything reads it.
    if (f.source === 'gitleaks' && !HEX_COMMIT.test(commitOf(f.identity))) fail(`finding ${f.id} has a gitleaks identity whose commit is not hex`);
  }
  return b as Baseline;
}
