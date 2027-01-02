#!/usr/bin/env node
import { existsSync, lstatSync, mkdirSync, readFileSync, realpathSync, renameSync, writeFileSync } from 'node:fs';
import { basename, dirname, join, resolve } from 'node:path';
import {
  coverageFromReport,
  createBaseline,
  exitCodeFor,
  readReplaced,
  reconcile,
  replacing,
  SCHEMA,
  storedCoverage,
  TOOL,
  validateBaseline,
  type Baseline,
  type CheckContext,
  type Coverage,
  type Finding,
  type MoveFact,
  type Replacement,
} from './baseline.ts';
import {
  depGuardOnlineFrom,
  findingsFromReport,
  osvFilteredFrom,
  osvScannedFrom,
  readConductorReport,
  ReportError,
  type RawFinding,
  type Source,
} from './conductor-report.ts';
import { readControls, type ControlSet } from './controls.ts';
import { oneLine } from './display.ts';
import { readPolicyFacts, renderHandoff } from './handoff.ts';
import { belowMinimum, MIN_CONDUCTOR, NO_POLICY_LINE, runConductor } from './conductor-run.ts';
import {
  committedText,
  gitIgnores,
  gitToplevel,
  headCommit,
  insideRoot,
  isAncestor,
  isAncestorOf,
  isPartialClone,
  isShallow,
  listedFiles,
  placeFindings,
  commitsTouching,
  lastCommitTouching,
  hasPath,
  onDisk,
  readWorkingTree,
  trackedFiles,
  vaultGuardSkips,
  type Moves,
  type WorkingTree,
} from './paths.ts';
import { renderAssessment, summaryLine, UNKNOWN_ID_REMEDY } from './report.ts';

const VERSION = (
  JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as { version: string }
).version;

// The default output folder, and the one this tool used under its earlier
// name, baseline-guard.
const OUT_DIR = '.conductor-assess';
const EARLIER_OUT_DIR = '.baseline-guard';

const USAGE = `Usage: conductor-assess <assess|status> [flags]

  assess   Audit the repository as it is today and write the ledger
  status   Re-check the ledger: what is fixed, open, overdue or new

Both run conductor over the whole tree and its history, so conductor 0.14.0
or later and a .guardrails.yaml are needed.

Flags:
  --root <dir>         Repository root (default: .)
  --out <dir>          Where to write results (default: <root>/.conductor-assess)
  --date <YYYY-MM-DD>  Date to record (default: today, UTC)
  --conductor <path>   The conductor binary (default: conductor on PATH). A path
                       with a slash is resolved against the current directory;
                       a bare name is looked up on PATH, skipping relative
                       entries. A binary inside the repository is refused.
  --report <sarif>     assess: read a conductor SARIF log made earlier by
                       conductor run --format sarif, instead of running it.
                       It must come from a full run: no --trust-base and no
                       --staged
  --force              assess: replace an existing ledger. Every due date
                       restarts, so an overdue finding is no longer overdue;
                       the new ledger records when, and how many open and
                       overdue findings the old one held
  --format <text|json> status: print a JSON summary on stdout
  --version            Print the version
  --help               Show this help

Writes baseline.json and ASSESSMENT.md.

Exit codes:
  0  nothing is overdue and everything was checked
  1  at least one finding is overdue
  2  could not check everything (a gate did not run, conductor could not run,
     or an error); outranks 1, because an unchecked finding has verified
     nothing. A gate that is turned off, an enabled gate that is not installed
     (intent-guard included), or a vault-guard run with no file to scan, gives
     2 on every run
Run status on push or schedule in CI: conductor refuses the run it makes in a
GitHub Actions pull_request job, so there it always exits 2.`;

interface Options {
  command: 'assess' | 'status';
  root: string;
  out: string;
  date: string;
  conductor: string;
  report: string;
  force: boolean;
  format: 'text' | 'json';
}

function parse(argv: string[]): Options | string {
  const opts = {
    command: '',
    root: '.',
    out: '',
    date: new Date().toISOString().slice(0, 10),
    conductor: '',
    report: '',
    force: false,
    format: 'text',
  } as Omit<Options, 'command'> & { command: string };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg === '--help' || arg === '-h') return USAGE;
    else if (arg === '--root') opts.root = argv[++i] ?? '';
    else if (arg === '--out') opts.out = argv[++i] ?? '';
    else if (arg === '--date') opts.date = argv[++i] ?? '';
    else if (arg === '--conductor') opts.conductor = argv[++i] ?? '';
    else if (arg === '--report') opts.report = argv[++i] ?? '';
    else if (arg === '--force') opts.force = true;
    else if (arg === '--format') {
      const format = argv[++i];
      if (format !== 'text' && format !== 'json') return `--format must be text or json\n\n${USAGE}`;
      opts.format = format;
    }
    else if (!opts.command && !arg.startsWith('-')) opts.command = arg;
    else return `Unknown argument: ${arg}\n\n${USAGE}`;
  }
  if (opts.command !== 'assess' && opts.command !== 'status') return USAGE;
  if (!/^\d{4}-\d{2}-\d{2}$/.test(opts.date)) return `--date must be YYYY-MM-DD\n\n${USAGE}`;
  if (!opts.root) return `--root needs a directory\n\n${USAGE}`;
  if (argv.includes('--report')) {
    if (opts.command === 'status') return '--report is accepted on assess only; status always runs conductor itself.';
    if (!opts.report) return `--report needs a file\n\n${USAGE}`;
  }
  if (argv.includes('--conductor') && !opts.conductor) return `--conductor needs a path\n\n${USAGE}`;
  return opts as Options;
}

interface Collected {
  raw: RawFinding[];
  coverage: Coverage;
  files: string[];
  listed: string[];
  conductor: string | null;
  unplaceableBySource: Partial<Record<Source, number>>;
  depGuardOnline: boolean | null;
  osvScanned: ReadonlySet<string> | null;
  osvFiltered: string | null;
  controls: Record<Source, ControlSet>;
}

// Gets conductor's report (by running it, or from --report on assess), then
// places its findings inside the repository. Throws on anything that means
// the whole check could not run.
function collect(root: string, opts: Options): Collected {
  let report;
  let conductor: string | null;
  if (opts.report) {
    report = readConductorReport(resolve(opts.report));
    if (belowMinimum(report.conductorVersion)) {
      throw new ReportError(`the report was made by conductor ${oneLine(report.conductorVersion ?? '')}; conductor-assess needs conductor ${MIN_CONDUCTOR} or later.`);
    }
    conductor = report.conductorVersion;
  } else {
    const run = runConductor(root, opts.conductor ? { binary: opts.conductor } : {});
    if (run.error || !run.report) throw new ReportError(run.error ?? 'conductor wrote no report');
    report = run.report;
    conductor = report.conductorVersion ?? run.version;
  }
  // A partial log read as full coverage would leave findings out of a new
  // ledger and close them in an existing one.
  if (report.partial) {
    throw new ReportError(
      opts.report
        ? `the report is not from a full run (${report.partial}). Give one made by conductor run --format sarif with no --trust-base and no --staged.`
        : `conductor did not make a full run (${report.partial}). In a GitHub Actions pull_request job conductor refuses to run without a trust base, and conductor-assess never gives it one: run conductor-assess on push or schedule instead.`,
    );
  }
  const files = trackedFiles(root);
  const tracked = new Set(files);
  const listed = listedFiles(root);
  const { placed, unplaceable, unplaceableBySource } = placeFindings(findingsFromReport(report), root, tracked, new Set(listed));
  return {
    raw: placed,
    coverage: coverageFromReport(report, unplaceable),
    files,
    listed,
    conductor,
    unplaceableBySource,
    depGuardOnline: depGuardOnlineFrom(report),
    osvScanned: osvScannedFrom(report, tracked),
    osvFiltered: osvFilteredFrom(report),
    // Hashed after conductor ran, so the digest is of the files the gates read.
    controls: readControls(root, files, listed),
  };
}

// Git's view of where a finding's file went in the working tree since the
// check that last saw it. A rename is followed wherever it lands. For
// vault-guard, a copy from a file that also changed is followed into a path
// vault-guard never scans (vaultGuardSkips, mirrored from vault-guard 1.17.0)
// and, whenever any vault-guard control file is present (`vaultGuardControls`),
// into every path: an ignore entry in `.vault-guard.json` or
// `.vault-guard.local.json`, or an entry in `.vault-guard.baseline.json`, may
// cover the destination, vault-guard reports no list of the files it scanned,
// and this tool hashes those files without parsing them, so it cannot tell a
// scanned destination from an ignored one and reads every one as ignored.
// Only with no vault-guard control file at all is a copy into a path
// vault-guard does scan, where it reported nothing, vault-guard's own verdict.
// A file still tracked but gone from disk is "missing": the gate did not read
// it.
//
// A base counts only if the finding's file exists in it, so a base taken after
// the move can never hide it. For renames, in order: the commit of the check
// that last saw the finding; recorded check heads dated on or before that
// sighting, newest first, still in HEAD's history; the commit that last
// changed the committed ledger, dated by that ledger's last check and so held
// to the same limit. With no qualifying base a gone file is "unknown". Copies
// are read from the earliest qualifying base first (see below). The date
// limit is load-bearing, not defence in depth: a commit dated after the last
// sighting can hold a different file at the same path (the finding's file
// moved away and another took its name while the gate did not run), and
// comparing against it would read the later removal of that other file as the
// finding's fix. When the finding records fileSince, copies are read from
// every recorded check commit still in history, dated no later than the last
// sighting, equal to fileSince or a descendant of it, and holding the file. A
// gone vault-guard file is looked for from those same bases too: its copy may
// have been committed before the last sighting, and the newest base, which then
// holds the copy, shows a plain deletion.
//
// The gates read the working tree, and a recorded check commit is only HEAD at
// that check: it need not hold the file as the gate saw it, or at all, when the
// file was untracked, staged or edited. So for vault-guard the commits that
// changed the file after the finding was first seen in it are read as well,
// for renames and copies. No date limits that, because a move found there only
// withholds "fixed". They also do one thing the other way: when the commit of
// the last sighting is in history but lacks the file, a later one of them that
// holds it, and shows no move, is what lets the finding read as fixed. That is
// safe as far as that commit holds the file the gate read, and it does not if
// the file was replaced, or its copy made, before or in its first commit. When
// no commit vouches for the file, nothing can show a move, and when git fails
// nothing is known: neither reads as fixed.
interface Base {
  commit: string;
  date: string;
  ledger?: true;
}

// `failed`: git could not say something the list depends on.
interface Bases {
  list: Base[];
  failed: boolean;
}

// Whether any vault-guard control file is there now, root or nested, in any
// form ("absent" is the only value that means nothing is there). A control
// file that was there at the finding's first or last sighting and is gone now
// already suppresses the finding through the digest comparison.
function vaultGuardControls(controls: Record<Source, ControlSet>): boolean {
  return Object.values(controls['vault-guard'].files).some((v) => v !== 'absent');
}

function moveReader(
  root: string,
  tracked: ReadonlySet<string>,
  listed: readonly string[],
  bases: Bases,
  vaultGuardConfigured: boolean,
): { moved: (f: Finding) => MoveFact; close: () => void } {
  const fallbacks = bases.list;
  // Hashed once, on the first finding that needs it.
  let tree: WorkingTree | null | undefined;
  const cache = new Map<string, Moves | 'incomplete' | null>();
  const movesFrom = (commit: string) => {
    if (!cache.has(commit)) {
      if (tree === undefined) tree = readWorkingTree(root);
      cache.set(commit, tree ? tree.movesSince(commit) : null);
    }
    return cache.get(commit)!;
  };
  const moved = (f: Finding): MoveFact => {
    const present = onDisk(root, f.file, listed);
    const vault = f.source === 'vault-guard';
    if (present && !vault) return null;
    // Set when git fails or stops short anywhere below. What the other bases
    // show still counts, but then nothing reads as fixed.
    let failed = bases.failed;
    const sure = (answer: boolean | null) => {
      if (answer === null) failed = true;
      return answer === true;
    };
    const holds = (commit: string) => sure(hasPath(root, commit, f.file));
    const inHistory = (commit: string) => sure(isAncestor(root, commit));
    const usable = (commit: string): Moves | null => {
      const moves = movesFrom(commit);
      if (moves !== null && moves !== 'incomplete') return moves;
      failed = true;
      return null;
    };
    const firstUsable = (commits: string[]): Moves | null => {
      for (const base of new Set(commits)) {
        const moves = holds(base) ? usable(base) : null;
        if (moves) return moves;
      }
      return null;
    };
    const dated = fallbacks.filter((b) => b.date <= f.lastSeen);
    const candidates = [...(f.seenHead ? [f.seenHead] : []), ...dated.map((b) => b.commit)];
    // Renames from the newest base that holds the file.
    const moves = firstUsable(candidates);
    const changedSince = (since: string | undefined) => {
      const commits = commitsTouching(root, since ?? null, f.file);
      if (commits === null) failed = true;
      return commits ?? [];
    };
    // Recorded checks no later than the last sighting, oldest first.
    const early = dated
      .filter((b) => !b.ledger)
      .reverse()
      .map((b) => b.commit);
    // The commits that changed the file since it was first seen there, or since
    // the newest recorded check from before the finding, or the oldest recorded
    // check, or the last sighting, or ever: the first of these still in
    // history. A later check than that is no start: git cannot report a copy
    // whose destination already exists in its base, and the commit of a later
    // check may hold the copy already. An earlier one is not needed, and would
    // read copies of an older file at the same path as copies of this one.
    const touching = () => {
      const before = dated.find((b) => !b.ledger && b.date < f.firstSeen)?.commit;
      return changedSince([f.fileSince, before, early[0], f.seenHead].find((c) => c !== undefined && inHistory(c)));
    };
    // Whether a commit vouches for the file, so that finding no move from it
    // means something: the commit of the last sighting, or one made since and
    // compared (`touched`). When that check's commit is there but lacks the
    // file, the gate read a file nobody had committed, and an older commit that
    // holds the path may hold a different file. When it is gone from history,
    // the newest recorded base that holds the file is all there is, or HEAD
    // while the file is still there.
    const vouched = (touched: string[]) => {
      if (f.seenHead && inHistory(f.seenHead)) {
        return holds(f.seenHead) || changedSince(f.seenHead).some((c) => touched.includes(c) && holds(c));
      }
      const head = present ? headCommit(root) : null;
      return moves !== null || (head !== null && holds(head));
    };
    const unscanned = (dest: string) => vaultGuardConfigured || vaultGuardSkips(dest, tracked.has(dest));
    // What copies are read from, besides the commits that changed the file.
    function* copyBases(): Generator<Moves | null> {
      // When fileSince is recorded, a copy from any qualifying check counts.
      // The path may have held a different file before that commit, and the
      // newest base may already contain a later copy.
      // Only while that commit is still in the history of HEAD. After a branch
      // is merged as one new commit, or history is rewritten, no recorded check
      // descends from it, and reading nothing would let a copy read as the fix:
      // the rule for a ledger without the key applies then.
      if (f.fileSince && inHistory(f.fileSince)) {
        for (const commit of new Set(dated.filter((b) => !b.ledger).map((b) => b.commit))) {
          if (commit !== f.fileSince && !sure(isAncestorOf(root, f.fileSince, commit))) continue;
          if (holds(commit)) yield usable(commit);
        }
        return;
      }
      // No fileSince: copies from the EARLIEST recorded base that holds the
      // file: the check heads dated on or before the finding's last sighting,
      // oldest first, then the same order as for renames. The newest base
      // advances on every sighting, and git cannot report a copy whose
      // destination already exists in its base, so a copy committed while the
      // original was still seen would vanish from it. The limit is the last
      // sighting, not the first: a finding that moved, or was dated from
      // another, has a firstSeen older than the file it is in, and stopping
      // there would leave only the newest base. The newest base (`moves`) is
      // read as well: the earliest one can hold a different file at that path,
      // and git sees no copy from that.
      yield firstUsable([...early, ...candidates]);
      yield moves;
    }
    if (!present) {
      const to = moves?.renamed.get(f.file);
      if (to) return { to };
      // Once the file is gone git calls one of its copies a rename. A copy that
      // the commit of the last sighting already holds is judged as a copy is:
      // vault-guard read it at that check, unless it never scans the path.
      const goneTo = (found: Moves | null) =>
        [found?.renamed.get(f.file), ...(found?.copied.get(f.file) ?? [])].find(
          (dest) => dest !== undefined && (unscanned(dest) || !(f.seenHead && sure(hasPath(root, f.seenHead, dest)))),
        );
      const touched = vault ? touching() : [];
      for (const commit of touched) {
        const later = goneTo(usable(commit));
        if (later) return { to: later };
      }
      for (const found of vault ? copyBases() : []) {
        const earlier = goneTo(found);
        if (earlier) return { to: earlier };
      }
      if (tracked.has(f.file)) return 'missing';
      const known = vault ? vouched(touched) : moves !== null;
      if (failed) return 'git-failed';
      if (known) return null;
      // A shallow clone cannot say what its missing history held.
      if (!vault || isShallow(root)) return 'unknown';
      const ever = commitsTouching(root, null, f.file);
      if (ever === null) return 'git-failed';
      return ever.length ? 'unknown' : 'never-committed';
    }
    const copyTo = (found: Moves | null) => found?.copied.get(f.file)?.find(unscanned);
    const touched = touching();
    for (const commit of touched) {
      const to = copyTo(usable(commit));
      if (to) return { to };
    }
    for (const found of copyBases()) {
      const to = copyTo(found);
      if (to) return { to };
    }
    // No copy was found: fixed only if git answered every question and a
    // commit vouches for the file.
    const held = vouched(touched);
    if (failed) return 'git-failed';
    return held ? null : 'no-base';
  };
  return { moved, close: () => tree?.close() };
}

// Recorded check heads still in HEAD's history, newest first, each with its
// check date; then the commit that last changed the ledger, dated by the last
// check in that ledger. status refuses a ledger that differs from its
// committed copy, so the commit holds exactly `previous`.
function fallbackBases(root: string, previous: Baseline, ledgerRel: string | null): Bases {
  const list: Base[] = [];
  let failed = false;
  const seen = new Set<string>();
  for (const h of [...previous.history].reverse()) {
    if (!h.head || seen.has(h.head)) continue;
    seen.add(h.head);
    const inHistory = isAncestor(root, h.head);
    if (inHistory === null) failed = true;
    if (inHistory) list.push({ commit: h.head, date: h.date });
  }
  if (ledgerRel) {
    // The ledger is committed (refuseUncommitted), so some commit changed it.
    const ledger = lastCommitTouching(root, ledgerRel);
    if (ledger) list.push({ commit: ledger, date: previous.history[previous.history.length - 1]!.date, ledger: true });
    else failed = true;
  }
  return { list, failed };
}

const sameText = (a: string, b: string) => a.replace(/\r\n/g, '\n') === b.replace(/\r\n/g, '\n');

// A check starts from the committed ledger, never from a working copy that
// anyone could have edited: the tool cannot tell its own write from a hand
// edit, so every transition is one status run on top of a commit.
function refuseUncommitted(root: string, file: string, text: string): void {
  const committed = committedText(root, file);
  const rel = insideRoot(root, file)!;
  if (committed === null) {
    const ignored = gitIgnores(root, rel);
    throw new Error(
      `${rel} is not committed. Commit it first${ignored ? ' (it is git-ignored, so add it with git add -f)' : ''}, then run status again.`,
    );
  }
  if (!sameText(committed, text)) {
    throw new Error(
      `${rel} differs from its committed copy. Commit the ledger (or discard the edit) before running status; a git filter or eol setting on it also causes this.`,
    );
  }
}

// The scanned repository may be untrusted. A symlinked output folder or file
// would redirect our writes (or reads) to wherever it points, so refuse them.
function refuseSymlink(path: string): void {
  try {
    if (lstatSync(path).isSymbolicLink()) throw new Error(`refusing to follow a symlink: ${path}`);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err;
  }
}

// Write to a fresh temp name, then rename: rename replaces a link placed at
// the destination in the meantime instead of writing through it.
function writeFresh(file: string, text: string): void {
  refuseSymlink(file);
  const tmp = `${file}.${process.pid}.tmp`;
  writeFileSync(tmp, text, { flag: 'wx' });
  renameSync(tmp, file);
}

function write(dir: string, baseline: Baseline, root: string): void {
  // Check the text itself, as the next status will read it, and render, before
  // anything is written: a failure of either must write nothing.
  const ledgerText = `${JSON.stringify({ ...baseline, coverage: storedCoverage(baseline.coverage) }, null, 2)}\n`;
  try {
    validateBaseline(JSON.parse(ledgerText));
  } catch (err) {
    throw new Error(`nothing was written, because status would refuse the new ledger: ${oneLine((err as Error).message)}`);
  }
  const assessment = renderAssessment(baseline, renderHandoff(baseline, readPolicyFacts(root)));
  refuseSymlink(dir);
  mkdirSync(dir, { recursive: true });
  refuseSymlink(dir);
  // The folder itself must be a real directory inside its parent, not reached
  // through any link.
  if (realpathSync(dir) !== join(realpathSync(dirname(dir)), basename(dir))) {
    throw new Error(`output folder resolves somewhere else: ${dir}`);
  }
  writeFresh(join(dir, 'baseline.json'), ledgerText);
  writeFresh(join(dir, 'ASSESSMENT.md'), assessment);
}

// Whether a folder holds a ledger: baseline.json is there in any form (a
// symlinked one counts, and is refused later). A path that is not a folder,
// or a link to nowhere, holds none.
function holdsLedger(dir: string): boolean {
  try {
    lstatSync(join(dir, 'baseline.json'));
    return true;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === 'ENOENT' || code === 'ENOTDIR') return false;
    throw err;
  }
}

// The output folder when --out is not given, chosen by which folder holds
// baseline.json: .conductor-assess/ when it holds one (the notice names
// .baseline-guard/ when that holds one too) or when neither does;
// .baseline-guard/ when only it holds one, read and updated in place, even
// if something else sits at the new path. So a stray or empty
// .conductor-assess never hides a ledger. One folder is chosen before
// anything is read or written, so the two are never both written. The
// notice goes to stderr, so --format json keeps stdout to the JSON alone.
function defaultOutput(root: string): { dir: string; notice: string | null } {
  const current = join(root, OUT_DIR);
  const earlier = join(root, EARLIER_OUT_DIR);
  const earlierHolds = holdsLedger(earlier);
  if (holdsLedger(current)) {
    return {
      dir: current,
      notice: earlierHolds
        ? `Both ${OUT_DIR}/ and ${EARLIER_OUT_DIR}/ hold a ledger: using ${OUT_DIR}/ and leaving ${EARLIER_OUT_DIR}/ untouched. Remove ${EARLIER_OUT_DIR}/ once you no longer need it.`
        : null,
    };
  }
  if (earlierHolds) {
    return {
      dir: earlier,
      notice: `Using ${EARLIER_OUT_DIR}/, the folder this tool used as baseline-guard, and updating it in place. To rename it: git mv ${EARLIER_OUT_DIR} ${OUT_DIR}, then commit.`,
    };
  }
  return { dir: current, notice: null };
}

// The stable fields a consumer such as conductor may rely on.
function statusJson(b: Baseline, exit: number) {
  const last = b.history[b.history.length - 1]!;
  return {
    tool: TOOL,
    version: VERSION,
    schema: SCHEMA,
    date: last.date,
    exit,
    conductor: last.conductor,
    counts: last,
    gaps: storedCoverage(b.coverage).gaps,
    findings: b.findings.map((f) => ({
      id: f.id,
      rule: f.rule,
      severity: f.severity,
      file: f.file,
      line: f.line,
      due: f.due,
      status: f.status,
      ...(f.unverified ? { unverified: true } : {}),
      ...(f.suppressed ? { suppressed: true } : {}),
      ...(f.datedFrom ? { datedFrom: f.datedFrom } : {}),
    })),
  };
}

function gapLabel(kind: Coverage['gaps'][number]['kind']): string {
  if (kind === 'input') return 'Not read';
  if (kind === 'diagnostic') return 'Not trusted';
  if (kind === 'unplaceable') return 'Not placed';
  return 'Not run';
}

function gapText(g: Coverage['gaps'][number]): string {
  return `${gapLabel(g.kind)}: ${g.scanner} (${oneLine(g.reason)}).${g.unknownId ? ` ${UNKNOWN_ID_REMEDY}` : ''}`;
}

// The ledger --force is about to replace, or null when it is not one this
// tool can read. --force replaces that too, so it is never a refusal.
function ledgerToReplace(file: string): Baseline | null {
  try {
    return readReplaced(JSON.parse(readFileSync(file, 'utf8')));
  } catch {
    return null;
  }
}

function replacedText(r: Replacement): string {
  const held = r.open === null ? 'could not be read, so its open and overdue findings are not counted' : `held ${r.open} open and ${r.overdue} overdue finding(s)`;
  return `Replaced an existing ledger that ${held}: every due date restarts from ${r.date}.`;
}

export function main(argv: string[]): number {
  if (argv.includes('--version')) {
    console.log(VERSION);
    return 0;
  }
  const parsed = parse(argv);
  if (typeof parsed === 'string') {
    const isHelp = parsed === USAGE && (argv.includes('--help') || argv.includes('-h'));
    (isHelp ? console.log : console.error)(parsed);
    return isHelp ? 0 : 2;
  }
  const root = resolve(parsed.root);
  let dir = parsed.out ? resolve(parsed.out) : '';
  try {
    const top = gitToplevel(root);
    if (top && top !== realpathSync(root)) {
      throw new Error(`--root must be the top level of the git repository; a folder below it is refused.`);
    }
    if (!dir) {
      const chosen = defaultOutput(root);
      dir = chosen.dir;
      if (chosen.notice) console.error(chosen.notice);
    }
    const file = join(dir, 'baseline.json');
    // In a partial clone git fetches a missing object on demand by running the
    // remote's transport, which the repository's own config can name (an
    // upload-pack program). gitleaks reading history triggers it, and so would
    // this tool's own move and history lookups, so nothing runs: status always
    // runs conductor, and assess does unless it reads a supplied --report.
    const partial = parsed.report ? false : isPartialClone(root);
    if (partial === 'no-git') {
      throw new Error('git not found on PATH (relative PATH entries are skipped); conductor-assess and conductor both need git.');
    }
    if (partial) {
      throw new Error(
        'this is a partial clone (git clone --filter): git would fetch missing objects through the remote configured in the repository, so conductor and the history checks are not run. Run conductor-assess on a full clone.',
      );
    }
    if (parsed.command === 'assess') {
      refuseSymlink(dir);
      refuseSymlink(file);
      const exists = existsSync(file);
      if (exists && !parsed.force) {
        console.error('A ledger already exists. Run `conductor-assess status` to re-check it, or use --force to replace it.');
        return 2;
      }
      const replaced = exists ? replacing(ledgerToReplace(file), parsed.date) : [];
      const { raw, coverage, conductor, files, controls, depGuardOnline } = collect(root, parsed);
      const baseline = createBaseline(raw, {
        date: parsed.date,
        conductor,
        coverage,
        head: headCommit(root),
        tracked: new Set(files),
        controls,
        depGuardOnline,
        ledger: insideRoot(root, file) === null ? 'outside-repo' : 'committed',
      }, replaced);
      write(dir, baseline, root);
      console.log(`Baseline ${parsed.date}: ${summaryLine(baseline)}.`);
      if (replaced.length) console.log(replacedText(replaced[replaced.length - 1]!));
      for (const g of baseline.coverage.gaps) console.log(gapText(g));
      console.log(`Assessment: ${join(dir, 'ASSESSMENT.md')}`);
      const rel = insideRoot(root, file);
      if (rel !== null) console.log(`Commit ${rel} before running status: status starts only from the committed ledger.`);
      return exitCodeFor(baseline);
    }
    if (!existsSync(file)) {
      console.error('No ledger yet. Run `conductor-assess assess` first.');
      return 2;
    }
    refuseSymlink(dir);
    refuseSymlink(file);
    const text = readFileSync(file, 'utf8');
    const previous = validateBaseline(JSON.parse(text));
    const outside = insideRoot(root, file) === null;
    if (!outside) refuseUncommitted(root, file, text);
    const lastCheck = previous.history[previous.history.length - 1]!.date;
    if (parsed.date < lastCheck) {
      throw new Error(`--date ${parsed.date} is before the last check (${lastCheck}); a check never runs backwards.`);
    }
    const collected = collect(root, parsed);
    const tracked = new Set(collected.files);
    const reader = moveReader(root, tracked, collected.listed, fallbackBases(root, previous, insideRoot(root, file)), vaultGuardControls(collected.controls));
    const ctx: CheckContext = {
      date: parsed.date,
      conductor: collected.conductor,
      coverage: collected.coverage,
      head: headCommit(root),
      tracked,
      unplaceable: collected.unplaceableBySource,
      controls: collected.controls,
      depGuardOnline: collected.depGuardOnline,
      osvScanned: collected.osvScanned,
      osvFiltered: collected.osvFiltered,
      shallow: isShallow(root),
      isAncestor: (commit) => isAncestor(root, commit),
      moved: reader.moved,
      ledger: outside ? 'outside-repo' : 'committed',
    };
    let updated: Baseline;
    try {
      updated = reconcile(previous, collected.raw, ctx);
    } finally {
      reader.close();
    }
    write(dir, updated, root);
    const exit = exitCodeFor(updated);
    if (parsed.format === 'json') {
      console.log(JSON.stringify(statusJson(updated, exit), null, 2));
    } else {
      console.log(`Checked ${parsed.date}: ${summaryLine(updated)}.`);
      for (const g of updated.coverage.gaps) console.log(gapText(g));
      if (outside) console.log('The ledger is outside the repository, so it is not committed and edits to it cannot be detected.');
      else console.log(`Commit ${insideRoot(root, file)} before the next status run.`);
    }
    if (parsed.format === 'json' && outside) {
      console.error('The ledger is outside the repository, so it is not committed and edits to it cannot be detected.');
    }
    return exit;
  } catch (err) {
    const message = (err as Error).message;
    console.error(message === NO_POLICY_LINE ? message : `conductor-assess: ${message}`);
    return 2;
  }
}

process.exitCode = main(process.argv.slice(2));
