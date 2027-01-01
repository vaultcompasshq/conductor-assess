import { spawnSync, type SpawnSyncOptionsWithStringEncoding, type SpawnSyncReturns } from 'node:child_process';
import { accessSync, constants, existsSync, mkdtempSync, realpathSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { readConductorReport, ReportError, type ConductorReport } from './conductor-report.ts';
import { oneLine } from './display.ts';

export const MIN_CONDUCTOR = '0.14.0';

export const NO_POLICY_LINE =
  "No .guardrails.yaml in this repository, so conductor has nothing to run. Run conductor init --dry-run, then conductor init, then conductor-assess assess again. conductor-assess does not write conductor's policy file.";

export interface ConductorRun {
  version: string | null;
  exitCode: number | null;
  report: ConductorReport | null;
  error: string | null;
}

function parts(version: string): number[] | null {
  const m = /^(\d+)\.(\d+)\.(\d+)/.exec(version.trim());
  return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : null;
}

function atLeast(version: string, minimum: string): boolean {
  const have = parts(version);
  const want = parts(minimum)!;
  if (!have) return false;
  for (let i = 0; i < 3; i++) {
    if (have[i]! !== want[i]!) return have[i]! > want[i]!;
  }
  return true;
}

// True only for a version that parses and is below the minimum; an unknown or
// unreadable version is not refused here.
export function belowMinimum(version: string | null): boolean {
  return version !== null && parts(version) !== null && !atLeast(version, MIN_CONDUCTOR);
}

// A script is started with this Node, so it needs no executable bit or
// shebang; anything else is run as a program. The path is already absolute.
// Whether it is a script is decided by the name that was asked for, not by
// where a link points.
function command(binary: string, script: boolean, args: string[]): [string, string[]] {
  return script ? [process.execPath, [binary, ...args]] : [binary, args];
}

function isExecutableFile(path: string): boolean {
  try {
    if (!statSync(path).isFile()) return false;
    accessSync(path, constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

function notStarted(binary: string): { error: string } {
  return { error: `conductor could not be started (${binary}). Install conductor ${MIN_CONDUCTOR} or later, or give --conductor <path>.` };
}

// True when `real` is the root itself or lies under it. Both arguments are real
// paths. Segment-based, so a sibling named "..x" is outside and "<root>/..x" is in.
function isInside(realRoot: string, real: string): boolean {
  const rel = relative(realRoot, real);
  const outside = rel === '..' || rel.startsWith('..' + sep) || isAbsolute(rel);
  return rel === '' || !outside;
}

// The PATH conductor's child sees: only absolute, non-empty entries that exist,
// each replaced by its real path, and only those whose real path is outside the
// assessed root. conductor runs with the root as its cwd, so a relative entry
// ("." or "node_modules/.bin") or an entry inside the repository would let the
// assessed repository supply the gate programs. A missing entry is dropped
// rather than judged by its name, and the real path is what the child gets, so
// a link created or swapped after this check cannot redirect an entry.
export function childPath(pathEnv: string, root: string): string {
  let realRoot: string;
  try {
    realRoot = realpathSync(root);
  } catch {
    realRoot = resolve(root);
  }
  const kept: string[] = [];
  for (const entry of pathEnv.split(delimiter)) {
    if (entry === '' || !isAbsolute(entry)) continue;
    let real: string;
    try {
      real = realpathSync(entry);
    } catch {
      continue;
    }
    if (!isInside(realRoot, real) && !kept.includes(real)) kept.push(real);
  }
  return kept.join(delimiter);
}

// Resolves the conductor binary once, to one absolute path, before anything is
// spawned. A name with a slash, or a script name, is taken against the current
// directory; a bare name is looked up on PATH, skipping empty and relative
// entries so a file in the assessed repository can never be found that way.
// A binary whose real path lies inside the assessed root is refused before it
// is run, even for a probe.
export function resolveConductor(raw: string, root: string, pathEnv = process.env.PATH ?? ''): string | { error: string } {
  let binary: string | null = null;
  if (raw.includes('/') || /\.(mjs|cjs|js)$/.test(raw)) {
    binary = resolve(process.cwd(), raw);
  } else {
    for (const entry of pathEnv.split(delimiter)) {
      if (entry === '' || !isAbsolute(entry)) continue;
      const candidate = join(entry, raw);
      if (isExecutableFile(candidate)) {
        binary = candidate;
        break;
      }
    }
  }
  if (!binary || (!isExecutableFile(binary) && !/\.(mjs|cjs|js)$/.test(binary))) return notStarted(binary ?? raw);
  let realBin: string;
  let realRoot: string;
  try {
    realBin = realpathSync(binary);
    realRoot = realpathSync(root);
  } catch {
    return notStarted(binary);
  }
  if (isInside(realRoot, realBin)) {
    return {
      error: `conductor resolves inside the assessed repository (${binary}); install it outside the repository or give an absolute --conductor path elsewhere.`,
    };
  }
  // The real path that was checked is the one that runs, so a link swapped
  // after the check cannot change what is executed.
  return realBin;
}

// Each child leads its own process group, so on a timeout the whole group is
// killed with SIGKILL (conductor's gates are its children and would otherwise
// outlive it). spawnSync's own timeout only signals the direct child.
function spawnKilling(cmd: string, args: string[], opts: Omit<SpawnSyncOptionsWithStringEncoding, 'encoding'>): SpawnSyncReturns<string> {
  const result = spawnSync(cmd, args, { ...opts, encoding: 'utf8',
    // The child runs in its own session, so a terminal Ctrl-C does not reach
    // conductor; the timeout is the stop.
    detached: true, killSignal: 'SIGKILL' } as SpawnSyncOptionsWithStringEncoding);
  if (result.error && result.pid) {
    try {
      process.kill(-result.pid, 'SIGKILL');
    } catch {
      // The group is already gone.
    }
  }
  return result;
}

function firstLine(text: string): string {
  return oneLine(text.trim().split(/\r?\n/)[0]!.slice(0, 200));
}

// Runs conductor over the whole tree and history. The raw log is
// written to a fresh temporary folder and removed; it is never kept in the
// repository.
export function runConductor(root: string, opts: { binary?: string; timeoutMs?: number }): ConductorRun {
  const result: ConductorRun = { version: null, exitCode: null, report: null, error: null };
  const resolved = resolveConductor(opts.binary ?? 'conductor', root);
  if (typeof resolved !== 'string') {
    result.error = resolved.error;
    return result;
  }
  const binary = resolved;
  const script = /\.(mjs|cjs|js)$/.test(opts.binary ?? 'conductor');

  const [vCmd, vArgs] = command(binary, script, ['--version']);
  const env = { ...process.env, PATH: childPath(process.env.PATH ?? '', root) };
  const v = spawnKilling(vCmd, vArgs, { timeout: 60_000, env });
  if (v.error || v.status !== 0) {
    result.error = notStarted(binary).error;
    return result;
  }
  result.version = v.stdout.trim();
  if (!atLeast(result.version, MIN_CONDUCTOR)) {
    result.error = `conductor ${oneLine(result.version)} (${binary}) is too old; conductor-assess needs conductor ${MIN_CONDUCTOR} or later. Upgrade with: npm install -g @vaultcompass/conductor@latest, or give --conductor <path> to a newer one.`;
    return result;
  }

  const tmp = mkdtempSync(join(tmpdir(), 'conductor-assess-'));
  try {
    const log = join(tmp, 'conductor.sarif');
    const [cmd, args] = command(binary, script, ['run', '--project', root, '--format', 'sarif', '--output', log]);
    const run = spawnKilling(cmd, args, {
      cwd: root,
      env,
      timeout: opts.timeoutMs ?? 3_600_000,
      maxBuffer: 64 * 1024 * 1024,
    });
    if (run.error) {
      result.error = `conductor did not finish: ${run.error.message}`;
      return result;
    }
    result.exitCode = run.status;
    if (!existsSync(log)) {
      // Tracks conductor's own wording for a missing policy file; brittle by design.
      result.error = run.stderr.includes('No .guardrails.yaml')
        ? NO_POLICY_LINE
        : `conductor exited ${run.status} without writing a report${run.stderr.trim() ? `: ${firstLine(run.stderr)}` : ''}`;
      return result;
    }
    if (run.status !== 0 && run.status !== 1 && run.status !== 2) {
      result.error = `conductor exited ${run.status}, which is not a result conductor-assess can read`;
      return result;
    }
    try {
      result.report = readConductorReport(log);
    } catch (err) {
      if (!(err instanceof ReportError)) throw err;
      result.error = err.message;
    }
    return result;
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
}
