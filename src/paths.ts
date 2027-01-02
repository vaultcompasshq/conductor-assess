import { spawnSync } from 'node:child_process';
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readlinkSync, realpathSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, posix, relative, resolve, sep } from 'node:path';
import type { RawFinding, Source } from './conductor-report.ts';
import { childPath } from './conductor-run.ts';

// Vendored and generated code is not the project's own; never reported.
const IGNORED_PATH = [
  /(^|\/)(node_modules|vendor|dist|build|\.venv|venv|\.git|\.conductor-assess|\.baseline-guard)\//,
  /\.min\.js$/,
];

// A secret scanner has no business in a lockfile. A dependency finding is
// located in one by nature, so this applies to vault-guard only.
const LOCKFILE = /(^|\/)(package-lock\.json|pnpm-lock\.yaml|yarn\.lock)$/;

// Tests, docs and fixtures are where these shapes appear on purpose; flagging
// them would bury the real findings. They are still read, so a flagged item
// moved here is not mistaken for a fix. The same goes for a tracked file
// under an ignored path.
const SKIPPED_PATH = [
  /(^|\/)(tests?|__tests__|spec|fixtures?|e2e|docs?|examples?)\//,
  /(^|\/)test_[^/]*\.py$/,
  /\.(test|spec)\.[cm]?[jt]sx?$/,
];

// git runs with the same filtered PATH as conductor's child, so a repository
// cannot supply the git program either. GIT_NO_LAZY_FETCH (git 2.44 and
// later) stops a partial clone from fetching a missing object through the
// repository's remote configuration; on an older git, the CLI refuses a
// partial clone (isPartialClone) before any such call runs.
function gitEnv(root: string): NodeJS.ProcessEnv {
  return { ...process.env, PATH: childPath(process.env.PATH ?? '', root), GIT_NO_LAZY_FETCH: '1' };
}

// Whether the repository is a partial clone (objects may be missing and git
// would fetch them on demand by running the remote's transport). Read from
// git's own config keys, never parsed by this tool; anything git cannot answer
// cleanly reads as partial. "no-git" when git is not on the filtered PATH at
// all, so the caller can say so instead of naming a partial clone; it refuses
// that too. The buffer is large because the repository's own config can pad
// the answer (include fan-out), and an overflow is an error, so it fails
// closed rather than reading as "not partial".
export function isPartialClone(root: string): boolean | 'no-git' {
  const result = spawnSync('git', ['-C', root, 'config', '-z', '--get-regexp', '^(extensions\\.partialclone|remote\\..*\\.promisor)$'], {
    encoding: 'utf8',
    maxBuffer: BIG,
    env: gitEnv(root),
  });
  if (result.error) return (result.error as NodeJS.ErrnoException).code === 'ENOENT' ? 'no-git' : true;
  if (result.status === 1) return false;
  if (result.status !== 0) return true;
  return result.stdout.split('\0').filter(Boolean).some((rec) => {
    const nl = rec.indexOf('\n');
    const key = (nl < 0 ? rec : rec.slice(0, nl)).toLowerCase();
    // Any partialclone key counts, whatever its value: git does not trim a
    // quoted value, so " " names a remote called " " that git fetches from.
    if (key === 'extensions.partialclone') return true;
    // A bare "promisor" key is git's spelling of true; "promisor =" is false.
    // Not trimmed either: only git's own exact false spellings say no.
    const value = nl < 0 ? '' : rec.slice(nl + 1).toLowerCase();
    return nl < 0 || !['false', 'no', 'off', '0', ''].includes(value);
  });
}

// The repository's top level, as a real path; null when git cannot say.
export function gitToplevel(root: string): string | null {
  const result = spawnSync('git', ['-C', root, 'rev-parse', '--show-toplevel'], { encoding: 'utf8', env: gitEnv(root) });
  const top = result.status === 0 ? result.stdout.trim() : '';
  if (!top) return null;
  try {
    return realpathSync(top);
  } catch {
    return null;
  }
}

export function trackedFiles(root: string): string[] {
  const result = spawnSync('git', ['-C', root, 'ls-files', '-z'], {
    encoding: 'utf8',
    maxBuffer: 256 * 1024 * 1024,
    env: gitEnv(root),
  });
  if (result.status !== 0) {
    throw new Error(`not a git repository, or git failed: ${root}`);
  }
  return result.stdout.split('\0').filter(Boolean);
}

export function isIgnored(path: string): boolean {
  return IGNORED_PATH.some((re) => re.test(path));
}

export function isSkipped(path: string): boolean {
  return SKIPPED_PATH.some((re) => re.test(path));
}

function relativeTo(file: string, prefixes: string[]): string | null {
  for (const prefix of prefixes) {
    if (file.startsWith(prefix + sep)) return file.slice(prefix.length + 1);
  }
  return null;
}

// One spelling per file, so the tracked check cannot be dodged by an encoded,
// backslashed or dot-prefixed path. Null means it cannot be placed.
function canonical(file: string, decode: boolean): string | null {
  let decoded = file;
  try {
    if (decode) decoded = decodeURIComponent(file);
  } catch {
    return null;
  }
  let clean = posix.normalize(decoded.replace(/\\/g, '/'));
  while (clean.startsWith('./')) clean = clean.slice(2);
  if (clean === '' || clean === '.' || clean.startsWith('/') || /^[A-Za-z]:/.test(clean)) return null;
  if (clean.split('/').includes('..')) return null;
  return clean;
}

export function gitIgnores(root: string, file: string): boolean {
  return spawnSync('git', ['-C', root, 'check-ignore', '-q', '--', file], { env: gitEnv(root) }).status === 0;
}

// Makes each location repo-relative, drops what is not the project's own, and
// marks what the rules skip. A location that cannot be made repo-relative is
// counted, never written. A vault-guard finding on an untracked file is
// dropped only if git ignores it: a local .env is not the repository's problem.
// Otherwise it is counted, and when `listed` (listedFiles) holds the file it is
// also kept as an unreported result, so that it can carry a finding already in
// the ledger. Only git's own list decides that: a path git ignores, or one
// below a symlinked folder, is not on it. An untracked symlink to a file is on
// it even when the file is outside the repository: the link's own path can then
// be written, never the path it points to.
export function placeFindings(
  raw: RawFinding[],
  root: string,
  tracked: ReadonlySet<string>,
  listed: ReadonlySet<string> = new Set(),
): { placed: RawFinding[]; unplaceable: number; unplaceableBySource: Partial<Record<Source, number>> } {
  const prefixes = [resolve(root)];
  try {
    const real = realpathSync(root);
    if (!prefixes.includes(real)) prefixes.push(real);
  } catch {
    // The root is unreadable; only the given spelling can match.
  }

  const placed: RawFinding[] = [];
  let unplaceable = 0;
  const unplaceableBySource: Partial<Record<Source, number>> = {};
  const lost = (source: Source) => {
    unplaceable++;
    unplaceableBySource[source] = (unplaceableBySource[source] ?? 0) + 1;
  };
  for (const f of raw) {
    const stripped = f.absolute ? relativeTo(f.file, prefixes) : f.file;
    if (!stripped || (f.source === 'gitleaks' && (stripped.split('/').includes('..') || stripped.startsWith('/') || /^[A-Za-z]:/.test(stripped)))) {
      lost(f.source);
      continue;
    }
    // A secret in history is a secret wherever it sat; its path is only a label.
    const file = f.source === 'gitleaks' ? stripped : canonical(stripped, !f.absolute);
    if (!file) {
      lost(f.source);
      continue;
    }
    const { absolute: _absolute, ...rest } = f;
    const next: RawFinding = { ...rest, absolute: false, file };
    if (f.source === 'gitleaks') {
      placed.push(next);
      continue;
    }
    if (isIgnored(file) || (f.source === 'vault-guard' && LOCKFILE.test(file))) {
      // Never reported, but a tracked file here may be where a finding went,
      // so it is kept for reconcile to see.
      if (tracked.has(file)) placed.push({ ...next, ignoredPath: true });
      continue;
    }
    if (f.source === 'vault-guard' && !tracked.has(file)) {
      // Dropped only when the file is really there and git says it is
      // deliberately untracked. Anything else is a gap, never a silent drop.
      if (existsSync(join(root, file)) && gitIgnores(root, file)) continue;
      lost(f.source);
      if (listed.has(file)) placed.push({ ...next, untrackedPath: true });
      continue;
    }
    placed.push(isSkipped(file) ? { ...next, skippedPath: true } : next);
  }
  return { placed, unplaceable, unplaceableBySource };
}

// The path of a file relative to the repository root, or null when it lies
// outside it.
export function insideRoot(root: string, file: string): string | null {
  const rel = relative(resolve(root), resolve(file)).split(sep).join('/');
  return !rel || rel === '..' || rel.startsWith('../') ? null : rel;
}

// The text of a file as of the last commit, or null when it is not there. Used
// to compare a ledger against its committed copy, so it never throws.
export function committedText(root: string, file: string): string | null {
  const rel = insideRoot(root, file);
  if (rel === null) return null;
  const result = spawnSync('git', ['-C', root, 'show', `HEAD:./${rel}`], {
    encoding: 'utf8',
    maxBuffer: 256 * 1024 * 1024,
    env: gitEnv(root),
  });
  return result.status === 0 ? result.stdout : null;
}

// Everything below is git metadata. None of it locates or scores a finding;
// it can only keep a missing finding from reading as fixed.

// Tracked plus untracked, not-ignored files: where nested control files live.
export function listedFiles(root: string): string[] {
  const result = spawnSync('git', ['-C', root, 'ls-files', '-z', '-co', '--exclude-standard'], {
    encoding: 'utf8',
    maxBuffer: 256 * 1024 * 1024,
    env: gitEnv(root),
  });
  if (result.status !== 0) throw new Error(`not a git repository, or git failed: ${root}`);
  return result.stdout.split('\0').filter(Boolean);
}

export const COMMIT = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;

export function headCommit(root: string): string | null {
  const result = spawnSync('git', ['-C', root, 'rev-parse', '--verify', '-q', 'HEAD^{commit}'], { encoding: 'utf8', env: gitEnv(root) });
  const head = result.status === 0 ? result.stdout.trim() : '';
  return COMMIT.test(head) ? head : null;
}

export function isShallow(root: string): boolean {
  const result = spawnSync('git', ['-C', root, 'rev-parse', '--is-shallow-repository'], { encoding: 'utf8', env: gitEnv(root) });
  // Anything but a plain "false" is treated as shallow: history may be missing.
  return !(result.status === 0 && result.stdout.trim() === 'false');
}

// Whether a commit is still in the history of HEAD. The commit comes from a
// repository-controlled ledger, so it must be plain hex and is passed as one
// argv element, never through a shell. Null means git could not say.
export function isAncestor(root: string, commit: string): boolean | null {
  if (!COMMIT.test(commit)) return null;
  const result = spawnSync('git', ['-C', root, 'merge-base', '--is-ancestor', commit, 'HEAD'], { env: gitEnv(root) });
  if (result.status === 0) return true;
  if (result.status === 1) return false;
  // A commit object that no longer exists is not in history.
  const exists = spawnSync('git', ['-C', root, 'cat-file', '-e', `${commit}^{commit}`], { env: gitEnv(root) });
  return exists.status === 0 ? null : false;
}

// Whether ancestor is commit, or an ancestor of it. Both come from a
// repository-controlled ledger, so they must be plain hex and are passed as
// argv elements. Null means git could not say.
export function isAncestorOf(root: string, ancestor: string, commit: string): boolean | null {
  if (!COMMIT.test(ancestor) || !COMMIT.test(commit)) return null;
  if (ancestor === commit) return true;
  const result = spawnSync('git', ['-C', root, 'merge-base', '--is-ancestor', ancestor, commit], { env: gitEnv(root) });
  if (result.status === 0) return true;
  if (result.status === 1) return false;
  const ancestorExists = spawnSync('git', ['-C', root, 'cat-file', '-e', `${ancestor}^{commit}`], { env: gitEnv(root) });
  if (ancestorExists.status !== 0) return false;
  const commitExists = spawnSync('git', ['-C', root, 'cat-file', '-e', `${commit}^{commit}`], { env: gitEnv(root) });
  return commitExists.status === 0 ? null : false;
}

// The commit that last changed a repo-relative path, or null. Used as a
// reachable base for rename detection when a recorded commit is gone. rev-list
// and not log: log reads the repository's log settings, one of which
// (log.showSignature) starts a program and prints before the commit.
export function lastCommitTouching(root: string, rel: string): string | null {
  const result = spawnSync('git', ['--literal-pathspecs', '-C', root, 'rev-list', '--max-count=1', 'HEAD', '--', rel], { encoding: 'utf8', env: gitEnv(root) });
  const commit = result.status === 0 ? result.stdout.trim() : '';
  return COMMIT.test(commit) ? commit : null;
}

// Every commit in the history of HEAD that changed a path, oldest first,
// commits of merged branches included; only those after `since` when given.
// Null when git could not say.
export function commitsTouching(root: string, since: string | null, rel: string): string[] | null {
  if (since !== null && !COMMIT.test(since)) return null;
  const result = spawnSync(
    'git',
    ['--literal-pathspecs', '-C', root, 'rev-list', '--full-history', '--reverse', since === null ? 'HEAD' : `${since}..HEAD`, '--', rel],
    { encoding: 'utf8', maxBuffer: BIG, env: gitEnv(root) },
  );
  if (result.status !== 0) return null;
  const commits = result.stdout.split('\n').filter(Boolean);
  return commits.every((c) => COMMIT.test(c)) ? commits : null;
}

export interface Moves {
  // Old path to new path, for files git sees as renamed (old path gone).
  renamed: Map<string, string>;
  // Old path to new paths, for files git sees as copied from a file that was
  // also modified (old path still there).
  copied: Map<string, string[]>;
}

function gitPath(root: string, what: string): string | null {
  const r = spawnSync('git', ['-C', root, 'rev-parse', '--path-format=absolute', '--git-path', what], { encoding: 'utf8', env: gitEnv(root) });
  return r.status === 0 && r.stdout.trim() ? r.stdout.trim() : null;
}

// Similarity git must see for a move or a copy (git has one threshold for
// both): 30 percent, below git's default 50, so a moved file padded with new
// text still counts. Below it, a move reads as a removal plus a new file.
export const MOVE_SIMILARITY = '30%';

const BIG = 256 * 1024 * 1024;

// Renames and copies between a recorded commit and the WORKING TREE, which is
// what the gates read, by git's own rename detection. An unstaged mv, or a
// copy into an untracked, not-ignored file, is seen as well as a staged one.
//
// The working tree is written into a throwaway index whose new blobs go to a
// throwaway object folder (the repository's objects are read through an
// alternate). Only plumbing is used, and none of it runs repository code:
// hash-object --no-filters never runs a clean filter or git-lfs, update-index
// --index-info never reads the working tree, and every call gets an empty
// core.hooksPath, core.fsmonitor=false and core.untrackedCache=false, so no
// hook (husky's core.hooksPath included), filter or fsmonitor program starts.
// Nothing in the repository's index, refs or object content changes; hashing
// an object the repository already has can refresh that object file's mtime.
//
// The files are hashed once, when this is made, however many commits are then
// compared. Null when git cannot build the index. The caller closes it, which
// removes the throwaway folder.
export interface WorkingTree {
  // -l0 lifts git's rename limit. Null when git cannot say (the commit is
  // gone, or not hex); "incomplete" when git says it skipped rename detection.
  movesSince(commit: string): Moves | 'incomplete' | null;
  close(): void;
}

export function readWorkingTree(root: string): WorkingTree | null {
  const objects = gitPath(root, 'objects');
  if (!objects) return null;
  const tmp = mkdtempSync(join(tmpdir(), 'conductor-assess-moves-'));
  const close = () => rmSync(tmp, { recursive: true, force: true });
  let built = false;
  try {
    mkdirSync(join(tmp, 'objects'));
    mkdirSync(join(tmp, 'hooks'));
    const safe = ['-c', `core.hooksPath=${join(tmp, 'hooks')}`, '-c', 'core.fsmonitor=false', '-c', 'core.untrackedCache=false', '-C', root];
    const plain = gitEnv(root);
    const scratch = { ...plain, GIT_INDEX_FILE: join(tmp, 'index'), GIT_OBJECT_DIRECTORY: join(tmp, 'objects'), GIT_ALTERNATE_OBJECT_DIRECTORIES: objects };
    const git = (args: string[], env: NodeJS.ProcessEnv, input?: string) =>
      spawnSync('git', [...safe, ...args], { encoding: 'utf8', env, maxBuffer: BIG, ...(input !== undefined ? { input } : {}) });

    // What the working tree holds: tracked entries (mode and blob from the
    // real index, for gitlinks) and untracked, not-ignored files.
    const staged = git(['ls-files', '-s', '-z'], plain);
    const others = git(['ls-files', '-z', '-o', '--exclude-standard'], plain);
    if (staged.status !== 0 || others.status !== 0) return null;
    const gitlinks = new Map<string, string>();
    const paths = new Set<string>();
    for (const rec of staged.stdout.split('\0').filter(Boolean)) {
      const tab = rec.indexOf('\t');
      const [mode, oid] = rec.slice(0, tab).split(' ');
      const path = rec.slice(tab + 1);
      if (mode === '160000') gitlinks.set(path, oid!);
      else paths.add(path);
    }
    for (const p of others.stdout.split('\0').filter(Boolean)) paths.add(p);

    const lines: string[] = [];
    for (const [path, oid] of gitlinks) lines.push(`160000 ${oid}\t${path}`);
    const files: Array<{ path: string; mode: string }> = [];
    for (const path of [...paths].sort()) {
      let st;
      try {
        st = lstatSync(join(root, path));
      } catch {
        continue; // gone from disk: not in the working tree
      }
      if (st.isSymbolicLink()) {
        const blob = git(['hash-object', '-w', '--no-filters', '--stdin'], scratch, readlinkSync(join(root, path)));
        if (blob.status !== 0) return null;
        lines.push(`120000 ${blob.stdout.trim()}\t${path}`);
      } else if (st.isFile()) {
        files.push({ path, mode: st.mode & 0o111 ? '100755' : '100644' });
      }
    }
    // One process for every path without a newline; the rare others one by one.
    const batch = files.filter((f) => !f.path.includes('\n'));
    if (batch.length) {
      const hashed = git(['hash-object', '-w', '--no-filters', '--stdin-paths'], scratch, `${batch.map((f) => f.path).join('\n')}\n`);
      if (hashed.status !== 0) return null;
      const oids = hashed.stdout.split('\n').filter(Boolean);
      if (oids.length !== batch.length) return null;
      batch.forEach((f, i) => lines.push(`${f.mode} ${oids[i]}\t${f.path}`));
    }
    for (const f of files.filter((x) => x.path.includes('\n'))) {
      const one = git(['hash-object', '-w', '--no-filters', '--', f.path], scratch);
      if (one.status !== 0) return null;
      lines.push(`${f.mode} ${one.stdout.trim()}\t${f.path}`);
    }
    if (git(['update-index', '-z', '--index-info'], scratch, lines.map((l) => `${l}\0`).join('')).status !== 0) return null;
    built = true;
    return {
      movesSince(commit) {
        if (!COMMIT.test(commit)) return null;
        const result = git(
          ['diff', '--cached', '--no-ext-diff', '--no-textconv', `-M${MOVE_SIMILARITY}`, `-C${MOVE_SIMILARITY}`, '-l0', '--name-status', '-z', commit, '--'],
          scratch,
        );
        if (result.status !== 0) return null;
        if (/rename detection was skipped/i.test(result.stderr)) return 'incomplete';
        return parseMoves(result.stdout);
      },
      close,
    };
  } finally {
    if (!built) close();
  }
}

// One commit compared, for a caller that needs no other.
export function movesSince(root: string, commit: string): Moves | 'incomplete' | null {
  if (!COMMIT.test(commit)) return null;
  const tree = readWorkingTree(root);
  try {
    return tree ? tree.movesSince(commit) : null;
  } finally {
    tree?.close();
  }
}

function parseMoves(stdout: string): Moves {
  const parts = stdout.split('\0');
  const moves: Moves = { renamed: new Map(), copied: new Map() };
  for (let i = 0; i < parts.length; ) {
    const status = parts[i] ?? '';
    if (!status) {
      i++;
      continue;
    }
    if (status.startsWith('R') || status.startsWith('C')) {
      const from = parts[i + 1] ?? '';
      const to = parts[i + 2] ?? '';
      if (status.startsWith('R')) moves.renamed.set(from, to);
      else moves.copied.set(from, [...(moves.copied.get(from) ?? []), to].sort());
      i += 3;
    } else {
      i += 2;
    }
  }
  return moves;
}

// Whether a commit holds a path. The commit must be plain hex, and the path
// follows "--", so neither can be read as an option. A commit that is gone
// holds nothing; null when the commit is there and git could not say.
export function hasPath(root: string, commit: string, rel: string): boolean | null {
  if (!COMMIT.test(commit) || rel === '' || rel.includes('\0')) return false;
  const result = spawnSync('git', ['--literal-pathspecs', '-C', root, 'ls-tree', '-z', '--name-only', '--full-tree', commit, '--', rel], { encoding: 'utf8', env: gitEnv(root) });
  if (result.status === 0) return result.stdout.split('\0').includes(rel);
  const exists = spawnSync('git', ['-C', root, 'cat-file', '-e', `${commit}^{commit}`], { env: gitEnv(root) });
  return exists.status === 0 ? null : false;
}

// The paths vault-guard never scans, mirrored from vault-guard 1.17.0's
// packages/core/src/utils/file-utils.ts (shouldIgnoreDirectory,
// shouldIgnoreFile, isGeneratedArtifact, getGitFilesToScan). Re-check on a
// vault-guard upgrade. Not mirrored: vault-guard's content-based binary
// classifier and its config `ignore` patterns (the latter are control files,
// hashed instead). Checked against 1.17.0: the lists are the same as in
// 1.15.5 and 1.12.1. A tracked file is skipped by directory name only when the name is a
// direct child of the root; an untracked one at any depth.
export const VAULT_GUARD_SKIPS_VERSION = '1.17.0';
const VAULT_GUARD_DIRS = new Set([
  'node_modules', '.git', 'dist', 'build', 'coverage', '.next', '.turbo', '.yarn', 'vendor', '.venv', 'venv',
  '__pycache__', '.mypy_cache', '.pytest_cache', '.gradle', '.svelte-kit',
]);
const VAULT_GUARD_EXTS = ['.lock', '.log', '.map'];
const VAULT_GUARD_NAMES = new Set(['package-lock.json', 'pnpm-lock.yaml', 'yarn.lock', '.pnp.cjs', '.pnp.loader.mjs']);
const VAULT_GUARD_GENERATED = [/\.min\.(js|mjs|cjs|css)$/, /\.bundle\.(js|mjs|cjs)$/];

export function vaultGuardSkips(rel: string, tracked: boolean): boolean {
  const segments = rel.split('/');
  const dirs = segments.slice(0, -1);
  if (tracked ? dirs.length > 0 && VAULT_GUARD_DIRS.has(dirs[0]!) : dirs.some((d) => VAULT_GUARD_DIRS.has(d))) return true;
  const base = segments[segments.length - 1] ?? '';
  return VAULT_GUARD_EXTS.includes(posix.extname(base)) || VAULT_GUARD_NAMES.has(base) || VAULT_GUARD_GENERATED.some((re) => re.test(base));
}

// Whether a repo-relative path is present in the working tree (lstat only).
// A file system that ignores case also answers to the old spelling after a
// rename that changes only case, so a path git does not list is absent when it
// is the same file as one git lists (`listed`, from listedFiles) under a
// spelling that differs in case.
export function onDisk(root: string, rel: string, listed: readonly string[]): boolean {
  const stat = (p: string) => {
    try {
      return lstatSync(join(root, p), { bigint: true });
    } catch {
      return null;
    }
  };
  const here = stat(rel);
  if (!here) return false;
  if (listed.includes(rel)) return true;
  const folded = rel.toLowerCase();
  return !listed.some((p) => {
    if (p.toLowerCase() !== folded) return false;
    const other = stat(p);
    return other !== null && other.dev === here.dev && other.ino === here.ino;
  });
}
