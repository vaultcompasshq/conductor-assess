import { createHash } from 'node:crypto';
import { lstatSync, readFileSync, readlinkSync } from 'node:fs';
import { join, posix } from 'node:path';
import { REQUIRED_SOURCES, type Source } from './conductor-report.ts';

// A gate's own suppression and tuning files. They are read from the working
// tree (root names, and nested names in every directory holding a tracked or
// untracked, not-ignored file, the control file itself tracked, untracked or
// git-ignored), and only hashed: never parsed, never
// a source of findings. A change can only withhold "fixed" (a missing finding
// becomes suppressed); it never creates, raises or closes a finding.
//
// .guardrails.yaml is deliberately not here: hashing it would turn every
// ordinary policy edit into a suppression. So a change in it that makes a gate
// look at less can read as a fix. Its command and args can make a gate report
// anything, which is the documented trust limit, and an entry under a gate's
// options can turn a check off. The one option seen is dep-guard's online
// lookups going off, through conductor's report (Finding.online).
export const CONTROL_FILES: Record<Source, { root: readonly string[]; nested: readonly string[] }> = {
  'vault-guard': {
    root: ['.vault-guard.json', '.vault-guard.local.json', '.vault-guard.baseline.json'],
    nested: ['.vault-guard.json', '.vault-guard.local.json', '.vault-guard.baseline.json'],
  },
  gitleaks: { root: ['.gitleaksignore', '.gitleaks.toml'], nested: [] },
  // osv-scanner reads one beside each lockfile.
  'osv-scanner': { root: ['osv-scanner.toml'], nested: ['osv-scanner.toml'] },
  'dep-guard': { root: ['.dep-guard.json', '.dep-guard.local.json', '.dep-guard.baseline.json', '.npmrc'], nested: [] },
};

// What a control path hashed to: "sha256:<hex>" of the bytes, "absent",
// "link:<sha256 of the link text>" (a link is never followed), or "unreadable".
export type ControlFiles = Record<string, string>;

export interface ControlSet {
  digest: string;
  files: ControlFiles;
}

const MAX_CONTROL_BYTES = 16 * 1024 * 1024;

const sha256 = (data: string | Buffer) => createHash('sha256').update(data).digest('hex');

function hashOne(root: string, path: string): string {
  const full = join(root, path);
  let st;
  try {
    st = lstatSync(full);
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === 'ENOENT' || (err as NodeJS.ErrnoException).code === 'ENOTDIR' ? 'absent' : 'unreadable';
  }
  try {
    if (st.isSymbolicLink()) return `link:${sha256(readlinkSync(full))}`;
    if (!st.isFile() || st.size > MAX_CONTROL_BYTES) return 'unreadable';
    return `sha256:${sha256(readFileSync(full))}`;
  } catch {
    return 'unreadable';
  }
}

// The source name and the sorted "path NUL value" lines, hashed and cut to 16
// hex. Pure, so tests can build a set without a repository.
export function controlSet(source: Source, files: ControlFiles): ControlSet {
  const sorted = Object.keys(files).sort();
  const lines = sorted.map((p) => `${p}\0${files[p]}`).join('\n');
  const ordered: ControlFiles = {};
  for (const p of sorted) ordered[p] = files[p]!;
  return { digest: sha256(`${source}\n${lines}`).slice(0, 16), files: ordered };
}

// Root names are always listed, "absent" included. Nested names are looked
// for in every directory that holds a tracked file or an untracked,
// not-ignored one (`tracked` is git ls-files, `listed` git ls-files -co
// --exclude-standard), whether the control file itself is tracked, untracked
// or git-ignored: osv-scanner reads the osv-scanner.toml beside each lockfile
// it is handed, ignored or not. A nested name is listed only when something is
// there, so creating one changes the digest without the ledger carrying an
// "absent" line for every directory.
export function readControls(root: string, tracked: readonly string[], listed: readonly string[]): Record<Source, ControlSet> {
  const dirs = new Set<string>();
  for (const file of [...tracked, ...listed]) {
    const clean = posix.normalize(file);
    if (clean.startsWith('/') || clean.split('/').includes('..')) continue;
    const dir = posix.dirname(clean);
    if (dir !== '.') dirs.add(dir);
  }
  const out = {} as Record<Source, ControlSet>;
  for (const source of REQUIRED_SOURCES) {
    const { root: names, nested } = CONTROL_FILES[source];
    const files: ControlFiles = {};
    for (const p of names) files[p] = hashOne(root, p);
    for (const dir of dirs) {
      for (const name of nested) {
        const p = `${dir}/${name}`;
        const value = hashOne(root, p);
        if (value !== 'absent') files[p] = value;
      }
    }
    out[source] = controlSet(source, files);
  }
  return out;
}

// The control paths whose value differs between two sets, sorted. A path in
// only one of them counts as changed.
export function changedControls(before: ControlFiles | undefined, after: ControlFiles): string[] {
  const all = new Set([...Object.keys(before ?? {}), ...Object.keys(after)]);
  return [...all].filter((p) => (before ?? {})[p] !== after[p]).sort();
}
