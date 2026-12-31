import { mkdirSync, mkdtempSync, rmSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { after } from 'node:test';

// Scratch folders live under this repository's git-ignored .scratch/
// folder, never in the OS temp folder, and are removed when the file's tests end.
export const REPO = resolve(import.meta.dirname, '../..');
const parent = join(REPO, '.scratch');
mkdirSync(parent, { recursive: true });
export const SCRATCH = mkdtempSync(join(parent, 'run-'));
after(() => rmSync(SCRATCH, { recursive: true, force: true }));

export function scratchDir(prefix: string): string {
  return mkdtempSync(join(SCRATCH, prefix));
}
