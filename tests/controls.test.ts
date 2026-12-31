import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdirSync, symlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { changedControls, CONTROL_FILES, controlSet, readControls } from '../src/controls.ts';
import { listedFiles, trackedFiles } from '../src/paths.ts';
import { scratchDir } from './helpers/scratch.ts';

function repo(files: Record<string, string> = {}): string {
  const root = scratchDir('controls-');
  execFileSync('git', ['init', '-q'], { cwd: root });
  for (const [name, text] of Object.entries({ 'a.txt': 'x\n', ...files })) {
    mkdirSync(join(root, name, '..'), { recursive: true });
    writeFileSync(join(root, name), text);
  }
  execFileSync('git', ['add', '-A'], { cwd: root });
  return root;
}

const controlsOf = (root: string) => readControls(root, trackedFiles(root), listedFiles(root));

describe('control files', () => {
  it('lists every root control name, absent included, so creating a file changes the digest', () => {
    const root = repo();
    const before = controlsOf(root);
    for (const name of CONTROL_FILES['vault-guard'].root) assert.equal(before['vault-guard'].files[name], 'absent');
    writeFileSync(join(root, '.gitleaksignore'), 'abc:config.py:github-pat:1\n');
    const after = controlsOf(root);
    assert.notEqual(after.gitleaks.digest, before.gitleaks.digest);
    assert.equal(after['vault-guard'].digest, before['vault-guard'].digest);
    assert.deepEqual(changedControls(before.gitleaks.files, after.gitleaks.files), ['.gitleaksignore']);
    assert.match(after.gitleaks.files['.gitleaksignore']!, /^sha256:[0-9a-f]{64}$/);
  });

  it('an untracked, git-ignored .vault-guard.json at the root changes the vault-guard digest', () => {
    const root = repo({ '.gitignore': '.vault-guard.json\n' });
    const before = controlsOf(root);
    writeFileSync(join(root, '.vault-guard.json'), '{"ignore":{"paths":["src/config.js"]}}\n');
    const ignored = execFileSync('git', ['check-ignore', '-q', '.vault-guard.json'], { cwd: root, stdio: 'pipe' });
    assert.equal(ignored.length, 0);
    const after = controlsOf(root);
    assert.notEqual(after['vault-guard'].digest, before['vault-guard'].digest);
  });

  it('a symlinked control file is hashed as a link and never followed', () => {
    const root = repo();
    const outside = join(root, '..', `outside-${Date.now()}.toml`);
    writeFileSync(outside, 'first\n');
    symlinkSync(outside, join(root, 'osv-scanner.toml'));
    const first = controlsOf(root);
    assert.match(first['osv-scanner'].files['osv-scanner.toml']!, /^link:[0-9a-f]{64}$/);
    writeFileSync(outside, 'second, a different target body\n');
    assert.equal(controlsOf(root)['osv-scanner'].digest, first['osv-scanner'].digest);
  });

  it('a nested osv-scanner.toml is listed, and a directory in place of a file is unreadable', () => {
    const root = repo({ 'app/osv-scanner.toml': '[[IgnoredVulns]]\nid = "GHSA-x"\n', 'web/.vault-guard.json': '{}\n' });
    mkdirSync(join(root, '.dep-guard.json'));
    const c = controlsOf(root);
    assert.match(c['osv-scanner'].files['app/osv-scanner.toml']!, /^sha256:/);
    assert.match(c['vault-guard'].files['web/.vault-guard.json']!, /^sha256:/);
    assert.equal(c['dep-guard'].files['.dep-guard.json'], 'unreadable');
  });

  it('a git-ignored osv-scanner.toml beside a tracked lockfile changes the osv-scanner digest', () => {
    const root = repo({ 'app/package.json': '{}\n', 'app/package-lock.json': '{}\n', '.gitignore': 'app/osv-scanner.toml\nweb/.vault-guard.json\n', 'web/index.js': 'x\n' });
    const before = controlsOf(root);
    writeFileSync(join(root, 'app/osv-scanner.toml'), '[[PackageOverrides]]\nname = "minimist"\necosystem = "npm"\nignore = true\n');
    writeFileSync(join(root, 'web/.vault-guard.json'), '{"ignore":{"paths":["web/index.js"]}}\n');
    const after = controlsOf(root);
    assert.notEqual(after['osv-scanner'].digest, before['osv-scanner'].digest);
    assert.deepEqual(changedControls(before['osv-scanner'].files, after['osv-scanner'].files), ['app/osv-scanner.toml']);
    assert.notEqual(after['vault-guard'].digest, before['vault-guard'].digest);
    // A nested name that is absent is not listed, so the ledger stays small.
    assert.equal(before['osv-scanner'].files['app/osv-scanner.toml'], undefined);
  });

  it('a .guardrails.yaml edit leaves every digest unchanged', () => {
    const root = repo({ '.guardrails.yaml': 'gates:\n  secrets:\n    enforce: true\n' });
    const before = controlsOf(root);
    writeFileSync(join(root, '.guardrails.yaml'), 'gates:\n  secrets:\n    enforce: false\n    command: /x\n');
    const after = controlsOf(root);
    for (const source of Object.keys(before) as Array<keyof typeof before>) {
      assert.equal(after[source].digest, before[source].digest, source);
    }
  });

  it('a digest is 16 hex, depends on the source name and on each path and value', () => {
    const a = controlSet('gitleaks', { '.gitleaksignore': 'absent' });
    assert.match(a.digest, /^[0-9a-f]{16}$/);
    assert.notEqual(controlSet('vault-guard', { '.gitleaksignore': 'absent' }).digest, a.digest);
    assert.notEqual(controlSet('gitleaks', { '.gitleaksignore': 'unreadable' }).digest, a.digest);
    assert.equal(controlSet('gitleaks', { '.gitleaksignore': 'absent' }).digest, a.digest);
    assert.deepEqual(changedControls(undefined, a.files), ['.gitleaksignore']);
    assert.deepEqual(changedControls({ x: 'absent' }, { y: 'absent' }), ['x', 'y']);
  });
});
