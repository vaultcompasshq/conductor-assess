import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { copyFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { delimiter, join } from 'node:path';
import { describe, it } from 'node:test';
import { REPO, scratchDir } from './helpers/scratch.ts';

// The scratch clone must never see the machine's global git configuration: a
// global core.hooksPath would send the hook to a folder outside this repository.
const ENV = {
  ...process.env,
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
  PATH: [join(REPO, 'node_modules/.bin'), process.env.PATH ?? ''].join(delimiter),
};

function git(cwd: string, ...args: string[]) {
  return spawnSync('git', args, { cwd, env: ENV, encoding: 'utf8' });
}

describe('pre-commit hook', () => {
  it('CONTRIBUTING.md documents the install command', () => {
    const doc = readFileSync(join(REPO, 'CONTRIBUTING.md'), 'utf8');
    assert.match(doc, /vault-guard install-hook/);
    assert.match(doc, /pnpm lint/);
    assert.match(doc, /--no-verify/);
    assert.match(doc, /core\.hooksPath/);
  });

  it('the pre-commit hook blocks a staged token-shaped value', () => {
    const doc = readFileSync(join(REPO, 'CONTRIBUTING.md'), 'utf8');
    assert.match(doc, /vault-guard install-hook/);

    const clone = scratchDir('hook-');
    assert.equal(git(clone, 'init', '--quiet').status, 0);
    git(clone, 'config', 'user.email', 'test@example.com');
    git(clone, 'config', 'user.name', 'Test');

    const install = spawnSync('vault-guard', ['install-hook'], { cwd: clone, env: ENV, encoding: 'utf8' });
    assert.equal(install.status, 0, install.stdout + install.stderr);
    assert.ok(existsSync(join(clone, '.git/hooks/pre-commit')), 'hook not written inside the clone');

    // Built at run time so no token-shaped literal sits in this file.
    const token = ['ghp', 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8'].join('_');
    writeFileSync(join(clone, 'config.txt'), `GITHUB_TOKEN=${token}\n`);
    assert.equal(git(clone, 'add', 'config.txt').status, 0);

    const commit = git(clone, 'commit', '-m', 'add config');
    assert.notEqual(commit.status, 0, commit.stdout + commit.stderr);
    assert.match(commit.stdout + commit.stderr, /COMMIT BLOCKED: secrets detected/);
    assert.doesNotMatch(commit.stdout + commit.stderr, new RegExp(token));
  });
  it('the pre-commit hook blocks a staged em dash through the hygiene lint', () => {
    const doc = readFileSync(join(REPO, 'CONTRIBUTING.md'), 'utf8');
    assert.match(doc, /immediately after `set -e`/);
    assert.match(doc, /git rev-parse --path-format=absolute --git-common-dir/);

    const clone = scratchDir('hook-lint-');
    assert.equal(git(clone, 'init', '--quiet').status, 0);
    git(clone, 'config', 'user.email', 'test@example.com');
    git(clone, 'config', 'user.name', 'Test');
    // The install steps CONTRIBUTING.md gives, in order.
    const local = spawnSync('sh', ['-c', 'git config --local core.hooksPath "$(git rev-parse --path-format=absolute --git-common-dir)/hooks"'], {
      cwd: clone,
      env: ENV,
      encoding: 'utf8',
    });
    assert.equal(local.status, 0, local.stderr);
    const install = spawnSync('vault-guard', ['install-hook'], { cwd: clone, env: ENV, encoding: 'utf8' });
    assert.equal(install.status, 0, install.stdout + install.stderr);
    const hook = join(clone, '.git/hooks/pre-commit');
    const text = readFileSync(hook, 'utf8');
    assert.match(text, /^set -e$/m);
    writeFileSync(hook, text.replace(/^set -e$/m, 'set -e\n\npnpm lint'));

    // A clone of the lint, so `pnpm lint` has something real to run.
    mkdirSync(join(clone, 'scripts'));
    copyFileSync(join(REPO, 'scripts/check-public-hygiene.mjs'), join(clone, 'scripts/check-public-hygiene.mjs'));
    writeFileSync(join(clone, 'package.json'), '{"name":"x","scripts":{"lint":"node scripts/check-public-hygiene.mjs"}}\n');
    writeFileSync(join(clone, 'notes.md'), 'plain text\n');
    assert.equal(git(clone, 'add', '.').status, 0);
    const clean = git(clone, 'commit', '-m', 'add files');
    assert.equal(clean.status, 0, clean.stdout + clean.stderr);

    writeFileSync(join(clone, 'notes.md'), `plain ${String.fromCharCode(0x2014)} text\n`);
    assert.equal(git(clone, 'add', 'notes.md').status, 0);
    const commit = git(clone, 'commit', '-m', 'add a dash');
    assert.notEqual(commit.status, 0, commit.stdout + commit.stderr);
  });
});
