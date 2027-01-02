import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, readFileSync, realpathSync, renameSync, symlinkSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { describe, it } from 'node:test';
import { SCRATCH, scratchDir } from './helpers/scratch.ts';
import type { RawFinding } from '../src/conductor-report.ts';
import {
  commitsTouching,
  hasPath,
  headCommit,
  isAncestor,
  isIgnored,
  isPartialClone,
  isShallow,
  isSkipped,
  lastCommitTouching,
  movesSince,
  placeFindings,
  VAULT_GUARD_SKIPS_VERSION,
  vaultGuardSkips,
} from '../src/paths.ts';

const raw: RawFinding = {
  ruleId: 'osv-scanner/package',
  source: 'osv-scanner',
  severity: 'high',
  file: 'package-lock.json',
  absolute: false,
  line: 0,
  identity: 'lodash@4.17.20',
  evidence: 'lodash@4.17.20',
};

const tracked = new Set(['package-lock.json', 'src/a.py', 'docs/a.py']);

describe('placeFindings', () => {
  it('places a file uri under the real path of the root', () => {
    const base = scratchDir('bg-paths-');
    const real = join(base, 'real');
    mkdirSync(real);
    const root = join(base, 'link');
    symlinkSync(real, root);
    const abs = { ...raw, file: join(realpathSync(root), 'package-lock.json'), absolute: true };
    const r = placeFindings([abs], root, tracked);
    assert.equal(r.placed[0].file, 'package-lock.json');
    assert.equal(r.placed[0].absolute, false);
    assert.equal(r.unplaceable, 0);
  });

  it('counts a location outside the repository as a gap', () => {
    const r = placeFindings([{ ...raw, file: '/elsewhere/x.json', absolute: true }], SCRATCH, tracked);
    assert.equal(r.placed.length, 0);
    assert.equal(r.unplaceable, 1);
  });

  it('places an absolute location whose name holds a literal percent sign', () => {
    const root = scratchDir('bg-pct-');
    const vault = { ...raw, ruleId: 'vault-guard/github-token', source: 'vault-guard' as const };
    const r = placeFindings([{ ...vault, file: join(resolve(root), 'a%20b.py'), absolute: true }], root, new Set(['a%20b.py']));
    assert.deepEqual(r.placed.map((f) => f.file), ['a%20b.py']);
    assert.equal(r.unplaceable, 0);
  });

  it('counts an absolute gitleaks path as unplaceable', () => {
    const leak = { ...raw, ruleId: 'gitleaks/github-pat', source: 'gitleaks' as const };
    const r = placeFindings([{ ...leak, file: '/etc/x' }, { ...leak, file: 'C:/x' }, { ...leak, file: 'a/b' }], SCRATCH, tracked);
    assert.equal(r.unplaceable, 2);
    assert.deepEqual(r.placed.map((f) => f.file), ['a/b']);
  });

  it('counts a finding with no location as a gap', () => {
    const r = placeFindings([{ ...raw, file: '' }], SCRATCH, tracked);
    assert.equal(r.unplaceable, 1);
  });

  it('drops vendored paths and marks tests and docs as skipped, except gitleaks', () => {
    const vault = { ...raw, ruleId: 'vault-guard/github-token', source: 'vault-guard' as const };
    const leak = { ...raw, ruleId: 'gitleaks/github-pat', source: 'gitleaks' as const };
    const t = new Set([...tracked, 'node_modules/a.js']);
    const r = placeFindings(
      [
        { ...vault, file: 'node_modules/a.js' },
        { ...vault, file: 'docs/a.py' },
        { ...leak, file: 'docs/a.py' },
        { ...vault, file: 'package-lock.json' },
        { ...raw, file: 'package-lock.json' },
      ],
      SCRATCH,
      t,
    );
    assert.deepEqual(
      r.placed.filter((f) => !f.ignoredPath).map((f) => [f.source, f.file, f.skippedPath ?? false]),
      [
        ['vault-guard', 'docs/a.py', true],
        ['gitleaks', 'docs/a.py', false],
        ['osv-scanner', 'package-lock.json', false],
      ],
    );
    assert.equal(r.unplaceable, 0);
  });

  it('marks a tracked file under an ignored path or a vault-guard lockfile and drops an untracked one', () => {
    const vault = { ...raw, ruleId: 'vault-guard/github-token', source: 'vault-guard' as const };
    const t = new Set([...tracked, 'node_modules/a.js', 'dist/b.js']);
    const r = placeFindings(
      [
        { ...vault, file: 'node_modules/a.js' },
        { ...raw, file: 'dist/b.js' },
        { ...vault, file: 'package-lock.json' },
        { ...raw, file: 'build/c.js' },
      ],
      SCRATCH,
      t,
    );
    assert.deepEqual(
      r.placed.map((f) => [f.file, f.ignoredPath]),
      [
        ['node_modules/a.js', true],
        ['dist/b.js', true],
        ['package-lock.json', true],
      ],
    );
    assert.equal(r.unplaceable, 0);
  });

  it('canonicalizes a percent-encoded, backslashed or dot-prefixed location before the tracked check', () => {
    const vault = { ...raw, ruleId: 'vault-guard/github-token', source: 'vault-guard' as const };
    const t = new Set(['src/a.py', 'my file.py']);
    const r = placeFindings(
      [
        { ...vault, file: './src/a.py' },
        { ...vault, file: 'src\\a.py' },
        { ...vault, file: 'my%20file.py' },
        { ...vault, file: 'src/x/../a.py' },
        { ...vault, file: 'src/%2e%2e/%2e%2e/etc.py' },
        { ...vault, file: 'C:/a.py' },
        { ...vault, file: '%zz' },
      ],
      SCRATCH,
      t,
    );
    assert.deepEqual(r.placed.map((f) => f.file), ['src/a.py', 'src/a.py', 'my file.py', 'src/a.py']);
    assert.equal(r.unplaceable, 3);
  });

  it('counts a vault-guard finding on an untracked, non-ignored path as unplaceable', () => {
    const vault = { ...raw, ruleId: 'vault-guard/github-token', source: 'vault-guard' as const, file: 'ghost.py' };
    const r = placeFindings([vault], SCRATCH, tracked);
    assert.equal(r.placed.length, 0);
    assert.equal(r.unplaceable, 1);
  });

  it('drops a vault-guard finding only when the file exists and git reports it ignored', () => {
    const repo = scratchDir('bg-ignore-');
    execFileSync('git', ['-C', repo, 'init', '-q']);
    writeFileSync(join(repo, '.gitignore'), '.env\nnever-created.env\n');
    writeFileSync(join(repo, '.env'), 'x=1\n');
    const vault = { ...raw, ruleId: 'vault-guard/github-token', source: 'vault-guard' as const };
    const r = placeFindings(
      [
        { ...vault, file: '.env' },
        { ...vault, file: 'never-created.env' },
        { ...vault, file: 'other.env' },
      ],
      repo,
      new Set(),
    );
    assert.equal(r.placed.length, 0);
    assert.equal(r.unplaceable, 2);
  });
});

describe('path classes', () => {
  it('separates ignored from skipped', () => {
    assert.ok(isIgnored('a/node_modules/x.js'));
    assert.ok(isIgnored('app.min.js'));
    assert.ok(!isIgnored('tests/a.py'));
    assert.ok(isSkipped('tests/a.py'));
    assert.ok(isSkipped('src/x.test.ts'));
    assert.ok(!isSkipped('src/x.ts'));
  });

  it('mirrors the paths vault-guard 1.17.0 never scans, tracked and untracked', () => {
    assert.equal(VAULT_GUARD_SKIPS_VERSION, '1.17.0');
    const dirs = ['node_modules', '.git', 'dist', 'build', 'coverage', '.next', '.turbo', '.yarn', 'vendor', '.venv', 'venv', '__pycache__', '.mypy_cache', '.pytest_cache', '.gradle', '.svelte-kit'];
    for (const d of dirs) {
      assert.ok(vaultGuardSkips(`${d}/a.js`, true), `${d} at the root, tracked`);
      // A tracked file under a nested directory of that name is scanned...
      assert.ok(!vaultGuardSkips(`src/${d}/a.js`, true), `${d} nested, tracked`);
      // ...an untracked one is not.
      assert.ok(vaultGuardSkips(`src/${d}/a.js`, false), `${d} nested, untracked`);
    }
    const files = [
      'a.lock', 'a.log', 'src/a.map', 'package-lock.json', 'sub/pnpm-lock.yaml', 'yarn.lock',
      'a.min.js', 'a.min.mjs', 'a.min.cjs', 'a.min.css', 'a.bundle.js', 'a.bundle.mjs', 'a.bundle.cjs', '.pnp.cjs', 'sub/.pnp.loader.mjs',
    ];
    for (const f of files) {
      assert.ok(vaultGuardSkips(f, true), f);
      assert.ok(vaultGuardSkips(f, false), f);
    }
    for (const f of ['src/config.js', 'src/config.example.js', 'a.min.ts', 'a.bundle.css', 'vendor', 'tests/a.js', 'a.lockfile']) {
      assert.ok(!vaultGuardSkips(f, true), f);
    }
  });

});

describe('git facts', () => {
  const run = (cwd: string, ...args: string[]) => execFileSync('git', args, { cwd, encoding: 'utf8' }).trim();
  function committedRepo(): string {
    const root = scratchDir('facts-');
    run(root, 'init', '-q');
    mkdirSync(join(root, 'src'));
    writeFileSync(join(root, 'src/config.js'), Array.from({ length: 20 }, (_, i) => `const v${i} = ${i};\n`).join(''));
    writeFileSync(join(root, 'src/app.js'), Array.from({ length: 20 }, (_, i) => `export const a${i} = ${i};\n`).join(''));
    run(root, 'add', '-A');
    run(root, '-c', 'user.name=t', '-c', 'user.email=t@example.com', 'commit', '-q', '-m', 'one');
    return root;
  }

  it('reads HEAD, shallowness and ancestry, and refuses a commit that is not plain hex', () => {
    const root = committedRepo();
    const head = headCommit(root)!;
    assert.match(head, /^[0-9a-f]{40}$/);
    assert.equal(isShallow(root), false);
    assert.equal(isAncestor(root, head), true);
    assert.equal(isAncestor(root, 'HEAD'), null);
    assert.equal(isAncestor(root, '--all'), null);
    assert.equal(isAncestor(root, 'f'.repeat(40)), false);
    const empty = scratchDir('empty-');
    run(empty, 'init', '-q');
    assert.equal(headCommit(empty), null);
  });

  it('a rewritten history no longer holds the old commit', () => {
    const root = committedRepo();
    const old = headCommit(root)!;
    run(root, '-c', 'user.name=t', '-c', 'user.email=t@example.com', 'commit', '-q', '--amend', '-m', 'rewritten');
    assert.equal(isAncestor(root, old), false);
  });

  it('sees a git mv, a move plus a small edit, and a copy from a modified file', () => {
    const root = committedRepo();
    const head = headCommit(root)!;
    run(root, 'mv', 'src/config.js', 'vendor-not-yet');
    mkdirSync(join(root, 'vendor'));
    run(root, 'mv', 'vendor-not-yet', 'vendor/config.js');
    writeFileSync(join(root, 'vendor/config.js'), `${execFileSync('git', ['show', `${head}:src/config.js`], { cwd: root, encoding: 'utf8' })}// one more\n`);
    writeFileSync(join(root, 'dist-copy.log'), execFileSync('git', ['show', `${head}:src/app.js`], { cwd: root, encoding: 'utf8' }));
    writeFileSync(join(root, 'src/app.js'), 'export * from "../dist-copy.log";\n');
    run(root, 'add', '-A');
    const moves = movesSince(root, head)!;
    assert.equal(moves.renamed.get('src/config.js'), 'vendor/config.js');
    assert.deepEqual(moves.copied.get('src/app.js'), ['dist-copy.log']);
    assert.equal(movesSince(root, 'HEAD'), null);
    assert.equal(movesSince(root, 'e'.repeat(40)), null);
  });

  it('sees an unstaged mv and an unstaged copy in the working tree, and writes nothing into the repository', () => {
    const root = committedRepo();
    const head = headCommit(root)!;
    const objects = () => run(root, 'count-objects', '-v');
    const before = { objects: objects(), status: run(root, 'status', '--porcelain=v1', '-uall'), index: readFileSync(join(root, '.git/index')) };
    mkdirSync(join(root, 'vendor'));
    renameSync(join(root, 'src/config.js'), join(root, 'vendor/config.js'));
    writeFileSync(join(root, 'src/app.min.mjs'), readFileSync(join(root, 'src/app.js')));
    writeFileSync(join(root, 'src/app.js'), 'export {};\n');
    const statusBefore = run(root, 'status', '--porcelain=v1', '-uall');
    const moves = movesSince(root, head);
    assert.ok(moves && moves !== 'incomplete');
    assert.equal(moves.renamed.get('src/config.js'), 'vendor/config.js');
    assert.deepEqual(moves.copied.get('src/app.js'), ['src/app.min.mjs']);
    assert.equal(objects(), before.objects);
    assert.equal(run(root, 'status', '--porcelain=v1', '-uall'), statusBefore);
    assert.deepEqual(readFileSync(join(root, '.git/index')), before.index);
  });

  it('a move whose new file is about a third original content is still a move', () => {
    const root = committedRepo();
    const head = headCommit(root)!;
    const text = readFileSync(join(root, 'src/config.js'), 'utf8');
    // About 35 percent of the moved file is the original: under git's default
    // 50 percent, over the 30 percent this tool asks for.
    const filler = Array.from({ length: 20 }, (_, i) => `// filler ${String(i).padStart(2, '0')} padding\n`).join('');
    mkdirSync(join(root, 'vendor'));
    run(root, 'mv', 'src/config.js', 'vendor/config.js');
    writeFileSync(join(root, 'vendor/config.js'), `${filler}${text}`);
    run(root, 'add', '-A');
    const moves = movesSince(root, head);
    assert.ok(moves && moves !== 'incomplete');
    assert.equal(moves.renamed.get('src/config.js'), 'vendor/config.js');
  });

  it('rename detection is not cut short by a rename limit', () => {
    const root = committedRepo();
    // A low limit stands in for a large change: with it, git's default
    // detection skips inexact renames and only warns.
    run(root, 'config', 'diff.renameLimit', '2');
    const body = (i: number) => Array.from({ length: 20 }, (_, j) => `file ${i} line ${j} some content here\n`).join('');
    for (let i = 0; i < 5; i++) writeFileSync(join(root, `src/s${i}.js`), body(i));
    run(root, 'add', '-A');
    run(root, '-c', 'user.name=t', '-c', 'user.email=t@example.com', 'commit', '-q', '-m', 'more');
    const head = headCommit(root)!;
    mkdirSync(join(root, 'vendor'));
    for (let i = 0; i < 5; i++) {
      run(root, 'mv', `src/s${i}.js`, `vendor/s${i}.js`);
      writeFileSync(join(root, `vendor/s${i}.js`), `${body(i)}// edit\n`);
    }
    for (let i = 0; i < 5; i++) writeFileSync(join(root, `added-${i}.txt`), `added file ${i} ${'z'.repeat(i * 13)}\n`);
    run(root, 'add', '-A');
    const moves = movesSince(root, head);
    assert.ok(moves && moves !== 'incomplete');
    for (let i = 0; i < 5; i++) assert.equal(moves.renamed.get(`src/s${i}.js`), `vendor/s${i}.js`);
  });

  it('runs no repository-configured program: hooks under core.hooksPath, clean filters, fsmonitor', () => {
    const root = committedRepo();
    const markers = join(root, '..', `markers-${Date.now()}`);
    mkdirSync(markers);
    const marker = (n: string) => join(markers, n);
    mkdirSync(join(root, '.husky'));
    for (const h of ['post-index-change', 'pre-commit', 'post-checkout']) {
      writeFileSync(join(root, '.husky', h), `#!/bin/sh\ntouch "${marker(h)}"\n`);
      chmodSync(join(root, '.husky', h), 0o755);
    }
    writeFileSync(join(root, 'filter.sh'), `#!/bin/sh\ntouch "${marker('clean-filter')}"\ncat\n`);
    chmodSync(join(root, 'filter.sh'), 0o755);
    writeFileSync(join(root, '.gitattributes'), '*.js filter=probe\n');
    writeFileSync(join(root, 'fsmon.sh'), `#!/bin/sh\ntouch "${marker('fsmonitor')}"\nexit 1\n`);
    chmodSync(join(root, 'fsmon.sh'), 0o755);
    run(root, 'add', '-A');
    run(root, '-c', 'user.name=t', '-c', 'user.email=t@example.com', 'commit', '-q', '-m', 'hooks');
    const head = headCommit(root)!;
    run(root, 'config', 'core.hooksPath', '.husky');
    run(root, 'config', 'filter.probe.clean', join(root, 'filter.sh'));
    run(root, 'config', 'core.fsmonitor', join(root, 'fsmon.sh'));
    mkdirSync(join(root, 'vendor'));
    renameSync(join(root, 'src/config.js'), join(root, 'vendor/config.js'));
    writeFileSync(join(root, 'untracked.js'), 'u\n');
    const moves = movesSince(root, head);
    assert.ok(moves && moves !== 'incomplete');
    assert.equal(moves.renamed.get('src/config.js'), 'vendor/config.js');
    for (const n of ['post-index-change', 'pre-commit', 'post-checkout', 'clean-filter', 'fsmonitor']) {
      assert.equal(existsSync(marker(n)), false, `${n} ran`);
    }
  });

  it('says whether a commit holds a path, and refuses a commit that is not hex', () => {
    const root = committedRepo();
    const head = headCommit(root)!;
    assert.equal(hasPath(root, head, 'src/config.js'), true);
    assert.equal(hasPath(root, head, 'src/absent.js'), false);
    assert.equal(hasPath(root, 'HEAD', 'src/config.js'), false);
    assert.equal(hasPath(root, 'd'.repeat(40), 'src/config.js'), false);
  });

  it('lists the commits that changed a file, oldest first, and says null when git cannot', () => {
    const root = committedRepo();
    const first = headCommit(root)!;
    const save = (name: string, text: string) => {
      writeFileSync(join(root, name), text);
      run(root, 'add', '-A');
      run(root, '-c', 'user.name=t', '-c', 'user.email=t@example.com', 'commit', '-q', '-m', name);
      return headCommit(root)!;
    };
    const second = save('src/config.js', 'two\n');
    save('other.txt', 'x\n');
    const third = save('src/config.js', 'three\n');
    assert.deepEqual(commitsTouching(root, null, 'src/config.js'), [first, second, third]);
    assert.deepEqual(commitsTouching(root, first, 'src/config.js'), [second, third]);
    assert.deepEqual(commitsTouching(root, third, 'src/config.js'), []);
    // The path is a name, never a pattern.
    assert.deepEqual(commitsTouching(root, null, 'src/*.js'), []);
    assert.deepEqual(commitsTouching(root, null, ':/'), []);
    assert.equal(commitsTouching(root, 'HEAD', 'src/config.js'), null);
    assert.equal(commitsTouching(root, 'd'.repeat(40), 'src/config.js'), null);
  });

  it('names the commit that last touched a file', () => {
    const root = committedRepo();
    const first = headCommit(root)!;
    writeFileSync(join(root, 'other.txt'), 'x\n');
    run(root, 'add', '-A');
    run(root, '-c', 'user.name=t', '-c', 'user.email=t@example.com', 'commit', '-q', '-m', 'two');
    assert.equal(lastCommitTouching(root, 'src/config.js'), first);
    assert.equal(lastCommitTouching(root, 'absent.txt'), null);
  });

  it('reads a partial clone from either git config key, a bare promisor key included', () => {
    const cases: Array<[string[] | null, boolean]> = [
      [null, false],
      [['extensions.partialClone', 'origin'], true],
      // git does not trim a quoted value: " " names a remote called " ".
      [['extensions.partialClone', ' '], true],
      [['extensions.partialClone', ''], true],
      [['remote.origin.promisor', 'true'], true],
      [['remote.origin.promisor', 'false'], false],
    ];
    for (const [setting, expected] of cases) {
      const root = committedRepo();
      if (setting) run(root, 'config', ...setting);
      assert.equal(isPartialClone(root), expected, JSON.stringify(setting));
    }
    const bare = committedRepo();
    writeFileSync(join(bare, '.git/config'), `${readFileSync(join(bare, '.git/config'), 'utf8')}[remote "origin"]\n\tpromisor\n`);
    assert.equal(isPartialClone(bare), true);
  });

  it('reads a big config (include fan-out past a small buffer) without an error, so a full clone still reads as full', () => {
    const root = committedRepo();
    const pad = scratchDir('bg-pad-');
    writeFileSync(join(pad, 'p0.cfg'), `[remote "${'r'.repeat(200)}"]\n\tpromisor = false\n`);
    for (let k = 1; k <= 4; k++) {
      writeFileSync(join(pad, `p${k}.cfg`), `[include]\n${Array.from({ length: 10 }, () => `\tpath = ${join(pad, `p${k - 1}.cfg`)}\n`).join('')}`);
    }
    run(root, 'config', '--add', 'include.path', join(pad, 'p4.cfg'));
    assert.equal(isPartialClone(root), false);
  });

  it('says no-git when git is not on PATH, and reads any other spawn error as partial', () => {
    const root = committedRepo();
    const empty = scratchDir('bg-nogit-');
    const broken = scratchDir('bg-badgit-');
    writeFileSync(join(broken, 'git'), '#!/bin/sh\nexit 0\n');
    chmodSync(join(broken, 'git'), 0o644);
    const saved = process.env.PATH;
    try {
      process.env.PATH = empty;
      assert.equal(isPartialClone(root), 'no-git');
      process.env.PATH = broken;
      assert.equal(isPartialClone(root), true);
    } finally {
      process.env.PATH = saved;
    }
  });
});
