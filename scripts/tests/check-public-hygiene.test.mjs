import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { copyFileSync, mkdirSync, readFileSync, symlinkSync, unlinkSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { scratchDir } from '../../tests/helpers/scratch.ts';
import { hashToken } from '../check-public-hygiene.mjs';

const GUARD = join(dirname(fileURLToPath(import.meta.url)), '../check-public-hygiene.mjs');
const REPO = join(dirname(GUARD), '..');

// A made-up token that is not a real name. Its hash goes into a test-only copy
// of the guard; the shipped blocklist is never touched.
const MADE_UP = 'zzz-fixture-codename-not-real';
// A made-up two-word name, blocked by one entry: its words joined with nothing.
const MADE_UP_PAIR = 'zzzfixqqqname';
// The same for three words.
const MADE_UP_TRIPLE = 'zzzoneqqqtwovvvthree';

// Built from parts so this file does not trip the guard on the real tree.
const EM_DASH = String.fromCharCode(0x2014);
const MACHINE_PATH = ['', 'Users', 'someone', 'work', 'app'].join('/');

function fixtureRepo(files) {
  const dir = scratchDir('hygiene-');
  execFileSync('git', ['init', '--quiet'], { cwd: dir });
  mkdirSync(join(dir, 'scripts'));
  const patched = readFileSync(GUARD, 'utf8').replace(
    'const BANNED_HASHES = new Set([',
    `const BANNED_HASHES = new Set([\n  '${hashToken(MADE_UP)}',\n  '${hashToken(MADE_UP_PAIR)}',\n  '${hashToken(MADE_UP_TRIPLE)}',`,
  );
  assert.ok(patched.includes(hashToken(MADE_UP)), 'blocklist anchor moved');
  writeFileSync(join(dir, 'scripts/check-public-hygiene.mjs'), patched);
  for (const [name, text] of Object.entries(files)) writeFileSync(join(dir, name), text);
  execFileSync('git', ['add', '-A'], { cwd: dir });
  return dir;
}

function run(dir, args = []) {
  return spawnSync(process.execPath, [join(dir, 'scripts/check-public-hygiene.mjs'), ...args], {
    cwd: dir,
    encoding: 'utf8',
  });
}

// A commit in the fixture, made without this machine's git configuration or
// hooks.
function commit(dir, message, { name = 'A Person', email = 'person@example.com' } = {}) {
  const env = { ...process.env, GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_SYSTEM: '/dev/null' };
  execFileSync(
    'git',
    ['-c', `user.name=${name}`, '-c', `user.email=${email}`, 'commit', '--quiet', '--allow-empty', '-m', message],
    { cwd: dir, env },
  );
}

describe('check-public-hygiene', () => {
  it('flags an em dash, a machine path and a blocked token in a tracked file', () => {
    const dir = fixtureRepo({
      'dash.md': `one\ntwo ${EM_DASH} three\n`,
      'path.md': `see ${MACHINE_PATH}\n`,
      'token.md': `fine\nfine\nuses ${MADE_UP} here\n`,
    });
    const result = run(dir);
    assert.equal(result.status, 1);
    const output = result.stderr + result.stdout;
    assert.match(output, /dash\.md:2/);
    assert.match(output, /path\.md:1/);
    assert.match(output, /token\.md:3/);
  });

  it('passes on a clean tracked file', () => {
    const dir = fixtureRepo({ 'clean.md': 'plain ascii text\n' });
    const result = run(dir);
    assert.equal(result.status, 0, result.stderr);
  });

  it('flags a two-word or three-word name however it is spaced or cased, from one entry', () => {
    const dir = fixtureRepo({
      'spaced.md': 'the Zzzfix Qqqname repository\n',
      'camel.md': 'const zzzfixQqqname = 1;\n',
      'joined.md': 'see zzzfixqqqname\n',
      'snake.md': 'ZZZFIX_QQQNAME=1\n',
      'hyphen.md': 'clone zzzfix-qqqname first\n',
      'triple.md': 'the Zzzone Qqqtwo-vvvthree service\n',
      'brand.md': 'the ZzzFix QqqName repository\n',
      'brandhyphen.md': 'clone ZzzFix-QqqName first\n',
      'buried.md': 'const theZzzfixQqqnameClient = 1;\n',
      'twice.md': 'Zzzfix Qqqname and zzzfix-qqqname\n',
      'apart.md': 'zzzfix and then qqqname\n',
    });
    const result = run(dir);
    assert.equal(result.status, 1);
    const output = result.stderr + result.stdout;
    for (const name of ['spaced', 'camel', 'joined', 'snake', 'hyphen', 'triple', 'brand', 'brandhyphen', 'buried']) {
      assert.match(output, new RegExp(`${name}\\.md:1: blocked token`));
    }
    // One finding for a line, however many times it matches.
    assert.equal(output.match(/twice\.md:1: blocked token/g).length, 1);
    assert.doesNotMatch(output, /apart\.md/);
  });

  it('--commits flags a blocked token in a commit message and passes a clean range', () => {
    const dir = fixtureRepo({ 'clean.md': 'plain ascii text\n' });
    commit(dir, 'first: plain words');
    commit(dir, `second: plain subject\n\nbody that names ${MADE_UP} once`);
    const flagged = run(dir, ['--commits', 'HEAD']);
    assert.equal(flagged.status, 1, flagged.stdout);
    // Line 1 is the author, line 2 the committer, the subject is line 3.
    assert.match(flagged.stderr, /^x commit [0-9a-f]{12}:5: blocked token \(hash match\)$/m);
    assert.equal(flagged.stderr.match(/^x /gm).length, 1);

    const clean = run(dir, ['--commits', 'HEAD~1']);
    assert.equal(clean.status, 0, clean.stderr);
    assert.match(clean.stdout, /in 1 commit\(s\) and 0 text file\(s\)/);
  });

  it('--commits reads the author and committer, and holds a message to the dash and path rules', () => {
    const dir = fixtureRepo({ 'clean.md': 'plain ascii text\n' });
    commit(dir, 'plain words', { name: 'Zzzfix Qqqname', email: 'person@example.com' });
    commit(dir, `a dash ${EM_DASH} here`);
    commit(dir, `ran in ${MACHINE_PATH}`);
    const result = run(dir, ['--commits', 'HEAD']);
    assert.equal(result.status, 1);
    assert.match(result.stderr, /^x commit [0-9a-f]{12}:1: blocked token/m);
    assert.match(result.stderr, /^x commit [0-9a-f]{12}:2: blocked token/m);
    assert.match(result.stderr, /^x commit [0-9a-f]{12}:3: em\/en dash/m);
    assert.match(result.stderr, /^x commit [0-9a-f]{12}:3: machine-specific absolute path/m);
  });

  it('--commits reads the whole of a message that holds a record separator byte', () => {
    const dir = fixtureRepo({ 'clean.md': 'plain ascii text\n' });
    commit(dir, `plain subject\n\nbefore ${String.fromCharCode(0x1e)} after ${MADE_UP} here`);
    const result = run(dir, ['--commits', 'HEAD']);
    assert.equal(result.status, 1, result.stdout);
    assert.match(result.stderr, /^x commit [0-9a-f]{12}:5: blocked token/m);
  });

  it('reads a tracked symbolic link as its target path', () => {
    const dir = fixtureRepo({ 'clean.md': 'plain ascii text\n' });
    symlinkSync(`../${MADE_UP}/notes`, join(dir, 'link'));
    execFileSync('git', ['add', '-A'], { cwd: dir });
    const result = run(dir);
    assert.equal(result.status, 1);
    assert.match(result.stderr, /^x link:1: blocked token/m);
  });

  it('exits 2 when a tracked file cannot be read, and still checks its name', () => {
    const dir = fixtureRepo({ 'clean.md': 'plain ascii text\n', [`${MADE_UP}.md`]: 'plain\n', 'gone.md': 'plain\n' });
    unlinkSync(join(dir, `${MADE_UP}.md`));
    unlinkSync(join(dir, 'gone.md'));
    const result = run(dir);
    assert.equal(result.status, 2);
    assert.match(result.stderr, /could not read 2 tracked file\(s\), so they were not checked: .*gone\.md/);
    assert.match(result.stderr, /blocked token in file path/);
  });

  it('--text reads a file that is not tracked, such as a pull request body', () => {
    const dir = fixtureRepo({ 'clean.md': 'plain ascii text\n' });
    const body = join(scratchDir('hygiene-text-'), 'body.md');
    writeFileSync(body, `A title\n\nMerged after the ${MADE_UP} review.\n`);
    const flagged = run(dir, ['--text', body]);
    assert.equal(flagged.status, 1);
    assert.match(flagged.stderr, /^x text body\.md:3: blocked token/m);

    writeFileSync(body, 'A title\n\nPlain words.\n');
    const clean = run(dir, ['--text', body]);
    assert.equal(clean.status, 0, clean.stderr);
  });

  it('exits 2, not 0, on a range or an argument it cannot read', () => {
    const dir = fixtureRepo({ 'clean.md': 'plain ascii text\n' });
    commit(dir, 'plain words');
    assert.equal(run(dir, ['--commits', 'no-such-ref']).status, 2);
    assert.equal(run(dir, ['--text', join(dir, 'no-such-file')]).status, 2);
    assert.equal(run(dir, ['--commits']).status, 2);
    assert.equal(run(dir, ['--unknown', 'x']).status, 2);
    // A value git would take as an option, and a range with nothing in it.
    assert.equal(run(dir, ['--commits', '-1']).status, 2);
    assert.equal(run(dir, ['--text', '--commits']).status, 2);
    const empty = run(dir, ['--commits', 'HEAD..HEAD']);
    assert.equal(empty.status, 2);
    assert.match(empty.stderr, /names no commits, so nothing was checked/);
  });

  it('passes on this repository', () => {
    const result = spawnSync(process.execPath, [GUARD], { cwd: REPO, encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /no blocked tokens, machine paths, or non-ASCII dashes/);
  });
});
