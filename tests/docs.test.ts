import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { REPO } from './helpers/scratch.ts';
import { spawnSync } from 'node:child_process';

const read = (name: string) => readFileSync(join(REPO, name), 'utf8');
const readme = read('README.md');
const agents = read('AGENTS.md');
const changelog = read('CHANGELOG.md');

// Every flag the shipped --help text prints.
function flagsFromUsage(): string[] {
  const usage = spawnSync(process.execPath, [join(REPO, 'src/cli.ts'), '--help'], { encoding: 'utf8' }).stdout;
  const flags = new Set<string>();
  for (const m of usage.matchAll(/^\s{2}(--[a-z-]+)/gm)) flags.add(m[1]!);
  return [...flags];
}

describe('docs', () => {
  it('README documents every CLI flag the usage text prints', () => {
    const flags = flagsFromUsage();
    assert.ok(flags.length >= 8, `found ${flags.join(' ')}`);
    for (const flag of flags) assert.ok(readme.includes(`\`${flag}`), flag);
  });
  it('README names conductor as the only input and no rule id of the form BG00n', () => {
    assert.match(readme, /conductor run --project/);
    assert.doesNotMatch(readme, /BG00\d/);
  });
  it('README has a Trust section about running conductor without a trusted base', () => {
    assert.match(readme, /## Trust[\s\S]*node_modules\/\.bin/);
    assert.match(readme, /Assess only repositories you trust/);
    assert.match(readme, /trusted base ref is\s+future work/);
  });
  it('README Trust section names repo-supplied gate programs and project builds', () => {
    const trust = readme.slice(readme.indexOf('## Trust'));
    assert.match(trust, /gates\.<role>\.command/);
    assert.match(trust, /args/);
    assert.match(trust, /osv-scanner/);
    assert.match(trust, /builds the project/);
  });
  it('AGENTS.md keeps the one rule', () => {
    assert.match(agents, /never prints pass, ready or compliant/);
    assert.match(agents, /never counted as fixed/);
    assert.match(agents, /does not scan/);
  });
  it('AGENTS.md bounds the git and control-file reads, and names what the fixed rule cannot see', () => {
    assert.match(agents, /can only withhold "fixed"/);
    assert.match(agents, /`\.guardrails\.yaml` is not one of the hashed control files/);
    assert.match(agents, /rename and copy detection/);
    assert.match(agents, /inline\s+vault-guard ignore directive/);
  });
  it('README documents the suppressed state, the commit-before-status rule and CODEOWNERS', () => {
    assert.match(readme, /\*\*Suppressed\*\*/);
    assert.match(readme, /`status` starts only from the committed ledger/);
    assert.match(readme, /CODEOWNERS/);
    assert.match(readme, /suppressed ones included/);
    assert.match(readme, /per-run token/);
    assert.match(readme, /less than 30 percent of it is the original/);
    assert.match(readme, /tracked, untracked\s+or git-ignored/);
    assert.match(readme, /mirrored from vault-guard 1\.17\.0/);
    assert.match(readme, /binary classifier is not mirrored/);
    assert.match(readme, /re-checked on a vault-guard\s+upgrade/);
    assert.match(readme, /runs\s+no\s+hook,\s+clean\s+filter,\s+git-lfs\s+or\s+fsmonitor/);
  });
  it('README and AGENTS.md state the copy, partial-clone and diagnostic rules as the code has them', () => {
    assert.match(readme, /whenever\s+any vault-guard control file/);
    assert.match(readme, /With no vault-guard control file at all/);
    assert.match(readme, /A partial clone \(`git clone --filter`\) is refused/);
    assert.match(readme, /GIT_NO_LAZY_FETCH/);
    assert.match(readme, /dated after the last sighting is never used/);
    assert.match(readme, /`vault-guard init` writes a `\.vault-guard\.json` by\s+default/);
    assert.doesNotMatch(readme, /another file takes the old name/);
    assert.doesNotMatch(agents, /another file takes the old name/);
    assert.match(changelog, /`vault-guard init` writes a `\.vault-guard\.json` by\s+default/);
    assert.doesNotMatch(readme, /conductor diagnostic about it/);
    assert.match(agents, /whenever any vault-guard control file is\s+present, into any path/);
    assert.match(agents, /A partial\s+clone is refused/);
    assert.doesNotMatch(agents, /nor any rename or copy\s+git records/);
    assert.doesNotMatch(agents, /conductor diagnostic about it/);
  });
  it('SECURITY.md states the trust limit and how to report', () => {
    const security = read('SECURITY.md');
    assert.match(security, /Assess only repositories you trust/);
    assert.match(security, /node_modules\/\.bin/);
    assert.match(security, /`command` and `args`/);
    assert.match(security, /trusted base ref is future work/);
    assert.match(security, /security@vaultcompass\.io/);
  });
  it('README and docs/stability.md describe the earlier name, and stability lists every flag and exit code', () => {
    const stability = read('docs/stability.md');
    assert.match(readme, /### Ledgers from baseline-guard/);
    assert.match(readme, /git mv \.baseline-guard \.conductor-assess/);
    for (const flag of flagsFromUsage()) assert.ok(stability.includes(`\`${flag}`), flag);
    for (const code of ['| 0 |', '| 1 |', '| 2 |']) assert.ok(stability.includes(code), code);
    assert.match(stability, /Anything under `scripts\/`: repository tooling, not in the npm package\./);
  });
  it('the usage text, README and docs/stability.md say --force restarts every due date', () => {
    const usage = spawnSync(process.execPath, [join(REPO, 'src/cli.ts'), '--help'], { encoding: 'utf8' }).stdout;
    assert.match(usage, /--force +assess: replace an existing ledger\. Every due date\s+restarts, so an overdue finding is no longer overdue/);
    assert.match(readme, /^\| `--force` \| .*[Ee]very due date restarts/m);
    const stability = read('docs/stability.md');
    assert.doesNotMatch(stability, /one entry for each replacement/);
    for (const text of [readme, stability]) assert.match(text, /git\s+history\s+is\s+the\s+record\s+that\s+cannot\s+be\s+edited\s+this\s+way/);
    assert.match(stability, /^\| `--force` \| .*[Ee]very due date restarts/m);
    assert.match(stability, /`replaced`/);
  });
  it('README lists a gate version that no longer reports a rule among the cases that read as fixed', () => {
    const listed = readme.slice(readme.indexOf('What this cannot see'), readme.indexOf('A supplied `--report` from'));
    assert.match(listed, /upgraded\s+or\s+downgraded\s+to\s+a\s+build\s+that\s+no\s+longer\s+reports\s+a\s+rule/);
  });
  it('CHANGELOG describes the package version as a first release, with its commands, exit codes and limits', () => {
    const { version } = JSON.parse(read('package.json')) as { version: string };
    const start = changelog.indexOf('## [1.0.0] - ');
    assert.ok(changelog.indexOf('## [Unreleased]') >= 0 && changelog.indexOf('## [Unreleased]') < start);
    assert.ok(changelog.includes(`## [${version}] - `), version);
    const first = changelog.slice(start);
    assert.match(first, /First public release/);
    assert.match(first, /report `conductor run` writes/);
    for (const command of ['`conductor-assess assess`', '`conductor-assess status`']) assert.ok(first.includes(command), command);
    for (const code of ['- 0: ', '- 1: ', '- 2: ']) assert.ok(first.includes(code), code);
    assert.match(first, /### Limits[\s\S]*Assess only repositories you trust/);
    assert.match(first, /former name, baseline-guard, are still read/);
    assert.doesNotMatch(first, /### (Renamed|Changed|Removed)/);
    assert.doesNotMatch(changelog, /BG00\d/);
  });
  it('SECURITY.md scope agrees with the limits the README states, and says 1.0.0 has no provenance', () => {
    const security = read('SECURITY.md');
    const inScope = security.slice(security.indexOf('In scope:'), security.indexOf('Out of scope:'));
    const outOfScope = security.slice(security.indexOf('Out of scope:'), security.indexOf('## npm provenance'));
    assert.match(inScope, /other than\s+in the cases the \[README\]/);
    assert.match(readme, /## Where findings come from[\s\S]*still reads as fixed/);
    assert.match(inScope, /an uncommitted edit to a ledger inside the\s+repository/);
    assert.match(outOfScope, /a forged ledger that was committed/);
    assert.match(outOfScope, /outside the repository with `--out`/);
    assert.match(readme, /### Committing the ledger[\s\S]*A forged ledger committed together\s+with code is not detected/);
    assert.match(security, /Version 1\.0\.0 [\s\S]*published by hand[\s\S]*carries no npm\s+provenance/);
    assert.match(security, /Every later release goes through this repository's\s+release workflow/);
  });
  it('docs print none of the words the tool must never print, outside the one-rule sentence', () => {
    for (const [name, text] of [['README.md', readme], ['CHANGELOG.md', changelog], ['AGENTS.md', agents]] as const) {
      const stripped = text.replace(/never\s+prints?\s+"?pass"?,?\s+"?ready"?\s+or\s+"?compliant"?/gi, '');
      assert.doesNotMatch(stripped, /\b(passes?|passed|ready|readiness|compliant)\b/i, name);
    }
  });
});
