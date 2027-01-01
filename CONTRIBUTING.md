# Contributing

## Local checks

    pnpm install
    pnpm typecheck
    pnpm lint
    pnpm test
    pnpm build

Use the pnpm version `packageManager` in package.json names (pnpm 10; with
Corepack enabled, `pnpm` picks it up). pnpm 9 stops at `pnpm install` with
"packages field missing or empty".

Tests use the Node.js built-in runner (`node --test`), never Jest. `pnpm pack
--dry-run` lists what the package would ship: `dist/`, README.md, LICENSE and
package.json, nothing from `scripts/` or `tests/`.

Tests that make commits read your global git configuration. On a machine
with a global `core.hooksPath` (a vault-guard hook installed globally, for
example), run them with it set aside:

    GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null pnpm test

## Pre-commit hook

Install the vault-guard hook once per clone. First keep the hook inside this
clone with a repository-local path. The common git directory is used, so the
main clone and every linked worktree share one hooks folder:

    git config --local core.hooksPath "$(git rev-parse --path-format=absolute --git-common-dir)/hooks"

Then install it, with the pinned dev dependency on PATH:

    pnpm exec vault-guard install-hook

The native hook runs `vault-guard scan --staged` on every commit. Then add
`pnpm lint` to the hook so the hygiene lint runs too. Put it
immediately after `set -e`, before the vault-guard block: each path through that
block ends in `exit 0` or `exit 1`, so a line placed after it never runs.

The hook is written to wherever git's `core.hooksPath` points. With a global
`core.hooksPath` and no local one, `install-hook` writes into that shared
folder, not into this clone, which is why the local path comes first.

Never commit with `--no-verify`. A hook failure is a finding, not an obstacle.

The hook looks up `vault-guard` on PATH when it runs, so commit from a shell
where `node_modules/.bin` is on PATH (for example through `pnpm exec`), or
install vault-guard globally.

## Security

Report a vulnerability privately as SECURITY.md describes, not in an issue.

## Continuous integration

`.github/workflows/ci.yml` runs on every pull request and on every push to
`main`: install, build, typecheck, lint and test on Node 22 and 24. On a pull
request a second job reads its title, its description and its commits: it
refuses a co-author trailer that names a bot or an editor, and holds the
text to the rules under "Public repository hygiene" below. Editing the title
or the description runs the checks again. On a pull request Dependabot
opened only the commits are read, because its description quotes upstream
release notes.

`codeql.yml` runs CodeQL on pull requests, on `main` and weekly.
`release.yml` runs on a `v*` tag, as described next.

## Releasing

### The first version, by hand, once

npm only exposes the trusted-publisher setting on a package that already
exists on the registry, so the very first publish of a new name cannot go
through OIDC. Tagging alone does not release the first version: the
workflow's publish step has nothing to authenticate with and fails. If
`@vaultcompass/conductor-assess` is already on npm, this section is finished
forever; skip to the next one.

`package.json` has no `private` field, and must not get one: npm refuses to
publish a package marked private, and the release workflow stops on it. Wait
for `main`'s CI to go green on the commit that holds the version. Then, from
that commit on a maintainer's machine:

    pnpm login
    pnpm install --frozen-lockfile
    pnpm build
    pnpm publish --access public

`pnpm publish` refuses when the branch checked out is not `main` or `master`
or the tree is not clean, so run this with `main` checked out at that commit
and a clean tree.

Then set up the three controls the publish depends on, before any tag is
pushed:

1. On npmjs.com, configure the trusted publisher for
   `@vaultcompass/conductor-assess` with this repository, the workflow file
   `.github/workflows/release.yml` AND the environment name `npm-publish`.
   With the environment set, npm refuses an OIDC token that does not carry
   the `npm-publish` environment claim. With the workflow file alone, any job
   in that file could mint a publish token without the environment's
   approval.
2. In this repository's settings, create the `npm-publish` environment with
   required reviewers, and keep them: the reviewers' approval is what holds
   the publish job.
3. Add a tag ruleset for `refs/tags/v*` that restricts who can create (and
   update or delete) release tags, since a tag push is what starts a
   release.

Only after that can an OIDC publish from Actions succeed.

Now tag that same commit and push the tag, as below. That run finds its
version already on the registry, skips its own publish rather than failing
on a duplicate, and creates the GitHub Release.

### Every release after that

Open a pull request that bumps `version` in `package.json` and moves the
CHANGELOG's Unreleased entries under a heading for the new version (the
release workflow refuses a version with no CHANGELOG section). On a minor or
major bump, check SECURITY.md's supported-versions wording and
docs/stability.md. Let it merge, wait for `main`'s CI to go green on the
merge commit, then tag that commit and push the tag:

    git tag v1.0.1
    git push origin v1.0.1

The tag push triggers the release workflow, which checks the tag against
`package.json`, refuses a tag on a commit that is not on `main`, runs
build, typecheck, lint and test again, packs the tarball, publishes it
from the `npm-publish` environment with npm provenance, and then creates the
GitHub Release in a separate job that cannot publish to npm.

## Branches

Never commit to `main`. Use a feature branch and a pull request.

## Public repository hygiene

`pnpm lint` runs `scripts/check-public-hygiene.mjs`. It fails a tracked file
that contains:

- an em dash or an en dash. Prose and commit messages are plain ASCII.
- a machine-specific absolute path: a home directory or a temporary directory
  with two or more path segments under it.
- a token whose SHA-256 hash is on the blocklist in the script. The blocklist
  holds hashes only; the names it stands for are never written down here.

A name written as two or three words is found from one entry, its words
joined with nothing: an entry for `madeup` finds "Made Up", `made-up`,
`made_up`, `madeUp` and `theMadeUpClient`. Not found: a name split across
two lines, a name of four or more words, one whose words are joined by an
escape (`Made%20Up`), one with a digit or lowercase letters fused to it
(`MadeUp2`, `madeups`), a one-word name that starts with a digit, and
anything in a file that is not UTF-8 or ASCII text.

In the default mode a tracked file that cannot be read (deleted in the
working tree but still in the index, for example) is an error, exit 2: a
commit would still publish it.

A commit message and a pull request description are as public as a file, and
neither is a tracked file. Two more commands hold them to the same three
rules:

    pnpm lint:commits                                        # commits on this branch that your origin/main does not have
    node scripts/check-public-hygiene.mjs --commits <range>  # any git range; a single ref means all its history
    node scripts/check-public-hygiene.mjs --text <file>      # any text file

`--commits` reads each commit's message and the name and address of its
author and committer. In a finding, line 1 is the author, line 2 the
committer, and the message starts at line 3. `pnpm lint:commits` is not part
of `pnpm lint`. Before you push, run `git fetch` and then
`pnpm lint:commits`, and reword a flagged commit before it is pushed, because
a pushed commit stays readable after it is replaced. Branch names, tag messages and the message GitHub
writes for a squash merge are not read by any mode.

Write a pull request's title to one file and its description to another, run
`--text` on both before you open the pull request, and pass the description
with `gh pr create --body-file <file>`. A description is checked before it
is posted because an edited description keeps its earlier revisions. Do not
name a repository, an organisation or a product that is not public in
either, whether or not the blocklist knows it: the blocklist is a net, not
the rule.

Each command exits 0 when clean and 1 on a finding. It exits 2 when its
arguments, the range or the file cannot be read, and when a range names no
commits, so `pnpm lint:commits` exits 2 on a branch that adds nothing to
`origin/main`.

To add a blocklist entry, take the name in lowercase, its words joined with
nothing, hash it with SHA-256, and add the hex digest to `BANNED_HASHES` in
the script. Add the digest only: never write the name itself in a file, a
commit message or a pull request.
