# Developing ngx_mruby

Development procedures for human contributors and coding agents.

Before you change the C module (`src/`), the gems in `mrbgems/` or the
build, read [Design principles](../AGENTS.md#design-principles) in
AGENTS.md: the principles (one `mrb_state` per worker, no blocking, keep
the existing performance and measure it) and how they are applied,
including which changes are measured and how.

## Continuing shared work

[AGENTS.md](../AGENTS.md#session-handoff) defines the shared handoff rules.
The current queue is [HANDOFF.md](https://github.com/matsumotory/ngx_mruby/blob/next/docs/HANDOFF.md) on `next`; the active PR holds
the detailed evidence. Claude's and Codex's private memories are optional
context, not prerequisites for continuing work.

1. Read AGENTS, the relevant plan, code and tests, then HANDOFF and the PR's
   latest body, review comments and CI results. Fetch `origin` and verify
   the recorded base and head; a dated snapshot is not a live branch tip.
   Search open PRs and all topic branches, including `claude/*` and
   `codex/*`, before starting a queue item.
2. Inspect `git worktree list`, the intended worktree's branch and
   `git status --short`. Reuse the existing task worktree when possible.
   Confirm that its previous writer and local build/preview processes have
   stopped before continuing it; external CI may continue and should be
   inspected rather than restarted. Preserve uncommitted work. If another
   task needs a worktree, create its own `<tool>/<topic>` branch from the
   appropriate base under the branch rules in AGENTS. Do not reset a shared
   checkout to make its files match a handoff.
3. Before continuing an existing PR, read its latest checkpoint (step 4)
   and confirm that the work stopped at the branch's current head; a head
   that has moved since means that the work goes on, so do not push to
   it. Before pushing to the branch of an existing PR, fetch it, and push
   without force, so that the push fails instead of overwriting commits
   pushed since. For new work, open a PR as a draft once the scoped changes are
   reviewable, and mark it ready for review when the work and its local
   checks are done ("Branches and pull requests" in AGENTS: a draft runs no
   CI, ready starts it, and ready is not approval).
   Keep its template sections current as the head or evidence changes;
   update the queue through HANDOFF as AGENTS requires. Use commit messages
   to preserve the problem, reasoning, relevant tradeoffs, the ways that
   were tried and dropped, and validation, with explicit limits when
   something was not tested. "Branches and pull requests" in AGENTS says
   what one PR and one commit hold, and that a correction is a new commit,
   also before the push.
4. Before work on a PR stops, put a dated checkpoint in that PR:
   **scope and decisions** (link the accepted decision, distinguish open
   questions); **state** (branch, head/base, that the work stopped at that
   head, draft or ready and why, whether a CI run of the head exists, stage
   and remaining diff);
   **evidence** (commands, environment/nginx version, tested commits,
   results and run/review links); **unfinished work** (not run, in progress,
   failed, denied or uncertain outcomes); **next step** (the concrete action
   and its prerequisite). If there is no
   PR yet, record the public scope and next step in HANDOFF via the normal
   documentation PR; preserve unfinished files locally without publishing
   raw scratch data. A successor must not assume unpushed work is available
   on another machine.
5. Keep temporary logs, screenshots, PR drafts and personal references
   outside the repository or in narrowly ignored directories. Before each
   commit inspect `git status --short --untracked-files=all`,
   `git check-ignore -v <generated-path>`, `git ls-files <generated-path>`,
   and `git diff --cached --name-status` / `git diff --cached`. Source,
   tests and public documentation must remain visible; never hide a broad
   directory merely to make status clean. Run the added-file check in
   [Files that do not belong in the repository](test/README.md#files-that-do-not-belong-in-the-repository)
   and review public text for private material. Public and private work
   records state intent, rationale, constraints and decisions without
   conversation quotations or attribution as justification. Public records
   omit private conversations, message identifiers and personal environment
   details. Keep adopted decisions distinct from proposals.
6. On resumption, check running CI and any operation with an uncertain
   outcome before retrying. Follow AGENTS for builds, test-port isolation,
   independent review and merge gates; a checkpoint does not waive them.
   Use the harness of the checked-out branch: do not assume the port-offset
   support on `next` exists on 2.x.
   On macOS, use a Linux container for the Linux suite, sanitizer, valgrind
   and callgrind evidence, with the docker forms of
   [docs/test/README.md](test/README.md) and of "Before a tag" in AGENTS.md.
   They build against the OpenSSL of Ubuntu 22.04 and skip the auto-ssl
   case, where the cells of
   [.github/workflows/test.yml](../.github/workflows/test.yml) build
   OpenSSL from source (1.1.1w, and 3.5.10 in one cell of the full matrix) and
   run that case ("valgrind in CI" in
   [docs/test/README.md](test/README.md)). The root Dockerfile is a runtime
   image, not that test environment.

## Recommended development environment

Any Linux or macOS with the packages that [docs/install](install/README.md)
lists builds ngx_mruby and runs its tests. A container of ubuntu:22.04 gives a
clean Linux, also on macOS:

```sh
cd ngx_mruby
docker run --rm -it -v "$PWD":/work -w /work ubuntu:22.04 bash
apt-get update
apt-get install -y build-essential rake ruby bison git gperf wget \
    ca-certificates curl zlib1g-dev libpcre3-dev libssl-dev
sh test.sh
```

### Format C source code

Run apply-clang-format script.

```sh
cd ngx_mruby
sh apply-clang-format
```

## Adding newer version nginx support

Edit [nginx_version](../nginx_version) and the versions of the build matrix in
[.github/workflows/test.yml](../.github/workflows/test.yml), and add the
SHA-256 of each new version to the table of
[fetch_source.sh](../fetch_source.sh), with which `build.sh` and `test.sh`
download the source. Take the sum from a tarball whose signature you checked
with the keys of the publisher:

```sh
V=1.31.11
curl -fsSLO "https://nginx.org/download/nginx-$V.tar.gz" -O "https://nginx.org/download/nginx-$V.tar.gz.asc"
for key in arut pluknet thresh sai; do curl -fsSL "https://nginx.org/keys/$key.key" | gpg --import; done
gpg --verify "nginx-$V.tar.gz.asc" "nginx-$V.tar.gz" && sha256sum "nginx-$V.tar.gz"
```

`test/t/cases/source_download.rb` fails when the table lacks an nginx or
OpenSSL version of `test.yml`.

TODO: retirement policy

## Updating mruby

If you want to update [in-tree mruby](../mruby) to latest version, you can use [update-mruby-subtree](../update-mruby-subtree) script. It adds the mruby upstream repo as dep-mruby and pull all changes to the current branch.

Before an update, read the list of fixes applied to `mruby/` under "Do not"
in [AGENTS.md](../AGENTS.md), the upstream commits and the changes of this
repository: the update replaces the tree, so check that the new release has
each of them, apply again those that it does not have, and update the list.

```sh
git checkout -b BRANCH
sh update-mruby-subtree
```

If you want to update to a specific commit, you can specify a ref.

```sh
sh update-mruby-subtree REF
```

The script runs `git subtree pull --prefix=mruby --squash dep-mruby REF`, so
the merge starts from the last subtree squash in the history of `mruby/`.
When that squash is old, or when `mruby/` was changed by commits that were
not subtree pulls, the pull stops with conflicts under `mruby/`. Do not
resolve them by hand (files under `mruby/` are not edited by hand, except
for the upstream commits that AGENTS.md lists, applied again after the update).
Instead, inside the merge that stopped, replace the subtree with the exact
tree of the ref, and commit the merge:

```sh
git rm -r -q --cached mruby
rm -rf mruby
git read-tree --prefix=mruby/ -u REF^{tree}
```

Use the commit id for `REF` here if the tag was not fetched as a local tag;
`update-mruby-subtree` fetches the ref only into `FETCH_HEAD`. `git read-tree`
writes every file of the tree, also the ones that `.gitignore` of this
repository would keep out of a `git add` (for example `mruby/Makefile` and
files under `mruby/lib/mruby/build/`). Before you commit, check that the
index holds the tree of the ref under `mruby/`; the two commands must print
the same id:

```sh
git write-tree --prefix=mruby/
git rev-parse REF^{tree}
```

Then commit the merge, and put the two ids in the commit message:

```sh
git commit
```

After the commit, `git rev-parse HEAD:mruby` prints the same id.

The squash commit that `git subtree` made is the second parent of the merge
and records `git-subtree-split: <commit of REF>`, so the next update merges
from that commit instead of the older squash. Commit the merge alone, with
nothing outside `mruby/`, and make the build changes in the commits that
follow.

### Prism

Since mruby 4.1, the mruby compiler is built on
[Prism](https://github.com/ruby/prism), and the tree of mruby has
`mrbgems/mruby-compiler/lib/prism` as a git submodule. The subtree merge
brings only the gitlink of that submodule, so after the merge `mruby/` has
no Prism sources, and the mruby build stops at
`git submodule update --init lib/prism`. Right after the merge commit, run
[vendor-mruby-prism](../vendor-mruby-prism) and commit its result alone:

```sh
sh vendor-mruby-prism
git commit
```

The script reads the commit of ruby/prism from the gitlink in `HEAD`,
fetches that commit, replaces the gitlink with the files of that commit
that the build of mruby-compiler reads (`src/`, `include/`, `config.yml`,
`templates/template.rb` with the templates of the files that it renders,
and `LICENSE.md`), stages them, and stops unless each staged file is the
same blob as in that commit. Put the commit of ruby/prism in the commit
message. To vendor another commit of ruby/prism, give it as the argument
(`sh vendor-mruby-prism COMMIT`).

At the next `update-mruby-subtree`, this repository has files where the
tree of mruby has the gitlink. When the new ref names the same commit of
ruby/prism, the merge keeps the vendored files. When it names another
commit, the merge changes the gitlink on one side and the vendored files on
the other, and can stop with a conflict at that path. In both cases, finish
the merge with the `git read-tree` steps above, which give `mruby/` the
exact tree of the ref with its gitlink, and then run `vendor-mruby-prism`
again.

The core gems that ngx_mruby builds are named in
[mrbgems/ngx-mruby-core.gembox](../mrbgems/ngx-mruby-core.gembox), so an
update does not change them by itself: the mruby build stops when a named gem
is not in the new `mruby/mrbgems`, and a gem that the new mruby adds is not
built until it is named there. These files hold what the default build had
with mruby 3.3 and does not have with the bundled mruby: the gems
[mrbgems/mruby3-compat](../mrbgems/mruby3-compat) (the behavior of mruby 3.3
for scripts and for gems written in C; its README lists it),
[mrbgems/v2-compat](../mrbgems/v2-compat) (`ENV`, `Process` and the methods of
`Kernel` that came from gems of iij),
[mrbgems/onig-regexp-compat](../mrbgems/onig-regexp-compat) and
[mrbgems/mruby-print](../mrbgems/mruby-print), the headers in
`mrbgems/include`, and
[mrbgems/v2-build.rb](../mrbgems/v2-build.rb), with which a `build_config.rb`
written for mruby 3.3 still builds. Check after an update that each part is
still needed and still works, also with the `build_config.rb` of v2.7.22.
`mrbgems/mruby3-compat/headers` stands in front of headers of mruby and Prism
and redefines macros of them: read `mruby/include/mruby/proc.h`,
`mruby/include/mruby/class.h`, `mruby/mrbgems/mruby-compiler/src/compile.c`
(its call of `pm_parse()`) and `lex_mode_pop()` of Prism for changes. The cases
of `test/t/cases/mruby3_compat.rb` fail when one of them no longer applies.
`mrbgems/mruby3-compat/mruby-set/set.rb` stands in place of the Ruby code of
mruby-set: a method that a new mruby adds to `Set` has to be added there.
The wrapper of `pm_parse()` also drops errors of Prism. Code that Prism refuses
can give a syntax tree for which the code generator of mruby is not written, and
which it compiles to wrong code without an error. For each error that the wrapper
drops, compare the value of the expression, the values next to it (as in
`[1, (...), 4]`) and an exception in it with the mruby of v2.7.22, and add them
to the cases.

After the update, remove `mruby/build` and build with `sh test.sh`.

## Moving a gem of the default build

The list in [mrbgems/v2-build.rb](../mrbgems/v2-build.rb) has the commit of
each gem of matsumotory that the default build clones. The gems of other owners
are copies under `mrbgems/`, whose `README.md` names the repository, the commit
and what the copy changes. The weekly report
([Heads of the GitHub gems](test/README.md#heads-of-the-github-gems)) names the
gems whose repository has later commits. A change of a gem reaches a build only
with a pull request that takes these steps:

1. Read the commits between the two versions. The 2.x line takes fixes that keep
   what configurations, scripts and builds rely on ("Branches and pull requests"
   in [AGENTS.md](../AGENTS.md)).
2. For a gem of the list, write the full commit into `mrbgems/v2-build.rb`. For
   a copy, take over the files of the new commit, keep the changes of this
   repository, and write the commit into its `README.md`.
3. Run `sh test/gem_commits_test.sh` and `bash test/gem_heads.sh`. Remove
   `mruby/build`, and run the suite and the other checks of a change of
   `mrbgems/`.
4. Add what the gem changes to the release notes of the next version
   ([docs/releases](releases/README.md)), in the same pull request.

A new gem in `build_config.rb`, or a new dependency of one, needs a commit in
the list or a copy as well: `test/gem_heads.sh` fails without it.

## Updating ngx_devel_kit

If you want to update [in-tree ngx_devel_kit](../dependence/ngx_devel_kit) to latest version, you can use [update-devkit-subtree](../update-devkit-subtree) script. It adds the ngx_devel_kit upstream repo as dep-ngx_devel_kit and pull all changes to the current branch.

```sh
git checkout -b BRANCH
sh update-devkit-subtree
```

If you want to update to a specific commit, you can specify a ref.

```sh
sh update-devkit-subtree REF
```

## Promoting v3 to master

Until v3 is promoted, `master` is the 2.x line, v3 is developed on `next`, and
`v2.x` is a copy of `master`: an administrator updates it right after each
merge into `master` ([AGENTS.md](../AGENTS.md#branches-and-pull-requests) has
the command), and the workflow
[mirror-v2x.yml](../.github/workflows/mirror-v2x.yml) fails when `v2.x` does
not follow. The promotion merges `next` into `master` at v3.0.0, so that
`master` becomes the 3.x line and `v2.x` keeps the 2.x line (see
[Branch strategy](../README.md#branch-strategy)). This section is the
procedure.

Agents prepare the pull requests, run the checks and, after the owner's
go-ahead, publish the releases with their tags, as
[AGENTS.md](../AGENTS.md#branches-and-pull-requests) says. The steps below
also give the owner the go for the promotion and the repository settings of
steps 2 and 3; those parts are recommendations (see "Open questions" below).

The repository has seven rulesets (as of 2027-01-01). Step 3 changes the first
four:

- `protected-lines`, on `master` and `next`: changes only through pull
  requests, merged with a merge commit, the `ci-ok` check must pass, no
  deletion, no force push. Admins
  can pass over it for a pull request. The merge of a fix from an advisory
  needs a wider exception for a moment (`docs/releases/README.md`).
- `owner-approves`, on `master` and `next`: a pull request needs the approval
  of the owner of the code (`.github/CODEOWNERS`), and someone other than
  the one who pushed last has to give it. Repository admins are exempt, so
  the owner's own pull requests need none ("Review and merge" in
  [AGENTS.md](../AGENTS.md#review-and-merge)).
- `v2x-mirror`, on `v2.x`: no deletion, no force push.
- `v2x-update-by-admin`, on `v2.x`: only repository admins update it. No
  workflow can be an exception: a ruleset of a repository that a personal
  account owns cannot exempt GitHub Actions.
- `release-tags`, on `v*` tags: only repository admins create, move or delete
  them.
- `no-branch-shaped-tags`, on the tags `v*.x`, `next`, `master` and `main`:
  nobody can create them, so that a name such as `v2.x` always means the
  branch.
- `no-tag-shaped-branches`, on the branches `v*` other than `v2.x`: nobody
  can create them, so that a name such as `v2.8.2` always means the tag.

The settings of the repository allow a merge commit only, too, and give it the
title and the description of the pull request. A merge commit keeps the commits
of the pull request as they were made and reviewed, with their messages. A squash
makes one commit of them, and a rebase makes new ones in their place.

### Conditions

The owner checks that all of these hold and gives the go before step 1:

1. A `v3.0.0-rc.N` pre-release is tagged on `next`, CI passed on it, and no
   defect reported against it blocks the release. How long the last release
   candidate stays out is open (see "Open questions" below).
2. The v3 migration guide and the release notes of v3.0.0 are complete.
3. The last 2.x release before the promotion is tagged on `master`, and the
   entries of its release notes are recorded. 2.x fixes merged after that tag
   go out in the next 2.x release from `v2.x`.
4. The open questions below are decided and recorded, in the v3 plan or in
   this section. Step 4 describes the branches as they are after the
   promotion, and that text depends on what `next` becomes, how fixes travel
   between the lines and which version the site shows.

### Steps

1. **Final merge-up (agent).** Merge `master` into `next` with a pull request,
   as for every merge-up, so that `next` has every 2.x fix. From here until
   step 5, merge nothing else into `master`. If a 2.x fix cannot wait, merge it
   before step 2 and repeat this step.
2. **Stop the updates of `v2.x` (owner).** Check that `v2.x` and `master`
   point at the same commit: `git ls-remote origin refs/heads/master
   refs/heads/v2.x` prints one id twice. If the ids differ, update `v2.x`
   (`git fetch origin && git push origin origin/master:refs/heads/v2.x`) and
   check again. When `v2.x` has commits that are not on `master`, git refuses
   that push, and the job log of the workflow (`gh workflow run mirror-v2x.yml
   --ref master`) says how to repair `v2.x`. When the ids match, disable the
   workflow with `gh workflow disable mirror-v2x.yml`. From here on, `v2.x`
   stays at the last 2.x commit, and nobody pushes `master` to it. Do this
   before step 5: the merge commit of step 5 has the tip of `v2.x` as its
   first parent, so an update of `v2.x` after that merge would fast-forward it
   to 3.x, and the workflow, if it still ran for that push, would ask for that
   update. Step 3 makes GitHub refuse such a push, and step 4 removes the
   workflow file from the merge commit of step 5.
3. **Protect `v2.x` like the other lines (owner).** Add `refs/heads/v2.x` to
   the targets of `protected-lines` and `owner-approves`, and delete
   `v2x-mirror` and `v2x-update-by-admin`. From then on, `v2.x` changes only through pull
   requests, under the same rules as `master`. CI needs no change:
   [test.yml](../.github/workflows/test.yml) already runs on pushes and pull
   requests to `v*.x`.
4. **Prepare `next` (agent).** Two pull requests to `next`, merged in this
   order:
   - A pull request that deletes `.github/workflows/mirror-v2x.yml` and
     describes the branches as they are after the promotion: the branch
     strategy in README.md, the branch table and rules in AGENTS.md, the
     supported versions in SECURITY.md, and "Target branch" in
     `.github/PULL_REQUEST_TEMPLATE.md` (2.x fixes target `v2.x`, v3 fixes
     target `master`). It also adds to `.github/dependabot.yml` a second
     `github-actions` entry with `target-branch: "v2.x"`, so that the file
     has it on `master` from step 5 on. Dependabot reads that file only from
     the default branch, and an entry without `target-branch` updates only the
     default branch, so without the new entry nothing would update the
     SHA-pinned actions in the workflows of `v2.x` while 2.x is supported.
     It also moves the site with the lines, so that pages of an unreleased
     3.1 never become the current version ("Repository layout and the
     generator" in
     [`site/README.md`](https://github.com/matsumotory/ngx_mruby/blob/next/site/README.md#repository-layout-and-the-generator)
     on `next`):
     `.github/workflows/site.yml` runs on and deploys from `master` and
     builds `/v2/` from `docs/` of `v2.x`, and `site-v2.yml` and
     `site-dispatch.yml` are removed.
   - The check pull request of
     ["Before the tag"](releases/README.md#before-the-tag) for
     `docs/releases/v3.0.0.md`. As that section says for `next`, its range
     starts at the last `v3.0.0-rc.N` tag, it confirms that the 2.x pull
     requests brought by the merges of `master` into `next` since that tag
     (including step 1) have their entries in the 2.x file, and it copies
     into `v3.0.0.md` the entries of the 2.x release that is not tagged yet
     (the 2.x fixes merged after the last 2.x release of condition 3), because
     v3.0.0 ships them first. After this pull request, merge nothing else into
     `next` until step 5.
5. **Promote (agent, on the owner's go that day).** A pull request with head
   `next` and base `master`, merged with a merge commit when the conditions of
   "Review and merge" in [AGENTS.md](../AGENTS.md#review-and-merge) hold, as
   for every pull request, and only after the owner has given the go-ahead
   that day for the release of step 6 right after it, so that `master` is
   not an untagged 3.x line in between. It has no conflicts, because step 1
   merged `master` into `next`. `master` stays the default branch; nothing about the default
   branch changes. Right before the merge, the owner changes the deployment
   branch rule of the `github-pages` environment from `next` to `master`
   (Settings, Environments, `github-pages`, "Deployment branches"), so that
   the push of the merge deploys the site from `master`.
6. **Tag and release (agent, after the owner's go-ahead), right after step
   5.** Publish the GitHub release `v3.0.0` at the merge commit of step 5
   (`gh release create`, which creates the tag), not marked as a
   pre-release, with the release notes. Releasing at that commit instead
   of the merge commit of the check pull request is the "later commit" case of
   ["Before the tag"](releases/README.md#before-the-tag): the check is
   repeated for the pull requests merged after the check pull request. The
   only one is the promotion of step 5, and it needs no entry: `master` is an
   ancestor of `next` after step 1, so the merge commit of step 5 has the same
   tree as `next` and changes nothing that a configuration, script or build can
   observe.
7. **Announce (agent).** A pull request to `master` that adds the release date
   of v3.0.0 and the end of 2.x support (twelve months later) to README.md and
   SECURITY.md. A pull request to `v2.x` that:
   - describes `v2.x` as the 2.x line in its README.md, AGENTS.md, SECURITY.md
     and pull request template;
   - deletes its copy of `mirror-v2x.yml` (that copy never runs, because only
     pushes to `master` trigger it);
   - points the absolute links to `master` in its files at `v2.x`, because on
     `v2.x` they would lead to the 3.x files: the `tree/master` and
     `blob/master` URLs of this repository (24 on 2026-10-04, in README.md,
     `docs/` and the pull request template), the CI badge
     `badge.svg?branch=master` in README.md and the download link
     `archive/master.zip` in `docs/install/README.md`;
   - adds `-b v2.x` to the clones of the default branch
     (`git clone https://github.com/matsumotory/ngx_mruby.git` without `-b`)
     in `docs/install/README.md`. Without it, a 2.x user who follows the
     install guide on `v2.x` gets 3.x;
   - points its copies of `site-v2.yml` and `site-dispatch.yml`, which run
     only for `master`, at `v2.x`, and makes the dispatch start `site.yml`
     with `--ref master`, so that a change to the 2.x documentation still
     reaches `/v2/`.

   This command lists the links, the badge and the clones:
   `git grep -n -E 'ngx_mruby/(tree|blob|archive)/master|branch=master|clone https://github\.com/matsumotory/ngx_mruby'`.
8. **Afterwards.** 2.x fixes target `v2.x`, and v3 fixes target `master`. Each
   2.x release is published so that it does not become the
   repository's latest release, which stays with 3.x:
   `gh release create <tag> --latest=false`. Through the REST API,
   `make_latest` defaults to `true` for a published release; in the web form,
   leave "Set as latest release" unselected.

### Open questions

The v3 plan does not decide these yet. Each has a recommendation. Condition 4
requires them to be decided before step 1.

- **What `next` becomes after the promotion.** Recommendation: keep it as the
  development branch of the next minor release (3.1), with pre-release tags, so
  that `master` stays the released 3.x line that users of the default branch
  build, as it is the released 2.x line today. The other choice is to retire
  `next` and develop 3.1 on `master`.
- **How long the last release candidate stays out before v3.0.0.** No date
  and no period is set. When v3.0.0 is released is decided at that time, from
  the state of the last release candidate and the reports against it.
- **How a fix that both lines need travels after the promotion.**
  Recommendation: fix `master` first and backport the fix to `v2.x` on a
  `backport/v2.x/<topic>` branch, the name AGENTS.md already gives backports.
  Merging `v2.x` into `master` would also bring changes made only for 2.x.
- **Who gives the go for the promotion and changes the repository settings
  in steps 2 and 3.** Recommendation: the owner. Whether condition 1 holds is
  a judgment, the go-ahead for the release of step 6 is the owner's, and
  the settings need admin rights; a mistake there lets `v2.x` move to 3.x.
  AGENTS.md does not cover the go or the repository settings yet.

Which version the site shows after the promotion was decided on
2026-10-15 (Q1 and Q4 in section 7 of the site proposal, archived as
[`docs/proposals/archive/site.md`](https://github.com/matsumotory/ngx_mruby/blob/next/docs/proposals/archive/site.md#7-decisions-2026-10-15)
on `next`; `site/README.md` there describes the site that follows from it). The site, ngx.mruby.org, is built from `docs/` by
`.github/workflows/site.yml` on `next` and deployed by GitHub Actions:
3.x from `next` at the unprefixed paths, and
2.x from `master` under `/v2/`. From the promotion on, the unprefixed
paths show the released 3.x from `master` and `/v2/` shows 2.x from
`v2.x`: steps 4, 5 and 7 move the workflows and the deployment branch
rule.
