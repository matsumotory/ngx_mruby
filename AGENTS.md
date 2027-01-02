# AGENTS.md

Instructions for AI coding agents (and a quick reference for humans) working on
ngx_mruby. Tool-specific notes live in separate files (for example `CLAUDE.md`).
Some tools read only the first 32 KiB of this file. What must not be missed
before a push or a merge ("What public records hold" and "Review and merge")
therefore stands before the long sections, and stays within that size.

## What ngx_mruby is

ngx_mruby embeds the mruby VM in nginx so that HTTP phase handlers, header/body
filters, SSL handshake handlers and stream (TCP/UDP) handlers can be written in
Ruby. It is built as a static or dynamic module of unpatched nginx.

- `src/http/`, `src/stream/`: the C module (HTTP and stream are separate code paths)
- `mrbgems/`: Ruby-side gems bundled into the build
- `build_config.rb`: mruby build configuration and the third-party mrbgems fetched at build time
- `mruby/`, `dependence/ngx_devel_kit/`: vendored upstream trees (see "Do not")
- `test/`: integration tests that start a real nginx (`test/conf/`, `test/html/`, `test/t/`)
- `docs/`: user documentation (install, directives, classes and methods) and
  release notes (`docs/releases/`)

## Design principles

These hold on `master` and `next`, and change only with the owner's
agreement:

- One `mrb_state` per worker, shared by the requests of that worker, and no
  `mrb_state` per request. A state per request would be safer, but it would
  be slow, and sharing objects between states is costly. Changes keep this
  balance of performance, security and convenience in mind.
- No blocking.
- Keep the existing performance.
- Measure performance regularly.

The rest of this section is how these principles are applied. It changes
through PRs to this file. Read it before you change `src/`, `mrbgems/` or the build.

- Where the state is. nginx creates the `mrb_state` of an `http {}` block
  (and one for each `stream {}` block) while it reads the configuration, and
  each worker gets its own copy when it is forked. The state of a request
  lives in the request's module context (`ngx_http_get_module_ctx`; in
  stream, the session's). The server configuration, which all requests and
  connections of the server share, holds only state whose lifetime is
  explicit: it is set before the code that uses it and cleared after that
  code. Nothing fixed (a class reference, a symbol name, a buffer) is looked
  up or allocated per request when it can be prepared once at
  initialization.
- What the rule against blocking covers. ngx_mruby's own code (`src/`,
  `mrbgems/`) waits only through nginx: its events and timers, the return
  codes `NGX_DONE` and `NGX_AGAIN`, and the fiber-based `Nginx::Async`
  (`Nginx::Stream::Async` in stream), which suspends the Ruby code and
  resumes it from an nginx timer or at the end of a subrequest. A change adds
  no other wait: not for the network, a process or a timer, and not for a
  local file on the request path unless the PR gives the reason. These
  places block today:
  - a handler script without `cache` or `mruby_cache on` is read from disk
    on every request (`fopen`), and when a script gives `Nginx::SSL` the
    paths of a certificate and a key, they are read during the handshake
    (`BIO_new_file`, `SSL_use_PrivateKey_file`);
  - the bundled `auto-ssl` gem runs the dehydrated ACME client and waits
    for it to finish;
  - `Nginx::Upstream#server=` resolves a host name with the system resolver
    when it is called (`ngx_parse_url` without `no_resolve`) and waits for
    the answer; an IP address does not wait;
  - an operator's script blocks its worker when it uses mruby-sleep,
    mruby-socket or mruby-io, which the default build includes on both
    branches, or matsumotory/mruby-redis (a hiredis client), which the
    default build includes again since 2.7.2. The rule is for ngx_mruby's own code, not for such scripts.
- Which changes are measured. A PR that changes an input of the measured
  binary is compared with its base in the callgrind lane ("Performance
  comparison with callgrind" in `docs/test/README.md`). The inputs are
  those that "In CI" in `docs/test/README.md` lists: `src/`, `mrbgems/`,
  `mruby/`, `dependence/`, `build_config.rb`, `configure`, `config.in`,
  `Makefile.in`, `build.sh`, `nginx_version`, and on `next` the gem lock
  `build_config.rb.lock` (`master` commits no lock: the commits of its gems
  are in `mrbgems/v2-build.rb`). The author runs the
  comparison locally before the PR is marked ready (`sh
  test/perf/compare.sh` with a checkout of the base, in a Linux container
  on macOS: "Running it" under "Performance comparison with callgrind" in
  `docs/test/README.md`), so that a `WARN`, a `FAIL` or an `ERROR` is
  found before CI runs. The `perf` job of `.github/workflows/test.yml`
  then runs the same comparison on the runner as the check of CI, on
  `master` and on `next`, and `ci-ok` needs it.
  - The author quotes the local comparison in the PR body, under "Leak /
    performance impact" (see `.github/PULL_REQUEST_TEMPLATE.md`): the table
    with the header lines of `report.txt` above it (the line with `N`,
    `WARMUP` and the thresholds, and the lines on the gems), the base and
    head commits that were compared, and the conditions that the counts
    depend on (the CPU architecture, and the OS or container image). Once the PR is ready, the author
    adds the run of the `perf` job and the commits that its log prints
    (`base: ..., head: ...`). When the base branch gains a change to a
    measured input before the merge, the comparison is made and quoted
    again by the CI run that condition 2 of "Review and merge" asks for.
  - The lane builds nginx without `--with-stream` and has no stream
    scenario, so for a change to `src/stream/` alone both builds are the same
    binary. Such a PR says so and states instead what the change adds per
    session, as read from the diff (calls, allocations, copies).
  - The reviewer writes, for the scenario with the largest change and for
    each row that is not plain `ok` (an `ok (accepted: ...)` row
    included): its base and head judged number (the column `judged`:
    without the GC and the constant lookups that miss mruby's constant
    cache, or without the GC only; "What it measures" under "Performance
    comparison with callgrind" in `docs/test/README.md`), and the change in
    instructions per request and in percent.
  - A scenario at `WARN` (3% or more instructions per request of the judged
    number than the base) or `FAIL` (5% or more) holds the merge until the owner
    accepts the difference on the PR; the session asks the owner. `ERROR`
    means that the scenario was not measured: fix the run or run it again.
  - The scenarios with an upstream vary with when the upstream's response
    arrives; the report prints their relay calls per request
    (`non_buffered_calls`). Such a scenario at `WARN` or `FAIL` is measured
    a second time only when the first report's line for it ends with the
    note `the change of this scenario may come from when the response arrived`,
    which the report prints when the difference of those calls alone makes
    half of the `WARN` threshold or more ("Agent proxy scenarios in the
    comparison" in `docs/test/README.md`). Both runs are quoted, and the
    second replaces the first. In every other case, the `WARN` or `FAIL`
    goes to the owner without a second run.
  - A session does not merge a PR while the latest run of its `perf` job
    reports `FAIL` or `ERROR`, except for a `FAIL` that the owner accepted
    on the PR. `ci-ok` needs the job, so such a run also fails the
    required check; a `WARN` does not. For a `FAIL` that the owner
    accepted, the PR adds a line to `test/perf/accepted.txt` once the
    owner's acceptance is in a comment on the PR, and the comment names the
    run, the scenario and its change. The line has the condition
    `pull-request`, the base branch, the PR's number, the scenario and an
    allowance at or above the measured change of the judged number (for example
    `pull-request master 812 auth 7`). The run of that push shows the row
    as accepted and passes ("In CI" under "Performance comparison with
    callgrind" in `docs/test/README.md`).
- Before a tag. Each PR is compared only with its base, so changes that
  stay below `WARN` can add up. The check of "Before the tag" (see
  `docs/releases/README.md`) therefore also compares the commit that it
  checks with the tag where the range of the check starts: the head of
  the check PR, or the tip of the base branch when the check needs no PR.
  The base is that tag, and the head must contain the tip of its base
  branch, so update the branch of a check PR first. From a checkout of
  that commit (`<base>` is `master` or `next`):

  ```sh
  git fetch origin <base> --tags
  git merge-base --is-ancestor origin/<base> HEAD   # exits 1 when the branch is behind: update it first
  D=$HOME/ngx_mruby-perf   # any directory outside the checkout
  rm -rf "$D" && mkdir -p "$D/base" "$D/head"
  git archive <tag> | tar -x -C "$D/base"
  git archive HEAD | tar -x -C "$D/head"
  cd "$D/head" && sh test/perf/compare.sh "$D/base"
  ```

  The last line needs Linux and valgrind. On macOS, run this line in its
  place; it runs `compare.sh` in a Linux container with `$D` mounted at the
  same path:

  ```sh
  docker run --rm -v "$D:$D" -w "$D/head" -e D="$D" ubuntu:22.04 sh -c 'apt-get -qq update && DEBIAN_FRONTEND=noninteractive apt-get -qq install -y build-essential rake ruby bison git gperf wget ca-certificates zlib1g-dev libpcre3-dev libssl-dev valgrind >/dev/null && sh test/perf/compare.sh "$D/base"'
  ```

  The report is in `$D/head/build_perf/report.txt`. The measurement
  (`test/perf/`, the scenarios in `test/soak/`) comes from the head, so a
  tag from before the lane was added is measured as well. The check PR
  quotes the table as above (without a check PR, the PR that records the
  release in `docs/HANDOFF.md` on `next` does), and a `WARN` or `FAIL` there goes
  to the owner before the tag.
- Planned, not in place yet: a benchmark of the test nginx for throughput
  and latency (Pillar E and section 8 of `docs/proposals/v3-plan.md` on
  `next`). Where its results are recorded is decided when it is added.

## What public records hold

This repository is public. Its tracked files, commit messages, the titles,
bodies and comments of pull requests and issues, release notes and CI logs
are published, and copies of them remain after an edit or a deletion.

- They hold the content of the development only: what changed, why it is
  correct, and how it was checked (the commands and their results).
  Development can happen anywhere, and its environment is made again each
  time: a reader who judges or repeats a result needs the content and the
  reasons, nothing else.
- They never hold these three kinds of information:
  1. Secrets: keys, tokens, passwords, private keys, and strings that look
     like them, real or made up, in tests and samples too. A test makes the
     credentials that it uses at run time, and documentation writes a
     placeholder such as `<your API key>`. A prefix that code compares with
     (`sk-ant-oat`) holds no key and may be written.
  2. The developer's environment: absolute local paths (those that start
     with `~/` included), user and host names, internal addresses, the
     developer's machine and tools ("on my Mac", "in Docker Desktop"),
     where a tool keeps its settings, and the developer's time zone. The
     conditions that a result depends on are written instead: the CPU
     architecture, the OS or container image, and the versions ("in an
     ubuntu:22.04 container on linux/arm64"). Documentation for
     contributors may explain how to run a check on each OS.
  3. Information about people: e-mail addresses, quotes of conversations,
     who said or decided something, how the work was divided among those
     who did it (sessions, agents, take-overs, who continues), the keys,
     credits and billing used for the work, and the names of other
     projects that are not public. A decision is written as what was
     decided and why. A procedure may name a role (the owner gives the
     go-ahead for a release), but the role is not the reason why a rule is
     right.
- `.github/scripts/check_public_text.py` checks the lines that a pull
  request adds, the lines and the message of each of its commits, and its
  title and body against these rules. The workflow `public-text` runs it on every pull request that is
  ready for review, and again when the title or body is edited. Run it
  before marking a pull request ready (`python3
  .github/scripts/check_public_text.py origin/<base> HEAD --body-file <file
  with the body>`). When it reports a line, rewrite the line: no marker or
  setting turns a finding off. No later commit takes a line
  or a message out of the commit that holds it, so give the script the draft
  of a message before the commit (`--body-file <the draft>`). What only a
  commit holds is printed with the commit, and the next item says what to do
  with it. A secret there fails the check. A line of another kind does not:
  when its commit is pushed and stays, the PR names the commit without
  quoting the line.
- History is rewritten only for content that must not be seen outside: what
  the list above never allows, or details of a vulnerability that is not
  published. A later commit does not take it out of the history, so read the
  staged change and the message for it before each commit. When a commit has
  it all the same, do not push it, and revoke a secret at once. Before
  anything is rewritten,
  discuss with the owner, in private, whether a rewrite is right: what it
  protects, which records it loses, and whether another way is enough. After
  that, rewrite only the commits that need it, push with
  `--force-with-lease=<branch>:<the head that was read>` if they were
  pushed, and record in the PR that the history was rewritten because a
  commit held content that must not be public, and nothing more specific,
  whatever the content was: a record that leaves out its reason only for a
  vulnerability that is not published would point to it.
  For a file with a path of `test/forbidden_paths.txt` that one commit adds
  and a later one removes, `test/check_added_files.sh` fails only when the
  file holds such content or is of a kind that can hold it, or when it makes
  every later clone larger by more than a limit. Then ask the owner. It names
  any other such file and passes: leave the commits as they are.

## Review and merge

Every PR gets a review by an agent (or person) that did not write it, with
this checklist: the PR has one purpose, which its body states ("Branches and
pull requests"; this is not asked of a contributor's PR, a PR of Dependabot,
or a PR that merges one of `master` and `next` into the other); the change is inside the agreed scope (`docs/proposals/` on
`next`, an issue, or a fix with evidence); the code and tests are correct when read
against `src/` and, where it matters, the nginx source; a bug fix has its
regression test in a commit of its own before the fix commit, and the
reviewer has run the suite at both commits (failing, then passing, with
results matching what the author quoted); expectations assert
on real responses, not only on "not 500"; "How was this tested" in the PR
body quotes the local runs of the checks that the change touches (`sh
test/check_added_files.sh`, `python3 .github/scripts/check_public_text.py`,
and when `test/ci/changes.sh` gives `build`
`standard` or `full` the suite with the static and with the dynamic
module, under the sanitizers and under valgrind, with no sanitizer report
and every valgrind `ERROR SUMMARY` at 0 errors), with their commands, results and
the commit they ran on (see "Branches and pull requests" and "Build and
test"); the CI result on the head commit;
when an input of the measured binary changed, the local performance
comparison and the run of the `perf` job quoted in the PR body, and the
numbers that "Design principles" asks the reviewer to write;
compatibility notes in the PR body match the diff; a change of behavior that a
configuration, script or build can observe has an entry under "Behavior
changes: read before upgrading" in `docs/releases/<version>.md` with every
line of the template, and the same entry in Japanese in
`docs/releases/<version>.ja.md` (see "Who writes the entries, and when" in
`docs/releases/README.md`), and `docs/directives/`,
`docs/class_and_method/` or `docs/install/` describe the new behavior; a PR
that moves the pin of one of the owner's gems links the
gem's PR, which has its review and the suite results (see "Other
repositories"); nothing in the diff, the
commit messages or the PR text discloses an unpublished vulnerability or a
secret; and `docs/` is updated when a directive, Ruby method, build option or
the test harness changes. The reviewer posts the findings as a PR comment,
split into "must fix" (blocks the merge) and "should fix". A behavior change
of the PR without that entry, an entry of the PR that lacks a line of the
template, and an entry of the PR whose Japanese version is missing or says
something other than the English entry are each a "must fix" (which entries
count as the PR's own, also when the PR creates the Japanese file of an
earlier release file, is in "Who writes the entries, and when" in
`docs/releases/README.md`). A missing "New features", "Fixes" or "Build and
test changes" entry, and a missing or different Japanese version of one, are
a "should fix". The author fixes every "must fix" and asks for a re-review of
those items only.

A PR is merged, with a merge commit, when all of these hold:

1. The base branch follows the branch table of "Branches and pull requests".
2. Every CI check on the head commit passed (`ci-ok`, the check that the
   branch rules of `master` and `next` require) on the PR's latest run
   for that commit. When the base has moved since that run, the branch is
   updated and CI runs again only when both the PR and the base's new
   commits change `code` or `tests`: with `BASE_AT_RUN` the base commit
   of the run's merge ref (the first parent of `refs/pull/N/merge` at
   that time, which the `changes` job prints), the output of `sh
   test/ci/changes.sh BASE_AT_RUN origin/<base>` (the base's new files)
   and that of `sh test/ci/changes.sh "$(git merge-base origin/<base>
   HEAD)" HEAD` (the PR's own files) both give `code` or `tests` `true`
   (one of them in each output is enough, since the build runs the tests
   on the code). An overlap of `docs`, `site`, `examples` or `workflows`
   alone runs nothing again, because CI is not relied on for what runs
   locally: the checks of those categories are the author's local runs under "How was this
   tested" (`npm run check:ci` in `site/` of `next` for `docs`, `site`
   and `examples`, on `master` the checks of "The 2.x pages of the site"
   in `docs/test/README.md`, zizmor for `workflows`; "Build and test"),
   which a run
   on a moved base would only repeat, and on `next` the run of `site.yml`
   on the push of the merge builds and checks the merged tree before it
   deploys, and fails there instead of publishing (a push to `master`
   starts that run on `next` through `site-dispatch.yml`). A failure
   there is fixed by a PR of its own. The rulesets do not require an
   up-to-date branch, so this condition is the check. A run made green by
   skipping or disabling tests does not count. A run in which the
   `changes` job of `test.yml` skipped jobs that the PR's files do not
   need counts ("Which jobs a run starts" in `docs/test/README.md` has
   the table of what runs for which category).
3. The change is inside the agreed scope, or is a bug fix with the two-commit
   evidence described under "Writing tests", or changes documentation only.
   In every case, a change of behavior that a configuration, script or build
   can observe has an entry under "Behavior changes: read before upgrading"
   in `docs/releases/<version>.md` with every line of the template, the same
   entry in Japanese in `docs/releases/<version>.ja.md`, and the docs
   describe the new behavior.
4. The review above is recorded on the PR and no "must fix" item is open.
5. The scrub for secrets and unpublished vulnerability details passed.
6. The PR has no conflicts with its base.
7. The PR is marked ready for review (GitHub does not merge a draft).

The branch rules of `master` and `next` (and of `v2.x` once v3 is promoted)
require `ci-ok` on every pull request. A pull request of anyone but the owner
also needs the owner's approval: the ruleset `owner-approves` asks for one
from the owner of the code (`.github/CODEOWNERS`), and the administrator of
the repository is exempt from it. When the conditions hold, a session merges
with the owner's account: `gh pr merge <number> --merge --match-head-commit
<head commit>`. It does not use `--admin`, which passes over the required
`ci-ok`. Right before the merge, two things are read, and the merge is not
made without them:

- `gh pr checks <number>` lists `ci-ok` as `pass`. The exit status is not
  enough: the command also exits with 0 when no check has that name, as for
  a draft.
- `gh pr view <number> --json reviewDecision` does not give
  `CHANGES_REQUESTED`. `REVIEW_REQUIRED` is usual for a pull request that
  the exemption covers. GitHub grants the exemption to the account that
  merges, whoever opened the pull request, so for one that another person
  opened, the field must give `APPROVED`. A pull request of Dependabot needs
  no approval besides the review above.

If any condition cannot be met, the session says which one and why, and asks
the owner instead of merging.

## Branches and pull requests

| Branch | Role | Who changes it |
|---|---|---|
| `master` | 2.x line until v3 is promoted, then 3.x | PRs only; merged as described in "Review and merge" |
| `next` | v3 development (pre-release tags `vX.Y.Z-alpha.N`/`-beta.N`/`-rc.N`) | PRs only; merged as described in "Review and merge" |
| `v2.x` | 2.x maintenance; a copy of `master` until v3 is promoted | An administrator, right after each merge into `master`; after promotion, PRs merged as described in "Review and merge" |

The 2.x line (`master` until v3 is promoted, then `v2.x`) puts compatibility
first, so that an upgrade within 2.x keeps what configurations, scripts
and builds rely on. It takes stability fixes
(crashes, hangs, leaks, build fixes) and security fixes, and changes behavior
that a configuration, script or build can observe only as far as the fix of a
defect requires, with its entry under "Behavior changes: read before
upgrading". New behavior, API cleanups and features go to `next`.

Security comes before compatibility. A bundled component (mruby,
ngx_devel_kit, an mrbgem that ngx_mruby builds) with a published
vulnerability is updated, on every supported line, to a
maintained version that fixes it. Compatibility is no reason to keep the old
version, and neither is an analysis that ngx_mruby does not reach the defect:
which Ruby code the users run cannot be known. On the v2 line, the
incompatibilities that the update causes are defects of the update and are
fixed in ngx_mruby (as `mrbgems/mruby3-compat` does for mruby 4.1), without
bringing a fixed defect back. Only what cannot be restored goes to the
release notes as a behavior change.

- 2.x fixes: PR with base `master` until v3 is promoted (afterwards: base `v2.x`).
  A fix that also applies to v3 still goes to `master`; it reaches `next` when
  `master` is merged into `next`, so do not open a duplicate PR unless asked.
  After each merge into `master`, a PR merges `master` into `next`, so that
  the two lines do not drift apart.
- v3 work: PR with base `next`.
- Never push to `master` or `next` directly. Until v3 is promoted, `v2.x` is
  a copy of `master`: right after each merge into `master`, it is updated
  with `git fetch origin && git push origin origin/master:refs/heads/v2.x`
  and nothing else, so never commit to it or open PRs against it. Only
  administrators can update `v2.x` (the ruleset `v2x-update-by-admin`): a
  session that merges with their rights runs the command itself, and after a
  merge by anyone else an administrator does. The workflow `mirror-v2x.yml`
  runs on the push to `master`, waits for the update and fails when `v2.x`
  is not at the tip of `master` after ten minutes.
- Independent tasks and pull requests may progress in parallel. Assign one
  writer per worktree or disjoint file set, and track each PR's
  remaining checks, blocker and next action. Serialize dependent changes,
  conflicting edits and expensive checks that compete for the same resources.
  Split investigation, implementation and independent review when it reduces
  completion time; avoid duplicate work and idle handoffs. Parallel work does
  not relax the review or the merge conditions ("Review and merge"). Merge an eligible PR promptly.
- Topic branches: `claude/<topic>` (other tools: `<tool>/<topic>`).
  Backports to 2.x: `backport/v2.x/<topic>`.
- Never create branches named like tags (`v2.7.1`, `v3.0.0-rc.1`), and never
  create `next/*` or `v2.x/*` branches (they clash with the existing branch refs).
- Never move or delete a tag, and create one only as part of a release,
  which needs the owner's go-ahead each time (the last item of this section).
- A PR has one purpose. The "Summary" of its body starts with the purpose in
  one sentence: for whom something changes, and how. A change that works without the rest
  of the PR and is useful on its own goes into a PR of its own, also when it
  is in the same file or was found in the same review. What does not work in
  parts stays in one PR, and so do the code, its tests and the documentation
  that describes it, and the fix of a problem that the PR itself caused. When
  two purposes share a PR, its review can miss the one behind the other, and
  a revert takes both back. The number of lines decides nothing, and the
  number of PRs is not a goal. To part a branch that has grown, put each
  purpose on a new branch, and leave the old one as it is. A PR that merges
  `master` into `next`, or `next` into `master` at the promotion of v3, takes
  what the other branch has, and its purposes are not counted.
- A commit has one reason, is understood by itself and can be reverted alone.
  It holds the code, the tests and the documentation of that reason together.
  A PR can have several commits. Only what this file asks for separately goes
  into a commit of its own: the regression test before its fix ("Writing
  tests"), with later corrections after them, and vendored code ("Do not").
- Commit when a step works, when a try has failed, and when the plan changes,
  not once at the end. Work that is committed once at its end does not show
  what was tried and where it went wrong, and there is no going back to a
  state inside it. In a bug fix, the test is still the first commit and the
  fix the next one ("Writing tests"): a try that failed before the fix goes
  into the body of the commit with the fix.
- Each improvement is a PR of its own, not a commit beside others in one PR.
  The body of the PR says what effect was expected, and what changed, and
  how, when it was run, also when this differs from what was expected. When
  several come together, nobody can tell later which of them had the effect.
- Commits and PRs record what was done, in the order in which it was done.
  For a way that was tried and dropped, the body of the commit that comes
  after it says what was tried, what happened and why it was dropped, and the
  body of the PR repeats what its review needs. Changes and fixes go on top as new
  commits, and the base comes in by a merge. Once something is committed,
  do not tidy it up with an amend, a rebase, a reset or a force push, not
  even before the push: the commits that redo or correct something show how
  the work went and where its problems are. The only reason to rewrite
  history is content that must not be seen outside, and the owner agrees to
  it first ("What public records hold").
- The five items above are for the maintainers of this repository and their
  agents. They are not asked of other contributors, and neither is tidying
  up commits: the PR is merged with the history it came with, and what its
  commits and description leave out goes into the body of the merge commit.
  When a bug fix came without the two commits of "Writing tests", do not ask
  for other commits: ask the owner what evidence to use instead.
- `master` and `next` have every commit of every PR. `git log --first-parent
  <branch>` shows the merge of each PR without the commits of its branch. `git
  revert -m 1 <merge>` takes a whole PR back, and `git revert <commit>` one step
  of it. To bring back a PR that was taken back, revert the revert: a second
  merge of the same commits changes nothing.
- Agents open PRs and fill in every section of the PR template. A PR is a
  draft while its author's work is not finished: the implementation, or a
  verification that the template asks for, is still to do. A draft runs no
  CI: the workflows skip their jobs for a draft, and `test.yml` reports
  `ci-ok (draft)`, not `ci-ok`. Before marking the PR ready, the author
  runs the local checks that the change needs (the suite, `sh
  test/ci/changes_test.sh`, the site's checks, and what the template asks
  for) and quotes them under "How was this tested". Then the author marks
  the PR ready for review (`gh pr ready`), which starts the CI run and asks
  for the review; every later push to the head runs CI again, and
  cancels the run of the previous head. A PR is not kept as a draft
  because it waits for that review, and is not marked ready to see what CI
  says. Ready means handed to review, not approved and not allowed to
  merge: the conditions of "Review and merge" decide that. A PR that stays
  a draft says at the top of its body why (what is unfinished or not
  verified) and what ends the draft.
- CI is the final check in a clean environment. The checks that CI runs
  for a change are first run locally by the author, before the PR is
  marked ready, so that their failures are found locally: the suite with
  the static and with the dynamic module, the suite under
  AddressSanitizer and UndefinedBehaviorSanitizer, the suite under
  valgrind, the callgrind comparison (`sh test/perf/compare.sh`) with the
  check of the mock LLM that the `perf` job runs before it, the check of
  the added files (`sh test/check_added_files.sh`, the `files` job), the
  report of the heads of the GitHub gems (`bash test/gem_heads.sh`, the
  `gem-heads` workflow) when the change touches `build_config.rb`,
  `mrbgems/v2-build.rb`, a `README.md` or an `mrbgem.rake` of `mrbgems/`,
  `test/gem_heads.sh` or `.github/workflows/gem-heads.yml`, the checks of
  the 2.x pages of the site, the static analysis of the workflows and the
  check of the text that the PR publishes (`python3
  .github/scripts/check_public_text.py`, the `public-text` workflow; "What
  public records hold"). CI keeps for itself only what one machine does not hold and
  the checks kept in CI with their reason written here. What one machine
  does not hold: the other cells of the build matrix (nginx versions, link
  modes, `--with-openssl-src`, OpenSSL 1.1.1w built from source, and 3.5.10
  in one cell of the full matrix), the x86-64 runner and a clean
  environment; CI spreads the local checks to them. The checks kept in CI
  are two. CodeQL (the `codeql` job): the
  job uploads its results to GitHub's code scanning, and GitHub shows the
  new alerts on the changed lines in the PR; a local run would need the
  CodeQL bundle (about 550 MB), whose support for Linux on arm64 and for
  Apple Silicon is in beta (the system requirements of CodeQL), and
  CodeQL has not been run locally for this repository ("CodeQL" in
  `docs/test/README.md`). The auto-ssl case (`test/t/cases/auto_ssl.rb`),
  for a change that touches none of `mrbgems/auto-ssl/`, the `Nginx::SSL`
  code (`src/http/ngx_http_mruby_ssl.c`, `.h`) and `test/auto_ssl/`: the
  case needs the services that `test/auto_ssl/deps.sh` starts in Docker
  (Redis, two Pebble ACME servers, pebble-challtestsrv) and the
  dehydrated client that it downloads, and it skips without them, as in
  the local runs of the suite; every cell of CI starts them ("Testing the
  auto-ssl mrbgem" in `docs/test/README.md`). A change that touches one of
  those paths runs the case locally ("Build and test"). One check runs in
  CI although its author has run it locally, an exception to the rule
  below that what ran locally is not repeated in CI: the check of the text
  that the PR publishes (the `public-text` workflow). The title and the
  body of a PR are on GitHub, not in the commits, and change whenever they
  are edited, after the local run; the workflow reads them again on each
  edit. It adds a few tens of seconds, in a job of its own beside
  `test.yml`. CI on `next` also builds and deploys the site.
  The reasons for running the checks locally first: when CI is the first place where a check runs, its failure
  is found there, and every fix costs one more push and one more wait for
  CI; and when a run fails for a reason of the runner, only a local result
  of the same check tells whether the code is at fault. The sanitizers,
  valgrind and the comparison need Linux; on macOS they run in a Linux
  container ("Build and test"). When a check is to stay in CI and not
  run locally, its reason is written here, and the proposal to add it
  gives that reason (the end of this item). CI is not packed with so many checks that a
  run takes tens of minutes, and what ran locally is not repeated in CI
  beyond that spread and the exception of the published text above. So a PR to `next` runs no
  job of `site.yml`: the author runs `npm run check:ci` in `site/`, and
  `site.yml` runs on the push to `next`, where it builds, checks without a
  browser, deploys and checks the published site ("Site CI" in
  `docs/test/README.md` on `next`). In the same way, a PR to `master`
  runs no job of `site-v2.yml`: its author checks the 2.x pages locally
  ("The 2.x pages of the site" in `docs/test/README.md`), and the push to
  `master` starts `site.yml` on `next` through `site-dispatch.yml`, which
  builds `/v2/` from the new `master` before it deploys. The author runs
  the checks that the change touches locally before marking the PR ready
  (`sh test/check_added_files.sh` and `python3
  .github/scripts/check_public_text.py origin/<base> HEAD --body-file
  <the PR body>` for every PR; when `test/ci/changes.sh`
  gives `build` `standard` or `full`, the suite with the static and with
  the dynamic module, under the sanitizers and under valgrind, as the four
  cells of a code change run it, and the suite with the static module on
  the oldest nginx of the build matrix, which those cells do not run; the
  comparison when it gives `perf` `true`), and quotes the commands and their results under
  "How was this tested"; a check that can run locally is not left to CI
  ("Build and test" lists the local commands). The run of a ready PR runs
  the smallest set of jobs that the change needs ("Which jobs a run
  starts" in `docs/test/README.md`). A change of the code runs four cells
  of the build matrix, and every cell runs in the scheduled run and in the
  check before a release:
  four cells keep the run of a PR short, and the scheduled run and the
  check before a release still cover every combination. A change of the
  code or the tests runs nginx 1.31.11 with the static module, 1.30.9 with the
  dynamic module, the sanitizer cell and the cell under valgrind; every
  cell runs in the nightly run, on the push of a tag, before a tag on the
  tip of the base (the check PR's label `full-matrix`, or "Run workflow"
  on the base when the check needs no PR; "Before the tag" in
  `docs/releases/README.md`) and on "Run workflow" without the
  input `base`. The run finishes in about
  fifteen minutes, not in tens of minutes: on
  2026-10-31, a cell of the build matrix took 6 to 14 minutes and the run
  of `test.yml` with the whole matrix 15 minutes ("Required status check"
  in `docs/test/README.md`). A proposal to add a check to CI says whether it
  can run locally, why CI needs it, and how many minutes it adds to the
  run.
- The PR body says which commits each result stands for: for the runs
  under "How was this tested", the commit they ran on; for the CI run that
  condition 2 of "Review and merge" counts, the head commit and the base
  commit of its merge ref. A job that a run skipped passed nothing, except
  where "Which jobs a run starts" in `docs/test/README.md` says that
  `ci-ok` passes the skip. Which jobs a run starts depends on the kind of
  files that the PR changes, as `test/ci/changes.sh` classifies them (the
  table in "Which jobs a run starts"): a check that the change cannot
  affect is not run for the sake of it. When the base moves, the session
  that holds the PR says, by condition 2 of "Review and merge", whether
  the run still counts.
- A PR that changes behavior a configuration, script or build can observe (a
  bug fix, a raised build requirement and a change of the bundled mruby or
  default mrbgems included; see `docs/releases/README.md` for what counts)
  adds its entry under "Behavior changes: read before upgrading" in
  `docs/releases/<version>.md`, in the same PR: before, now, why it changed,
  what is affected, what to do. The same PR adds the entry in Japanese to
  `docs/releases/<version>.ja.md`, and creates that file by translating the
  whole English file if the release has none yet (see "Who writes the
  entries, and when" in `docs/releases/README.md`). Users have built on the
  old behavior, so the new release must warn them.
- Agents never move or delete tags, and create a tag only as part of a
  release (`gh release create` creates it). A session publishes a
  release, and with it the tag, after the owner, asked by the session,
  has given the go-ahead for that release, once the check of "Before the
  tag" is done (its PR merged, when it needs one) and, for a security fix,
  the fix is merged from the advisory's private fork. That merge and the
  publication of an advisory need the owner's go-ahead too, a separate one
  for each. The go-ahead is a decision, because each operation makes
  something public; the operation itself is the session's, on the page of
  the advisory as well ("Security fixes" in `docs/releases/README.md`,
  which also says what happens without a browser that is signed in to
  GitHub). Without the go-ahead, agents neither merge such a fix nor
  publish an advisory. Before a
  tag, the session checks the
  release notes against every PR merged since the previous release, in a
  PR when something needs a correction (see "Before the tag" in
  `docs/releases/README.md`), compares the performance with that release
  (see "Design principles"), and runs every cell of the build matrix on
  the tip of the base.

### Other repositories

Sessions may change the mrbgem repositories that the owner maintains
(`matsumotory/mruby-*`), mruby-uname included, so that what ngx_mruby
needs from such a gem is changed in the gem itself, under the procedure
below, instead of being worked around in ngx_mruby.

An owner-maintained gem is updated when that resolves compatibility, rather
than removed from a build, so that the configurations and scripts that use
it keep working. Removal is acceptable when an underlying library is no
longer maintained.

Except for mruby itself (below), the gems and libraries that the owner
does not maintain (such as mattn/mruby-onig-regexp and mattn/mruby-json)
get no pull requests from sessions. When ngx_mruby needs a fix in such a
gem, the fix goes into a copy of the gem under `mrbgems/`, which the build
uses in place of the upstream repository, through a pull request here;
the copy's `README.md` says where it comes from and what this repository
changed. Whether such an upstream is maintained is not known, and the
copy lets ngx_mruby fix a defect when it decides to and in the release
that it chooses. The default build of `master` has every such gem as a
copy, so that a version builds the same gems on every day. mruby itself
(mruby/mruby) gets a pull request only for the fix of a serious defect, and
the session asks the owner, for each fix, whether to offer it; until a
release of mruby has the fix, it stays in `mruby/` as the exceptions under
"Do not" allow.

The rest of this subsection is the procedure for changes of the owner's
gems. It names the branches as they are until v3 is promoted, as the
branch table does; step 4 of "Promoting v3 to master" in
`docs/DEVELOPMENT.md` rewrites both. Each branch has the commits of the gems
that its default build clones: `master` in the list of
`mrbgems/v2-build.rb`, `next` in `build_config.rb.lock`. So a merge into a
gem's `master` branch reaches a build of either branch only with a PR here
that moves the commit, and reaches users with the release that has this PR. A
released tag keeps its commits, from v2.8.4 on: a source build of a tag up to
v2.8.3 still takes the head of the gem's `master` branch on the day of the
build. The 2.x policy therefore applies to a merge into that branch as to a PR
here.

- Each change is a PR on the gem's repository, from a branch of that
  repository to its default branch. An agent that did not write it reviews
  it with the checklist of "Review and merge", as far as it applies, and
  posts the findings on that PR.
- Before the merge, the author runs ngx_mruby's suite (`sh test.sh`) on a
  checkout of `master` and on one of `next`, each with the gem at the head
  commit of the gem's PR, and quotes both results on the gem's PR, with the
  command, the nginx version and the commits of ngx_mruby and of the gem. To
  build a gem at a commit, write the commit into the list of
  `mrbgems/v2-build.rb` on `master`, and on `next` add
  `checksum_hash: '<commit>'` to each `conf.gem github: 'matsumotory/<gem>'`
  line of `build_config.rb` (local edits, not committed), and remove
  `mruby/build` first. On `next`, the build
  also rewrites the committed `build_config.rb.lock`: restore both files
  afterwards with `git checkout -- build_config.rb build_config.rb.lock`. A
  gem that the default build leaves out has no such line (its line is
  commented out, or there is none): enable it in
  the same local edit for the run and say so with the quoted results, or
  quote the gem's own tests and name the later PR that enables it, whose
  suite runs then cover it. The gem's own tests run as well where it has
  them. Most of these gems have no CI of their own, and mruby-userdata has
  no tests, so ngx_mruby's suite is the evidence that counts.
- The change keeps the behavior that a configuration, script or build of
  2.x observes, unless it fixes a defect. A change that is not a defect fix,
  such as a new method, an API change or a cleanup, is not merged into the
  gem's `master` branch, from which `master` here takes its commits: the 2.x
  policy sends such changes to `next`, so the session asks the owner.
- The gem's PR is merged, with a merge commit, when all of these hold: the review is recorded on the gem's PR and no "must fix"
  item is open; both suite results are for the PR's current head commit,
  which is up to date with the gem's default branch, and pass; nothing in the
  gem's PR discloses an unpublished vulnerability or a secret; and the PR has no
  conflicts. If any of these cannot be met, the session asks the owner
  instead of merging.
- The ruleset `protected-master` of mruby-redis, mruby-vedis,
  mruby-localmemcache, mruby-simplehttp and mruby-httprequest lets their
  `master` change only through a PR with one approval, and refuses a force
  push and a deletion. An administrator can pass over the approval in a PR
  only.
- Afterwards, a PR to `master` moves the gem's commit in
  `mrbgems/v2-build.rb`, and a PR to `next` moves its pin in
  `build_config.rb.lock`, each to the merge commit on the gem's default
  branch. The PR to `master` has the entries of the release notes for what the
  gem changes, as a PR that changes `src/` has them: a behavior change under
  "Behavior changes: read before upgrading", other fixes and build changes in
  their sections (`docs/releases/README.md`), each with a link to the gem's
  PR. The change reaches users with this PR, not with the merge in the gem.
  The `perf` job measures both. "Moving a gem of the default build" in
  `docs/DEVELOPMENT.md` has the steps on `master`.
- A possible vulnerability in a gem goes to the security process of
  `SECURITY.md`, as "Security" below says, not into a PR on the gem. For
  other defects, do not rewrite a patch from private material into a gem:
  derive the fix from the symptom (the failing build, test or output).

## Session handoff

The information about the work that may be public is kept in the
repository, so that the work can be continued from the repository alone.
"What public records hold" above says what such records may hold.

How it is kept:

- `docs/HANDOFF.md` on `next` records the state of the work as it is now,
  and nothing older: the heads of the branches, the latest release of each
  line, the open PRs, the work in progress, and the queue: what is ready to
  start, and what waits and for what. The heads and the PRs are a snapshot as of
  the date in its heading; check them with `git` and `gh` before you act on
  them.
- What is finished leaves the file in the PR that finishes it: an item of
  the queue, the work in progress, the PRs that are merged. A new release
  replaces the one before it on its line. The check before its tag is in the
  body of a PR ("Before the tag" in `docs/releases/README.md`). The PRs, the
  release notes and `git log` keep the history. A file that keeps it as
  well grows until nobody can read it before the work starts (it had
  460 KB on 2027-01-01), and PRs that all add to it conflict with each
  other.
- A PR with base `next` updates the file in the same PR when it starts,
  changes or finishes an item of the queue or the work in progress. A PR
  that does neither leaves the file alone: its own merge and the new heads
  are in `git` and `gh`, and are written down with the next change of the
  file. A PR with base `master` cannot update it, because the file is
  only on `next`: after the merge, the session that merged it makes such a
  change in a small PR to `next`, or in the merge of `master` into `next` if
  that comes first. A release is recorded in the same way by the first
  session that finds its tag missing from the file.
- Every document says what holds now: the specification, a proposal in progress,
  what waits and for what, and the results of a measurement or an evaluation.
  A reason that still holds stays with it, in a sentence or two.
  How the document came to be is in the commits, the PRs and `git log`: when it
  was changed and by whom, what it said before, which PR did it. A longer story
  that a reader still has to have goes into an archived proposal or a record of
  its own that the document links, not into a file that is read before the work
  starts. A
  date or a number stays where it is content: the day on which a source was
  read or something was measured, the version from which something works, and
  what the release notes, the advisories and the migration guide tell a user.
- A decision is written, as what holds and why, in the document that
  it concerns, by the PR that carries it out: this file, the plan
  (`docs/proposals/v3-plan.md` on `next`), a guide, or `site/DESIGN.md` on
  `next`. A decision that no PR can write there yet is an item of the queue,
  which names that place. It
  holds over an older text here until a PR writes it here, but only when
  the item records an adopted decision, its date, scope, rationale and
  constraints, and the older rule it replaces; the PR that writes it
  removes the item. Link public evidence when
  available. Label proposals separately; a proposal changes no rule.
- The proposals of `docs/proposals/` are on `next` only, and their rules
  are in "Proposals" of `AGENTS.md` on `next`. Their weekly report runs
  from the copy of `.github/workflows/proposals.yml` on `master`, the
  default branch, which checks out `next`
  ([Proposals](docs/test/README.md#proposals) in `docs/test/README.md`).
- It never holds unpublished vulnerabilities, the ids of advisories that
  are not published, names of private branches, files from outside the
  repository, or which release or work carries the fix of a vulnerability
  that is not published. A published advisory, its id and the release
  that fixed it may be named, as the release notes name them.
- There is no copy on `master`. From a checkout of `master`, read it with
  `git fetch origin next` and `git show origin/next:docs/HANDOFF.md`.
- Before work on an open PR stops, its state is checked and written
  down: whether the PR is a draft or ready, and why; the head commit; the
  CI result with the head and base commits it stands for; the review items
  still open; what is done, what is left and the next step; and that the
  work stopped at that head, so that the record shows that nobody is
  pushing to the branch. Who continues is not written. The top of the PR body (its "State"
  paragraph or the dated checkpoint comment that "Continuing shared work"
  in `docs/DEVELOPMENT.md` asks for) says this state. `docs/HANDOFF.md`
  says the same when the PR belongs to an item of its queue or to the work
  in progress. Text that the state has left behind (a "WIP"
  paragraph, "the comparison is not finished", "keep as a draft for X") is
  rewritten in the same change. The work continues from the state in the
  final diff and the recorded results, not from the names of earlier WIP
  commits; rewriting the branch's history is not how the record is fixed,
  an ordinary commit is.
- A tool's own instructions for this repository (`CLAUDE.md` for Claude
  Code, and the like) add conventions of that tool, such as where it keeps
  worktrees and temporary files. What a draft and ready mean, what a CI
  result stands for, and what a handover records are decided here and in
  "Required status check" of `docs/test/README.md`; a tool's file that
  says otherwise is corrected.
- These records are shared by human, Claude and Codex sessions. A tool's
  memory may help locate evidence, but is not the source of the current
  scope, decisions or validation. Use the repository and the PR, following
  [Continuing shared work](docs/DEVELOPMENT.md#continuing-shared-work).
- At the start or resumption of work, check the current branch heads, open
  PRs and their latest comments before starting a queue item. Before
  continuing work that was started elsewhere, confirm from the latest
  checkpoint of the PR that the work stopped at the branch's current head,
  and preserve the previous worktree and uncommitted changes. One
  writer owns each task worktree; independent reviewers read it without
  changing it. Before pushing to a branch that another writer has pushed
  to, fetch it, and push without force: git refuses the push when the
  branch has commits that yours does not have, instead of overwriting them;
  then read the new head and merge it into your branch.
- Keep the PR body current when its head, scope or verification changes.
  Before work on the PR stops, leave a dated checkpoint in the PR
  with the head and base, completed work, commands and results tied to
  commits, checks still running or not run, unresolved decisions or
  blockers, and the next concrete step. Link to existing review/CI evidence
  instead of copying raw logs. Update HANDOFF as above when its queue or
  the work in progress changes; do not make another private handoff file the only record.
- Working documents and handoffs, public or private, state intent, rationale,
  technical constraints and decisions. Do not quote conversations or use
  attribution to justify a conclusion; assess its meaning against the evidence.
- Public records summarize the decision and technical requirements; they
  never copy private conversation text, message identifiers, personal
  environment details or internal circumstances. This applies to commit
  messages, PR and issue text, comments, HANDOFF and other documentation
  (recording policy, 2026-11-02). Distinguish adopted decisions from
  proposals. Do not rewrite existing public git history without
  an explicit decision; report any sensitive historical content privately.
- Public checkpoints use repository-relative paths and public commit/PR/run
  links. Do not commit private conversation logs, absolute local paths,
  personal reference images, credentials or scratch outputs. Keep local
  work records outside the checkout or under narrowly ignored directories;
  inspect ignored, untracked, tracked and staged files before committing.
  An ignore rule does not remove a tracked file. An interruption does not
  justify deleting another session's files, rewriting history or changing
  tests to make a check green.

## Build and test

Requirements are listed in `docs/install/` (C compiler, `make`, `bison`, `git`,
Ruby with `rake`, OpenSSL). nginx also needs the PCRE and zlib development
headers, and `test.sh` uses `wget` and the `openssl` command. mruby is built with
`rake`: if it is not on `PATH` because Ruby is managed by a version manager
(rbenv, asdf, ...), put that Ruby's `bin` directory on `PATH` first.

```sh
sh test.sh                          # full run: fetch nginx (version in ./nginx_version), configure, build, test
ONLY_BUILD_NGX_MRUBY=1 sh test.sh   # fast loop: skip fetch/configure, rebuild changed sources, re-run tests
BUILD_DYNAMIC_MODULE=1 sh test.sh   # build as a dynamic module (uses build_dynamic/ instead of build/)
NGINX_RUNNER=valgrind sh test.sh   # run nginx under valgrind (NGINX_HEATTIME, 60 s by default, bounds each wait of test.sh for ports and for nginx); the options of CI are in docs/test/README.md
                                    # the sanitizer build: "Running the tests under AddressSanitizer and UndefinedBehaviorSanitizer" in docs/test/README.md
sh test/perf/compare.sh BASE_DIR    # callgrind Ir per request, BASE_DIR vs this checkout (Linux, valgrind; builds in build_perf/, ports 12370-12372)
ruby test/soak/mock_llm_test.rb     # the check of the mock LLM that the perf job runs before the comparison (CRuby, no nginx)
sh test/check_added_files.sh origin/<base> HEAD   # the files job: no added file that does not belong in the repository (commit first)
python3 .github/scripts/check_public_text.py origin/<base> HEAD --body-file <the PR body>   # the public-text workflow: "What public records hold" (commit first)
```

- Run these before a PR is marked ready: CI is the final check in a clean
  environment that spreads the local checks to other cells and to the
  x86-64 runner, and is not the place where a change is first tested (see
  "Branches and pull requests"). Run the local commands of the checks that
  the change touches: `sh test/check_added_files.sh` against the base for
  every PR ("Files that do not belong in the repository" in
  `docs/test/README.md`); `python3 .github/scripts/check_public_text.py
  origin/<base> HEAD --body-file <the PR body>` for every PR, with the
  title as well (`--title-file`) when it is written in a file ("Public
  text" in `docs/test/README.md`); when `test/ci/changes.sh` gives `build`
  `standard` or `full`, the suite with the static module and with
  `BUILD_DYNAMIC_MODULE=1`, the suite under AddressSanitizer and
  UndefinedBehaviorSanitizer and the suite under valgrind with the
  options of CI ("Running the tests under AddressSanitizer and
  UndefinedBehaviorSanitizer" and "valgrind in CI" in
  `docs/test/README.md`), as the four cells of a code change run them, a
  change of the tests alone included, and the suite with the static
  module on the oldest nginx of the build matrix; `sh test/perf/compare.sh` and `ruby
  test/soak/mock_llm_test.rb` when it gives `perf` `true`; `sh
  test/ci/changes_test.sh` for `test/ci/`, the checks of the 2.x pages
  for `docs/` ("The 2.x pages of the site" in `docs/test/README.md`),
  zizmor for `.github/` ("Static analysis of the workflows" there), and
  `bash test/gem_heads.sh`
  (with `gh` and a token; "Heads of the GitHub gems" in
  `docs/test/README.md`) when the change touches `build_config.rb`,
  `mrbgems/v2-build.rb`, a `README.md` or an `mrbgem.rake` of `mrbgems/`,
  `test/gem_heads.sh` or `.github/workflows/gem-heads.yml`, and `sh
  test/gem_commits_test.sh` ("Testing the versions of the gems" there), which
  no CI job runs, when it touches `mrbgems/v2-build.rb` or updates `mruby/`,
  and `sh test/check_added_files_test.sh` ("Files that do not belong in the
  repository" there), which no CI job runs either, when it touches
  `test/check_added_files.sh`, `test/forbidden_paths.txt` or
  `.github/scripts/check_public_text.py`.
  The oldest
  nginx of the build matrix is the oldest version of the list
  `NGINX_VERSION` of `full_matrix` in `.github/workflows/test.yml` (now
  1.26.3). The four cells of a PR do not include it; only the nightly run
  and the runs of every cell do. nginx accepts different configurations
  and behaves differently in different versions (before 1.27.1, it
  refuses a stream `server` without a content handler), and a test
  configuration under `test/conf/`, a case that writes its own
  configuration (under `test/t/cases/`, for example) and a change of the
  code can each depend on the version, so this run is not limited to some
  paths: without it, such a difference would first fail in the run of
  every cell before a tag. "Which jobs a run starts" in
  `docs/test/README.md` says how to switch the version.
  `docs/test/README.md` describes each of them. CodeQL, and the auto-ssl
  case for a change outside its paths, are not run locally ("Branches and
  pull requests" gives the reasons). The docker forms build
  against the OpenSSL of Ubuntu 22.04 and do not start the services of
  the auto-ssl case, which the cells of CI cover; a change of
  `mrbgems/auto-ssl/`, of the `Nginx::SSL` code
  (`src/http/ngx_http_mruby_ssl.c`, `.h`) or of `test/auto_ssl/` also runs
  that case locally with its services ("Testing the auto-ssl mrbgem" in
  `docs/test/README.md`). The sanitizers, valgrind
  and the comparison need Linux: on macOS, run them in a Linux container,
  as the docker form of "Before a tag" above does for the comparison;
  `docs/test/README.md` has the docker form of each. Each sanitizer or
  valgrind run builds in a checkout of its own (for example a `git
  archive` of the head), because the flags of one build do not rebuild
  mruby for another. A container has ports of its own, but these runs
  load the machine for minutes and the waits of `test.sh` are bounded:
  run them one after another, and not while another `test.sh` or
  comparison runs on the same machine. When a check of this list could
  not run for a PR, the PR says what was tried and why it did not run.
  Before pushing, match the changed paths against the triggers and jobs of
  every applicable workflow, including workflows other than `test.yml`.
  Record the corresponding local commands and results in the PR, and explain
  any checks that require the remote environment.
- The first full run takes a few minutes (it clones mrbgems from GitHub at the
  commits of `mrbgems/v2-build.rb` and builds mruby and nginx). After that, use
  `ONLY_BUILD_NGX_MRUBY=1`.
- `ONLY_BUILD_NGX_MRUBY=1` reuses the last configure. After changing
  `BUILD_DYNAMIC_MODULE`, configure options or `nginx_version`, nginx has to be
  configured again: "Testing" in `docs/test/README.md` says when a full run does
  that and what to remove first.
- Extra arguments to `test.sh` are passed to `./configure`
  (for example `sh test.sh --with-openssl-src=/path/to/openssl`).
- Headers in `src/` are not make dependencies: after editing a `.h`, `touch` the
  `.c` files that include it. The one header that is a dependency of every
  object of the addons (ngx_mruby and ngx_devel_kit) is `mruby/presym/id.h`,
  which the build of mruby writes again when its symbols change
  (`config.in`): a build directory configured before that dependency was
  added gets it when nginx is configured again ("Testing" in
  `docs/test/README.md`). After a change of a header under
  `mruby/include/`, one that a merge or a switch of the branch brings in
  included, run `rm -rf mruby/build` before the next build in a git
  worktree: objects that were compiled with another `struct mrb_state` make
  nginx end with a segmentation fault when it starts.
- `test.sh` adds `-DMRB_GC_STRESS` to `NGX_MRUBY_CFLAGS`. An existing mruby build is
  not rebuilt when only these flags change; use a separate worktree/checkout for
  sanitizer builds.
- Results: the test runner exits non-zero on a failed assertion. nginx logs are in
  `build/nginx/logs/` (`build_dynamic/nginx/logs/` for dynamic builds);
  `error.log` is at debug level. valgrind errors do **not** change the exit status
  of `test.sh`: run valgrind with the options of CI and read the `ERROR SUMMARY`
  line of its log yourself. In CI, the step "Check the valgrind reports" fails a
  cell on that line: one cell runs under valgrind on the pull requests whose
  run starts the build matrix, and every
  cell except the sanitizer cell in the nightly run ("valgrind in CI" in `docs/test/README.md` has the options,
  what counts as an error and the suppressions).
- `test.sh` listens on fixed ports (18080-18093, 18096, 18099-18106, 18109-18131,
  18133-18139, 18141, 18143-18159, 18171-18174, 18187, 18190-18192, 18201-18206, 18210-18212, 18220, 18235-18236, 18238, 18240-18242, 18244-18250, 18255, 18258-18269, 18273, 18275-18276, 18280, 18290-18293, 18295, 18299-18301, 18303-18305, 18310-18317, 18319-18349, 18351-18357, 18360-18384, 18392-18399, 12345-12359,
  12363-12365, 12368-12369, 12374-12378, 12383-12397; 18116, 12357 and 12385-12388 belong to the second nginx that
  `test/t/cases/_second_instance.rb` starts (12357 also to the mode
  `stream_init` of `test/t/cases/_workers.rb`, at another time), 12393-12396 to the independent nginx
  and upstreams of `test/t/cases/_udp_wait_session.rb` and
  `test/t/cases/_udp_wait_reload.rb`, 18202 to 18204 to the nginx
  of `test/t/cases/_upstream_notify.rb` (18204 also to the upstream of the mode
  `upstream_exiting` of `test/t/cases/_workers.rb`, at another time), 18244 to the client server of
  `test/conf/conf.d/cert_verify.conf`, 18245 to 18247 and 18249 to 18250 to the
  TLS origins that `test/t/cases/_cert_verify.rb` starts (18245 to 18247 as
  openssl s_server, 18249 as a TLS server in that script that closes gracefully
  and 18250 as one that closes without a close_notify), 18248 to the
  server of `test/conf/conf.d/polarssl_crypto.conf`, 18269 to the TLS origin that
  `test/t/cases/_polarssl_ssl_read_limit.rb` starts in that script for the
  server of `test/conf/conf.d/110-polarssl-ssl-read-limit.conf` (18268), 18205 to the nginx and 18206 to the
  mock upstream of `test/t/cases/_upstream_earlyresp.rb`, 18275 to the mock
  upstream that `test/t/cases/_sub_request_body.rb` starts for the server of
  `test/conf/conf.d/111-async-sub-request-body.conf` (18273), 18158 to the nginx that
  `test/t/cases/config_hooks.rb` starts, 18241 to the `nginx -t` of
  `test/t/cases/mruby3_compat.rb`, 18173 and 18174 to the nginx that
  `test/t/cases/auto_ssl.rb` starts, 18303 and 18304 to the nginx and the
  upstream that `test/t/cases/_filter_redirect.rb` starts, 18319 to the raw
  upstream of `test/t/cases/_response_framing_client.rb` and the FastCGI, uwsgi
  and SCGI server of `test/t/cases/_output_filter_range_client.rb`, 18341 and 18342 to the
  upstream servers of `test/t/cases/_upstream_server_request.rb`, 18351 and 18352
  to those of `test/t/cases/_upstream_server_session.rb`, 18369 to the nginx with
  a master process that `test/t/cases/_workers.rb` starts, 18370 to 18379 to the
  nginx that the cases with `test/t/cases/_private_nginx.rb` start and to the
  servers of `test/t/cases/_upstream_resolve.rb` (18372 is a UDP port, and
  nothing listens on 18344 and 18375, the ports of two upstreams), 18397 to the
  server that `test/t/cases/_simplehttp_messages.rb` starts, 12399 to a test in
  `test/t/ngx_mruby.rb`; with the services of `test/auto_ssl/deps.sh`, also
  6379, 8053, 8055, 14000, 14001, 15000 and 15001, see "Testing the auto-ssl mrbgem" in
  `docs/test/README.md`). Run only one `test.sh` per machine at a time: a
  second run fails when it finds the ports taken. `test.sh` stops only the
  nginx that it started, by its pid, and at the start the nginx that an
  earlier run in the same build directory left running (the pid in
  `logs/nginx.pid`); it never stops a process by its name. See "Stopping
  nginx" in `docs/test/README.md`.
- `test/perf/compare.sh` builds the base and the head in `build_perf/` (it does not
  touch the `test.sh` build), listens on 12370 and 12371, and starts the mock LLM
  upstream (`test/soak/mock_llm.rb`) on 12372 for the agent proxy scenarios
  (`PERF_PORT_BASE` moves all three). It stops only the processes it started.
  Both it and `test.sh` load the machine for minutes and the waits of
  `test.sh` are bounded, so do not run both at the same time on one
  machine. It needs valgrind's `callgrind_control` and `vgdb`: on macOS, run it
  in a Linux container. See "Performance comparison with callgrind" in
  `docs/test/README.md`.

### When nginx.org is unreachable

`test.sh` downloads `https://nginx.org/download/nginx-X.Y.Z.tar.gz` with
`fetch_source.sh`, which checks its SHA-256, only if `build/nginx-X.Y.Z` does
not exist. Pre-populate it from the nginx GitHub tag;
the Makefile handles git checkouts (which have `auto/configure` instead of `configure`):

```sh
. ./nginx_version
git clone --depth 1 --branch release-${NGINX_SRC_MAJOR}.${NGINX_SRC_MINOR}.${NGINX_SRC_PATCH} \
  https://github.com/nginx/nginx build/${NGINX_SRC_VER}    # build_dynamic/... for BUILD_DYNAMIC_MODULE
sh test.sh
```

## Writing tests

- Prefer a fragment and a case file of their own: a `server {}` in
  `test/conf/conf.d/<name>.conf` (stream: `test/conf/conf.d/stream/`) on a
  port of its own, scripts in
  `test/html/`, and assertions in `test/t/cases/<name>.rb` (see
  `docs/test/README.md`). A case of `master` reaches `next` by the merge,
  so take a port that is free on both branches (`git grep` the number on
  `origin/master` and on `origin/next`), from 18080 to 18399 for HTTP and
  from 12345 to 12399 for stream, the ranges that `TEST_SH_PORT_OFFSET`
  moves on `next`; ports below 18110 are allowed. When no port is free on
  both branches, do not widen the ranges: add a `location` to the `server {}`
  of an existing fragment, or a `server {}` with a `server_name` of its own on
  the port of one; for stream, add a mode to
  `test/t/cases/_second_instance.rb` on port 12357 ("Add a test as a fragment
  and a case file" in `docs/test/README.md`). Edit `test/conf/nginx.conf` and
  `test/t/ngx_mruby.rb` only for tests that need the main server.
- A bug fix comes as two commits: the first adds the regression test and
  nothing else, the second adds the fix.
  - The author runs the suite at each commit (it fails at the first because
    of the new test and nothing else, and passes at the second) and quotes
    both results in the PR body, with the command and the nginx version. The reviewer checks out each commit and repeats
    the two runs. A test that is only shown failing on the base branch in
    prose, or that lands in the same commit as the fix, does not count.
  - For a bug that only valgrind or a sanitizer reports (a leak, an
    undefined-behavior report), "fails" means the report in
    `build/nginx/logs/error.log` or the valgrind output that the new test
    provokes (quote it; see `docs/test/README.md`). Sanitizer builds need a
    checkout of their own.
  - When switching between the two commits, touch the `.c` files that
    include a changed header before building: headers in `src/` are not
    make dependencies, so an unchanged `.c` is not rebuilt otherwise.
  - The merge commit keeps the red first commit in the history, so
    `git bisect` needs `git bisect skip` on it. With a good and a bad commit
    of `master` or `next`, `git bisect start --first-parent` steps from merge
    to merge and does not meet it.
  - When no harness test can express the bug (build, CI or packaging
    problems), say so in the PR and ask the owner what evidence to use
    instead.
- Assert on the actual response (body, headers, status), not only on "not 500".
- Do not change existing expectations, or remove or skip tests, without the
  owner's approval. If an expectation looks wrong, say so in the PR instead.
- Do not shorten the `Nginx::Stream::Async.sleep 3000` of the 12352 server in
  `test/conf/nginx.stream.conf` or the `sleep 0.3` in `test/t/issue-268-test.rb`:
  these delays are what those tests exercise.
- The main test server (port 18080) has server-level handlers
  (`mruby_set_code`, `mruby_server_rewrite_handler_code`,
  `mruby_post_read_handler_code`) that run for all of its locations. Tests of
  phase or return-code behavior may need their own `server {}`.

## Do not

- Edit `mruby/` or `dependence/ngx_devel_kit/` by hand, except as listed
  below. They are vendored with
  git subtree and updated only with `./update-mruby-subtree [ref]` and
  `./update-devkit-subtree [ref]` (see `docs/DEVELOPMENT.md`), in a PR of their own.
  The Prism sources under `mruby/mrbgems/mruby-compiler/lib/prism`, which
  mruby's tree has as a submodule, are vendored only with
  `./vendor-mruby-prism`, right after the merge commit of an mruby update.
  - The one exception is the nginx complex value end code that the vendored
    ngx_devel_kit carries in `src/ndk_rewrite.c` and `src/ndk_rewrite.h`
    (`ndk_http_rewrite_value`), guarded by
    `NDK_HAVE_HTTP_SCRIPT_COMPLEX_VALUE_END_CODE`. nginx 1.31.3 and 1.30.4
    expect a module that reuses `ngx_http_script_complex_value_code` to append
    `ngx_http_script_complex_value_end_code`; without it, evaluating the value
    either ends the worker or leaves the request without a response, depending
    on the memory layout. The bundled NDK on `master` is 0.2.15; the patch
    is the same as the one pkg-oss carries on NDK 0.3.4, applied here to
    0.2.15, and `docs/releases/v2.7.19.md` records it. Keep it as a
    minimal, guarded diff so a resync with `./update-devkit-subtree` preserves
    it, and drop it (let the resync overwrite it) once upstream ngx_devel_kit
    ships the fix.
  - The other exceptions are changes of mruby, under `mruby/`. Each is a
    commit of mruby/mruby that upstream has published, applied as it is,
    with the tests that it changes (`git apply --directory=mruby`), in a
    commit of its own that names the upstream commit, or a change of this
    repository (the last two entries of this list). Each upstream commit is
    in this list with the files, the commit and the reason, and goes away at
    the next update of `mruby/` to a release of mruby that has it:
    `./update-mruby-subtree` replaces the tree, and the update removes the
    entry. Before that update, check which of the upstream commits of the
    list the release has, and apply again the ones that it does not have,
    and the changes of this repository.
    - `mrbgems/mruby-array-ext/src/array.c` and
      `mrbgems/mruby-array-ext/test/array.rb`: mruby/mruby d26567b5af
      ("mruby-array-ext: let Array#fill ranges reach past the end"). mruby
      4.1.1 cuts the Range of `Array#fill` at the end of the Array, so
      `[].fill(0, 0..4)` gives `[]` and `[1].fill(0, 2..3)` raises
      `ArgumentError`; mruby 3.3.0 and Ruby grow the Array.
    - `mrbgems/mruby-compiler/src/codegen.c` and `test/t/ensure.rb`:
      mruby/mruby 5935ee7950 ("mruby-compiler: give a begin without rescue
      no rescue entry", mruby/mruby#7883). mruby 4.1.1 gives a `begin`
      without `rescue` an entry that catches the exception of its body, so
      with an empty `ensure` the code goes on after the `begin` as if the
      exception had been rescued; Ruby raises it.
      `test/t/cases/mruby_without_compat.rb` runs it in a build without
      `mrbgems/mruby3-compat`, which hides the defect.
    - `include/mruby/internal.h`, `src/state.c`, `src/variable.c`,
      `mrbgems/mruby-eval/test/eval.c` and
      `mrbgems/mruby-eval/test/eval.rb`: mruby/mruby 7d626242a
      ("variable.c: forget an irep's constant cache entries when the irep
      is freed"), with the declaration in `internal.h` put where 4.1.1 has
      its neighbors. mruby 4.1.1 keeps the constants that a compiled
      script has read under the address of that script after it is freed,
      and a script that is compiled at the same address later gets them.
    - `include/mruby/internal.h`, `src/class.c`, `src/variable.c`,
      `src/vm.c` and `test/t/module.rb`: mruby/mruby da8089016 ("class.c:
      clear the constant cache in Module#remove_const") and aa52f0e17
      ("vm.c: do not cache what const_missing gives for a lexical read"),
      written for the code of 4.1.1, which neither commit applies to, with
      their tests. The cache of mruby 4.1.1 goes on answering a constant
      after `remove_const`, and answers a later read of a constant that is
      not defined with the first value of `const_missing`, although no
      constant table holds these values.
    - `include/mruby.h`, `src/vm.c`,
      `mrbgems/mruby-fiber/test/fiber2.rb` and
      `mrbgems/mruby-task/test/task.rb`: mruby/mruby 461fff85d ("vm.c: Fix
      a fiber resumed from C ending at an `instance_eval` block"), with the
      lines around it as they are in 4.1.1. In mruby 4.1.1, a handler that
      runs a block with `instance_eval` or `instance_exec` on an Integer, a
      Float or a Symbol stops at the end of the block, and the request gets
      no response.
    - `mrbgems/mruby-socket/src/socket.c` and
      `mrbgems/mruby-socket/test/ipsocket.rb`: mruby/mruby b649ec14a
      ("mruby-socket: reject embedded NUL bytes in IPSocket.pton"). mruby
      4.1.1 reads an address up to a NUL, so a String that goes on after
      it is taken for the address before it.
    - `src/symbol.c` and `test/t/symbol.rb`: mruby/mruby bc6b880f1
      ("symbol.c: grow the symbol hash table with the number of symbols"),
      with the calls of `mrb_packed_int_decode()` as they are in 4.1.1.
      mruby 4.1.1 finds the Symbols that code makes while it runs through
      256 chains, however many Symbols there are, so the time of a new one
      depended on their number.
    - `src/hash.c`: mruby/mruby 28d59b911 ("hash.c: hash a Symbol key by the
      symbol, not by mrb_fixnum()"), written for the code of this file here.
      mruby 4.1.1 places all the Symbol keys of a Hash of more than 16 entries
      in two places on 64-bit machines.
    - `mrbgems/mruby-bigint/core/bigint.c` and
      `mrbgems/mruby-bigint/test/bigint.rb`: the parts of mruby/mruby
      4a2bfa9cd ("mruby-bigint: linear power-of-2 / batched parsing in
      mpz_init_set_str and trim tend in mpz_get_str") and c051032f2
      ("mruby-bigint: add divide-and-conquer base-10 parsing and skip unused
      top pow5 squaring in mpz_get_str_dc") that read a number, each in a
      commit of its own with its test. mruby 4.1.1 multiplies the whole
      number for each digit, or for nine decimal ones at a time, that
      `String#to_i`, `#hex` and `#oct` read. The parts that write a number
      are left out, because they do not change what the time grows with. The
      test of 4a2bfa9cd leaves out one number that `Integer#to_s(2)` of
      4.1.1 writes as `""`.
    - `mrbgems/mruby-time/src/time.c` and `mrbgems/mruby-time/test/time.rb`:
      mruby/mruby 5c75ffb0c ("mruby-time: count the days before a year
      instead of walking the years"). `Time.gm` and `Time#utc_offset` of
      mruby 4.1.1 add up the years between 1970 and the one of the time, one
      by one.
    - `src/array.c` and `test/t/array.rb`: mruby/mruby 241612136 ("array.c:
      do not loop over an empty receiver in Array#*"). In mruby 4.1.1,
      `[] * n` counts to `n`.
    - `src/fp_uscale.c` and `mrbgems/mruby-kernel-ext/test/kernel.rb`:
      mruby/mruby 681047970 ("fp_uscale.c: accept a string of only zeros in
      Float()"). `Float("0")` of mruby 4.1.1 raises `ArgumentError`; mruby
      3.3.0 gives 0.0.
    - `src/string.c`, `test/t/string.rb` and
      `mrbgems/mruby-kernel-ext/test/kernel.rb`: mruby/mruby 37bd24a48
      ("string.c (mrb_str_len_to_dbl): do not limit float input to 80
      bytes"); only the lines around its tests in `kernel.rb` differ in
      4.1.1. `String#to_f` and `Float` of mruby 4.1.1 read 79 characters: a
      longer number loses its last digits and its exponent, or is
      `Infinity`.
    - `src/fp_uscale.c` and `test/t/string.rb`: mruby/mruby 9c9700c53
      ("fp_uscale.c: read a huge mantissa with a negative exponent as
      Infinity"). With 37bd24a48, long numbers reach the reader of mruby
      4.1.1, which stops to count the digits at 100000, so that an exponent
      could make a small number of a large one.
    - `src/hash.c`, `include/mruby/internal.h`,
      `mrbgems/mruby-bigint/core/bigint.c` and two tests of `test/t/hash.rb`
      that took the places of the numbers for fixed: a change of this
      repository, which no commit of mruby/mruby has. The place of a number
      in the table of a Hash, and in those of `Array#uniq` and of a large
      Set, comes from the hash function with a random key that places the
      String keys, so that the time does not depend on what the numbers are.
      It builds on the changes of `src/hash.c` for String keys in the entry
      below. After an update of `mruby/`, apply it again after them, and run
      `test/t/cases/hash_many_names.rb`: its cases for numbers fail without
      it.
    - Other changes of this repository, in `include/mruby.h`,
      `include/mruby/gc.h`, `include/mruby/internal.h`, `src/fp_uscale.c`,
      `src/gc.c`, `src/hash.c`, `src/state.c`, `src/string.c`,
      `src/symbol.c`, `src/vm.c`, `mrbgems/mruby-set/src/set.c` and
      `test/t/hash.rb`. Each is a commit of its own, and `git log -- mruby/`
      shows them. Apply them again at an update of `mruby/`.
  - Do not add other hand edits to these trees.
- Edit generated files: `config`, `Makefile`, `config.status`, `config.log`
  (outputs of `./configure`; edit `config.in` / `Makefile.in` instead).
  `configure` is autoconf output: edit `configure.in`, regenerate with `autoconf`
  and commit both.
- Run `killall nginx` or `pkill nginx`: other sessions may own those
  processes. Stop only processes you started, by their pid, as `test.sh` does.
- Run `make clobber`: it deletes the build directory (including the nginx source
  tree) and the mruby build. Only do it when the owner asks.
- Reformat code you did not change. Format only your changed lines with the
  repository `.clang-format`: stage your changes, then run
  `git clang-format origin/<base>` (it refuses files with unstaged changes).

## Security

Report vulnerabilities privately as described in `SECURITY.md`. Never put
vulnerability details or reproducers in public issues, PRs, commit messages,
test names or files. If you find a possible vulnerability while working, stop
and report it to the person you are working for instead of fixing it in public.
