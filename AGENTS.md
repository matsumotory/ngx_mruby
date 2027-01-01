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
  release notes (`docs/releases/`); `docs/ja/` holds the Japanese pages
- `site/` (on `next`): the ngx.mruby.org site, Astro and repository-owned components, built
  from `docs/` (see "The site" under "Build and test", and
  `site/README.md`)
- `examples/` (on `next`): examples that run with `docker compose`, each
  with a `README.md` whose commands and outputs the `examples` workflow
  checks (`examples/check_example.py`); `examples/start/` is the start
  page of the site, and `examples/gateway/` the guide that the home page
  hands to an agent

## Presenting v3

v3 is developed specifically for the AI
gateway layer of applications that combine models, agents and MCP
components. The working hypothesis is that HTTP forwarding becomes basic
infrastructure and that more of the control operators need moves to the
layer that connects those components. nginx relays the bytes. Ruby in
ngx_mruby expresses the policies that need to run at that boundary.
The model API relay in v3.0.0-beta.1 is the first implementation. The MCP
gateway parts, MCP tool authorization included, are in the pre-releases
since v3.0.0-rc.4; the wider gateway uses are still planned.
[The v3 plan](docs/proposals/v3-plan.md#1-purpose) records the direction
and the existing order of work, with stability before new capabilities.

The bilingual home page shows that direction on one machine, whose pictures go
on with the scroll position: an engine with a ruby at its center, in which
requests of AI applications and agents pass a decision in Ruby on their way to
model APIs and MCP servers. It holds the title, three uses, each with what the
reader wants, the line of Ruby that decides it, what the next request gets and a
button that takes it to the reader's agent, the versions, and the asks: texts with
which a reader talks something over with an agent, one for each topic. It explains nothing in sentences: capabilities, builds, configuration examples, limits and
the planned uses are in the documentation, whose entry is the documentation
index (`docs/README.md` and `docs/ja/README.md`, `/docs/` and `/ja/docs/` on the
site), and which agents read through `llms.txt`.
[The home page](site/DESIGN.md#the-home-page) has its rules: its world, the
number of words, the asks, what each part of the machine means, the way through
the page and the weight.
Follow [Site design acceptance](site/DESIGN.md#site-design-acceptance)
for the rendered review, and for which screens the owner sees before the merge
and which ones after it.

The rest of this section is the procedure that applies it, and it changes
through pull requests to this file:

- The GitHub release of every pre-release of v3.0.0, and of v3.0.0, starts with what the release brings and what comes next, before the behavior changes ("The GitHub release" in `docs/releases/README.md` has the form). What it brings: the measured changes against the release that the check before the tag compared it with, the capabilities and fixes that a configuration or script can use, and how to try them. What comes next: the planned capabilities that the release does not have, each written as planned, with links to the plan and to the list of uses (`docs/proposals/edge-control.md`).
- A pull request to the development branch that adds a capability that v2
  does not have writes a guide or a section of a guide in English and in
  Japanese. Explain the v2 limitation, the v3 configuration, an example
  that a test runs (a sample block, "Samples" in `site/README.md`),
  and the limits. Link to it from the documentation index in both languages
  in the same pull request (`docs/README.md` and `docs/ja/README.md`;
  `check-home.mjs` fails without the link), not from the home page.
  Mark it as development-branch work until a pre-release contains it.
- A pull request to `next` that adds a recipe that runs, or a measured change that these texts quote, updates the documentation index and the guides that present v3 in the same pull request, or names the pull request that will.
- The pictures of the home page show only what the newest pre-release does. A pull request that changes the behavior behind one of them (the table in [The pictures of the home page](site/DESIGN.md#the-pictures-of-the-home-page) names the sources) changes it.
- Nothing planned is written as available: a use stays "designing" or "direction" until a test runs it, as the list of uses defines.
- A sample, guide or page that names a provider's API or client (the Anthropic API, the OpenAI API, Claude Code, Codex and the like) is checked against that provider's published terms and brand rules before it is merged, and the pull request records the sources it read, with their dates. Product names appear in body text that states a fact of compatibility, not as the subject of a heading.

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
    on every request (`fopen`), and, in an event filter, for every listed
    event; when a script gives `Nginx::SSL` the
    paths of a certificate and a key, they are read during the handshake
    (`BIO_new_file`, `SSL_use_PrivateKey_file`);
  - an operator's script blocks its worker when it uses mruby-sleep,
    mruby-socket or mruby-io, which the default build includes on both
    branches, or matsumotory/mruby-redis (a hiredis client), which the
    default build includes again since v2.7.2. The rule is for ngx_mruby's
    own code, not for such scripts.
- Which changes are measured. A PR that changes an input of the measured
  binary is compared with its base in the callgrind lane ("Performance
  comparison with callgrind" in `docs/test/README.md`). The inputs are
  those that "In CI" in `docs/test/README.md` lists: `src/`, `mrbgems/`,
  `mruby/`, `dependence/`, `build_config.rb`, `configure`, `config.in`,
  `Makefile.in`, `build.sh`, `nginx_version`, and on `next` the gem lock
  `build_config.rb.lock` (`master` commits no lock). The author runs the
  comparison locally before the PR is marked ready (`sh
  test/perf/compare.sh` with a checkout of the base, in a Linux container
  on macOS: "Running it" under "Performance comparison with callgrind" in
  `docs/test/README.md`), so that a `WARN`, a `FAIL` or an `ERROR` is
  found before CI runs. The `perf` job of `.github/workflows/test.yml`
  then runs the same comparison on the runner as the check of CI, on
  `master` and on `next`, and `ci-ok` needs it on both branches.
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
  - The lane builds both checkouts with `--with-stream`. Its `stream_sleep`
    scenario measures one completed TCP session per connection, including
    a 1 ms wait; its Ir values are per session. Changes to `src/stream/`
    therefore have a measured stream row as well as the HTTP rows.
  - The reviewer writes, for the scenario with the largest change and for
    each row that is not plain `ok` (an `ok (accepted: ...)` row
    included): its base and head judged number (the column `judged`:
    `w/o GC/const`, or `w/o GC` where the head may miss lookups because
    it clears mruby's constant cache), and the change in instructions per request and in
    percent.
  - A scenario at `WARN` (3% or more instructions per request of the
    judged number than the base) or `FAIL` (5% or more) holds the merge until the owner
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
  - The judged number leaves out the GC and the constant lookups that
    miss mruby's constant cache (`w/o GC/const`), except in a scenario
    whose head clears that cache more often than its base, or clears it
    and misses more lookups than its base, which is judged with the
    lookups counted (`w/o GC`). Two lookups share an entry
    of the cache depending on where the ireps were allocated, which can
    differ between runs of the same binary: on #766, `stream_sleep`
    measured 671 Ir more per session in one run than in another on the
    same commits. A clear of the whole cache (`mrb_const_set`,
    `mrb_const_remove`, `mrb_define_const_id`, `include`, `prepend`,
    `extend`) makes every later lookup of the request miss, which is the
    cost of the code that clears. The report prints both per request for
    both builds (`const_misses`, `const_clears`), and the Ir of the misses
    as a share of the base `w/o GC/const` where the misses differ; from half
    of the `WARN` threshold on, the line notes `more` (or `fewer`)
    `constant lookups of head miss the constant cache of mruby`, and the
    line names the reason of a `w/o GC` row ("What it measures" and
    "Agent proxy scenarios in the comparison" in `docs/test/README.md`).
    When the head does not clear the cache, the note shows a change of
    the layout: it does not change the verdict and asks for no second
    run; the reviewer quotes it with the row.
    The mruby 3.3.0 of `master` has no constant cache, so `master` judges
    the number without GC (`w/o GC`) and prints no `const_misses` or
    `const_clears` ("Known differences" under "Performance comparison with
    callgrind" in `docs/test/README.md`).
  - A session does not merge a PR while the latest run of its `perf` job
    reports `FAIL` or `ERROR`, except for a `FAIL` that the owner accepted
    on the PR. `ci-ok` needs the job on both branches, so such a run also
    fails the required check; a `WARN` does not. For a `FAIL` that the owner
    accepted, the PR adds a line to `test/perf/accepted.txt` once the
    owner's acceptance is in a comment on the PR, and the comment names the
    run, the scenario and its change. The line has the condition
    `pull-request`, the base branch, the PR's number, the scenario and an
    allowance at or above the measured change of the judged number (for
    example
    `pull-request next 812 stream_sleep 7`). The run of that push shows the
    row as accepted and passes ("In CI" under "Performance comparison with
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
  to the owner before the tag. The accepted differences of
  `test/perf/accepted.txt` ("Known differences" in `docs/test/README.md`
  on `next`) apply to this comparison too: a row within the allowance of a
  line whose condition both builds match is `ok (accepted: ...)`, and a
  change above it keeps its `WARN` or `FAIL`.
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
numbers that "Design principles" asks the
reviewer to write; every line that the PR adds to `test/perf/accepted.txt`
has the owner's acceptance in a comment on the PR, which the PR body
links, and its allowance is not above the change that the owner accepted;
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
the test harness changes; a PR to `next` that adds a capability that v2
does not have has the explanation of four parts and the link from the
documentation index that "Presenting v3" asks for. The reviewer posts the findings as a PR comment,
split into "must fix" (blocks the merge) and "should fix". A behavior change
of the PR without that entry, an entry of the PR that lacks a line of the
template, and an entry of the PR whose Japanese version is missing or says
something other than the English entry are each a "must fix" (which entries
count as the PR's own, also when the PR creates the Japanese file of an
earlier release file, is in "Who writes the entries, and when" in
`docs/releases/README.md`). A PR to `next` that adds a capability that v2 does
not have without that explanation, or without the link from the
documentation index, is a "must fix" as well. A missing "New features", "Fixes" or "Build and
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
   and `examples`, for the home pages alone what "The site" lists, on `master` the checks of "The 2.x pages of the site"
   in `docs/test/README.md`, zizmor for `workflows`; "Build and test"),
   which a run
   on a moved base would only repeat, and on `next` the run of `site.yml`
   on the push of the merge builds and checks the merged tree before it
   deploys, and fails there instead of publishing (a push to `master`
   starts that run on `next` through `site-dispatch.yml`). A failure
   there is fixed by a PR of its own. The session that merges a PR to
   `next`, or a PR to `master` that changes `docs/`, reads the result of
   the run of `site.yml` that the push of the merge started (`gh run
   list --workflow site.yml --branch next`), because the merge does not
   wait for that run, and a failure that nobody reads leaves the deploy of
   the site stopped. The rulesets do not require an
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
4. The review above is recorded on the PR and no "must fix" item is open. For a
   change of the home pages alone, it may follow the merge ("The site").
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
| `master` | v2 line until v3 is promoted, then v3 | PRs only; merged as described in "Review and merge" |
| `next` | v3 development (pre-release tags `vX.Y.Z-alpha.N`/`-beta.N`/`-rc.N`) | PRs only; merged as described in "Review and merge" |
| `v2.x` | v2 maintenance; a copy of `master` until v3 is promoted | An administrator, right after each merge into `master`; after promotion, PRs merged as described in "Review and merge" |

The v2 line (`master` until v3 is promoted, then `v2.x`) puts compatibility
first, so that an upgrade within v2 keeps what configurations, scripts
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
fixed in ngx_mruby (as `mrbgems/mruby3-compat` on `master` does for mruby 4.1), without
bringing a fixed defect back. Only what cannot be restored goes to the
release notes as a behavior change.

- v2 fixes: PR with base `master` until v3 is promoted (afterwards: base `v2.x`).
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
  Backports to v2: `backport/v2.x/<topic>`.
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
  valgrind, the callgrind comparison (`sh test/perf/compare.sh`), the
  soak (`sh test/soak/run.sh`), the steps of `examples/start` where its
  workflow runs, nginx-tests (`sh test/nginx-tests/run.sh`, which PRs do
  not run in CI; below), the case of the observability guide (`TEST_SH_OTEL=1
  sh test.sh`, which PRs do not run in CI either; below), the check of the added files
  (`sh test/check_added_files.sh`, the `files` job), the report of the
  heads of the GitHub gems (`bash test/gem_heads.sh`, the `gem-heads`
  workflow) when the change touches `build_config.rb`, `test/gem_heads.sh`
  or `.github/workflows/gem-heads.yml`, the site's checks, the static
  analysis of the workflows and the check of the text that the PR
  publishes (`python3 .github/scripts/check_public_text.py`, the
  `public-text` workflow; "What public records hold"). CI keeps for itself
  only what one machine does not hold and the checks kept in CI with their
  reason written here.
  What one machine does not hold: the other cells of the build matrix
  (nginx versions, link modes, `--with-openssl-src`, OpenSSL 3.5.10 built
  from source, and 4.1.1 in one cell of the full matrix), the x86-64 runner and a clean environment; CI spreads the
  local checks to them. The checks kept in CI: one, CodeQL (the `codeql`
  job). The job uploads its results to GitHub's code scanning, and GitHub
  shows the new alerts on the changed lines in the PR; a local run would
  need the CodeQL bundle (about 550 MB), whose support for Linux on arm64
  and for Apple Silicon is in beta (the system requirements of CodeQL),
  and CodeQL has not been run locally for this repository ("CodeQL" in
  `docs/test/README.md`). One check runs in CI although its author has
  run it locally, an exception to the rule below that what ran locally is
  not repeated in CI: the check of the text that the PR publishes (the
  `public-text` workflow). The title and the body of a PR are on GitHub,
  not in the commits, and change whenever they are edited, after the
  local run; the workflow reads them again on each edit. It adds a few
  tens of seconds, in a job of its own beside `test.yml`. CI also deploys
  the site. The reasons for running the checks locally first: when CI is
  the first place where a check runs, its failure is
  found there, and every fix costs one more push and one more wait for
  CI; and when a run fails for a reason of the runner, only a local
  result of the same check tells whether the code is at fault. On #796,
  three attempts of the CI run stopped in the step `install` because the
  runner could not resolve its package mirror, while the suite, the
  sanitizers, valgrind, the comparison, the soak, the steps of
  `examples/start` and nginx-tests had passed on the same head in
  containers on linux/arm64. The sanitizers, valgrind, the comparison and the soak
  need Linux; on macOS they run in a Linux container ("Build and test").
  When a check is to stay in CI and not run locally, its reason is written
  here, and the proposal to add it gives that reason (the end of this
  item). CI is
  not packed with so many checks that a run takes tens of minutes, and
  what ran locally is not repeated in CI beyond that spread and the
  exception of the published text above. So a PR to `next` runs no
  job of `site.yml`: the author runs `npm run check:ci` in `site/` (`npm run
  check:home` for a change of the home pages alone, which may follow the merge,
  "The site"), and
  `site.yml` runs on the push to `next`, where it builds, checks without a
  browser, deploys and checks the published site ("Site CI" in
  `docs/test/README.md` on `next`). In the same way, a PR to `master`
  runs no job of `site-v2.yml`: its author checks the v2 pages locally
  ("The 2.x pages of the site" in `docs/test/README.md` on `master`), and the push to
  `master` starts `site.yml` on `next` through `site-dispatch.yml`, which
  builds `/v2/` from the new `master` before it deploys. nginx-tests runs
  in the same way: the author
  of a change that touches an input of the nginx binary (`code` `true`
  from `test/ci/changes.sh`), `test.sh` or `test/nginx-tests/` runs `sh
  test/nginx-tests/run.sh` locally before marking the PR ready, in a Linux
  container on macOS, and fixes the change when the run exits with 1: a test
  file fails with ngx_mruby and not without it, or with the handlers and
  filters that the run adds and not as `test/nginx-tests/code/known.txt`
  lists it, or there is another finding ("Running nginx-tests" in
  `docs/test/README.md`). A listed file that passes is a finding too, so the
  fix of a defect that `known.txt` lists removes its lines there. PRs do not
  run `nginx-tests.yml`, which CI keeps only as a nightly run of `next`
  ("nginx-tests in CI" in `docs/test/README.md` on `next`). The reason: the
  rules above run locally what can run locally and do not repeat it in
  CI, and nginx-tests runs in Docker. The case of the observability guide
  (`test/t/cases/guide_observability.rb`, which builds nginx's
  `ngx_otel_module` from nginx/nginx-otel against the nginx of `test.sh`)
  runs only in the runs of the full matrix (the nightly run, the check
  before a tag, the label `full-matrix` and "Run workflow" without
  `base`), in one cell: nginx 1.30.9 with the dynamic module, the
  installed OpenSSL 3.5.10 and no `--with-openssl-src`. That cell is also
  one of the four cells of a PR's run, so `test.yml` chooses the case by
  the kind of run (`build` `full`) and the cell together, and the run of a
  PR without the label `full-matrix` does not run it. The reasons: the
  build of the module fetched about 630 MB and took 3 min 39 s of a Linux
  container on arm64 on 2026-12-08; gRPC v1.49.4, which nginx-otel pins,
  does not build with OpenSSL 4.1.1; with `--with-openssl-src` two OpenSSL
  libraries would load into one nginx; and the rules above run locally
  what can run locally. The author of a change that touches the log
  phase, the variables or the event filter (`src/http/ngx_http_mruby_module.c`,
  `src/http/ngx_http_mruby_var.c`, `src/http/ngx_http_mruby_event.c`),
  `nginx_version` or the nginx versions of the matrix, or the files of the
  case (the part of `test.sh` under `TEST_SH_OTEL`, `test/otel/`,
  `test/t/cases/_otel_receiver.py`, `test/t/cases/guide_observability.rb`,
  `test/conf/conf.d/101-guide-observability.conf`,
  `test/html/guide_observability*` and the steps of `test.yml` that run
  it) runs `TEST_SH_OTEL=1 BUILD_DYNAMIC_MODULE=1 sh test.sh` locally
  before marking the PR ready, in a Linux container on macOS
  ("OpenTelemetry" in `docs/test/README.md`). The author runs
  the checks that the change touches locally before marking the PR ready
  (`sh test/check_added_files.sh` and `python3
  .github/scripts/check_public_text.py origin/<base> HEAD --body-file
  <the PR body>` for every PR; when `test/ci/changes.sh`
  gives `build` `standard` or `full`, the suite with the static and with
  the dynamic module, under the sanitizers and under valgrind, as the four
  cells of a code change run it; on `master`, also the suite with the
  static module on the oldest nginx of its build matrix, which its four
  cells do not run, while on `next` the oldest nginx of the matrix is a
  cell of every such PR ("Build and test"); the comparison when it gives
  `perf` `true`, the soak when it gives `soak` `true`), and quotes the
  commands and their results under "How was this tested"; a check that can
  run locally is not left to CI ("Build and test" lists the local
  commands). The run of a ready PR runs the smallest set of jobs that the
  change needs ("Which jobs a run starts" in `docs/test/README.md`). A
  change of the code runs four cells of the build matrix (the cell under
  valgrind as three jobs, each with a third of the suite, so that no job comes
  near its `timeout-minutes` and the run of a PR stays short), and every cell
  runs in the scheduled run and in the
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
  in `docs/test/README.md`). The jobs of the cell under valgrind and `perf`
  have grown past that: "Required status check" has their times of December
  2026, and what they are estimated to take since they were made shorter. A
  change that adds to their time says by how much. A proposal to add a check to CI says whether it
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

### Assigning agent work

The task leader preserves the agreed scope, constraints, ownership and review
and merge gates. Give implementation and independent review separate scopes;
the reviewer must not be the author. These coordination rules apply across
operating systems and tools.

For Codex, select models by their currently supported capabilities and the
task's complexity, rather than a fixed model name or version. Use these
starting points when the available models and controls support them:

| Role or task | Model capability | Reasoning effort |
|---|---|---|
| Task leader: coordination, difficult decisions and final assessment | Strongest available reasoning model | Extra High |
| Ordinary implementation with a clear scope | Coding model that balances capability, speed and cost | High |
| Routine, bounded work | Faster, lower-cost model sufficient for the task | Medium |
| Difficult implementation or review | Strongest available reasoning model | High; Extra High for ambiguous analysis or difficult tradeoffs |

Check the available models and supported effort levels in the current client;
consult the [official model guidance](https://learn.chatgpt.com/docs/models)
when capability or effort semantics are uncertain. Effort levels need not mean
the same thing across models or generations. Increase effort beyond these
starting points only for analysis that needs it; do not default every task to
Max or Ultra. More reasoning can take more time and tokens, and does not shorten
builds, tests or CI waits.

Apply the choice to new assignments; do not restart active agents solely to
change models. Use an available supported equivalent or report the restriction
when a model or effort cannot be selected, and never claim a switch that the
tool did not confirm. This is Codex selection guidance, not a requirement to
apply Codex model controls to Claude or another tool. Model selection never
replaces the required tests, independent review or merge gates.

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
that it chooses. mruby itself (mruby/mruby) gets a report or a pull
request only for a serious defect that was confirmed and whose fix mruby
needs for its own users, not only for ngx_mruby, and only with a patch. The
session asks the owner, for each fix, whether to offer it; until a release of mruby has the fix, it stays
in `mruby/` as the exceptions under "Do not" allow.

The rest of this subsection is the procedure for changes of the owner's
gems. It names the branches as they are until v3 is promoted, as the
branch table does; step 4 of "Promoting v3 to master" in
`docs/DEVELOPMENT.md` rewrites both. `master` commits no gem lock (its
`.gitignore` lists `build_config.rb.lock`), and mruby clones a `github:`
gem at the head of its `master` branch when no lock pins it. A merge into
a gem's `master` branch therefore reaches every later build of `master`,
CI included, and every source build of a released v2 tag, without a PR
here. The v2 policy and the release notes rule above apply to such a
merge as to a PR here.

- Each change is a PR on the gem's repository, from a branch of that
  repository to its default branch. An agent that did not write it reviews
  it with the checklist of "Review and merge", as far as it applies, and
  posts the findings on that PR.
- Before the merge, the author runs ngx_mruby's suite (`sh test.sh`) on a
  checkout of `master` and on one of `next`, each with the gem at the head
  commit of the gem's PR, and quotes both results on the gem's PR, with the
  command, the nginx version and the commits of ngx_mruby and of the gem. To
  build a gem at a commit, add `checksum_hash: '<commit>'` to each
  `conf.gem github: 'matsumotory/<gem>'` line of `build_config.rb` (a local
  edit, not committed) and remove `mruby/build` first. On `next`, the build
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
  v2 observes, unless it fixes a defect. For a fix that changes such
  behavior, a PR to `master` adds the entry under "Behavior changes: read
  before upgrading" (see `docs/releases/README.md`), naming the gem's PR,
  and is merged before the gem's PR. A change that is not a defect fix,
  such as a new method, an API change or a cleanup, is not merged into the
  gem's `master` branch, which v2 builds take: the v2 policy sends such
  changes to `next`, so the session asks the owner. Other fixes and build
  changes that the release notes list get their entry through a PR to
  `master` as well, so that "Before the tag" in `docs/releases/README.md`
  finds them.
- The gem's PR is merged, with a merge commit, when all of these hold: the review is recorded on the gem's PR and no "must fix"
  item is open; both suite results are for the PR's current head commit,
  which is up to date with the gem's default branch, and pass; every entry
  that the release notes need for the change (a behavior change, a fix or a
  build change) is merged through a PR to `master`; nothing in the gem's
  PR discloses an unpublished vulnerability or a secret; and the PR has no
  conflicts. If any of these cannot be met, the session asks the owner
  instead of merging.
- The ruleset `protected-master` of mruby-redis, mruby-vedis,
  mruby-localmemcache, mruby-simplehttp and mruby-httprequest lets their
  `master` change only through a PR with one approval, and refuses a force
  push and a deletion. An administrator can pass over the approval in a PR
  only.
- Afterwards, a PR to `next` moves the gem's pin in `build_config.rb.lock`
  to the merge commit on the gem's default branch. The `perf` job measures
  it like any change of the lock.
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
  well grows until nobody can read it before the work starts, and PRs that all
  add to it conflict with each other.
- A PR with base `next` updates the file in the same PR when it starts,
  changes or finishes an item of the queue or the work in progress. A PR
  that does neither leaves the file alone: its own merge and the new heads
  are in `git` and `gh`, and are written down with the next change of the
  file. A PR with base `master` cannot update it, because the file is
  only on `next`: after the merge, the session that merged it makes such a
  change in a small PR to `next`, or in the merge of `master` into `next` if
  that comes first. A release is recorded in the same way by the first
  session that finds its tag missing from the file.
- A document says what holds now: the specification, a proposal in progress,
  what waits and for what, and the results of a measurement or an evaluation.
  How it came to be is in the commits, the PRs and `git log`: when and why it
  was changed, what it said before, which PR did it. What of that a reader
  still has to have goes into an archived proposal or a record of its own that
  the document links, not into a file that is read before the work starts. A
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
  PRs and their latest comments, and read the latest report of the
  proposals (the steps are in "Proposals" below), before starting a queue
  item. Before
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
  alike. Distinguish adopted decisions from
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

## Proposals

`docs/proposals/` on `next` holds the proposals: designs and plans that
are agreed or under discussion and not finished yet. A proposal is worth
something only when its content reaches the specification (the
documentation of `docs/` and the code). A proposal left in progress lets
the documentation and the code drift apart, and a directory where many
proposals stay in progress with no one on them no longer tells what is
being done. These rules keep it a list of the work in progress:

- A file directly under `docs/proposals/` is a proposal in progress.
  `docs/proposals/archive/` holds the finished and the rejected ones. The
  paragraph under the title that starts with `Status:` says what is decided
  and what is done.
- A proposal in progress names, before its first `##` heading, its next
  step in a paragraph that starts with `Next step:` (the next piece of
  work), or what it waits for in one that starts with `Waits for:` (what
  no one can do now: a decision of the owner, a release of another
  project, the end of a period). It names a date there only for work that
  can be done only at that time, with the reason: a date without a reason
  reads as a plan and pushes work that is ready to a later day.
- The pull request that implements a proposal, or its last step, writes
  what it built into the specification (the guides, `docs/directives/`,
  `docs/class_and_method/`, `docs/DEVELOPMENT.md`, `docs/test/README.md`
  and the like) and moves the proposal to `archive/`, with a `Status:`
  that says where its content is now, in the same pull request. A pull
  request that does one step of a proposal updates its `Next step:` or
  `Waits for:` paragraph.
- A proposal that no one will take up is rejected: it moves to `archive/`
  with a `Status:` that says so and why, and does not stay in progress.
- Every week, the copy of `.github/workflows/proposals.yml` on `master`
  runs `.github/scripts/check_proposals.py` on a checkout of `next`,
  read-only, and its job summary lists the proposals in progress whose
  date has passed, that no commit changed for more than 14 days, or that
  name no next step and no wait, with the reason for each and a warning
  annotation for each
  ("Proposals" in `docs/test/README.md`). The session that reads the
  report decides on the same day, for each proposal in the list, to finish
  it (do the next step now, or correct its paragraph) or to reject it.
- A run that succeeds sends no notification, so the report is read at the
  start or resumption of work ("Session handoff"): `gh run list --workflow
  proposals.yml --branch master --limit 1` gives the latest run on
  `master`, the branch of the schedule, and `gh run view <id>` shows its
  annotations (`gh run view <id> --log` the whole report). When that
  command fails (it answers `HTTP 404` when `master` has no copy of the
  workflow), gives no run, or gives a run more than seven days old, run
  `python3 .github/scripts/check_proposals.py` in a checkout of `next`
  with its whole history instead: it prints the same report.
- The check never fails because of what it finds, and no pull request
  runs it: a failing check would stop pull requests that have nothing to
  do with the proposals. The author of a pull request that changes the
  script or the workflow runs `python3
  .github/scripts/test_check_proposals.py` and the script locally.

## Build and test

Requirements are listed in `docs/install/` (C compiler, `make`, `bison`, `git`,
Ruby 3.0 or later with `rake`, OpenSSL). nginx also needs the PCRE and zlib development
headers, and `test.sh` uses `wget` and the `openssl` command. Its HTTP/2 and
HTTP/3 clients need `curl` with HTTP/2 and `python3` (3.10 or later) with
pip, which installs aioquic into the build directory on the first run
("HTTP/2 and HTTP/3" in `docs/test/README.md`). `test.sh` runs
the tests with that Ruby, with `json`, `socket`, `openssl` and `fiddle` of
its standard library.
mruby is built with
`rake`: if it is not on `PATH` because Ruby is managed by a version manager
(rbenv, asdf, ...), put that Ruby's `bin` directory on `PATH` first.

```sh
sh test.sh                          # full run: fetch nginx (version in ./nginx_version), configure, build, test
ONLY_BUILD_NGX_MRUBY=1 sh test.sh   # fast loop: skip fetch/configure, rebuild changed sources, re-run tests
BUILD_DYNAMIC_MODULE=1 sh test.sh   # build as a dynamic module (uses build_dynamic/ instead of build/)
TEST_SH_KEEP_GOING=1 sh test.sh     # run every file of tests after one fails, name the failed ones at the end, and exit 1 ("Testing" in docs/test/README.md)
NGINX_RUNNER=valgrind sh test.sh   # run nginx under valgrind (NGINX_HEATTIME, 60 s by default, bounds each wait of test.sh for ports and for nginx); the options of CI are in docs/test/README.md
                                    # the sanitizer build: "Running the tests under AddressSanitizer and UndefinedBehaviorSanitizer" in docs/test/README.md
TEST_SH_OTEL=1 sh test.sh           # also build ngx_otel_module (nginx/nginx-otel, CMake) and run the case of the observability guide ("OpenTelemetry" in docs/test/README.md)
TEST_SH_PART=1/3 sh test.sh         # test/t/ngx_mruby.rb and a third of the case files; 2/3 and 3/3 run the others ("TEST_SH_PART" in docs/test/README.md)
sh test/soak/run.sh                 # memory soak test (Linux; own build in build_soak/, ports 12360-12362)
sh test/perf/compare.sh BASE_DIR    # callgrind Ir per request, BASE_DIR vs this checkout (Linux, valgrind; builds in build_perf/, ports 12370-12372)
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
  `docs/test/README.md`), as the four cells of a code change run them (CI
  runs the cell under valgrind as three jobs; a local run can be the whole
  suite or all three parts, `TEST_SH_PART=1/3`, `2/3` and `3/3`), a
  change of the tests alone included; `sh test/perf/compare.sh` when it gives `perf`
  `true`, `sh test/soak/run.sh` when it gives `soak` `true`, the steps of
  `examples/start` (`python3 examples/check_example.py examples/start`)
  when its workflow runs for the change, `sh test/nginx-tests/run.sh`
  ("Running nginx-tests" in `docs/test/README.md`) when it gives `code`
  `true` or the change touches `test.sh` or `test/nginx-tests/` (it exits
  with 1 on a finding, such as a test file that fails with ngx_mruby only or
  with its code only, and the author fixes the change),
  `TEST_SH_OTEL=1 BUILD_DYNAMIC_MODULE=1 sh test.sh`
  ("OpenTelemetry" in `docs/test/README.md`) when the change touches the
  files that "Branches and pull requests" lists for it; `sh test/ci/changes_test.sh` for
  `test/ci/`, `sh test/ci/part_test.sh` for `test/ci/`, `test/t/cases/` and
  `test.yml`, `sh test/check_added_files_test.sh` ("Files that do not belong
  in the repository" in `docs/test/README.md`), which no CI job runs, for
  `test/check_added_files.sh`, `test/forbidden_paths.txt` and
  `.github/scripts/check_public_text.py`, `npm run check:ci` in `site/` when it gives `docs`, `site`
  or `examples`, or `npm run check:home` for a change of the home pages alone
  (below, and "The site" for when), the checks of "The 2.x pages of the site"
  in `docs/test/README.md` for `docs/` on `master`, zizmor for `.github/` ("Static analysis of the
  workflows" in `docs/test/README.md`), `ruby
  .github/scripts/test_release_workflows.rb` ("Images and the source
  tarball" in `docs/test/README.md`), which no CI job runs, for
  `images.yml`, `tarball.yml` and `.github/scripts/image_rebuilds.sh`, and
  `bash test/gem_heads.sh
  build_config.rb "" .claude/tmp/gem-heads.tsv` (with `gh` and a token;
  "Heads of the GitHub gems" in `docs/test/README.md`) when the change
  touches `build_config.rb`, `test/gem_heads.sh` or
  `.github/workflows/gem-heads.yml`. On `master`, a change for which
  `test/ci/changes.sh` gives `build` `standard` or `full` also runs the
  suite with the static module on the oldest nginx of its build matrix,
  which the four cells of a PR there do not include (`AGENTS.md` on
  `master`). On `next`, the oldest nginx of the build matrix (1.30.9, the
  oldest version of `NGINX_VERSION` of `full_matrix` in
  `.github/workflows/test.yml`) is the nginx of the dynamic cell that
  every such PR runs, so a difference between nginx versions, such as a
  test configuration that an older nginx refuses, fails in the run of the
  PR, and no local run is added for it.
  `docs/test/README.md` describes each of them. CodeQL is not run locally
  ("Branches and pull requests" gives the reason). The docker forms of
  the sanitizer and valgrind runs build against the OpenSSL of Ubuntu
  22.04 (3.0.2), while the cells of CI build OpenSSL from source (3.5.10,
  and 4.1.1 in one cell of the full matrix);
  the cells cover that difference. The sanitizers, valgrind,
  the comparison and the soak need Linux: on macOS, run them in a Linux
  container, as the docker form of "Before a tag" above does for the
  comparison; `docs/test/README.md` has the docker form of each. Each
  sanitizer or valgrind run builds in a checkout of its own (for example
  a `git archive` of the head), because the flags of one build do not
  rebuild mruby for another. A container has ports of its own, but these
  runs load the machine for minutes and the waits of `test.sh` are
  bounded: run them one after another, and not while another `test.sh`,
  soak or comparison runs on the same machine. When a check of this list
  could not run for a PR, the PR says what was tried and why it did not
  run.
  Before pushing, match the changed paths against the triggers and jobs of
  every applicable workflow, including workflows other than `test.yml`.
  Record the corresponding local commands and results in the PR, and explain
  any checks that require the remote environment.
- `npm run check:ci` (`site/scripts/check-ci.sh`) runs, in one command,
  the checks of the build job of `site.yml` (`npm run
  build`, the v2 pages of `origin/master` or of `NGX_MRUBY_V2_TREE`,
  `npm test`, `check_links.py` on the Markdown files that git tracks,
  `npm run check`, `contrast.py`, then `check-design-md.mjs`, which is
  not a step of `site.yml`, the Ruby blocks with `mrbc`, which it
  skips and says so when neither `MRBC` nor `mruby/build/host/bin/mrbc`
  exists, and `check-v2.mjs --no-browser`), then every browser check,
  which no CI job runs (`npm run check:browser`: the styles and the
  Japanese lines with `--ja-face noto` in Chromium and WebKit, the
  interaction, code layout, focus, page action, language link, Lighthouse,
  badge, search, v2 and read-only checks, and the screenshots). It needs the
  browsers of "The site" below and takes several minutes; quote its last
  lines under "How was this tested".
- `npm run check:home` takes its place for a pull request that changes only what
  the home pages alone use: the script has the list, and stops at any other file.
  It may follow the merge ("The site").
  It runs every check that needs no browser, and the browser checks of the home
  pages. The home page is published in small steps with it: a pull request has one
  change that a reader can see, its description says where to look, and the next
  one follows. After the last of them on a day, `npm run check:ci` runs on `next`,
  and a failure there is fixed by a pull request of its own.
- The first full run takes a few minutes (it clones the third-party mrbgems from
  GitHub at the commits in `build_config.rb.lock`, and builds mruby and nginx).
  After that, use `ONLY_BUILD_NGX_MRUBY=1`.
- `build_config.rb.lock` pins the third-party mrbgems by commit (see "Gem
  commits" in `docs/install/README.md`). rake writes it again at the end of every
  build; on the default gem list the content does not change. rake does not
  fetch into an existing clone: after any change of the lock, including one
  that a pull or a merge (for example of `next` into your branch) brings in,
  run `rm -rf mruby/build` before the next run. Otherwise `sh test.sh` and
  `ONLY_BUILD_NGX_MRUBY=1 sh test.sh` stop with `fatal: reference is not a
  tree` when a clone does not have the new commit. `make clean_mruby` stops
  with the same error, because it runs rake, which checks the clones out at
  the commits of the lock, before it removes anything. To move a gem to
  another commit: change its `commit:` in each section of the lock that has
  an entry for it (or delete those entries to take the head of its branch),
  `rm -rf mruby/build`, run a full `sh test.sh`, and commit the lock that
  rake wrote.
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
- `test.sh` listens on these ports by default (18080-18200, 18202-18235, 18237-18239, 18243-18248, 18250-18257, 18270-18302, 18305-18321, 18339-18349, 18351-18359, 18369-18383, 18385-18391, 18393-18395, 12345-12359, 12363-12366,
  12368-12369, 12372-12398; 18116, 12357 and 12385-12388 belong to the second nginx that
  `test/t/cases/_second_instance.rb` starts, 18180, 18181, 18185, 18302, 18369, 12357,
  12379 and 12393 to the nginx with several workers that `test/t/cases/_workers.rb` starts,
  12393-12396 to the independent nginx and upstreams of
  `test/t/cases/_udp_wait_session.rb` and `test/t/cases/_udp_wait_reload.rb`
  (the cases run sequentially), 18202 to 18204
  to the nginx of `test/t/cases/_upstream_notify.rb`, 18205 to the nginx and 18206
  to the mock upstream of `test/t/cases/_upstream_earlyresp.rb`, 18158 to the nginx that
  `test/t/cases/config_hooks.rb` starts, 12398 to the `nginx -t` of
  `test/t/cases/stream_duplicate_hooks.rb`, 12372 and 12373 to the mock LLM
  upstream that `test/t/cases/_agent_proxy_client.rb` and
  `test/t/cases/home_gateway.rb` start, 18213 to the
  raw SSE upstream that `test/t/cases/_event_filter_client.rb` starts, 18296 to
  that of `test/t/cases/_event_change_client.rb`, 18308 to the FastCGI server that
  `test/t/cases/_filter_stop_client.rb` starts, 18232 to the
  raw upstream that `test/t/cases/_body_reader_client.rb` starts, 18318 to the
  server that `test/t/cases/mcp_checks.rb` starts, 18319 to those of
  `test/t/cases/_response_framing_client.rb` and
  `test/t/cases/_output_filter_range_client.rb`, 18341 and 18342 to the upstream
  servers of `test/t/cases/_upstream_server_request.rb`, 18351 and 18352 to those
  of `test/t/cases/_upstream_server_session.rb`, 18370 to 18379 to the nginx that
  the cases with `test/t/cases/_private_nginx.rb` start and to the servers of
  `test/t/cases/_upstream_resolve.rb` (nothing listens on 18344 and 18375, the
  ports of two upstreams), 18358 and 18359 to the nginx of
  `test/t/cases/_key_locations.rb` and to that of
  `test/t/cases/_sample_servers.rb` (the cases run sequentially), 18234 to the
  stand-in MCP server of `test/conf/conf.d/103-guide-body-reader.conf`, 18243 to
  the stand-in MCP service of `test/conf/conf.d/104-mcp-gateway.conf`, 18244 to
  that of `test/conf/conf.d/123-mcp-document-service.conf`, 18248 to
  the stand-in MCP server that `test/t/cases/home_gateway.rb` starts, 18272 to
  the stand-in MCP servers and authorization server of
  `test/conf/conf.d/111-mcp-tool-authorization.conf`, 18275 to the
  mock upstream that `test/t/cases/_sub_request_body.rb` starts for the server of
  `test/conf/conf.d/111-async-sub-request-body.conf` (18273), 18278 to the
  stand-in services of `test/conf/conf.d/112-sub-request-options.conf` (18277)
  and `test/conf/conf.d/113-guide-http-api.conf` (18279), 18283 to the stand-in
  for the server of an agent in `test/conf/conf.d/121-guide-agent-directory.conf`,
  18288 and 18289 to
  the nginx of the mode `signature` of `test/t/cases/_workers.rb`, 18228 and
  18229 to the server and the OTLP receiver of the observability case, only with
  `TEST_SH_OTEL`, 12399 to a test
  in `test/t/ngx_mruby.rb`; 18173, 18274, 18286, 18307, 18343 and 18355 are also UDP ports, for the HTTP/3 of
  `test/t/cases/http2_http3.rb`, `test/t/cases/signature_http_message.rb`,
  `test/t/cases/event_change.rb`, `test/t/cases/filter_stop.rb`,
  `test/t/cases/request_body_limit_http2_http3.rb` and `test/t/cases/rack_env.rb`, and 18372 is one for the DNS server of
  `test/t/cases/_upstream_resolve.rb`). `TEST_SH_PORT_OFFSET=N` moves every port of the
  suite by N (from -2345 to 47136): two checkouts can run `test.sh` at the
  same time on one machine with offsets 320 or more apart (the other limits
  are under "Ports" in `docs/test/README.md`); with the same ports, the
  second run fails when it finds them taken. A new test writes each port as
  five digits within 12345-12399 or 18080-18399 (every number up to 18199 is
  taken on `next`, and every number of 12345-12399, so a new stream server
  takes one above 18199 as well), and runs a CRuby helper
  through `suite_path` (see "Ports" in `docs/test/README.md`). `test.sh` stops only the
  nginx that it started, by its pid, and at the start the nginx that an
  earlier run in the same build directory left running (the pid in
  `logs/nginx.pid`); it never stops a process by its name. See "Stopping
  nginx" in `docs/test/README.md`.
- `test/soak/run.sh` builds its own nginx in `build_soak/` (it does not touch the
  `test.sh` build), listens on 12360 and 12361, and starts the mock LLM upstream
  (`test/soak/mock_llm.rb`) on 12362 for the `agent_*` scenarios
  (`SOAK_PORT_BASE` moves all three). It stops only the processes it started,
  and its ports are not those of `test.sh`. The soak reads `/proc`: on macOS, run
  it in a Linux container. See "Soak test for memory" in `docs/test/README.md`.
  A `.c` file in `src/http/` or `src/stream/` that calls `mrb_gc_register` or
  `mrb_gc_unregister` must include `ngx_http_mruby_debug.h`, which counts the
  calls for `Nginx::Debug.stats`; `run.sh` checks this before it builds.
- `test/perf/compare.sh` builds the base and the head in `build_perf/` (it does not
  touch the `test.sh` build), listens on 12370 and 12371, and starts the mock LLM
  upstream on 12372 for the agent proxy scenarios (`PERF_PORT_BASE` moves all
  three). It stops only the processes it started. `test.sh` uses 12372 for its
  own mock too, so do not run both at the same time on one machine. It needs valgrind's `callgrind_control` and
  `vgdb`: on macOS, run it in a Linux container. See "Performance comparison with
  callgrind" in `docs/test/README.md`.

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

### The site

For a late frame of the home page, follow
[How to find out what a frame costs](site/art/README.md#how-to-find-out-what-a-frame-costs).
It has the measurements, the comparison of pictures and the order of the checks.

A pull request to `next` runs no job of `site.yml`: its author runs
`npm run check:ci` in `site/` ("Build and test" above), which runs the
checks of the build job and every browser check on every page, and quotes
it in the pull request. For a change of what the home pages alone use, `npm run
check:home` takes its place. `site.yml` runs on a push to `next` and on a
dispatch: it builds, runs the checks that need no browser, deploys and
checks the published site ([Site CI](docs/test/README.md#site-ci)). A
browser check run on some pages only (`--pages`, `SITE_CI_PAGES`) is not
evidence for a change of a shared layout, style or generator.

A change of the home pages alone is published first, and checked to its end
afterwards. Nothing depends on these pages, and a revert brings the version
before back within minutes, so that waiting for every check costs readers more
than a fault that is there for a short time. Such a pull request, one for which
`npm run check:home` runs, is merged when these have passed:

1. `npm run build`, `npm test` and `npm run check`, which `site.yml` runs once
   more before it deploys, and `npm run check:design`, which it does not run;
2. the looks of `check-home-film.mjs` and `check-home-interaction.mjs` at what
   it changes (`--only WORD`, which fails when no look has the word), and a look at the page in Safari of an iPhone,
   or of its simulator, when what a finger does changes.

Its body names them. `npm run check:home` and the review by another agent follow
on the merge commit, together for several of these pull requests that come one
after another (`SITE_CI_SINCE` names the commit before the first of them), and
are recorded on the last one. What they find is fixed in the
next pull request, or the change is reverted. Everything else, a page of the
documentation and a file that other pages share included, keeps the order of
"Review and merge".

- The layout and wrapping checks of the site measure two patterns only, PC
  at full screen (1440px, Chromium) and iPhone Safari (402px, WebKit);
  no other widths, browsers or font combinations are added to the checks,
  but for the home page, which `check-home-interaction.mjs` measures in
  ten more windows ("Measure two patterns" in `site/DESIGN.md`).
  The patterns are in `site/scripts/lib/patterns.mjs`.
  The iPhone width is 402px (Safari on an iPhone 17 Pro). The root font
  size stays at the browser default at every width (`:root { font-size:
  100%; }` in `tokens.css`; `check-styles.mjs` expects 16px in both
  patterns), so that rem text follows text enlargement ("Color and
  typography" in `site/DESIGN.md`).
- The docs, the site and the text of pull requests use the terms of
  `docs/glossary.md` (in Japanese, `docs/ja/glossary.md`).


The site uses Astro with the repository's route, schema, layout and components.
There is no shell-selection environment flag or Starlight runtime dependency.
`site/scripts/check-shells.mjs` (HTML and search) and
`check-layout-parity.mjs` (boxes and computed styles) compare a build of a
base commit with the head, using the same v2 input. CI ran them only on the
pull request that replaced Starlight (#713); a later change of the site's
shell runs them locally, from `site/` of the head, with a checkout of the
base commit (after `npm ci` in its `site/`) and one of `master`:

```sh
node scripts/check-shells.mjs --base-tree BASE --v2-tree MASTER --evidence OUT
node scripts/check-layout-parity.mjs --base OUT/base --head OUT/head --out OUT/layout --ja-face noto
```

Record both commits and the input in the PR; static HTML parity does not
replace browser, layout or interaction evidence.

`site/` (on `next`) builds the ngx.mruby.org site from `docs/` with Astro
and its own components (`site/README.md`). It needs git with the whole
history and Node.js at the version in `site/.node-version` (22.24.0), with
its npm. The archived site proposal says "Node 22.12 or later"; the packages of
`site/package-lock.json` need 22.23.4 or later. Install Node.js for your
user (nvm, fnm, volta, or the archive from nodejs.org), not system-wide.

```sh
cd site
npm ci --ignore-scripts   # the exact versions of package-lock.json, without install scripts
npm run build             # scripts/sync-docs.mjs writes docs/ into src/content/docs/, then astro build writes dist/
npm run build:v2 -- --tree DIR   # the v2 pages under dist/v2/ from docs/ of DIR, a work tree of master (below)
npm run test              # the generator on its fixtures
npm run check             # the checks of the built site that need no browser (below; after build:v2)
npm run check:v2          # the checks of the v2 pages, with the search in Chromium (below)
npm run check:browser     # the checks in Chromium and WebKit (below)
npm run check:ci          # all of the above, the checks of site.yml among them, before a PR is marked ready
npm run check:home        # in its place for a PR that changes only what the home pages alone use, or after its merge (above)
npm run screenshots       # desktop and mobile evidence for design review (below)
npm run preview           # serves dist/ at http://localhost:4321/
```

- Machine-readable documentation: the same generator also writes complete
  Markdown bodies to ignored `generated/markdown/`. `scripts/export-docs.mjs`
  adds version, channel, language, revision, source hash and canonical URLs
  after the HTML build, under `dist/markdown/` and `dist/docs-index.json`.
  It also writes `llms.txt` and `llms-full.txt`
  (complete page exports), at the version root and under `ja/`. `llms.txt`
  starts with three tasks (try or install, write a configuration, move from
  v2; `TASKS` in `scripts/lib/llms.mjs`), each with its pages in reading
  order, then lists every page, the release notes last. The v2 build
  writes independent files under `/v2/`. Development and unreleased-note
  status stay in the exported metadata; untranslated pages keep their
  English source and label. HTML links to its language/version index with
  `rel="describedby"` and to the page Markdown with `rel="alternate"`.
  `build:v2` makes independent `/v2/` outputs and retains its canonical bodies
  in ignored `generated/markdown-v2/` for verification. Missing Japanese
  translations link to English Markdown. A release line is not a release tag.
  A source must exist at HEAD before export; a modified source is marked
  `source_at_revision: false` with no source URL, and untracked files count
  towards the working tree's dirty state. Review previews accordingly.
  Display-only word breaks and diagram SVG are omitted from Markdown;
  diagram labels, development status, source ranges, commit and date remain.
  Literal code and tested samples stay intact. `npm run check` compares every
  complete exported body with the generator's canonical body, metadata and
  source hashes, and checks per-version/fallback links. The generator tests
  verify identifier search, literal code and diagram provenance. Do not
  maintain separate agent prose or infer missing API contracts from v2.
- The row under each page title (`src/components/PageActions.astro`) copies
  a request for an agent or the page's Markdown ("Handing a page to an
  agent" in `site/DESIGN.md`). The requests and the links are in
  `scripts/lib/page-actions.mjs`; a page of a new group needs its kind in
  `promptKind` there, or the build stops.
- Pages: `scripts/sync-docs.mjs` writes the pages of `docs/` into
  `src/content/docs/` (gitignored), `docs/README.md` as `/docs/`, and
  `src/pages/[...slug].astro` renders them; the home pages `/` and `/ja/`
  have routes of their own (below) and their titles and descriptions in
  `src/home-page/text.mjs`; the committed `src/content/docs/index.mdx` and
  `ja/index.mdx` only enter them among the pages. A page takes the route of its path under `docs/`, except
  the pages of `SOURCE_ROUTES` in `scripts/lib/site.mjs`, which sort the
  existing files into the four kinds of page of "Kinds of page and routes" in `site/README.md`
  (`docs/install/README.md` is `/guides/install/`,
  `docs/directives/README.md` `/reference/directives/`, and so on) and add
  `examples/start/README.md` as `/start/`, `examples/gateway/README.md` as
  `/guides/gateway/`, `SECURITY.md` as `/security/`
  and `CONTRIBUTING.md` as `/contributing/`; a Japanese page takes the route
  of its English page under `/ja/`. The Japanese source of `docs/<path>.md`
  is `docs/ja/<path>.md` (of a release file, `docs/releases/<version>.ja.md`),
  and that of a page from outside `docs/` is `docs/ja/<route>/README.md`
  (`docs/ja/start/README.md`, `docs/ja/guides/gateway/README.md`,
  `docs/ja/security/README.md`, `docs/ja/contributing/README.md`). Every page written by hand has one
  ("Versions and languages" in `site/README.md`), except the generated reference of
  `GENERATED_REFERENCE` in `scripts/lib/site.mjs` (the directives and the
  Ruby classes and methods), which `/ja/` shows in English with a notice
  that says why (`src/components/FallbackContentNotice.astro`), and the pages
  of `NOT_TRANSLATED_YET` there (the handoff page, which stays in English). A link from a
  Japanese page to an English page goes to that page under `/ja/`; to link
  to the English page itself, write its absolute URL
  (`https://ngx.mruby.org/<route>/`), which `check-built-links.mjs` checks
  as an internal link. A
  Japanese page keeps the code blocks of its English page, and its h2 have
  `<wbr>` at their phrase boundaries ("Color and typography" in `site/DESIGN.md`). The sidebar, built by
  `src/own/sidebar.mjs`, has the links Overview (`/docs/`) and Start, then
  the groups Guides, Reference, Concepts, Releases, Security and
  Contributing, each made from the folder of its routes and ordered by
  `SIDEBAR_ORDER` of `scripts/lib/site.mjs` (which `sync-docs.mjs` writes
  into each page's `sidebar.order`); the release notes follow the other
  pages of their group, from the newest version to the oldest. A page of
  release notes whose version has no git tag carries the banner of
  `src/components/Banner.astro` that the version is not released yet ("Versions
  and languages" in `site/README.md`), and the build stops when such a version is older than a
  tagged stable release of the same X.Y, because the tags are incomplete. The header, the menu, the footer and
  the language link of "Components and interactions" in `site/DESIGN.md` are components in `src/components/` (`Header`,
  `PageFrame`, `SiteMenu`, `Footer`, `LanguageLink`, and
  `FallbackContentNotice` for the notice above an English page under
  `/ja/`), with their links in `src/site-nav.mjs`.
- The v2 pages ("Versions and languages" in `site/README.md`). `/v2/` holds the
  documentation of v2, built from `docs/` of `master` (`v2.x` after the
  promotion). `node scripts/build-v2.mjs --tree DIR`, after `npm run
  build`, runs the same build in a copy of `site/` (`generated/v2-site/`)
  with `NGX_MRUBY_SITE_VERSION=2` and `NGX_MRUBY_SITE_REPO=DIR`, which
  `scripts/lib/site.mjs` reads: the pages of `DIR/docs/` (and `SECURITY.md`
  and `CONTRIBUTING.md`) at the routes of `SOURCE_ROUTES` under `/v2/`,
  `docs/README.md` as `/v2/`, links to other files going to GitHub at
  `master`, the sidebar of the v2 pages (`src/own/sidebar.mjs`), and the
  v2 banner of "Versions and languages" on every page (`src/components/Banner.astro`). It
  writes them into `dist/v2/`, with their own search index in
  `dist/v2/pagefind/` (the v3 index of `dist/pagefind/` stays without
  them), and their list into `generated/pages-v2.json`. Both builds stop
  when a search index has no file or an empty one; build again. DIR needs the whole
  history, like the v3 build; locally, a worktree of `origin/master` does.
  The version link of the footer leads from v3 pages to `/v2/` and from
  v2 pages to `/docs/`. The checks other than those of the v2 pages read the v3 pages
  (`htmlFiles()` leaves `dist/v2/` out), except `check-built-links.mjs`,
  which reads the v2 pages too, so `npm run check` needs the v2 build
  first, and `check-css.mjs`, which walks the HTML of `dist/v2/` as well
  but reads the stylesheets of `dist/_astro/` only (those of
  `dist/v2/_astro/` come from the same sources).
- The home pages. `/` and `/ja/` of 3.x have routes of their own
  (`src/pages/index.astro`, `src/pages/ja/index.astro`), and everything
  that only they use is in `src/home-page/`; `build-v2.mjs` leaves both
  out. `HomePage.astro` puts a header, a footer and the cards with the texts of
  the asks (`HomeHeader.astro`, `HomeFooter.astro`, `AskCards.astro`) around
  `Home.astro`, which is built from the words (`text.mjs`, set into lines by
  `typeset.mjs`), the asks for an agent (`asks.mjs`, whose cards the buttons of
  the scenes and of `Handover.astro` open, with `ask.js` and `ask.css`), the
  versions of the git tags (`Versions.astro`) and the pictures (`stills/`,
  `stills.mjs`, `panels.mjs`).
  The rules are in [The home page](site/DESIGN.md#the-home-page).
  The page has two arrangements of the same HTML. `head.js`, which stands
  inline in the head, decides before the first paint whether its pictures go on
  with the scroll position (`data-film` on the html element: the code calls this
  the film) or its parts stand below each other; `lights.js`
  puts the first photograph on the screen; `page.js` changes between the two,
  has the paints, and loads `film/` when that photograph is there or the reader
  goes down. After `astro build`, `scripts/settle-home.mjs` puts the styles of the
  page into its HTML and gives `head.js` the addresses of the scripts of the film,
  so that no file waits for another one. `gauge.js` says what a device does with
  the page, for whoever puts `#gauge` at the end of the address.
  `film/` draws the machine at every moment, and takes its colors from pictures
  that were made before.
  `plan.js` is the timetable: which time belongs to a scroll position, when the
  words are there, and where a picture lies in the window. `pace.js`, which
  `art/film/pace.mjs` makes, has the seconds of the way that goes on by itself.
  `player.js` is the only file that knows the time, and moves the words with
  the pictures. `files-pc.js` and `files-phone.js` have the addresses of the
  pictures, of which a window loads its own. `reel.js` takes the files of
  `reel/` apart with WebCodecs, `host.js` says from which host each comes, and `line.js` decides which one comes next and
  in which size. `machine.js` has the shape of the machine, where its parts are, and
  the lights that fly, `screen.js` draws them with WebGL 2, and `ease.js` says how many
  of the pixels of its screen a device draws;
  `remote.js` has the round buttons. A shader in `src/home-page/` is a template
  string marked `/* glsl */` in a `.js` file: the build takes its comments and
  whitespace away (`scripts/lib/glsl.mjs`), and `npm test` fails on a shader
  without the mark.
  The programs that make all pictures from one model are in `site/art/`, whose
  `README.md` says when and how to run them. The build and the checks use the
  finished pictures only, and the source archives and tarballs do without those
  that are here (`site/src/home-page/.gitattributes`). The photographs show the engine of
  `art/engine/model/`: after a change there, `check-home.mjs` fails until they
  are made again and `stills/source.json` names the new engine.
  The faces in `fonts/` hold the characters of `chars.txt` there. After a
  change of that file, `npm test` fails until
  `sh src/home-page/fonts/make.sh` has made the faces again. The script
  needs fonttools with brotli; the build of the site does not.
  `npm test` checks without a graphics processor and without a browser the
  shape and the colors of the engine (`scripts/test-home-engine.mjs`), the
  faces (`test-home-fonts.mjs`), the timetable, the places of the pictures in
  every window and the words (`test-home-page.mjs`), which files of the film
  come on which line (`test-home-line.mjs`) and from which host (`test-home-host.mjs`), what
  `pictures.mjs` does with those that are there and those that come
  (`test-pictures.mjs`), and what a reader sees who flicks
  through it (`test-home-reel.mjs`).
- The order of the styles. The build splits the stylesheets by route. So
  that a change of one route cannot move the text of another, the document
  of each kind of page (`src/own/DocPage.astro`,
  `src/home-page/HomePage.astro`) imports `src/own/styles.mjs`, the styles
  that every page shares, before anything else, and `src/own/Head.astro`
  names the order of the cascade layers before any stylesheet
  (`check-css.mjs` fails without either). After a change of these files,
  compare the builds of the base commit and the head with
  `check-layout-parity.mjs --dark`, which covers every page in both
  patterns and both themes.
- Samples and diagrams ("Diagrams and samples" in `site/README.md`). A fenced block with the
  language `sample` in `docs/` names a case of `test/t/cases/` and its
  configuration, script, request and response files; the generator writes
  them as code blocks with a line that names the case and the date of the
  last commit to them (`scripts/lib/samples.mjs`; no page uses
  `src/components/Sample.astro` since the home pages dropped their
  sample in #956). A block may name several scripts, and,
  for a case whose client prints values instead of whole responses, files
  of the compared values (`compared:`) in place of the request and the
  response. `label: development` in a sample or diagram block marks a
  feature of v3 before v3.0.0 with the label "New in v3, in
  development". A fenced block with the language
  `diagram` names a drawing `src/diagrams/<name>.svg` (and
  `<name>.narrow.svg`), its caption, the source lines it describes and
  their commit (`at:`), and the labels as `key: text`; the generator
  writes a figure with the drawings inlined and the labels as HTML
  (`scripts/lib/diagrams.mjs`), placed by `src/diagrams/<name>.css`. The
  build stops on a sample whose file or case is missing and on a diagram
  block whose keys differ from those of its drawing.
- After `astro build`, `npm run build` runs `scripts/mark-num-cells.mjs`,
  which gives the table cells that hold only numbers the class `num`
  (monospace, "Color and typography" in `site/DESIGN.md`), because the Markdown processor of Astro 7 runs
  no rehype plugin without another package. The generator puts `<wbr>`
  into long names in the text of a page outside code and outside URLs
  (`breakName` in `scripts/sync-docs.mjs`): after `::`, before `#`, `.`
  and `(`, and after an underscore that four or more characters of the
  name follow, so that a heading or list item breaks there on a narrow
  screen.
- `npm run build` needs no network after `npm ci` and after the first run,
  which brings the pictures of the way around the engine of the home pages
  (`npm run pictures`): every clone of this repository would have all versions
  of them, so they are on the host that `site/src/home-page/film/reel/source.json`
  names, with the SHA-256 of their list. It stops in a shallow
  clone (the last-updated date of a page is the date of the last commit
  to its source), on a file of `docs/` without a heading or whose first
  heading, the page title, contains HTML, and on a relative link to a path
  that git does not track.
- The design comes from `site/src/styles/tokens.css`, whose values
  `site/DESIGN.md` documents: every color of the site is a token there, and no
  other file under `site/src/` writes a hex color. `src/styles/site.css`
  applies the tokens to the site's pages, `ec.config.mjs` sets Expressive
  Code's themes (written from `tokens.css` by `scripts/lib/code-themes.mjs`)
  and frames, and `scripts/lib/postcss-theme-colors.mjs` removes
  Pagefind's own color variables from its stylesheet at
  build time, so that the built CSS holds only the tokens' colors.
- Read [`site/DESIGN.md`](site/DESIGN.md), the single source of the site's
  design rules, before changing `site/src/styles`, `site/src/components` or
  `site/src/pages`.
- Before starting or resuming site work, human, Claude and Codex contributors
  read [Site design acceptance](site/DESIGN.md#site-design-acceptance),
  then its linked layout rules. This applies to content and documentation
  entry pages as well as CSS. Record the intended reader task and its source
  evidence before editing. Independent review must reconstruct the use case
  and next action from actual desktop/mobile pages without the author's pitch;
  a checklist score or passing browser test does not establish comprehension.
  Keep the read paths and the review's answers in the PR checkpoint so a new
  session can repeat the procedure without private memory or installed skills.
- The site's checks are scripts under `site/scripts/` that exit 1 on a
  failure. `npm run check` runs the static checks listed in
  `site/package.json`. The scripts document their input and path options.
  - `sh site/scripts/check-fresh-clone.sh [--keep DIR] [REV]`: a clone of
    the commit (default `HEAD`) builds with `npm ci --ignore-scripts` and
    `npm run build`;
  - `node scripts/check-built-links.mjs`: every internal link of the built
    HTML resolves, and no link attribute is empty or broken;
  - `node scripts/check-pages.mjs`: every listed route is built, the
    document title matches the h1 in main, and the time element in the
    site footer matches the git date of the page's source (the home pages
    show no date).
  - `node scripts/check-japanese.mjs`: every English page written by hand
    has a Japanese page, outside `GENERATED_REFERENCE` and
    `NOT_TRANSLATED_YET`, whose pages under `/ja/` show their notice; every
    page has `lang` and the `hreflang` links en, ja and x-default to the
    absolute URLs of both languages; the pages from `docs/ja/` are under
    `/ja/` with `lang="ja"`, and the `<wbr>` of their h2 are elements of
    the built h2; no space between Japanese and Latin text in the Japanese
    sources outside code and URLs; a Japanese page has the code blocks of
    its English page; no `<title>`, h1, sidebar or table-of-contents entry
    or heading `id` under `/ja/` contains `wbr`; and every diagram under
    `/ja/` shows the labels of the Japanese source;
  - `node scripts/check-no-js.mjs`: the text of each source is in the HTML
    without running scripts;
  - `node scripts/check-css.mjs`: built colors come from the tokens or
    Expressive Code's stylesheet, and site sources use hex colors only in
    `tokens.css`. The check covers word breaking and wrapping, permitted
    transition properties and durations, the gradients, masks, blending
    and lights that only the painted layers of the home page
    (`data-paint`) may have, and that stop under reduced motion, the mask that
    shows its headings, and what moves there after a press, by name. Every page
    names the
    order of the cascade layers before its first stylesheet, and that
    stylesheet is the same on all pages. The palette of `data-home` is
    loaded by the pages with `data-home` and by no other. It rejects
    terminal frames and external fonts.
  - `node scripts/check-home.mjs`: the home page in both languages: the
    number of characters of the first screen and of the page, no sentence
    besides the asks, at most 16 links, the versions of the git tags, the
    asks (the same ones in both languages, their size and
    their URLs, each on a card that a button opens, one for each use), the lines of
    Ruby of the scenes, which stand word for word in the script that a test runs
    and in the program that makes the pictures, and the rules of
    `examples/gateway/`, which are those of that script, the
    pictures of each part in the forms for every window with one
    description each, the index and the files of the film in its sizes and
    codecs with the shape of the machine, the weight of
    the page, of each picture and of the film, and the
    engine that the photographs show. It rejects performance figures and SVG
    animation elements.
    The documentation indexes have matching heading levels and link groups
    and link every guide, reference and concept. The check also compares
    the three nginx and Ruby pairs of the configuration examples guide
    with their source excerpts and links, and the edge-control guides'
    links with the use-case ledger.
  - `node scripts/check-page-actions.mjs [--dist DIR] [--browser]`: every
    page of both versions and languages that has a Markdown source has the
    row under its title, with the request of `scripts/lib/page-actions.mjs`
    and links to its own Markdown, and every URL in the request is a file of
    the built site; the home pages and `404.html` have none. Only the notes
    of the newest stable release and of v3.0.0 before its tag, and the guide
    for the move to v3, ask to move to "this version". `--browser` is
    among the browser checks below;
  - `node scripts/check-samples.mjs [--repo DIR] [--dist DIR]`: every
    sample block of the pages names a case of `test/t/cases/` and files
    that exist, every use case of `docs/use_case/README.md` has a sample,
    a link to a page with one, or a paragraph "**Untested.**" with the
    reason ("Samples" in `site/README.md`), and every sample and diagram block of the agent proxy
    page carries `label: development`, shown once for each in the built
    page;
  - `node scripts/check-reference.mjs [--repo DIR]`: every directive of
    the `ngx_command_t` tables of `src/` has a heading in
    `docs/directives/README.md`, `mruby_output_filter` appears in `docs/`
    only in removal notes, and the list "Default mrbgems" of
    `docs/reference/build.md` equals the `conf.gem` lines of the host
    build of `build_config.rb` that are not comments and have no
    condition; and no command of `README.md`, `docs/` (outside the release
    notes, the proposals and the handoff page) or `examples/` installs a v3
    version older than the newest stable v3 tag (before the first one, than
    the newest v3 pre-release);
  - `node scripts/check-v2.mjs [--dist DIR] [--manifest FILE]
    [--repo DIR] [--no-browser]` (`npm run check:v2`, not in `npm run check`, because
    it opens Chromium): every page of `generated/pages-v2.json` is built
    under `/v2/`; every v2 page carries the v2 banner (`data-banner="v2"`)
    in its language with its link to the v3 documentation, and no v3 page
    does; a v3 page of release notes carries the banner of an unreleased
    version (`data-banner="unreleased"`), with its sentence and links, when
    the git tags do not have the version, and no other page does; the
    sidebar of every page of both versions lists the release notes from the
    newest version, and their previous and next links follow it; the
    version links of the footer lead from v3 to `/v2/` and
    from v2 to `/docs/`, and the language links of the v2 pages stay under `/v2/`;
    and the search of a v3 and of a v2 page, in both languages, shows
    results of its own version only and loads only its own index; and in
    Chromium at 1440 by 900 px, the release notes open with the row of the
    current page in the visible part of the sidebar;
  - `node scripts/check-diagrams.mjs`: the drawings hold lines and boxes
    only (no `<text>`, no color outside the tokens' classes), the source
    files and lines of each diagram exist at its commit, and the diagrams
    whose lines changed since then are listed (also in the run summary);
  - `node scripts/check-deploy.mjs [--dist DIR]`: the files of
    `VERBATIM_FILES` in `scripts/lib/site.mjs`, the Google verification
    file `googleba3435e4002729b6.html` that "Deployment and previews" in `site/README.md` keeps from
    the old site, are in the built site with the 54 bytes and the SHA-256
    of the `gh-pages` copy and equal to their copy in `public/`, no HTML
    or JavaScript file names Google Analytics, Google Tag Manager or
    `gtag` (the site has no analytics), and no `<script src>` of an HTML file points at another
    host. It reads names and `src` attributes only: a loader that builds a
    host name at run time, or an `import` from another host inside a
    script, passes it. The checks of pages leave those files out
    (`htmlFiles`).
  `node scripts/check-ruby-blocks.mjs --mrbc PATH` (not in `npm run
  check`, because it needs mrbc) compiles every Ruby block of the pages
  and every script of their samples with the mrbc of the bundled mruby,
  built alone in about ten seconds with `cd mruby &&
  MRUBY_CONFIG=build_config/mrbc.rb MRUBY_BUILD_DIR=DIR rake`
  (`DIR/mrbc/bin/mrbc`); a block that shows a syntax error on purpose is
  marked ```` ```ruby syntax-error ```` and must not compile. `site.yml`
  runs both.
  `npm run check:browser` (part of `npm run check:ci`) runs them on
  `site/dist/`, with `dist/v2/`, among the other browser checks of
  `site/scripts/check-ci.sh`. The site serves Noto Sans JP as
  its first Japanese face and uses Hiragino Sans as a fallback. The
  routine browser checks select Noto Sans JP with `--ja-face noto`.
  On macOS also check the Japanese home page with
  `node scripts/check-styles.mjs --ja-face hiragino --pages /ja/`:
  - `node scripts/check-styles.mjs` (`npm run check:styles`;
    `--pages /,/ja/` limits a local run to known pages, while CI keeps the
    default complete page set): computed
    styles in the two patterns, 1440 by 900 px in Chromium and 402 by
    664 px in WebKit: font sizes of the scale of each language, token colors (code
    blocks and the colors of highlighted spans included), monospace only
    for code and numbers, no shadow, gradient, filter or backdrop filter
    but in the painted layers of the home page (also
    with the search dialog open, while its results load and after,
    with the menu open, and on the home page, as the film and with its parts
    below each other, with a card and with the list of the asks open), no border on one
    side of a box, margins,
    paddings and gaps from the spacing of `site/DESIGN.md`, radii {0, 4,
    8, 999}, durations of its `motion` values, at most 90 characters per English line at
    1440 px, no horizontal scroll, gutters of 20 px or more at 402 px, the
    line count of the home page headings, the items of the header, the
    full-width footer and its
    centered inner content, the common maximum width for documentation
    prose and code, the right edge of Japanese text at 402 px and no
    `text-wrap` pretty or balance on
    English text, no heading whose last line holds one or two characters,
    in both patterns, the
    diagrams (`role="img"` and an `aria-label`, drawings
    hidden from screen readers, labels of 14 px or more inside their
    place, the drawing and its labels within one screen), and the theme
    without JavaScript;
  - `node scripts/check-japanese-lines.mjs` (`npm run
    check:japanese-lines`; `--pages /ja/a/,/ja/b/` for some pages only):
    every page under `/ja/` from a Japanese source but the home page, in
    the two patterns, 1440 by 900 px in Chromium and 402 by 664 px in
    WebKit: at most 40 Japanese characters on a line of body text and a
    line height of 1.75 to 2.0 at 1440 px, the page title on at most two
    lines at 402 px, the right edge of Japanese blocks at 402 px (2 em; an h2 at
    most two lines and 6 em), no heading with a last line of one or two
    characters in either pattern, and diagram labels of 14 px or more inside their place
    in both, and the notice above an English
    page under `/ja/` on one page of each kind; line failures on release-note
    pages also fail the check (`NOTES_ONLY` is empty);
  - `node scripts/check-home-interaction.mjs`: the home page in both
    engines, in the two patterns and ten more windows, as the film and with
    its parts below each other: the title, the button, the paints and the ruby
    in the first screen, none over
    another, and no word cut and no page wider than its window, also at 200%
    text; the header at 320 and 402 px with 200% text,
    here and on a page of the documentation; the first paint, which has the
    title and the button and no word of a later part; the first screen without
    its photograph; the light after the
    load, which passes once, ends within 2.5 seconds in the finished photograph
    and moves nothing but painted layers; the
    parts below each other, under reduced
    motion, in print, without JavaScript, when the script of the page does not
    come, without WebGL 2, without a decoder and
    for a reader who saves data, and nothing of the film loaded there; every
    ask, from what is pressed, the button of the header, of a scene or in the
    ruby, or a line of the list, to its card and to the text on the clipboard,
    with the mouse and the keyboard, changed on its card, with a refused
    clipboard, without popovers and without JavaScript; a card as a step of the browser, which
    gives the place and the focus back; the contrast
    of the words with the pictures behind them; and the links
    of the page. It
    then checks the six snippets of the configuration examples guide, with
    the real clipboard in Chromium. `--engine` takes one browser, and `--only
    WORD` runs the parts with that word in their name;
  - `node scripts/check-home-film.mjs`: the film of the home page in
    Chromium with a graphics processor: it takes the place of
    the photograph without a jump, a scroll position gives the same picture
    on the way down and up, nothing is drawn while nothing changes, the play
    button goes through it by its timetable, whatever the reader does stops it
    and the reader goes on from there, a run ends where the film does and waits
    while a card is open, the button of a scene comes after its answer, the header
    offers all topics,
    the ruby answers and is as before, the pictures keep up with the reader on a
    slow line and are the full ones on a fast one, the page shows its parts at
    the same scene where the film cannot go on, a window that turns keeps the
    scene, and the words keep their contrast. Without a graphics processor it
    says so and exits with 77, and `check-ci.sh` lists it as skipped. `--only
    WORD` runs the parts with that word in their name;
  - `node scripts/check-focus.mjs`: tabbing through each page in Chromium
    and WebKit (Option-Tab there), on the home pages through the film, the parts
    below each other and an open card, every focused element has a focus ring
    and the fixed header does not cover it;
  - `node scripts/check-page-actions.mjs --browser`: on every page, in
    Chromium, the buttons under the title put exactly the request and the
    bytes of the page's Markdown on the clipboard; on five pages in both
    patterns, the keyboard, the layout at 100% and 200% text, a refused
    clipboard, a slow or missing Markdown file, the printed page and the
    page without JavaScript;
  - `node scripts/check-language-links.mjs`: every language link leads to
    the same path in the other language and answers 200, and `/` with
    `Accept-Language: ja` answers in English without a redirect;
  - `node scripts/check-lighthouse.mjs`: Lighthouse's accessibility
    category with no failed audit on three page types in both languages
    (`lighthouse` of `package-lock.json`, in Playwright's Chromium).
  The others:
  - `python3 scripts/contrast.py [--tokens FILE]` (`npm run
    check:contrast`): the pairs of color roles that it lists, for the
    contrast of "Color and typography" in `site/DESIGN.md`, in both themes
    and in the palette of a page with `data-home`, and
    the code colors in both themes, read from `tokens.css`, with each code
    color at least 40 degrees of hue from `accent-text`;
  - `node scripts/check-design-md.mjs [--design FILE] [--tokens FILE]`
    (`npm run check:design`): the colors, radii, spacing, type and motion
    of the front matter of `site/DESIGN.md` are the values of `tokens.css`,
    and those of the home page the values of `src/home-page/`;
  - `sh scripts/check-offline-build.sh [SITE_DIR]` (`npm run
    check:offline`): `npm run build` succeeds with network access blocked
    (`sudo unshare --net` on Linux, `sandbox-exec` on macOS), after a probe
    shows that the sandbox refuses a request;
- `npm run screenshots` (`node scripts/screenshots.mjs [--dist DIR] [--out
  DIR]`) writes visual review evidence to `build-screenshots/` by default.
  It captures both languages and themes at 1440 by 900 px in Chromium
  and 402 by 874 px in WebKit. It also captures the home page, install
  guide and model API proxy guide at 2000 by 1100 px in Chromium. The
  install and proxy guides, request phases, directives, rate limit guide,
  start page, docs overview and v2 entry are captured alongside the
  home page at the first two sizes. `pages/` contains the first screen
  and complete page captures. Pages taller than 32,000 CSS px are split
  into numbered parts with their vertical ranges in the filenames.
  `review/` contains the parts of the home page, a card and the list of the asks, its
  footer, on a graphics processor its film at thirteen moments in two windows,
  and the request phases diagram. `index.md` lists the captures.
  These review captures are separate from the routine layout patterns.
  Attach the evidence to the draft pull request when the owner requests
  it, and keep generated images out of source history (`site/DESIGN.md`,
  "Acceptance and evidence"). The browser checks and screenshots need
  Chromium and WebKit for the `playwright` of
  `package-lock.json`: `npx playwright install chromium webkit` (locally,
  with `PLAYWRIGHT_BROWSERS_PATH` set to a directory under `.claude/tmp/`
  to keep them out of your home directory).
- `node scripts/test-sync-docs.mjs` (`npm run test`) runs the generator
  on fixtures in temporary repositories: links in raw HTML inside
  blockquotes and list items, an attribute value that stops the build, a
  sample and a diagram, and the samples and diagram blocks that stop it.
- `.github/workflows/site.yml` runs the checks that need no browser and
  `npm test` (generator fixtures and release-state classification), plus
  complete Markdown export and metadata checks after both version builds,
  on every push to `next` (a push that removes a file that `docs/` links
  to fails there) and on `workflow_dispatch`, not on pull requests, and
  uploads `site/dist/` (with `dist/v2/`) as the artifact `site`, and
  `site/dist/` again with `actions/upload-pages-artifact` as the artifact
  `github-pages`, a step that runs only when every step before it passed.
  It checks out `master` with its whole history and builds `/v2/` from
  it. No job of it runs a browser before the deploy; `verify-live` checks
  the published site after it.
- Deployment ("Deployment and previews" in `site/README.md`). The job `deploy` of `site.yml` runs
  after the job `build` passed, on a push to `next` and on a
  `workflow_dispatch` on `next`, in this repository only (not in forks),
  never for a pull request: it reads the
  Pages settings with `actions/configure-pages`, stops unless they give
  the origin `https://ngx.mruby.org`, and publishes the artifact
  `github-pages` with `actions/deploy-pages` into the environment
  `github-pages`, with only `pages: write` and `id-token: write`, one
  deployment at a time. The repository settings are the owner's, made
  once, in this order:
  1. Settings, Pages, "Build and deployment": "Source" changed from
     "Deploy from a branch" to "GitHub Actions", with the custom domain
     `ngx.mruby.org` kept and "Enforce HTTPS" checked. `gh-pages` stays as
     history.
  2. Settings, Environments, `github-pages`: "Deployment branches" set to
     "Selected branches and tags", with one rule added by "Add deployment
     branch or tag rule", "Ref type" "Branch" and the name `next`
     (`master` after the promotion), in place of any rule that setting 1
     added.

  Without setting 2, a workflow pushed on any branch could publish the
  site. After the first deployment, and after a deployment that should
  change what the site serves, a session builds the deployed commit and
  runs `node scripts/check-live.mjs` (`npm run check:live`; the job
  `verify-live` of `site.yml` also runs it, with `--no-gh`, after each
  deploy): the home page and the other pages of
  `scripts/lib/live-pages.mjs` answer 200 with the built `index.html`
  of each, which the script waits for, up to 600 seconds (`--wait`),
  while the CDN still serves its copy of the earlier build (`--wait 0`
  fetches once; a hand run against a build that is not the deployed
  commit waits the whole 600 seconds before it fails),
  `http://` redirects to `https://`, the verification file answers 200
  with its 54 bytes, `gh api` reads back the environment's branch policies
  (only `next`) and that the latest deployment came from `next`, and
  Lighthouse runs on the live home page with no failed accessibility
  audit (`--no-gh` and `--no-lighthouse` leave those out).
- Two workflows on `master` serve the v2 pages ("Deployment and previews" in `site/README.md`).
  `site-v2.yml` runs on "Run workflow" only (`gh workflow run site-v2.yml
  --ref <branch>`), not on pull requests or pushes: it builds the site
  from `site/` of `next`, with the v3 pages of `next` and the v2 pages
  from the branch, and runs `check_links.py` on the sources of the v2
  pages, `check-built-links.mjs` and `check-v2.mjs`. The author of a pull
  request to `master` that changes `docs/` runs these checks locally
  ("The 2.x pages of the site" in `docs/test/README.md` on `master`). `site-dispatch.yml`
  runs on every push to `master` and starts `site.yml` on `next` with
  `gh workflow run site.yml --ref next` and the job's `GITHUB_TOKEN`
  (`actions: write`); it fails when it cannot name the run that the
  dispatch started. A change to `site/` that breaks `/v2/` fails
  `npm run check:ci`, which builds `/v2/` from `origin/master`, and
  `site.yml` on the push to `next`, before it deploys.
- `site/package.json` and `site/package-lock.json` pin exact versions.
  Change them with `npm install --save-exact <package>@<version>`, or with
  `npm update <package>` for a package that is only in the lock. Add
  `--before=<the date seven days ago>` to both, so that a release that is
  compromised or withdrawn soon after its publication is not picked up; a
  security fix does not have to wait. Then run `npm audit`, and commit both
  files: the alerts of GitHub read only the default branch, which has no
  `site/`. `overrides` in `package.json` gives svgo 4.1.0, which Astro
  uses, the fixed css-select and css-what. Remove it when the lock has a
  release of svgo that asks for them itself.
  Nothing that the build generates is committed:
  `site/.gitignore` ignores it, and `test/forbidden_paths.txt` fails a
  forced add of `site/dist/`, `site/build-screenshots/`,
  `site/generated/` or `site/.astro/`.
- `python3 site/scripts/check_links.py REPO_ROOT FILE...` checks the
  relative links and anchors of Markdown files. `site.yml` runs it on every
  Markdown file that git tracks outside `mruby/` and `dependence/`
  (`git ls-files -z -- '*.md' ':!:mruby/' ':!:dependence/' | xargs -0
  python3 site/scripts/check_links.py .`).
- `python3 examples/check_example.py [--files-only] examples/<use>` runs
  the commands of the example's `README.md` in order and compares their
  output with what the README states, and compares each code block titled
  with a file name (`title="nginx.conf"`) with that file of the example.
  It needs Docker with Compose; `--files-only` runs no command. The
  `examples` workflow runs it on pull requests to `next` and pushes to
  `next` that change `examples/`, the workflow or an input of the build
  (`src/`, `mrbgems/`, `mruby/`, `dependence/`, `build.sh` and the files it
  reads).

## Writing tests

- Prefer a fragment and a case file of their own: a `server {}` in
  `test/conf/conf.d/<name>.conf` (stream: `test/conf/conf.d/stream/`) on a
  port of its own, scripts in
  `test/html/`, and assertions in `test/t/cases/<name>.rb` (see
  `docs/test/README.md`). A case of `master` reaches `next` by the merge,
  so take a port that is free on both branches (`git grep` the number on
  `origin/master` and on `origin/next`), from 18080 to 18399 for HTTP and
  from 12345 to 12399 for stream, the ranges that `TEST_SH_PORT_OFFSET`
  moves; ports below 18110 are allowed. Write `listen 127.0.0.1:PORT`:
  `test.sh` stops at a `listen` or an `add_listener` of `test/conf/` with a
  port alone, which would listen on every address of the machine. Edit `test/conf/nginx.conf` and
  `test/t/ngx_mruby.rb` only for tests that need the main server.
- The test nginx of `test.sh` is a single process. A test that needs a
  master process with several workers, or a reload, adds a mode to
  `test/t/cases/_workers.rb` with its configuration in
  `test/conf/workers/<mode>.conf`, and asserts in a case file on what the
  helper prints ("Several workers and reloads" in `docs/test/README.md`);
  the other tests keep the single process.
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
    on the memory layout. The bundled NDK on `next` is 0.3.4; the patch is the
    same as the one pkg-oss carries on NDK 0.3.4, and
    `docs/releases/v2.7.19.md` and `docs/releases/v3.0.0.md` record it. Keep
    it as a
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
    and the changes of this repository whose fix it does not have. Such a
    change is for a defect that was confirmed in ngx_mruby and that
    upstream mruby has not fixed. It is a commit of its own, comes with its
    test in the suite of this repository, and has an entry here that names
    the files, the reason and how to tell that a release of mruby has the
    fix. For the changes that the last entry groups, the message of each
    commit has the reason, and its test tells whether a release has the fix.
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
    - `mrbgems/mruby-random/src/random.c` and
      `mrbgems/mruby-random/test/random.rb`: mruby/mruby b49f472d5
      ("mruby-random: draw full width for integer limits above 2**32"), with
      the check of its limit written for `random_rand()` of 4.1.1, on `next`
      only: the 2.x line has a generator of its own in
      `mrbgems/mruby3-compat`. `rand(n)` of mruby 4.1.1 gives numbers below
      2**32 only, however large `n` is.
    - `src/string.c`, `mrblib/string.rb`, `test/t/string.rb`,
      `mrbgems/mruby-string-ext/src/string.c`,
      `mrbgems/mruby-string-ext/test/string.rb`,
      `mrbgems/mruby-sprintf/src/sprintf.c` and
      `mrbgems/mruby-sprintf/test/sprintf.rb`: mruby/mruby 31b2db736
      ("mruby-string-ext: cut a prefix, a suffix and the surrounding whitespace
      by bytes"), 9a3c5da6c ("mruby-string-ext: count characters, not bytes, in
      String#insert"), 23a8b1055 ("string.rb: count in bytes throughout
      String#sub and String#gsub"), 36bffdd02 ("mruby-sprintf: count characters,
      not bytes, in %s, %p and %c"), 20a4a70ac ("string.rb: let String#sub! and
      #gsub! look the pattern up as #sub and #gsub do"), 62add3ef8 ("string.rb:
      do not raise in String#gsub when the block shortens the receiver") and
      ab073b133 ("string: do not refuse gsub/each_line rescan offset inside a
      character for a byte needle"), each in a commit of its own, on `next`
      only: the 2.x line has methods of its own in `mrbgems/mruby3-compat`.
      36bffdd02, 20a4a70ac and ab073b133 have the lines around them as they are
      in 4.1.1. In a build with `MRB_UTF8_STRING`, which mruby-encoding turns on,
      these methods of mruby 4.1.1 take a number of bytes for one of characters.
      160079367 ("feat: support UTF-8 characters in String#tr family") is left
      out: it writes `String#tr`, `#delete`, `#squeeze` and `#count` anew for
      the default build, too, where they work and would become slower.
    - `src/hash.c`, `include/mruby/internal.h`,
      `mrbgems/mruby-bigint/core/bigint.c` and two tests of `test/t/hash.rb`
      that took the places of the numbers for fixed: a change of this
      repository, which no commit of mruby/mruby has. The place of a number
      in the table of a Hash, and in those of `Array#uniq` and of a large
      Set, comes from the hash function with a random key that places the
      String keys, so that the time does not depend on what the numbers are.
      It builds on the changes of `src/hash.c` for String keys in the entry
      below. After an update of `mruby/` to a release without the fix,
      apply it again after them, and run
      `test/t/cases/hash_many_names.rb`: its cases for numbers fail without
      it.
    - Other changes of this repository, in `include/mruby.h`,
      `include/mruby/gc.h`, `include/mruby/internal.h`, `mrblib/string.rb`,
      `src/fp_uscale.c`, `src/gc.c`, `src/hash.c`, `src/state.c`,
      `src/string.c`, `src/symbol.c`, `src/vm.c`,
      `mrbgems/mruby-set/src/set.c` and `test/t/hash.rb`. Each is a commit of its own, and `git log -- mruby/`
      shows them. Apply them again at an update of `mruby/`, except those
      whose fix the release has. The one of
      `src/vm.c` that `test/t/cases/break_wait.rb` tests is also
      `test/mruby-master/vm-break-vmexec.patch`, for the run against the
      `master` of mruby/mruby.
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
