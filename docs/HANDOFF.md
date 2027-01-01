# Handoff: the state of the work

## State as of 2027-01-01 (08:30 UTC)

- Heads: `master` and `v2.x` are `cc878922ee`, the merge of
  [#1160](https://github.com/matsumotory/ngx_mruby/pull/1160), and `next` is
  `86fdc642`, the merge of
  [#1159](https://github.com/matsumotory/ngx_mruby/pull/1159). `next` has
  `master` up to `23551bcdb8`.
- Open pull requests, besides the one that brings this text and the one that it
  builds on: [#1156](https://github.com/matsumotory/ngx_mruby/pull/1156) (the
  check of the public text reads every commit),
  [#1157](https://github.com/matsumotory/ngx_mruby/pull/1157) (an added file that
  was removed again is no reason to rewrite a branch),
  [#1158](https://github.com/matsumotory/ngx_mruby/pull/1158) (both for `next`),
  [#1161](https://github.com/matsumotory/ngx_mruby/pull/1161) (the rulesets and
  the settings allow a merge commit only) and
  [#1162](https://github.com/matsumotory/ngx_mruby/pull/1162) (how to read and
  take back a history with every commit).
- v2.8.4 is the latest stable release: the tag `v2.8.4` is on `04ec3b766`,
  and
  [the release](https://github.com/matsumotory/ngx_mruby/releases/tag/v2.8.4)
  was published on 2026-12-28 at 16:20 JST (`isImmutable` is true; `gh
  release verify` passes), with the notes `docs/releases/v2.8.4.md` and
  `.ja.md`. It is a release of fixes, with 25 entries under "Behavior
  changes: read before upgrading".
- The check before the 2.8.4 tag ("Before the tag" in `docs/releases/README.md`; it
  needed no pull request of its own). Four pull
  requests were merged into `master` between `v2.8.3` and the fixes: #1077
  (the installation guide and the links of the notes, no entry), #1079 (the
  test harness, no entry), #1086 (the rules for pull requests, no entry) and
  #1092, whose body names its entries. The two files of the notes were
  compared. The suite ran in ubuntu:22.04 containers on linux/arm64, on a tree
  that differs from the tag in documents and `.github/CODEOWNERS` only: the
  static module (3,180 assertions), the dynamic module (3,174), nginx 1.26.3
  (3,167), the sanitizers and valgrind (3,180 each, no report and 0 errors),
  all passed. In nginx-tests (511 files), no file fails with ngx_mruby only;
  with the handlers and filters that the run adds, the same 36 files fail as
  with v2.8.3. The code was read by reviewers that had not written it, no "must
  fix" was open.

  The comparison of performance with v2.8.3 (`sh test/perf/compare.sh`, in an
  ubuntu:22.04 container on linux/arm64) has its 15 rows at `ok`, from -0.41%
  (`match`, 40591 → 40424) to +1.36% (`hello`, 10826 → 10974).
- v3.0.0-rc.6 is the latest pre-release: the tag `v3.0.0-rc.6` is on
  `c8674ba76`, and
  [the release](https://github.com/matsumotory/ngx_mruby/releases/tag/v3.0.0-rc.6)
  was published on 2026-12-28 at 16:24 JST (`isImmutable` is true).
  `tarball.yml` attached `ngx_mruby-3.0.0-rc.6.tar.gz` (16,567,671 bytes,
  `sha256:386e026f4d2b`) to the draft
  ([run 52246971664](https://github.com/matsumotory/ngx_mruby/actions/runs/52246971664)).
  Its attestation verifies with the digest `c8674ba76`, and its content is
  that of `git archive` of the tag, with `bundled_sources.json` and the
  sources of the gems under `mruby/build/` added. `images.yml` ran on the push
  of the tag
  ([run 52247516434](https://github.com/matsumotory/ngx_mruby/actions/runs/52247516434),
  success):
  the four images (`3.0.0-rc.6-nginx1.31.11`, `3.0.0-rc.6-nginx1.30.9` and the
  `-alpine` tag of each) can be read without signing in, and the attestation of
  each verifies with the tag and `c8674ba76`.
- The check before the 3.0.0-rc.6 tag, in the same way. Fourteen pull requests
  were merged into `next` between `v3.0.0-rc.5` and the fixes: #1076, #1078
  (the installation guides and the links of the notes, no entry), #1080 (the
  test harness, no entry), #1090 (the jobs under valgrind, under "Build and
  test changes"), #1081,
  #1082, #1084, #1085, #1087, #1088 and #1091 (the site, no entry), #1083 (the
  rules for pull requests, no entry), #1089 (a test case, under "Build and
  test changes") and #1093, whose body names its entries. The two files of the
  notes were compared. The suite ran on a tree that differs from the tag in four
  files of `docs/releases/` only: the static module (3,807 assertions), the
  dynamic module with nginx 1.30.9 (3,802), the same with the case of the
  observability guide (3,809), the sanitizers and valgrind (3,807 each, no
  report and 0 errors), and the soak (22 scenarios), all passed. In
  nginx-tests, no file fails with ngx_mruby only, nor with the handlers and
  filters that the run adds. In a build with mruby-encoding, 3,803 of 3,807
  assertions pass: three compare the text of `inspect` or a list of methods,
  and one meets the defect of the row on this build under "Queue", which
  v3.0.0-rc.5 has as well.

  The comparison of performance with v3.0.0-rc.5 has 43 of its 44 rows at `ok`,
  from -0.41% (`body_reader_64k`, 42813 → 42636) to +2.49% (`sub_request`,
  43875 → 44967). `event_change_data_50` is at `WARN`, +3.87% (1090253 →
  1132464): Ruby replaces text in 50 events with `String#sub`, about 840
  instructions more for each call. The row is accepted for this release: its
  limit was 5%, and the instructions belong to the fixes of
  mruby-onig-regexp.
- Advisories: 12 were published on 2026-12-28 from 16:24 to 16:25 JST, without
  CVE ids, as
  [advisories of this repository](https://github.com/matsumotory/ngx_mruby/security/advisories).
  v2.8.4 fixes ten of them and v3.0.0-rc.6 ten, eight in common. The body of
  each release has a table of its ten, and the entries of the notes link them.

## How to use this file

This file records where the work on ngx_mruby stands now, so that any session,
clone or contributor can continue it: the heads of the branches, the latest
release of each line, the open pull requests, the work in progress, and the
queue with what each item waits for. It is short enough to be read as a whole
before work starts.

- It records state, not rules and not decisions. The rules are in
  [AGENTS.md](../AGENTS.md), the plan for v3 is
  [docs/proposals/v3-plan.md](proposals/v3-plan.md), and a decision is written
  in the document that it concerns. "Session handoff" in AGENTS.md says when
  this file changes, and what happens to a decision that cannot be written in
  its place yet.
- What is finished leaves this file in the pull request that finishes it, and a
  new release replaces the record of the one before it on its line. The pull
  requests, the release notes and `git log` keep the history.
- Until 2027-01-01, this file also kept every decision and every merged pull
  request since October 2026. Documents of that time, such as the archived
  proposals, name "Decisions" of this file: they mean
  [that version](https://github.com/matsumotory/ngx_mruby/blob/86fdc6426933707744071468d8867540c2299b32/docs/HANDOFF.md)
  (`git show 86fdc642:docs/HANDOFF.md`).
- The file lives on `next`. From a checkout of another branch, read it with
  `git fetch origin next` and `git show origin/next:docs/HANDOFF.md`.
- The statements about branches, pull requests and issues were checked with
  `gh` and `git` at the time in the heading above. Check them again before
  you act on them: other sessions merge pull requests all the time.

## Work in progress

- **Late frames of the home page on a phone.** With
  [#1152](https://github.com/matsumotory/ngx_mruby/pull/1152), an iPhone 17 Pro had
  4 late frames of 2389 in the first run of 40 seconds, and 49 of 2306 and 36 of 2324 in
  the two right after it; the longest gap was 39 ms. Most of what is left is where some
  40 new pictures come in a second, at the film times 75 to 81 and 97 to 101. Two ways
  out of it were tried and dropped:
  - Every other picture at these places, on a phone only. At the moment of a picture that
    is left out, the one in its place has 28 to 34 dB, and 39 is the least for one that
    looks the same.
  - Less work for a new picture. Of its 0.95 ms on the processor of a computer, the shaders
    of the page take some 0.3, and the browser's copy of the frame most of the rest: a few
    per cent of a frame could be won at most.

  Whoever looks once sees a run like the first one. A timetable that is slower at these
  two places would help the later runs and change the rhythm of the film, so it is done
  only if a reader sees late frames in a first run.
  [How to find out what a frame costs](../site/art/README.md#how-to-find-out-what-a-frame-costs)
  has the order of the work.

## Queue

| Follow-up | Target branch | Waits for |
|---|---|---|
| Merge `master` into `next` after each merge into `master`. Model: #573. | `next` | Ready to start: `master` is at `cc878922ee` (#1160), and `next` has it up to `23551bcdb8` |
| `String#tr`, `#delete`, `#squeeze` and `#count` in a build with mruby-encoding, which the default build does not have, take the bytes of a character for characters. The other methods that differed from Ruby there have the fixes of mruby ("Do not" in [AGENTS.md](../AGENTS.md)). The commit 160079367 of mruby supports these four, but writes them anew for every build, and the default one, where they work, would become slower | `next` | A release of mruby that has the commit |
| The pictures of the home page, when they are made again from the model (`site/art/`). The change of 2026-12-28 kept all of them. (a) `"tokens" => 200` on the machine can be read as the status 200 of HTTP: show a number that cannot, with whose limit it is and for which period, also in `test/html/home_gateway.rb` and `examples/gateway/`. (b) On a phone, the letters on the name plates of the tools are about 6px high, and in a wide window the header covers the plate of `search`. (c) The scenes of the route, the limit and the tools have the same composition and the same weight: tell them apart, with a short one, a long one and a close one. (d) Where the machine runs at full speed, light its cylinders one after another, the first three for the route, the limit and the access, and the fourth for the name | `next` | The next change of the model or of a scene that needs new pictures |
| The time of the job `perf` of `test.yml`: 32 minutes and 47 seconds in the run of [#1071](https://github.com/matsumotory/ngx_mruby/pull/1071) ([run 51503678082](https://github.com/matsumotory/ngx_mruby/actions/runs/51503678082)), of the 40 of its `timeout-minutes`: 4.5 minutes for the two builds and 28 for the scenarios, 8 of them for `event_change_pass_50` and `event_change_data_50`. These two measure a tenth of `PERF_N` now, as the `jwt_*` scenarios do, which by estimate leaves about 25 minutes. Ways to make it shorter, before a new scenario brings it near the limit again: measure the base and the head at the same time (the runner has four CPUs, and the counts are instructions, not times; the scenarios with an upstream vary with when its response arrives, so compare two such runs of one build first), or run the scenarios in two jobs | `next` | Ready to start |
| The agent kit ([the proposal](proposals/agent-kit.md)): a plugin for coding agents that starts ngx_mruby locally, in the repository [`matsumotory/ngx-mruby-agent-kit`](https://github.com/matsumotory/ngx-mruby-agent-kit). Version 0.2.0, on the image of `v3.0.0-rc.5`, has steps 1 to 3 of section 5 of the proposal; the `Status:` of the proposal says what each step was checked with. Left: (a) the check that matches a `tool_use` of the model's stream with the `tools/call` that the agent sends, which section 5 keeps for later; (b) the skills that add a metric or a control (section 3.3); (c) the runs that were not done: a subscription sign-in, a real remote MCP server, Antigravity CLI against the real Gemini API, a real subscription's `rate_limits`, real sessions of Claude Code and Codex with the changes of the kit's pull request 8, and the update of an installed plugin to 0.2.0 | the kit's repository; `next` for the capabilities and their tests | (a) and (b) ready to start; (c) an account or a server of each kind |
| A phase indicator on the documentation pages of one request phase (where in the request the page's handler or directive works), proposed in the rebrand survey and listed as open work of the archived [site proposal](proposals/archive/site.md#4-visual-direction); not built. Without it, a reader of such a page finds the phase only in its text or in the request phases diagram of `/concepts/request-phases/` | `next` | Ready to start: the design goes through [Site design acceptance](../site/DESIGN.md#site-design-acceptance) |
| The patch of the vendored ngx_devel_kit for nginx's complex value end code (`src/ndk_rewrite.c`, `src/ndk_rewrite.h`, guarded by `NDK_HAVE_HTTP_SCRIPT_COMPLEX_VALUE_END_CODE`; #921, #923) is replaced by upstream's fix: when vision5/ngx_devel_kit ships it, `./update-devkit-subtree` on `master` and on `next` takes the upstream tree, the patch and its exception under "Do not" in `AGENTS.md` are removed, and the release notes say so | `master` and `next` | A commit or release of vision5/ngx_devel_kit that appends the end code in `ndk_http_rewrite_value` |
| An end-to-end benchmark scenario: throughput and p50 and p99 latency with `oha` or `h2load`, planned in AGENTS.md "Design principles" and in section 8 of the plan, which also records the reference proxy end to end | `next` | Ready to start; where the results are recorded is decided when it is added (AGENTS.md) |
| The commit of nginx-tests that `test/nginx-tests/run.sh` pins (`ec44bc80c4bf`, 2026-10-16) is older than nginx 1.31.11: `control_api.t`, `http_resolver.t` and `stream_ssl_preread_protocol.t` fail on nginx with and without ngx_mruby. At `a4a6bbd1163e` (2026-12-22) the three pass on nginx without ngx_mruby. To do: move the pin in a pull request of its own, with the summaries before and after ("The pinned commit of nginx-tests" in `docs/test/README.md`), and check the subtests in `known.txt` against the new files | `next` | Ready to start |
| A test of Encrypted Client Hello, the part that is left of the test harness rewrite (step 2 of section 6 of the plan; Pillar E), whose other parts `docs/test/README.md` describes | `next` | Ready to start: the cell of the full `build` matrix with OpenSSL 4.1.1 has ECH; the other cells build 3.5.10, so the test runs in that cell only and is skipped elsewhere |
| The comments in `src/` and `test/` that name `docs/proposals/core-stabilization.md` (19 places, `git grep -n proposals/core-stabilization -- src test`; two more already name `archive/`) and `docs/proposals/core-alpha1.md` (49 places, `git grep -n proposals/core-alpha1 -- src test`): the two proposals are now in `docs/proposals/archive/`. To do: point them at the new paths, or at the section "How a handler waits" of `docs/DEVELOPMENT.md`. The comment of `test/t/cases/request_api.rb` that names a decision of 2026-10-04 in this file goes to the same place | `next` | Ready to start (a change of `src/`, even of its comments alone, makes `test/ci/changes.sh` give `build=standard`, so the run builds four cells and starts `soak` and `perf`) |
| What is left of step 7 of section 6 of [the plan](proposals/v3-plan.md), the agent proxy. Of part (b): the C-side measures of named JSON fields and the count of text-delta characters (the SSE event filter row of section 4), and the Ruby share of the event filter at its target of 1 H (section 8). Part (d), the non-blocking socket API with worker timers, Redis on it and budgets shared across hosts: until it lands, the reference proxy keeps its budgets in the shared dictionary of one host. Neither holds back v3.0.0 (item 16 of section 7) | `next` | (b) ready to start; (d) the evaluation of the design of the socket API (the Pillar C row) |
| The conversion of decimal strings at the lower bound of a 64-bit integer in mruby 4.1.1, which both branches bundle: `String#to_i` returns -9223372036854775808 for a negative number whose absolute value starts with the digits of 9223372036854775808 and has more digits after them, and `Integer("-9223372036854775808")`, the lower bound itself, raises `ArgumentError`. Upstream mruby fixed both on its `master` branch in commit `b182e5b65e4b`, which neither 4.1.0 nor 4.1.1 contains. `Nginx::Request#body_json` does not go through this conversion since [#930](https://github.com/matsumotory/ngx_mruby/pull/930), so it is not affected. The results are limited to the narrow inputs above | `master` and `next` | A release of mruby that contains `b182e5b65e4b`; the update of `mruby/` with `./update-mruby-subtree` takes it |
| The AI uses of v3 beyond the agent proxy: the next work comes from [the ledger of the uses](proposals/edge-control.md#use-cases-and-the-features-they-need), first its row at `designing` ([MCP progressive retrieval](proposals/edge-control.md#mcp-progressive-retrieval)), then its rows at `direction`. [Loop and burst protection](proposals/edge-control.md#mcp-burst-control) and [interaction trajectories](proposals/edge-control.md#mcp-trajectory-logging) are at `next` since part A of the MCP gateway parts (#1034), and [MCP tool authorization](proposals/edge-control.md#mcp-tool-authorization) since part B (#1038). [MCP tool profiles](proposals/edge-control.md#mcp-tool-profiles) is at `next` since [#1057](https://github.com/matsumotory/ngx_mruby/pull/1057), with [its guide](guides/mcp-tool-profiles.md), for the tools of each profile by the route and by the token; a backend MCP server for each profile is at `direction`. [Guardrails on streamed responses](proposals/edge-control.md#streamed-response-guardrails) are at `next` since #1049, and [the control of AI crawlers and bots](proposals/edge-control.md#ai-crawler-and-bot-control) since #1052, for the limit of each agent that signs its requests. [Model API fallback](proposals/edge-control.md#llm-api-fallback) is at `next` since #933, for the fallback after a 529 that the reference proxy runs; the fallback after a 429 or a 5xx and the cooldown are at `direction`, in the section "LLM fallback, bot policy and semantic cache" of the proposal, with no test. [Telemetry from the log handler](proposals/edge-control.md#log-handler-telemetry) is at `next` for the export through `ngx_otel_module` (#965). This row copies the ledger; when they disagree, the ledger holds | `next` | The row of the ledger at `designing`: MCP progressive retrieval, ready to start. The recipes of MCP tool authorization, of loop and burst protection and of interaction trajectories run on `next` since the MCP gateway parts of [mcp-gateway.md](proposals/archive/mcp-gateway.md) (#1034, #1038) |
| The case of the UDP session (`test/t/cases/stream_async_sleep_udp_session.rb`, `test/t/cases/_udp_wait_session.rb`) in a sanitizer build on a busy machine: the limit of 15 seconds for the exit of nginx includes the check of LeakSanitizer at the exit, and the helper waits 3 seconds for the start of nginx. In a sanitizer build in an ubuntu:22.04 container on linux/arm64 with 3 CPUs, the exit took 1.3 to 1.7 seconds idle and 14.2 to 22.0 seconds beside 12 to 24 busy loops, and nginx logged `exiting` 0.1 to 0.3 seconds after the signal in every run that measured it (the review of [#1054](https://github.com/matsumotory/ngx_mruby/pull/1054#issuecomment-7985554403)). To do: measure the time until nginx logs `exiting`, and give the helper the limits of the other helpers that start an nginx (30 or 60 seconds) | `master` | The approval that "Writing tests" in AGENTS.md asks for a change of an expectation; CI is not affected so far (the case takes 2 seconds there) |
| The generated reference of the site (Pillar F of the plan): the directives from the `ngx_command_t` tables, the Ruby API with YARD and yard-mruby, the C API with Doxygen. `site/scripts/check-reference.mjs` checks, among other things, that each directive name has a heading in `docs/directives/README.md`; the pages are written by hand | `next` | Ready to start; no step of the archived site proposal produced it |
| ClusterFuzzLite with a fuzzer that drives request headers, variables and SNI through mruby handlers (the Pillar E row of the plan, 3.7); there is no `.clusterfuzzlite/` yet. Without it, no check feeds generated input to the C code that passes these values to mruby, and a defect there is found only by reading the code or by a report | `next` | Ready to start |
| The differences of the `master` of mruby that the next update of `mruby/` has to decide. `test/mruby-master/known.txt` lists them: `Process.fork` and `Kernel#fork` exist since mruby `d5c27922d463`, and `unpack("m")` decodes base64 without its padding, as Ruby does, since mruby `757217c2aa94`. The run of 2026-12-25 with mruby `6397ac1592f2` ([run 51661444806](https://github.com/matsumotory/ngx_mruby/actions/runs/51661444806)), on `next` before v3.0.0-rc.5, had one more, which the list does not have: `test/t/cases/regexp_match_variables.rb` | `next` | The next update of `mruby/`: run [the suite against mruby master](test/README.md#the-suite-against-mruby-master) by hand first, and decide the listed tests and this one |
| The stable `v3.0.0` and the promotion of v3 to `master` ([Promoting v3 to master](DEVELOPMENT.md#promoting-v3-to-master)): the conditions there (no defect reported against the last release candidate blocks the release; the migration guide and the release notes complete); then the check of "Before the tag" for v3.0.0 on the tip of `next`, from the last `v3.0.0-rc.N` tag (every cell of the build matrix, the comparison with that tag, the release notes of the pull requests merged since it), the tag, and the steps of the promotion | `next`, then `master` | The decision to release it, which is made at that time: no date and no period is set ("Decisions on the promotion" in `docs/DEVELOPMENT.md`). All capabilities planned for v3.0.0 are in `v3.0.0-rc.5`. Condition 3 of the promotion, the last v2 release tagged on `master`, is met by v2.8.4 (2026-12-28). The check of "Before the tag" for v3.0.0 can be prepared before the decision; the tag of v3.0.0 and each step of the promotion follow the owner's go-ahead. Step 4 of the promotion lists the workflows, scripts and documents that name a branch; they are searched again before the promotion |
| What only a real release shows of [#1068](https://github.com/matsumotory/ngx_mruby/pull/1068), whose tests run the shell of the steps with fake commands (`.github/scripts/test_release_workflows.rb`). Done at `v3.0.0-rc.5`: the job `attach` of `tarball.yml` checked the draft and attached the tarball ([run 51819539082](https://github.com/matsumotory/ngx_mruby/actions/runs/51819539082)). Left: the job `manifest` of `images.yml` moving `mainline`, `latest`, `stable` and their Alpine forms on GHCR; and two `manifest` jobs of different tags, of which one waits for the other. To do: read the log of each at the first release that has it, and compare the digest of each tag that moved with that of `<release>-nginx<version>`. The daily comparison of the tags that move is in the copy of `image_rebuilds.sh` that runs from `master`, so it starts with the promotion | `next` | `v3.0.0`, the first release with the tags that move |
| `StringIO` from mruby's own gem. ksss/mruby-stringio has moved into mruby as `mrbgems/mruby-stringio` ([mruby/mruby#8053](https://github.com/mruby/mruby/pull/8053)). mruby 4.1.1 does not have the gem, so the build takes the copy in `mrbgems/mruby-stringio` of this repository, made from the commit `ce75107c48f4`, which `mrbgems/rack-based-api` depends on. To do in the update of `mruby/` to a release that has it: depend on `core: 'mruby-stringio'` in `mrbgems/rack-based-api/mrbgem.rake`, remove the copy with its entry in `dist/vendored_sources.json` and the name in `dist/check_image.sh`, and compare what the methods return, because mruby's gem has changed since | `next` and `master` | A release of mruby with `mrbgems/mruby-stringio` |
| The line of `mruby/src/vm.c` that keeps the context's `vmexec` flag when a `break` or `return` passes a method written in C ([GHSA-2v3f-v5p6-xw28](https://github.com/matsumotory/ngx_mruby/security/advisories/GHSA-2v3f-v5p6-xw28)) stays in `mruby/` until a release of mruby has the fix; the update of `mruby/` on `master` and `next` that takes such a release removes it and its entry under "Do not" in `AGENTS.md`. A pull request to mruby/mruby with the fix and a test in `mrbgems/mruby-fiber/test/fiber2.rb`, which resumes a fiber from C after a `break` or a `return` through `Proc.c_tunnel`, was prepared on 2026-12-20 and not submitted: on the `master` of mruby/mruby at `7aa431f9d277` (2026-12-19), the test ended `mrbtest` with a segmentation fault, and with the fix every test of `build_config/default.rb` passed (3433 in all, 3305 OK, 0 KO, 0 crashes), in an ubuntu:22.04 container on linux/arm64 | `master` and `next` | A release of mruby whose `mrb_vm_exec` no longer clears `vmexec` where it throws a break to the C caller; until then, each update of `mruby/` applies the line again, as "Do not" in `AGENTS.md` asks. Submitting the pull request to mruby/mruby is not ready to start: it waits until it is established that upstream mruby wants the change for its own users, and for a decision to offer it |
| `$+` in the copy of mruby-onig-regexp (`mrbgems/mruby-onig-regexp`) is the last group of the expression also when that group took no part in the match, and the whole match without a group, where CRuby gives the last group that took part, and `nil`; and `$~` after `String#gsub` and `#scan` is mostly `nil`. `docs/class_and_method/README.md` describes both. The groups of `$~` in the block of these methods, which this row had, are those of the match of the block since v2.8.3 and v3.0.0-rc.5 | `master` and `next` | Ready to start, as a change of the copy on `master`, which reaches `next` by the merge; on the v2 line, it needs its entry under "Behavior changes" |
| The npm packages of `site/`: (a) `overrides` in `site/package.json` gives svgo 4.1.0 the fixed css-select 7.0.0 and css-what 8.1.0; remove it when the lock has a release of svgo that asks for them ("The site" in [AGENTS.md](../AGENTS.md)). (b) A weekly check. `site/` is only on `next`, so the alerts of GitHub, which read the default branch, do not name its packages. `.github/dependabot.yml` of `master` can open update pull requests for `/site` with `target-branch: next`, but for npm it updates only the packages that `package.json` names; a published vulnerability in one that only the lock names needs `npm audit` on a checkout of `next`, in a workflow on `master` | (a) `next`, (b) `master` | (a) A release of svgo with css-select 7 and css-what 8.1; (b) ready to start |

## How a session continues

Use [Continuing shared work](DEVELOPMENT.md#continuing-shared-work) for
startup, ownership, checkpoints, temporary files and resumption. The rules
are in [AGENTS.md](../AGENTS.md#session-handoff); this file records the
queue and what it waits for, while each PR records its current head and evidence.
The procedure applies to Claude, Codex and human contributors alike.

## Private material

Vulnerability reports and their fixes are handled privately as
[SECURITY.md](../SECURITY.md) describes; this file does not record them.
