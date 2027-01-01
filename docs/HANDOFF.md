# Handoff: the state of the work

## State as of 2027-01-01 (10:14 UTC)

- Heads: `master` and `v2.x` are `690e0c1d8c`, the merge of
  [#1168](https://github.com/matsumotory/ngx_mruby/pull/1168), and `next` was
  at `38aef28bd9`, the merge of
  [#1165](https://github.com/matsumotory/ngx_mruby/pull/1165), before the pull
  request that brings this text. Since the two releases of 2026-12-28,
  `master` has thirteen pull requests: #1094, which writes v2.8.4 into the
  installation guide, #1119, whose clone for a build leaves out the
  history, #1155, the rules on what one pull request and one commit hold,
  on one improvement at a time, and on a history that is not tidied up
  ("Branches and pull requests" and "What public records hold" in `AGENTS.md`),
  and five that go with #1155: a diverged `v2.x` is repaired without a force push
  (#1160), the settings that allow a merge commit only (#1161), how to read and
  take back a history with every commit (#1162), when to commit (#1163), and
  small pull requests, with a size that asks for a second look (#1164). Five more
  follow from these rules. The checks read every commit of a branch and ask for no
  rewrite of what need not be hidden: the check of the public text (#1156), the
  advice on an added file that was removed again (#1157), and which of such files
  fail (#1168). One purpose, and no longer a size, decides what a pull request holds
  (#1166). "What public records hold" and "Review and merge" stand within the first
  32 KiB of `AGENTS.md`, for tools that read no more (#1167). `next` has #1095 (the guides install v3.0.0-rc.6), #1117 (the job
  `files` of `test.yml` fetches the history without the contents of its files),
  #1118 (the same as #1119, with the examples), #1121 (Strings with multibyte
  characters, a key for each API in the test behind `examples/gateway/`, and a
  smaller source tarball), and pull requests for the home page. Before them came
  the fixes of the two releases,
  `04ec3b766` of v2.8.4 and `c8674ba76` of v3.0.0-rc.6, both merged on
  2026-12-28 at 16:19 JST from the private fork of an advisory, and those that
  needed no advisory:
  [#1092](https://github.com/matsumotory/ngx_mruby/pull/1092) on
  `master` (`25dbbc8f4`, 14:50 JST) and
  [#1093](https://github.com/matsumotory/ngx_mruby/pull/1093) on `next`
  (`fecf05c42`, 15:19 JST). `next` has `master` up to `690e0c1d8c`
  with the pull request that brings this text.
- Since 2027-01-01, the rulesets `protected-lines` and `owner-approves` and the
  settings of the repository allow a merge commit only. A squash or a rebase
  takes the commits of a pull request out of the history. The list of the
  rulesets in `docs/DEVELOPMENT.md` and its Japanese page say so (#1161).
- Open pull requests: the one that brings this text,
  [#1158](https://github.com/matsumotory/ngx_mruby/pull/1158), and the draft
  [#1169](https://github.com/matsumotory/ngx_mruby/pull/1169), after which the
  documents give a reason in place of pointing at "Decisions" of this file.
- v2.8.4 is the latest stable release: the tag `v2.8.4` is on `04ec3b766`,
  and
  [the release](https://github.com/matsumotory/ngx_mruby/releases/tag/v2.8.4)
  was published on 2026-12-28 at 16:20 JST (`isImmutable` is true; `gh
  release verify` passes), with the notes `docs/releases/v2.8.4.md` and
  `.ja.md`. It is a release of fixes, with 25 entries under "Behavior
  changes: read before upgrading".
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
- Advisories: 12 were published on 2026-12-28 from 16:24 to 16:25 JST, without
  CVE ids, as
  [advisories of this repository](https://github.com/matsumotory/ngx_mruby/security/advisories).
  v2.8.4 fixes ten of them and v3.0.0-rc.6 ten, eight in common. The body of
  each release has a table of its ten, and the entries of the notes link them.
- The releases before them: v2.8.3 (the tag on `6170e7c70`) and v3.0.0-rc.5
  (`24ea4f3c7`), both published on 2026-12-26, with 25 advisories: 20 of this
  repository, and one each of
  [mruby-redis](https://github.com/matsumotory/mruby-redis/security/advisories),
  [mruby-vedis](https://github.com/matsumotory/mruby-vedis/security/advisories),
  [mruby-localmemcache](https://github.com/matsumotory/mruby-localmemcache/security/advisories),
  [mruby-simplehttp](https://github.com/matsumotory/mruby-simplehttp/security/advisories)
  and
  [mruby-httprequest](https://github.com/matsumotory/mruby-httprequest/security/advisories).
- The five gems. The fixes were merged into their `master` branches on
  2026-12-26 at 02:02 to 02:10 JST: mruby-redis is at `71622cbcc39e`,
  mruby-vedis at `5b822f61d50b`, mruby-localmemcache at `b262d53c71bc`,
  mruby-simplehttp at `5a68c87ff3e7` and mruby-httprequest at
  `7636f352aa42`. Since v2.8.4, a v2 build takes mruby-redis,
  mruby-vedis and mruby-localmemcache at the commits that
  `mrbgems/v2-build.rb` names; it builds mruby-simplehttp and mruby-httprequest
  from the copies under `mrbgems/`, which have the fixes since v2.8.3.
  `build_config.rb.lock` of
  `next` names the last commit before the merge commit for mruby-redis,
  mruby-simplehttp and mruby-httprequest, whose files are the same. Since
  02:32 JST, a ruleset of each gem (`protected-master`) lets `master`
  change only through a pull request with one approval, refuses a force
  push and a deletion, and lets an administrator pass over the approval in
  a pull request only.
- The agent kit: version 0.2.0, on the image of v3.0.0-rc.5, is on its
  `main` (`5d356b8c8`,
  [ngx-mruby-agent-kit#14](https://github.com/matsumotory/ngx-mruby-agent-kit/pull/14),
  merged on 2026-12-26 at 02:31 JST), and
  [its two advisories](https://github.com/matsumotory/ngx-mruby-agent-kit/security/advisories)
  were published at 02:32 JST. The repository takes private reports of
  vulnerabilities and has the alerts of Dependabot on.
- CI of the tags. A run of every cell passed before the fixes were merged, on
  `25dbbc8f4` of `master`
  ([run 52241341423](https://github.com/matsumotory/ngx_mruby/actions/runs/52241341423))
  and on `fecf05c42` of `next`
  ([run 52241345671](https://github.com/matsumotory/ngx_mruby/actions/runs/52241345671)).
  The runs on the pushes of the two tags
  ([run 52246956490](https://github.com/matsumotory/ngx_mruby/actions/runs/52246956490)
  and
  [run 52247516557](https://github.com/matsumotory/ngx_mruby/actions/runs/52247516557))
  built every cell again, and all of them passed. The cells that failed
  for the tags of v2.8.3 and v3.0.0-rc.5 did so for reasons of the test
  harness, which #1079 and #1080 corrected.
- Code scanning: no alert is open, of CodeQL or of OpenSSF Scorecard. The
  alerts that stay as they are were dismissed with their reason. The newest
  of Scorecard is Pinned-Dependencies for `mruby/Dockerfile` (alert 86),
  dismissed on 2026-12-26: the file comes with the vendored tree of mruby,
  and no build of ngx_mruby uses it.
- The site. `site.yml` deploys nothing while a guide installs a pre-release
  older than the newest tag. The guides install v3.0.0-rc.6 since #1095.
- Since 2026-12-26, the settings of the repository require a full commit SHA
  for every action that a workflow uses ("Static analysis of the workflows"
  in `docs/test/README.md`).
- The home page. Since #1091, it goes around one machine as the reader
  scrolls, or plays. A scene says what the reader wants, gives the answer when it
  has happened, and then offers the one button that takes it to the reader's agent
  (the decision of 2026-12-28 under "Decisions"). Since #1116, the asks talk
  something over, and the end of the page has six topics to choose from (the decision
  of 2026-12-29). The trial, one of them, runs
  `examples/gateway/`, the guide `/guides/gateway/`.
  The pictures come from their own host, `https://ngx-mruby-site-media.pages.dev`,
  and from the site itself when that host does not send them (#1120). Since
  #1124, there are fewer and larger ones: 3840 px wide for
  a computer and 1344 px for a phone, on the whole way. Since #1138, the first screen
  waits until all of them are there, for 15 seconds at most, and then nothing is loaded
  on the way. Whoever comes back to a place on it does not wait (the decision of
  2026-12-29). The browser has the shape of
  the machine and draws it at the frames of the screen, with the colors of the two
  pictures between which it is.
  [The home page](../site/DESIGN.md#the-home-page) in `site/DESIGN.md` has
  its rules, and `site/art/README.md` how its pictures are made.
- The cells under valgrind. In the run of a pull request on 2026-12-27, the
  first of the two jobs of the cell reached its limit of 60 minutes
  ([run 52143310207](https://github.com/matsumotory/ngx_mruby/actions/runs/52143310207)),
  and so did two of the 20 jobs under valgrind of the nightly run of
  2026-12-26
  ([run 51989598969](https://github.com/matsumotory/ngx_mruby/actions/runs/51989598969)).
  Since [#1090](https://github.com/matsumotory/ngx_mruby/pull/1090), each cell
  under valgrind runs as three jobs, with the weights of
  `test/t/cases/_part.rb` measured again. They took 20 to 36 minutes in the
  runs of #1090 and #1089. `test/ci/part_test.sh` checks that `test.yml` runs
  every part and that these parts take about the same time.
- `mruby-master.yml` starts on "Run workflow" only, on both branches: the
  suite against the `master` of mruby/mruby is run by hand when it is
  needed.
- The check before the 2.8.4 tag, recorded here because it needed no pull
  request of its own ("Before the tag" in `docs/releases/README.md`). Four pull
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
  and one meets the first defect of the row on this build under "Queue", which
  v3.0.0-rc.5 has as well.

  The comparison of performance with v3.0.0-rc.5 has 43 of its 44 rows at `ok`,
  from -0.41% (`body_reader_64k`, 42813 → 42636) to +2.49% (`sub_request`,
  43875 → 44967). `event_change_data_50` is at `WARN`, +3.87% (1090253 →
  1132464): Ruby replaces text in 50 events with `String#sub`, about 840
  instructions more for each call. The row is accepted for this release: its
  limit was 5%, and the instructions belong to the fixes of
  mruby-onig-regexp.
- The check before the 2.8.3 tag, recorded here because it needed no pull
  request of its own ("Before the tag" in `docs/releases/README.md`). Ten
  pull requests were merged into `master` between `v2.8.2` and the fixes:
  #1043, #1045, #1053, #1061, #1064, #1063, #1069, #1056, #1072 and #1073.
  The suite ran in ubuntu:22.04 containers on linux/arm64, on a tree that
  differs from the tag in documents, comments and the start of
  `mruby-master.yml` only: the static module (2,766 assertions), the
  dynamic module (2,760), nginx 1.26.3 (2,753), OpenSSL 1.1.1w built from
  source (2,766), the sanitizers and valgrind (2,766 each, no report and 0
  errors), all passed. In nginx-tests (511 files), no file fails with
  ngx_mruby only; with the handlers and filters that the run adds, the same
  two files fail as with v2.8.2.

  The comparison of performance with v2.8.2 (`sh test/perf/compare.sh`, in
  an ubuntu:22.04 container on linux/arm64) has two rows at `WARN`,
  `sub_request` and `ruby_call_10`, which are accepted (the row of
  2026-12-25 under "Decisions"):

  ```
  perf: N=20000 WARMUP=2000; Ir per request of nginx; WARN from 3.0%, FAIL from 5.0% on the number in the column judged: w/o GC/const (Ir/req minus the GC and the constant lookups that missed the cache), or w/o GC (minus the GC only) where the head clears the constant cache more often, or clears it and misses more lookups (const_clears, const_misses), or where one build has an mruby without a constant cache
  perf: gems: 15 in both builds, 0 at different commits, 0 only in base, 0 only in head
  perf: mruby: base 4.1.1, head 4.1.1; accepted differences (accepted.txt): none apply

  scenario               base Ir/req  head Ir/req  change  base w/o GC  head w/o GC  change w/o GC  base w/o GC/const  head w/o GC/const  change w/o GC/const   GC share        judged  result
  hello                        11025        11179  +1.40%        10687        10827         +1.32%              10687              10827               +1.32%  3.1%/3.1%  w/o GC/const      ok
  headers                      28230        28093  -0.49%        26660        26670         +0.04%              26660              26670               +0.04%  5.6%/5.1%  w/o GC/const      ok
  var                          21403        21446  +0.20%        20349        20376         +0.13%              20349              20376               +0.13%  4.9%/5.0%  w/o GC/const      ok
  filter                       13846        14151  +2.21%        13210        13449         +1.80%              13210              13449               +1.80%  4.6%/5.0%  w/o GC/const      ok
  sleep                        14569        14921  +2.41%        14088        14411         +2.29%              14088              14411               +2.29%  3.3%/3.4%  w/o GC/const      ok
  sub_request                  44095        45486  +3.15%        43335        44695         +3.14%              43335              44695               +3.14%  1.7%/1.7%  w/o GC/const    WARN
  file                         13405        13668  +1.96%        12768        12964         +1.53%              12768              12964               +1.53%  4.8%/5.2%  w/o GC/const      ok
  match                        43177        42706  -1.09%        40901        40601         -0.73%              40901              40601               -0.73%  5.3%/4.9%  w/o GC/const      ok
  proxy_plain_2k               21918        22211  +1.34%        21918        22211         +1.34%              21918              22211               +1.34%  0.0%/0.0%  w/o GC/const      ok
  proxy_plain_64k              22234        22512  +1.25%        22234        22512         +1.25%              22234              22512               +1.25%  0.0%/0.0%  w/o GC/const      ok
  proxy_stream_plain_50        54261        54396  +0.25%        54261        54396         +0.25%              54261              54396               +0.25%  0.0%/0.0%  w/o GC/const      ok
  auth                         47678        47538  -0.29%        45852        45792         -0.13%              45852              45792               -0.13%  3.8%/3.7%  w/o GC/const      ok
  route_json_2k               105108       105081  -0.03%       102459       102403         -0.05%             102459             102403               -0.05%  2.5%/2.5%  w/o GC/const      ok
  ruby_call_1                  10829        11014  +1.70%        10489        10679         +1.81%              10489              10679               +1.81%  3.1%/3.0%  w/o GC/const      ok
  ruby_call_10                 37760        38995  +3.27%        34548        35731         +3.42%              34548              35731               +3.42%  8.5%/8.4%  w/o GC/const    WARN
  ```
- The check before the 3.0.0-rc.5 tag, in the same way. The suite ran on a
  tree that differs from the tag in documents, comments, the start of
  `mruby-master.yml` and `test/mruby-master/known.txt` only: the static
  module (3,206 assertions), the dynamic module (3,201), nginx 1.30.9
  (3,201), OpenSSL 3.5.9 built from source (3,206), the sanitizers and
  valgrind (3,206 each, no report and 0 errors), and the soak (22
  scenarios), all passed. In nginx-tests (511 files), no file fails with
  ngx_mruby only, nor with the handlers and filters that the run adds.

  The comparison of performance with v3.0.0-rc.4 has the 37 rows that both
  versions can run at `ok`, from -4.11% (`match`) to +2.45%
  (`body_reader_2k`); the other 7 use a capability that v3.0.0-rc.4 does
  not have:

  ```
  perf: N=20000 WARMUP=2000; Ir per request of nginx; WARN from 3.0%, FAIL from 5.0% on the number in the column judged: w/o GC/const (Ir/req minus the GC and the constant lookups that missed the cache), or w/o GC (minus the GC only) where the head clears the constant cache more often, or clears it and misses more lookups (const_clears, const_misses)
  perf: units: stream_sleep = completed TCP session; other rows = HTTP request
  perf: N=2000 for jwt_es256, jwt_ed25519, http_signature
  perf: gems: 6 in both builds, 2 at different commits, 1 only in base, 0 only in head
  perf:   https://github.com/ksss/mruby-stringio.git: base 32acb9ea9ad1, head ce75107c48f4
  perf:   https://github.com/matsumotory/mruby-redis.git: base 8d939104923b, head 28d6bec27359
  perf: mruby: base 4.1.1, head 4.1.1; accepted differences (accepted.txt): none apply

  scenario                   base Ir/req  head Ir/req  change  base w/o GC  head w/o GC  change w/o GC  base w/o GC/const  head w/o GC/const  change w/o GC/const   GC share        judged                           result
  hello                            10848        11074  +2.08%        10504        10722         +2.07%              10504              10722               +2.07%  3.2%/3.2%  w/o GC/const                               ok
  headers                          26590        26702  +0.42%        25147        25330         +0.73%              25147              25330               +0.73%  5.4%/5.1%  w/o GC/const                               ok
  var                              18399        18456  +0.31%        17339        17554         +1.24%              17339              17554               +1.24%  5.8%/4.9%  w/o GC/const                               ok
  filter                           13801        13856  +0.40%        12992        13133         +1.08%              12992              13133               +1.08%  5.9%/5.2%  w/o GC/const                               ok
  sleep                            14849        15039  +1.27%        14325        14519         +1.36%              14325              14519               +1.36%  3.5%/3.5%  w/o GC/const                               ok
  sub_request                      45049        44729  -0.71%        44188        43873         -0.71%              43202              43873               +1.55%  1.9%/1.9%  w/o GC/const                               ok
  sub_request_post                     -            -       -            -            -              -                  -                  -                    -          -             -  n/a (base: unexpected response)
  file                             13245        13384  +1.05%        12439        12667         +1.83%              12439              12667               +1.83%  6.1%/5.4%  w/o GC/const                               ok
  match                            29472        28010  -4.96%        27656        26518         -4.11%              27656              26518               -4.11%  6.2%/5.3%  w/o GC/const                               ok
  dict_base                        11372        11125  -2.17%        10847        10709         -1.27%              10847              10709               -1.27%  4.6%/3.7%  w/o GC/const                               ok
  dict_lookup                      12094        11862  -1.92%        11568        11442         -1.09%              11568              11442               -1.09%  4.3%/3.5%  w/o GC/const                               ok
  dict_get                         13196        13003  -1.47%        12534        12413         -0.96%              12534              12413               -0.96%  5.0%/4.5%  w/o GC/const                               ok
  dict_incr                        12959        12841  -0.91%        12332        12321         -0.09%              12332              12321               -0.09%  4.8%/4.0%  w/o GC/const                               ok
  jwt_es256                            -            -       -            -            -              -                  -                  -                    -          -             -  n/a (base: unexpected response)
  jwt_ed25519                          -            -       -            -            -              -                  -                  -                    -          -             -  n/a (base: unexpected response)
  http_signature                       -            -       -            -            -              -                  -                  -                    -          -             -  n/a (base: unexpected response)
  proxy_plain_2k                   21722        21794  +0.33%        21722        21794         +0.33%              21722              21794               +0.33%  0.0%/0.0%  w/o GC/const                               ok
  proxy_plain_64k                  22030        22102  +0.33%        22030        22102         +0.33%              22030              22102               +0.33%  0.0%/0.0%  w/o GC/const                               ok
  proxy_stream_plain_50            54172        54273  +0.19%        54172        54273         +0.19%              54172              54273               +0.19%  0.0%/0.0%  w/o GC/const                               ok
  responses_stream_plain_50        55442        55514  +0.13%        55442        55514         +0.13%              55442              55514               +0.13%  0.0%/0.0%  w/o GC/const                               ok
  auth                             43452        43591  +0.32%        41768        42007         +0.57%              41768              42007               +0.57%  3.9%/3.6%  w/o GC/const                               ok
  route_json_2k                   101281       101240  -0.04%        98754        98757         +0.00%              98754              98757               +0.00%  2.5%/2.5%  w/o GC/const                               ok
  json_read_2k                     40547        40985  +1.08%        39452        39918         +1.18%              39452              39918               +1.18%  2.7%/2.6%  w/o GC/const                               ok
  json_read_64k                   191061       191572  +0.27%       189966       190505         +0.28%             189966             190505               +0.28%  0.6%/0.6%  w/o GC/const                               ok
  json_read_last_2k                40605        41044  +1.08%        39510        39976         +1.18%              39510              39976               +1.18%  2.7%/2.6%  w/o GC/const                               ok
  json_read_last_64k              191121       191630  +0.27%       190026       190563         +0.28%             190026             190563               +0.28%  0.6%/0.6%  w/o GC/const                               ok
  ruby_call_1                      10653        10673  +0.18%        10278        10331         +0.52%              10278              10331               +0.52%  3.5%/3.2%  w/o GC/const                               ok
  ruby_call_10                     38769        38436  -0.86%        35022        35117         +0.27%              35022              35117               +0.27%  9.7%/8.6%  w/o GC/const                               ok
  peer_hook_2k                     21489        21561  +0.34%        21489        21561         +0.34%              21489              21561               +0.34%  0.0%/0.0%  w/o GC/const                               ok
  peer_hook_stream_50              53762        53839  +0.14%        53762        53839         +0.14%              53762              53839               +0.14%  0.0%/0.0%  w/o GC/const                               ok
  first_byte_2k                    21769        21841  +0.33%        21769        21841         +0.33%              21769              21841               +0.33%  0.0%/0.0%  w/o GC/const                               ok
  first_byte_stream_50             54102        54166  +0.12%        54102        54166         +0.12%              54102              54166               +0.12%  0.0%/0.0%  w/o GC/const                               ok
  event_plain_50                   53789        53655  -0.25%        53789        53655         -0.25%              53789              53655               -0.25%  0.0%/0.0%  w/o GC/const                               ok
  event_scan_50                   106982       106591  -0.37%       106982       106591         -0.37%             106982             106591               -0.37%  0.0%/0.0%  w/o GC/const                               ok
  event_filter_50                 148657       148717  +0.04%       145686       145820         +0.09%             145686             145820               +0.09%  2.0%/1.9%  w/o GC/const                               ok
  responses_event_filter_50       205796       205913  +0.06%       202397       202678         +0.14%             202397             202678               +0.14%  1.7%/1.6%  w/o GC/const                               ok
  event_change_pass_50                 -            -       -            -            -              -                  -                  -                    -          -             -    n/a (base: unknown directive)
  event_change_data_50                 -            -       -            -            -              -                  -                  -                    -          -             -    n/a (base: unknown directive)
  body_plain_2k                    21333        21353  +0.10%        21333        21353         +0.10%              21333              21353               +0.10%  0.0%/0.0%  w/o GC/const                               ok
  body_reader_2k                   42834        43725  +2.08%        41332        42346         +2.45%              41332              42346               +2.45%  3.5%/3.2%  w/o GC/const                               ok
  body_plain_64k                   21667        21688  +0.10%        21667        21688         +0.10%              21667              21688               +0.10%  0.0%/0.0%  w/o GC/const                               ok
  body_reader_64k                  43642        44187  +1.25%        42141        42809         +1.59%              42141              42809               +1.59%  3.4%/3.1%  w/o GC/const                               ok
  reference_stream_50                  -            -       -            -            -              -                  -                  -                    -          -             -  n/a (base: unexpected response)
  stream_sleep                     11806        11833  +0.23%        11334        11388         +0.48%              11334              11388               +0.48%  4.0%/3.8%  w/o GC/const                               ok
  ```
- Earlier heads, releases and pull requests, from the newest to the
  oldest, each as it was recorded at its time. Before `6170e7c70`,
  `master` was at `73b0b5f06`, the merge of
  [#1073](https://github.com/matsumotory/ngx_mruby/pull/1073) (2026-12-24 21:45 JST),
  which gives `Set` of the 2.x build the order in which its elements were
  added, and takes the fix of mruby/mruby for a `begin` with an empty
  `ensure`. Before it, `be3d500b8`, the merge of
  [#1072](https://github.com/matsumotory/ngx_mruby/pull/1072) (17:14 JST), which
  compares the sources of nginx and OpenSSL that `build.sh` and `test.sh`
  download with a table of SHA-256 sums, makes the `Dockerfile` build the
  checkout that it is in, and starts the notes of v2.8.3. Before it,
  `daf33e937`, the merge of
  [#1056](https://github.com/matsumotory/ngx_mruby/pull/1056) (11:17 JST), which
  puts `mruby-master.yml` on `master`. Before it, `350132464`, the merge of
  [#1069](https://github.com/matsumotory/ngx_mruby/pull/1069) (10:13 JST), which
  writes the limits of v2 and a section "Upgrading" into its documentation
  and corrects examples. Before it, `220edabc9`, the merge of
  [#1063](https://github.com/matsumotory/ngx_mruby/pull/1063) (2026-12-23 23:37 JST):
  an administrator updates `v2.x` right after each merge into `master`,
  `mirror-v2x.yml` no longer pushes and only checks that `v2.x` followed,
  and `AGENTS.md` describes the merge now that the rules ask for one
  approval. Before it, `51ffb0bf5`, the merge of
  [#1064](https://github.com/matsumotory/ngx_mruby/pull/1064) (2026-12-23
  22:40 JST), which says in "Before the tag" of `docs/releases/README.md`
  when the version that the installation guide installs is raised, and that
  the record of its validation run stays. Before it, `bf2929f1c`, the merge
  of [#1061](https://github.com/matsumotory/ngx_mruby/pull/1061)
  (2026-12-23 22:04 JST), which makes the installation guide of v2 install
  v2.8.2; it had installed v2.7.2. Before it, `5691edbef`, the merge of
  [#1053](https://github.com/matsumotory/ngx_mruby/pull/1053) (2026-12-23
  15:11 JST), which changes only the case of the UDP session that waits in
  `Nginx::Stream::Async.sleep`
  (`test/t/cases/stream_async_sleep_udp_session.rb` and its helper): the
  session waits 30 seconds and the limit for the exit of nginx is 15, so
  that a busy machine does not fail it. Before it, `55bcd9fc0`, the merge of
  [#1045](https://github.com/matsumotory/ngx_mruby/pull/1045) (2026-12-23
  01:53 JST), which links the two advisories that v2.8.2 fixes from its
  notes. Before it, `c864a708a`, the merge of
  [#1043](https://github.com/matsumotory/ngx_mruby/pull/1043), which updates
  the pin of `github/codeql-action` to v4.39.7. Before it, `5318a86d9`, the fixes of
  v2.8.2 merged from the private forks of the two advisories (2026-12-23
  01:13 JST), and the tag `v2.8.2`, below. Before it, `198052695`, the merge of
  [#1040](https://github.com/matsumotory/ngx_mruby/pull/1040) (2026-12-21 20:00 JST),
  which makes the post handler of `Nginx::Async::HTTP.sub_request` read
  the body of a subrequest with an upstream from the buffer that nginx's
  postpone filter fills (`sr->out`), as it already did for a subrequest
  without an upstream. `last_response.body` is now the whole body that
  the location of the subrequest sends, after the output body filters of
  that location, through `proxy_buffering` on and off; before, it was what
  nginx had read from the upstream last, so a body that arrived in more
  than one read, or that was larger than `proxy_buffer_size`, came cut or
  empty. It starts the notes of v2.8.2 (`docs/releases/v2.8.2.md` and its
  Japanese version, `MODULE_VERSION` 2.8.2) with that entry under
  "Behavior changes: read before upgrading", describes the body and
  `subrequest_output_buffer_size` in `docs/class_and_method/README.md`,
  and adds a case whose mock upstream writes each body in two parts
  (`test/t/cases/async_sub_request_body.rb`, ports 18273 and 18275).
  Before it, `d55740021`, the merge of
  [#1036](https://github.com/matsumotory/ngx_mruby/pull/1036) (2026-12-21 04:03 JST),
  which fixes two things of the 2.x build. `Float#to_s` and `Float#inspect`
  of `mrbgems/mruby3-compat` built the string of a number with an exponent
  (`1.0e+20`) by moving the exponent within the buffer, which valgrind
  reported as "Source and destination overlap in memcpy_chk" in the nightly
  cells that build OpenSSL from source (with `_FORTIFY_SOURCE`); they now
  build the string from its parts, and return the same strings. And
  `config.in` adds `mruby/presym/id.h` to the dependencies of the objects
  (`ADDON_DEPS` of nginx's `objs/Makefile`), for the static and the dynamic
  module, so that a build that reuses the objects compiles them again when
  the build of mruby numbers its symbols again; before, such a build linked
  objects with the old numbers of `MRB_SYM()`, and nginx could fail at
  startup. Both are entries of the notes of v2.8.1 under "Build and test
  changes", and the second one also of the notes of v3.0.0. The tag
  `v2.8.1` is on this commit (2026-12-21 at 14:43 JST), below. Before it,
  `d4bb58cbd`, the merge of
  [#1033](https://github.com/matsumotory/ngx_mruby/pull/1033) (2026-12-20 16:20 JST),
  which writes into "Other repositories" of `AGENTS.md` on `master` the
  paragraph that `next` has since #1032, with the same text: fixes of the
  gems that the owner does not maintain go into copies under `mrbgems/`, and
  mruby itself gets a pull request only for a serious defect, after the
  owner's go-ahead; before it, `a09837ce1`, the merge of
  [#1027](https://github.com/matsumotory/ngx_mruby/pull/1027) (2026-12-20 08:00 JST),
  which makes `SimpleHttp` raise for an https URL on its path through `UV`
  instead of sending the request without TLS, makes `PolarSSL::SSL#read` read
  at most 16,384 bytes a call so that a `limit` above `INT_MAX` reads its
  data, and starts the notes of v2.8.1 (`docs/releases/v2.8.1.md` and its
  Japanese version, `MODULE_VERSION` 2.8.1) with their two entries under
  "Behavior changes: read before upgrading"; before it, `d2370fa80`, the merge of
  [#1025](https://github.com/matsumotory/ngx_mruby/pull/1025) (2026-12-20 04:17 JST),
  which links the four published advisories of v2.8.0 from its notes, in
  English and in Japanese; before it, `4a06c7940`, the fixes of v2.8.0
  merged from the private fork of GHSA-5wcj-q55x-rvjc (2026-12-20 03:52
  JST), and the tag `v2.8.0`, below; before it, `10a3761ec`, the merge of
  [#1024](https://github.com/matsumotory/ngx_mruby/pull/1024) (2026-12-19 23:02 JST),
  the check before the tag of v2.8.0, below; before it, `bce7de32f`, the merge of
  [#1018](https://github.com/matsumotory/ngx_mruby/pull/1018) (17:23 JST),
  from Dependabot, which moves `actions/setup-node` to v7.2.0 in
  `.github/workflows/site-v2.yml`; before it, `937e4ada3`, the merge of
  [#1020](https://github.com/matsumotory/ngx_mruby/pull/1020) (16:55 JST),
  which makes `.github/scripts/check_public_text.py` accept the line
  `Signed-off-by: dependabot[bot] <...>` with GitHub's support address, alone
  on its line, so that the workflow `public-text` passes on the pull
  requests of Dependabot, #1018 and #1019 among them; before it, `829ad7d80`, the merge of
  [#1012](https://github.com/matsumotory/ngx_mruby/pull/1012) (2026-12-14 22:16 JST),
  which vendors mruby-onig-regexp with the onigmo that carries the regexp
  security fixes for v2.8.0, below; before it, `9f9156709`, the merge of
  [#1010](https://github.com/matsumotory/ngx_mruby/pull/1010) (2026-12-14 14:03 JST),
  which makes the `test.sh` of `master` stop only the nginx that it
  started and send SIGTERM again, below; before it, `df17dbf62`, the merge of
  [#1009](https://github.com/matsumotory/ngx_mruby/pull/1009) (2026-12-13 23:34 JST),
  which builds mruby-http in the v2 build from `mrbgems/mruby-http`, with
  the fix of its http_parser for CVE-2020-8287, below; before it,
  `92518f4ee`, the merge of
  [#1003](https://github.com/matsumotory/ngx_mruby/pull/1003) (2026-12-13 20:14 JST),
  which moves the bundled mruby of the v2 line to 4.1.1 for v2.8.0,
  below; before it, `6f20bee98`, the merge of
  [#1004](https://github.com/matsumotory/ngx_mruby/pull/1004) (2026-12-13 00:19 JST),
  which links the advisory of v2.7.22 from its notes and changes the
  go-aheads of a security release, below; before it, `d74ef0fbd`, the fix
  for 2.7.22 (merged from the advisory's private fork on 2026-12-12 at
  23:44 JST) and the tag `v2.7.22`, below; before it, `74ae974c5`, the
  merge of
  [#999](https://github.com/matsumotory/ngx_mruby/pull/999) (2026-12-12 11:05 JST),
  which pins the Ubuntu base images of `Dockerfile` and
  `misc/Dockerfile.travis_emulate` by digest and starts the release notes
  of v2.7.22, below; before it, `08315ab62`, the merge of
  [#994](https://github.com/matsumotory/ngx_mruby/pull/994) (05:47 JST),
  which adds `.github/workflows/proposals.yml` to `master`, below; before
  it, `4dde1c0f0`, the merge of
  [#990](https://github.com/matsumotory/ngx_mruby/pull/990) (02:33 JST),
  which corrects the nginx versions of the release notes of v2.7.19 and
  the check after a release, below; before it, `3e4763c79`, the merge of
  [#986](https://github.com/matsumotory/ngx_mruby/pull/986) (2026-12-11 17:41 JST)
  and the tag `v2.7.21`, which builds and tests `master` with nginx
  1.31.11 and 1.30.9, below;
  before it, `6d34a18e3`, the merge of
  [#982](https://github.com/matsumotory/ngx_mruby/pull/982) (2026-12-10 19:47 JST),
  which adds the release notes of v2.7.21, below; before it, `3d4b7f711`, the merge of
  [#974](https://github.com/matsumotory/ngx_mruby/pull/974) (00:47 JST); before it, `853b2286e`, the merge of
  [#972](https://github.com/matsumotory/ngx_mruby/pull/972) (2026-12-09 23:20 JST),
  after `4dc977b13`, the merge of
  [#969](https://github.com/matsumotory/ngx_mruby/pull/969) (20:21 JST),
  all below; before them, `1d4ecdb2b`, the merge of
  [#957](https://github.com/matsumotory/ngx_mruby/pull/957) (2026-12-08 17:19 JST),
  below; before it, `ec10e9fce`, the merge of
  [#950](https://github.com/matsumotory/ngx_mruby/pull/950) (06:19 JST),
  below; before it, `0fdfd966c`, the merge of
  [#947](https://github.com/matsumotory/ngx_mruby/pull/947) (04:21 JST),
  Dependabot's update of the CodeQL action to v4.39.5; before it,
  `27d595924`, the merge of
  [#943](https://github.com/matsumotory/ngx_mruby/pull/943) (2026-12-07 22:23 JST)
  and the tag `v2.7.20`, below; before it, `f58d07541`, the merge of
  [#941](https://github.com/matsumotory/ngx_mruby/pull/941) (18:33 JST),
  below; before it, `22ae1ec47`, the merge of
  [#937](https://github.com/matsumotory/ngx_mruby/pull/937) (2026-12-07 02:22 JST),
  below; before it, `c9c5c655d`, the merge of
  [#927](https://github.com/matsumotory/ngx_mruby/pull/927) (2026-12-06 07:29 JST),
  below; before it, `409105d0b`, the merge of
  [#924](https://github.com/matsumotory/ngx_mruby/pull/924) (03:45 JST),
  below; before it, `368086187`, the merge of
  [#922](https://github.com/matsumotory/ngx_mruby/pull/922) (02:06 JST)
  and the tag `v2.7.19`, below; before it, `ebdf95833`, the merge of
  [#921](https://github.com/matsumotory/ngx_mruby/pull/921) (01:17 JST),
  below; before it, `f7466c1f7`, the merge of
  [#914](https://github.com/matsumotory/ngx_mruby/pull/914) (2026-12-03 03:14 JST),
  below; before it, `e95707f99`, the fix for 2.7.18 (merged from the
  advisory's private fork at 01:20 JST) and the tag `v2.7.18`, below;
  before it, `ca0dcb7b9`, the merge of
  [#912](https://github.com/matsumotory/ngx_mruby/pull/912) (2026-12-01 17:28 JST),
  below; before it, `629a2b57b`, the merge of
  [#910](https://github.com/matsumotory/ngx_mruby/pull/910) (14:58 JST),
  below; before it, `407c42962`, the fix for 2.7.17 (merged from the
  advisory's private fork at 14:19 JST) and the tag
  `v2.7.17`, below; before it, `ba62ed133`, the merge of
  [#905](https://github.com/matsumotory/ngx_mruby/pull/905) (03:01 JST),
  `9657bbbc3`, the merge of
  [#904](https://github.com/matsumotory/ngx_mruby/pull/904) (03:01 JST),
  and `525392cf6`, the merge of
  [#903](https://github.com/matsumotory/ngx_mruby/pull/903) (03:01 JST),
  all below; before them, `6d6d2d265`, the merge of
  [#900](https://github.com/matsumotory/ngx_mruby/pull/900) (2026-11-30 13:28 JST),
  where `v2.7.16` is tagged, below; before it, `f0db89962`, the merge of
  [#893](https://github.com/matsumotory/ngx_mruby/pull/893) (2026-11-29 19:49 JST),
  below; before it, `6d7fb83bf`, the merge of
  [#892](https://github.com/matsumotory/ngx_mruby/pull/892) (18:29 JST),
  below; before it, `c4b625593`, the merge of
  [#891](https://github.com/matsumotory/ngx_mruby/pull/891) (17:40 JST),
  below; before it, `2ff1ea053`, the merge of
  [#887](https://github.com/matsumotory/ngx_mruby/pull/887) (2026-11-28 18:20 JST),
  below; before it, `a09385e24`, the merge of
  [#883](https://github.com/matsumotory/ngx_mruby/pull/883) (16:59 JST),
  below; before it, `bdd031850`, the merge of
  [#884](https://github.com/matsumotory/ngx_mruby/pull/884) (16:58 JST), below;
  before it, `93b0fcfde`, the fix for 2.7.15 (merged from the advisory's
  private fork at 16:32 JST) and the tag `v2.7.15`, below; before it,
  `06725f0cc`, the merge of
  [#873](https://github.com/matsumotory/ngx_mruby/pull/873) (2026-11-26
  18:53 JST), below; before it, `8965b836f`, the merge of
  [#872](https://github.com/matsumotory/ngx_mruby/pull/872) (12:39 JST), below; before it, `cde3facbc`, the fix for
  2.7.14 (merged from the advisory's private fork) and the tag `v2.7.14`,
  below; before it, `9cd91ff26`, the merge of
  [#865](https://github.com/matsumotory/ngx_mruby/pull/865) (2026-11-25
  16:51 JST), below; before it, `7ab993a5c`, the merge of
  [#860](https://github.com/matsumotory/ngx_mruby/pull/860) (2026-11-24
  23:22 JST), which added the published advisory id to the 2.7.13 notes,
  after `e0b17ec47`, the fix for 2.7.13 (merged from the advisory's
  private fork) and the tag `v2.7.13`, below; before it, `49d26b879`, the
  merge of
  [#858](https://github.com/matsumotory/ngx_mruby/pull/858) (2026-11-18
  01:19 JST), and the tag `v2.7.12`, below; before it, `14bdc5fa6`, the merge of
  [#853](https://github.com/matsumotory/ngx_mruby/pull/853) (2026-11-17
  21:10 JST), after `dd6f452fc`, the merge of
  [#852](https://github.com/matsumotory/ngx_mruby/pull/852) (19:40 JST),
  both below; before them, `ea531ad88`, the merge of
  [#851](https://github.com/matsumotory/ngx_mruby/pull/851) (2026-11-17
  17:10 JST), below; before it, `7f0f1c564` (16:11 JST), after
  `e84d90bd0` (16:10 JST), the two merges from the private forks of the
  advisories fixed in 2.7.11 (below), and the tag `v2.7.11`; before them,
  `4e6494d1c`, the merge of
  [#843](https://github.com/matsumotory/ngx_mruby/pull/843) (04:02 JST),
  below, and `2c7e833a0`, the merge of
  [#831](https://github.com/matsumotory/ngx_mruby/pull/831) (2026-11-16
  18:47 JST), below; before it, `8bfe5f987` (17:22 JST), a merge of two
  commits for 2.7.10 (below), and the tag `v2.7.10`; before it,
  `fc44a3cfe`, the merge of
  [#829](https://github.com/matsumotory/ngx_mruby/pull/829) (15:57 JST),
  and `22ef61915`, the merge of
  [#827](https://github.com/matsumotory/ngx_mruby/pull/827) (04:06 JST),
  after `69fd3b758`, the merge of
  [#824](https://github.com/matsumotory/ngx_mruby/pull/824) (02:09 JST),
  both below; before them, `a7800d865`, the merge of
  [#822](https://github.com/matsumotory/ngx_mruby/pull/822) (2026-11-15
  23:33 JST) and the tag `v2.7.9`, below; before it, `8f204e061`, the merge of
  [#819](https://github.com/matsumotory/ngx_mruby/pull/819) (20:18 JST),
  and `11f80acfa`, the merge of
  [#816](https://github.com/matsumotory/ngx_mruby/pull/816) (16:51 JST),
  after `a745fe8be`, the merge of
  [#817](https://github.com/matsumotory/ngx_mruby/pull/817) (16:34 JST),
  all below; before them, `976015c48`, the merge of
  [#813](https://github.com/matsumotory/ngx_mruby/pull/813) (06:57 JST)
  and the tag `v2.7.8`, after `31d5c75f3`, the merge of
  [#814](https://github.com/matsumotory/ngx_mruby/pull/814) (05:55 JST),
  and `7f4063399`, the merge of
  [#812](https://github.com/matsumotory/ngx_mruby/pull/812) (05:20 JST),
  all below. Before `24ea4f3c7`, `next` was at `1af773f77`, the merge of
  [#1075](https://github.com/matsumotory/ngx_mruby/pull/1075) (2026-12-25 02:14
  JST), below. Before it, `3a0bc882d`, the merge of
  [#1074](https://github.com/matsumotory/ngx_mruby/pull/1074) (2026-12-24 21:51
  JST), below. Before it, `62bf2ae18` (14:03 JST), the merge of
  [#1071](https://github.com/matsumotory/ngx_mruby/pull/1071), which makes
  the examples of the v3 documentation and `examples/agent-proxy` decide by
  the key, the token and the path that they checked, writes what a wait, a
  subrequest and an exception of an init_worker hook do in nginx, and adds
  how to upgrade and how to verify the tarball and the SBOM to the
  installation guide. The sentences that `master` gets from
  [#1069](https://github.com/matsumotory/ngx_mruby/pull/1069) are the same,
  for the merge of `master` into `next`. Before it, `8b23befd5`, the merge of
  [#1068](https://github.com/matsumotory/ngx_mruby/pull/1068) (2026-12-24
  12:17 JST), of what publishes a v3 release, below. Before it, `3787cab0d`,
  the merge of
  [#1055](https://github.com/matsumotory/ngx_mruby/pull/1055), which adds
  the nightly run of the suite against the `master` of mruby/mruby
  (`test/mruby-master/`, the workflow `mruby-master`) and
  `TEST_SH_KEEP_GOING` of `test.sh`. Before it, `9338eec59`, the merge of
  [#1070](https://github.com/matsumotory/ngx_mruby/pull/1070) (2026-12-24
  09:54 JST), which reworks the site's home page. Before it, `3ae11b94e`, the
  merge of
  [#1058](https://github.com/matsumotory/ngx_mruby/pull/1058) (2026-12-24
  07:31 JST), which runs
  nginx's own test suite (`test/nginx-tests/run.sh`) with the modules of
  nginx that its files need, and a third time with ngx_mruby handlers and
  filters in every configuration of the suite. `test/nginx-tests/code/known.txt`
  lists the files that fail with the code, each with its reason, and
  `test/nginx-tests/skips.txt` those that skip themselves; a file that
  differs is repeated alone before it counts. Before it, `d9b0a54cf`, the
  merge of [#1067](https://github.com/matsumotory/ngx_mruby/pull/1067)
  (05:17 JST), of the site's handing of a page to an agent. Before it,
  `52344eb0d`, the merge of
  [#1057](https://github.com/matsumotory/ngx_mruby/pull/1057) (02:58 JST),
  of the MCP tool profiles. Before it, `3f84814b2`, the
  merge of [#1066](https://github.com/matsumotory/ngx_mruby/pull/1066)
  (2026-12-24 00:00 JST), which brings `master` at `220edabc9` (#1063) into
  `next`, and writes the same rules into the Japanese pages. Before it,
  `59032e54b`, the merge of
  [#1060](https://github.com/matsumotory/ngx_mruby/pull/1060) (2026-12-23
  23:22 JST), which runs the cell under valgrind as two jobs, below. Before
  it, `a72de5687`, the merge of
  [#1065](https://github.com/matsumotory/ngx_mruby/pull/1065) (2026-12-23
  22:57 JST), which lets `site/scripts/check-reference.mjs` compare the
  versions in the commands of the installation guides with the newest
  stable release once v3.0.0 is out, and read more forms of such commands.
  Before it, `96a8d9f85`, the merge of
  [#1062](https://github.com/matsumotory/ngx_mruby/pull/1062) (22:05 JST),
  which makes the installation guide of v3 install v3.0.0-rc.4 and adds
  that check. Before it, `c5da1515a`, the merge of
  [#1059](https://github.com/matsumotory/ngx_mruby/pull/1059) (20:06 JST),
  which adds to
  the procedure of the promotion ("Promoting v3 to master" in
  `docs/DEVELOPMENT.md`) the workflows, scripts and documents that name a
  branch, and that no other pull request to `master` is open at the merge.
  Before it, `bf9f032f2`, the merge of
  [#1054](https://github.com/matsumotory/ngx_mruby/pull/1054) (2026-12-23
  17:32 JST), which brings
  `master` at `5691edbef` (#1053) into `next` without a conflict and records
  #1052 and #1053 here. Before it, `264f26de0`, the merge of
  [#1052](https://github.com/matsumotory/ngx_mruby/pull/1052) (2026-12-23
  14:09 JST), which adds
  `Nginx::Signature::HTTPMessage` and `Nginx::Signature::WebBotAuth`, the
  third part of step 9(d) of the plan, with the guide on signed agents. With
  it the four AI gateway capabilities of step 9 are all on `next`, for
  `v3.0.0-rc.5`.
  Before it, `7d1bd0e19`, the merge of
  [#1050](https://github.com/matsumotory/ngx_mruby/pull/1050) (09:50 JST), which
  adds `Nginx::Signature::RemoteKeys`, the second part. Before it, `2ae9ccc9f`,
  the merge of
  [#1051](https://github.com/matsumotory/ngx_mruby/pull/1051) (2026-12-23
  09:01 JST), which changes only the configurations of the case
  `test/t/cases/async_failed_wait.rb`: they measure a sleep with the time
  that nginx caches and arms its timers from (`$msec`, and `$session_time`
  in stream) and no longer with `Time.now`, by which a sleep looked shorter
  on a busy machine. The two sleeps of a handler stay less than 300 ms
  apart, because nginx replaces a timer that is left over
  (`NGX_TIMER_LAZY_DELAY`) when they are further apart, and the case would
  then pass without the fix that it checks. Before it, `8714a088a`, the
  merge of [#1049](https://github.com/matsumotory/ngx_mruby/pull/1049),
  which lets an event filter replace or remove an event and end the stream
  (step 9(c) of the plan, `docs/proposals/archive/sse-event-edit.md`).
  Before it, `24193d704`, the merge of
  [#1048](https://github.com/matsumotory/ngx_mruby/pull/1048), which adds
  `Nginx::Signature` to the default build, the first of the three parts of
  step 9(d) of the plan
  (`docs/proposals/archive/signature-verification.md`):
  `Nginx::Signature::Keys` reads public keys (JWK Set, JWK, PEM) and
  verifies a signature over bytes, and `Nginx::Signature::JWT` verifies a
  token, its algorithm, issuer, audience and times. With it come the test
  (`test/t/cases/signature.rb`), the published vectors and the random inputs
  of `test/signature/`, the scenarios `jwt_es256` and `jwt_ed25519` of the
  comparison, and the guide on verifying access tokens in English and in
  Japanese, linked from the home page. Before it, `2481a8824`, the merge of
  [#1047](https://github.com/matsumotory/ngx_mruby/pull/1047), which gives
  `Nginx::Async::HTTP.sub_request` the options `method:`, `body:` and
  `headers:` (step 9(b) of the plan, the proposal now in
  `docs/proposals/archive/sub-request-options.md`): a call with an option
  states the whole request to the service, without a header or the body of
  the client's request, a wrong value raises before the subrequest is
  made, and the subrequest has variables of its own. With it come the test
  (`test/t/cases/sub_request_options.rb`), the scenario `sub_request_post`
  of the comparison and of the soak, and the guide on calling an HTTP API
  in English and in Japanese, linked from the home page. Before it, the
  merge of
  [#1046](https://github.com/matsumotory/ngx_mruby/pull/1046), which
  brings `master` with the links of the advisories (#1045) into `next`,
  links them from the notes of v3.0.0, updates the documents and the home
  page for v3.0.0-rc.4 and records the two releases. Before it,
  `ab5a62028`, the merge of
  [#1044](https://github.com/matsumotory/ngx_mruby/pull/1044), the same
  update of `github/codeql-action` as #1043. Before it, `b2b2fa339`, the
  fixes of v3.0.0-rc.4 merged
  from the same private forks (2026-12-23 01:13 JST), and the tag
  `v3.0.0-rc.4`, below. Before it, `82f7e2240`, the merge of
  [#1042](https://github.com/matsumotory/ngx_mruby/pull/1042), the check
  before that tag, below. Before it, `bf309b343`, the merge of
  [#1041](https://github.com/matsumotory/ngx_mruby/pull/1041), which
  brings `master` at `198052695` (#1040) into `next`. `next` read the body
  of a subrequest with an upstream from the upstream's buffer as well
  (`v3.0.0-rc.3` has the same code), so the change of the post handler
  applies to `next` as it is: it changes the body of the response that
  `sub_request` returns and of `last_response`. The merge adds the entry
  of #1040 to the notes of v3.0.0, in English and in Japanese, an item to
  the migration guide, and the port 18275 to the test guides; the case
  runs its helper through `suite_path`, and `MODULE_VERSION` stays 3.0.0.
  The body of #1041 lists each file. Before it, `59635a434`, the merge of
  [#1039](https://github.com/matsumotory/ngx_mruby/pull/1039) (2026-12-21 15:37 JST), which
  records the release of v2.8.1 and the check before its tag in this
  file. Before it, `59a2d85ea`, the merge of
  [#1038](https://github.com/matsumotory/ngx_mruby/pull/1038) (2026-12-21 14:46 JST), which
  adds part B of the MCP gateway parts (step 9(a) of the plan, the
  proposal now in `docs/proposals/archive/mcp-gateway.md`): in
  `Nginx::MCP`, the refusals with 401 and `resource_metadata`, 403 and
  `insufficient_scope`, and 404 and -32601, the tools of each principal,
  tenant or profile (`Nginx::MCP::Policy`), the check of the tenant that a
  request names (`Nginx::MCP::Request#check_tenant`), and the pinning of
  the definitions of the tools from the answers of `tools/list`, which
  stops a tool whose definition changed and checks `Mcp-Param-*`
  (`Nginx::MCP::Pin`); its test (`test/t/cases/mcp_tool_authorization.rb`),
  the guide in English and in Japanese, linked from the home page, and the
  ledger row of MCP tool authorization at `next`. Before it, `5a21a251c`,
  the merge of
  [#1037](https://github.com/matsumotory/ngx_mruby/pull/1037), which
  brings `master` at `d55740021` (#1033, #1036) into `next`: it keeps the
  change of `config.in` and its text in `AGENTS.md` and
  `docs/test/README.md`, which hold for `next` as well, adds the entries of
  v2.8.1 and an entry for the dependency on `id.h` to the notes of v3.0.0,
  and leaves out the changes of `mrbgems/mruby3-compat` and its case,
  which `next` does not build; the paragraph of #1033 is the one that
  `next` has since #1032. The body of #1037 lists each file. Before it,
  `d066ac887`, the merge of
  [#1035](https://github.com/matsumotory/ngx_mruby/pull/1035) (2026-12-21 00:09 JST), which
  fixes three causes of failures of tests that did not come from the code
  under test. The helper `test/t/cases/_first_byte.rb` of
  `upstream_first_byte_timeout.rb` named the upstream addresses with a
  lambda that the steps called from threads of their own, which shared its
  `$~`, so that a step could print the address of another step's server in
  place of a name (the run 50628716852 of the cell of nginx 1.30.9 with
  the dynamic module); the naming is now a top-level method whose block
  reads only its argument. Two tests depended on how busy the machine
  is: the cases of `test/t/cases/async_failed_wait.rb` take a second sleep of 200 ms as
  slept from 100 ms (180 ms before; nginx arms the timer from its cached
  time, and a nightly cell under valgrind measured 175 ms), and the three
  that slept 300 ms and took 250 ms as slept now sleep 400 ms and take
  300 ms, so that each leaves 100 ms for that difference; and the soak
  scenario `agent_first_byte` gives up the silent mock after 10 ms (2 ms
  before, which a busy machine also reached at all eight attempts at the
  next server); with the deadline and the 15 ms of the response after its
  header, its requests now take about 30 ms each. Before it,
  `30815b982`, the merge of
  [#1034](https://github.com/matsumotory/ngx_mruby/pull/1034) (2026-12-20 20:03 JST), which
  adds part A of the MCP gateway parts (`docs/proposals/mcp-gateway.md`,
  step 9(a) of the plan): `Nginx::MCP`, a gem of Ruby in the default build
  (`mrbgems/mcp`), with the check of the MCP headers against the JSON-RPC
  body, a limit per principal and tool, the refusal of repeated calls, a
  cache of `server/discover` and `tools/list`, a record for `access_log`
  and the answers when the service is slow or down; its test
  (`test/t/cases/mcp_gateway.rb`), the guide in English and in Japanese,
  linked from the home page, and the ledger rows of loop and burst
  protection and of interaction trajectories at `next`. Before it,
  `5922ec80f`, the merge of
  [#1032](https://github.com/matsumotory/ngx_mruby/pull/1032) (2026-12-20 16:05 JST), which
  writes the decisions of 2026-12-20 into the plan, `AGENTS.md` and this
  file: four AI gateway capabilities before `v3.0.0-rc.4` (step 9 of
  section 6 and item 20 of section 7 of the plan, and the proposal
  `docs/proposals/mcp-gateway.md`), v3.0.0 two weeks after the last
  release candidate, and fixes of third-party gems in their copies under
  `mrbgems/`. Before it, `917af604d`, the merge of
  [#1031](https://github.com/matsumotory/ngx_mruby/pull/1031) (2026-12-20 15:23 JST), which
  gives in this file the reason why the pull request to mruby/mruby
  prepared for the line of `mruby/src/vm.c` of GHSA-2v3f-v5p6-xw28 waits:
  it is not established that upstream mruby wants the change for its own
  users. Before it, `0a8a39d62`, the merge of
  [#1030](https://github.com/matsumotory/ngx_mruby/pull/1030) (2026-12-20 14:43 JST), which
  records in this file that the line of `mruby/src/vm.c` of
  GHSA-2v3f-v5p6-xw28 stays in `mruby/` until a release of mruby has the
  fix, and that the pull request to mruby/mruby prepared for it waits for
  a new decision. Before it, `d5d6bcf92`, the merge of
  [#1029](https://github.com/matsumotory/ngx_mruby/pull/1029) (2026-12-20 08:51 JST), which
  brings `master` at `a09837ce1` (#1027) into `next`: it adds the notes of
  v2.8.1 (`docs/releases/v2.8.1.md` and its Japanese version), keeps
  `MODULE_VERSION` 3.0.0, and leaves out the changes of mruby-simplehttp
  and mruby-polarssl and the cases of #1027, which `next` does not build;
  the body of #1029 lists each file. Before it, `4ac05390e`, the merge of
  [#1028](https://github.com/matsumotory/ngx_mruby/pull/1028) (2026-12-20 08:28 JST),
  which records #1027 in this file; before it, `870853793`, the merge of
  [#1026](https://github.com/matsumotory/ngx_mruby/pull/1026) (2026-12-20 05:03 JST), which
  brings `master` at `d2370fa80` (v2.8.0, #1025) into `next`. `next`
  keeps its own code and tests for the defects that v2.8.0 fixes, and
  leaves out the gems of the https client of v2 (mruby-polarssl,
  mruby-simplehttp, mruby-httprequest) and their cases, which its default
  build does not have; the body of #1026 lists each file. #1026 also links
  [GHSA-5wcj-q55x-rvjc](https://github.com/matsumotory/ngx_mruby/security/advisories/GHSA-5wcj-q55x-rvjc) and
  [GHSA-2v3f-v5p6-xw28](https://github.com/matsumotory/ngx_mruby/security/advisories/GHSA-2v3f-v5p6-xw28) from the
  notes of v3.0.0, in English and in Japanese. Before it, `601408cc8`,
  the fixes of v3.0.0-rc.3 merged from the private fork of
  GHSA-5wcj-q55x-rvjc (2026-12-20 03:52 JST), and the tag `v3.0.0-rc.3`,
  below; before it, `5734d5265`, the merge of
  [#1023](https://github.com/matsumotory/ngx_mruby/pull/1023) (2026-12-19 23:02 JST),
  the check before the tag of v3.0.0-rc.3, below; before it, `d14710e83`,
  the merge of
  [#1022](https://github.com/matsumotory/ngx_mruby/pull/1022) (17:46 JST), which
  brought `master` at `bce7de32f` (#1018) into `next` and changed no file of
  `next`; before it, `da7b8d282`, the merge of
  [#1019](https://github.com/matsumotory/ngx_mruby/pull/1019) (2026-12-19 17:23 JST),
  from Dependabot, which moves `actions/setup-node` to v7.2.0 in
  `.github/workflows/site.yml` and `site-v2.yml` (the run of `site.yml` on
  its push, [50464960042](https://github.com/matsumotory/ngx_mruby/actions/runs/50464960042),
  built, deployed and checked the site with it); before it, `a123f3b2f`,
  the merge of
  [#1021](https://github.com/matsumotory/ngx_mruby/pull/1021) (17:12 JST), which
  brought `master` at `937e4ada3` (#1020) into `next`, with the same line in
  the Japanese page of "Public text"; before it, `3b3499dc5`, the merge of
  [#1015](https://github.com/matsumotory/ngx_mruby/pull/1015) (2026-12-19 16:32 JST), which
  brought `master` at `829ad7d80` (#1012) into `next`, below; before it,
  `15ac6118b`, the merge of
  [#1016](https://github.com/matsumotory/ngx_mruby/pull/1016) (2026-12-15 02:48 JST),
  which names `mrbgems/mruby-onig-regexp` in place of
  mattn/mruby-onig-regexp in "Default mrbgems" of `docs/reference/build.md`
  and its Japanese page, so that `site/scripts/check-reference.mjs` passes
  again: the run of `site.yml` on `128b893d7` stopped at that check and did
  not deploy, and the run on `15ac6118b`
  ([49352411015](https://github.com/matsumotory/ngx_mruby/actions/runs/49352411015))
  built, deployed and checked the site; before it, `128b893d7`, the merge of
  [#1014](https://github.com/matsumotory/ngx_mruby/pull/1014) (2026-12-15 02:17 JST),
  which builds mruby-onig-regexp of the default build of `next` from
  `mrbgems/mruby-onig-regexp`, below; before it, `194d65c3b`, the merge of
  [#1013](https://github.com/matsumotory/ngx_mruby/pull/1013) (2026-12-14 16:31 JST), which
  brought `master` at `9f9156709` (#1009, #1010) into `next`, below; before
  it, `c1ffbcc36`, the merge of
  [#1008](https://github.com/matsumotory/ngx_mruby/pull/1008) (2026-12-14 04:14 JST),
  which brought `master` at `92518f4ee` (#1003) into `next`, below; before
  it, `dee9b1675`, the merge of
  [#1007](https://github.com/matsumotory/ngx_mruby/pull/1007) (2026-12-13 21:13 JST),
  below; before it, `29c0801c6`, the merge of
  [#1006](https://github.com/matsumotory/ngx_mruby/pull/1006) (2026-12-13 05:41 JST),
  which follows the review of #1005, below; before it, `9cc5a856c`, the merge of
  [#1005](https://github.com/matsumotory/ngx_mruby/pull/1005) (2026-12-13 03:53 JST),
  which brought `master` at `6f20bee98` into `next`, below; before it,
  `069337f8d`, the merge of
  [#1001](https://github.com/matsumotory/ngx_mruby/pull/1001) (2026-12-13 00:51 JST),
  which makes `$1`, `$&` and the like work after a match, below; before
  it, `4ee99ee9e`, the merge of
  [#1002](https://github.com/matsumotory/ngx_mruby/pull/1002) (2026-12-12 20:44 JST),
  which rewrites the home page and the two documentation indexes (under
  "Decisions") and whose run of `site.yml` on the push
  ([48970266564](https://github.com/matsumotory/ngx_mruby/actions/runs/48970266564))
  passed; before it, `f4c17ee31`, the merge of
  [#1000](https://github.com/matsumotory/ngx_mruby/pull/1000) (16:50 JST),
  below; before it, `6f5b3d778`, the merge of
  [#998](https://github.com/matsumotory/ngx_mruby/pull/998) (09:11 JST),
  below; before it, `705f2439e`, the merge of
  [#997](https://github.com/matsumotory/ngx_mruby/pull/997) (07:49 JST),
  below, whose run of `site.yml` on the push
  ([48892570433](https://github.com/matsumotory/ngx_mruby/actions/runs/48892570433))
  passed, deployed and checked the published site; before it, `11b813e5c`, the merge of
  [#996](https://github.com/matsumotory/ngx_mruby/pull/996) (07:26 JST),
  below; before it, `bd8db128d`, the merge of
  [#995](https://github.com/matsumotory/ngx_mruby/pull/995) (06:09 JST),
  below; before it, `335dd9487`, the merge of
  [#993](https://github.com/matsumotory/ngx_mruby/pull/993) (05:25 JST),
  below; before it, `689775661`, the merge of
  [#992](https://github.com/matsumotory/ngx_mruby/pull/992) (04:39 JST),
  below; before it, `cbadfd60c`, the merge of
  [#991](https://github.com/matsumotory/ngx_mruby/pull/991) (03:13 JST),
  below; before it, `fd340397c`, the merge of
  [#989](https://github.com/matsumotory/ngx_mruby/pull/989) (2026-12-12 02:10 JST)
  and the tag `v3.0.0-rc.2`, the check of "Before the tag" for that tag,
  below; before it, `a8ace3059`, the merge of
  [#988](https://github.com/matsumotory/ngx_mruby/pull/988) (2026-12-11 23:20 JST),
  which moves the bundled mruby of `next` to 4.1.1, below; before it,
  `67bfe8dd2`, the merge of
  [#987](https://github.com/matsumotory/ngx_mruby/pull/987) (20:28 JST),
  which merges `master` at `3e4763c79` (#986) into `next` and moves the
  build, the build matrix and the texts of `next` to nginx 1.31.11 and
  1.30.9, below; before it, `394a3d613`, the merge of
  [#985](https://github.com/matsumotory/ngx_mruby/pull/985) (16:25 JST),
  which brings the v3 plan, the ledger of the AI uses and this file in
  line with `next` and records the decisions of 2026-12-11 on the stable
  v3.0.0, below; before it, `654732f42`, the merge of
  [#984](https://github.com/matsumotory/ngx_mruby/pull/984) (01:08 JST),
  which gives the Japanese development notice one sentence for its link
  to the v2 documentation, below; before it, `985bc91fb`, the merge of
  [#960](https://github.com/matsumotory/ngx_mruby/pull/960) (00:20 JST),
  which shortens the home page, below; before it, `064694b13`, the merge of
  [#981](https://github.com/matsumotory/ngx_mruby/pull/981) (2026-12-10 21:02 JST),
  which adds the perf and soak scenarios of the body reader; before it,
  `26813890b`, the merge of
  [#983](https://github.com/matsumotory/ngx_mruby/pull/983) (20:09 JST),
  which merges `master` at `6d34a18e3` into `next`; before it,
  `baf2e65f9`, the merge of
  [#980](https://github.com/matsumotory/ngx_mruby/pull/980) (2026-12-10 19:04 JST),
  which removes the perf report that no page reads, below; before it,
  `f67c27f39`, the merge of
  [#979](https://github.com/matsumotory/ngx_mruby/pull/979) (18:16 JST),
  which records `v3.0.0-rc.1` and presents it on the home pages, below;
  before it, `23c19fb0e`, the merge of
  [#978](https://github.com/matsumotory/ngx_mruby/pull/978) (16:02 JST)
  and the tag `v3.0.0-rc.1`, below; before it, `70c821a6e`, the merge of
  [#977](https://github.com/matsumotory/ngx_mruby/pull/977) (2026-12-10 14:08 JST),
  which makes the note under each sample of the site true for every
  sample; before it, `2deab1f39`, the merge of
  [#976](https://github.com/matsumotory/ngx_mruby/pull/976) (06:12 JST),
  which records the state after #975 and #968; before it, `e4d09540c`,
  the merge of
  [#968](https://github.com/matsumotory/ngx_mruby/pull/968) (05:15 JST),
  which adds the body reader, below; before it, `92e65724e`, the merge of
  [#975](https://github.com/matsumotory/ngx_mruby/pull/975) (01:44 JST),
  which brought `master` at `3d4b7f711` into `next`, below; before it, `3bc65cbe7`, the merge of
  [#973](https://github.com/matsumotory/ngx_mruby/pull/973) (00:33 JST),
  below; before it, `f2e003d47`, the merge of
  [#970](https://github.com/matsumotory/ngx_mruby/pull/970) (2026-12-09 20:20 JST),
  below; before it, `8bd505be3`, the merge of
  [#971](https://github.com/matsumotory/ngx_mruby/pull/971) (19:28 JST),
  below; before it, `356af15e1`, the merge of
  [#967](https://github.com/matsumotory/ngx_mruby/pull/967) (16:47 JST),
  which records step 2 of the agent kit; before it, `7ab170bd7`, the merge of
  [#966](https://github.com/matsumotory/ngx_mruby/pull/966) (15:47 JST),
  which records step 1 of the agent kit; before it, `a04f55b74`, the merge of
  [#965](https://github.com/matsumotory/ngx_mruby/pull/965) (15:16 JST),
  which adds the test of `ngx_otel_module` and the observability guide;
  before it, `8ba42f606`, the merge of
  [#964](https://github.com/matsumotory/ngx_mruby/pull/964) (01:20 JST),
  below; before it, `364e37e89`, the merge of
  [#963](https://github.com/matsumotory/ngx_mruby/pull/963) (00:50 JST),
  which brings `master` at `1d4ecdb2b` (#957) into `next`; before it,
  `3bf58d187`, the merge of
  [#962](https://github.com/matsumotory/ngx_mruby/pull/962) (00:25 JST),
  which adds the certificate-lookup guide with a sample that a test runs;
  before it, `3e65886c7`, the merge of
  [#961](https://github.com/matsumotory/ngx_mruby/pull/961) (2026-12-08 22:56 JST),
  which makes the steps of `examples/start` and their check hold on
  Docker Desktop for Mac; before it, `51c59b898`, the merge of
  [#958](https://github.com/matsumotory/ngx_mruby/pull/958) (20:22 JST),
  which adds the cell of OpenSSL 4.1.1 to the build matrix; before it,
  `9a7efd7ef`, the merge of
  [#959](https://github.com/matsumotory/ngx_mruby/pull/959) (19:14 JST),
  which makes the content of the site read in one column and stabilizes
  the feedback of the copy buttons; before it, `0c3ce20b9`, the merge of
  [#956](https://github.com/matsumotory/ngx_mruby/pull/956) (17:59 JST),
  the AI gateway site rebuild, now deployed (the site of a middleware OSS
  of the Queue); before it, `4e27bb372`, the merge of
  [#955](https://github.com/matsumotory/ngx_mruby/pull/955) (16:53 JST),
  which writes the v2 and v3 lines and single releases one way in the
  documents and the site (the decision of 2026-12-08 under "Decisions");
  before it, `d4d8adaf6`, the merge of
  [#954](https://github.com/matsumotory/ngx_mruby/pull/954) (16:14 JST),
  which records the decisions of 2026-12-08 on the site and hands the site
  over ([the proposal](proposals/archive/site-middleware-oss.md)); before it,
  `095c058c2`, the merge of
  [#952](https://github.com/matsumotory/ngx_mruby/pull/952) (13:12 JST),
  the site fixes of the design review of 2026-12-07 and the decision on
  logハンドラ; before it, `e95f5631c`, the merge of
  [#951](https://github.com/matsumotory/ngx_mruby/pull/951) (06:52 JST),
  which brought `master` at `ec10e9fce` into `next`; before it,
  `3c6b53777`, the merge of
  [#949](https://github.com/matsumotory/ngx_mruby/pull/949) (05:26 JST),
  below; before it, `7492fa08a`, the merge of
  [#948](https://github.com/matsumotory/ngx_mruby/pull/948) (04:22 JST),
  the same update of the CodeQL action; before it, `27c596524`, the merge of
  [#946](https://github.com/matsumotory/ngx_mruby/pull/946) (04:02 JST),
  below; before it, `e033810af`, the merge of
  [#945](https://github.com/matsumotory/ngx_mruby/pull/945) (02:35 JST),
  below; before it, `9f38be6fb`, the merge of
  [#944](https://github.com/matsumotory/ngx_mruby/pull/944) (2026-12-07 22:52 JST),
  which brought `master` at `27d595924` into `next`, below; before it,
  `38641532c`, the merge of
  [#942](https://github.com/matsumotory/ngx_mruby/pull/942) (21:32 JST),
  which brought `master` at `f58d07541` into `next`, below; before it,
  `b5166df5f`, the merge of
  [#940](https://github.com/matsumotory/ngx_mruby/pull/940) (16:45 JST),
  below; before it, `bd922b723`, the merge of
  [#939](https://github.com/matsumotory/ngx_mruby/pull/939) (16:12 JST),
  below; before it, `b3794ed11`, the merge of
  [#938](https://github.com/matsumotory/ngx_mruby/pull/938) (2026-12-07 02:35 JST),
  which brought `master` at `22ae1ec47` (#937) into `next`, below; before
  it, `968753952`, the merge of
  [#936](https://github.com/matsumotory/ngx_mruby/pull/936) (02:09 JST),
  below; before it, `30a43c357`, the merge of
  [#935](https://github.com/matsumotory/ngx_mruby/pull/935) (00:20 JST)
  and the tag `v3.0.0-beta.1`, below; before it, `8e1381c06`, the merge of
  [#934](https://github.com/matsumotory/ngx_mruby/pull/934) (2026-12-06 22:13 JST),
  below; before it, `f345bb4e3`, the merge of
  [#933](https://github.com/matsumotory/ngx_mruby/pull/933) (19:21 JST),
  below; before it, `e3264b676`, the merge of
  [#932](https://github.com/matsumotory/ngx_mruby/pull/932) (16:03 JST),
  below; before it, `d0444d22d`, the merge of
  [#931](https://github.com/matsumotory/ngx_mruby/pull/931) (15:31 JST),
  below; before it, `947ffb5f9`, the merge of
  [#930](https://github.com/matsumotory/ngx_mruby/pull/930) (11:55 JST),
  below; before it, `a53aa959f`, the merge of
  [#929](https://github.com/matsumotory/ngx_mruby/pull/929) (08:55 JST),
  below; before it, `a7b9c3acf`, the merge of
  [#928](https://github.com/matsumotory/ngx_mruby/pull/928) (08:21 JST),
  below; before it, `23d3bef9b`, the merge of
  [#926](https://github.com/matsumotory/ngx_mruby/pull/926) (2026-12-06 06:43 JST),
  below; before it, `afaa8a24c`, the merge of
  [#925](https://github.com/matsumotory/ngx_mruby/pull/925) (04:13 JST),
  below; before it, `d972d2314`, the merge of
  [#923](https://github.com/matsumotory/ngx_mruby/pull/923) (03:21 JST),
  below; before it, `f5550c58f`, the merge of
  [#920](https://github.com/matsumotory/ngx_mruby/pull/920) (2026-12-04 12:53 JST),
  below; before it, `090f45dd7`, the merge of
  [#919](https://github.com/matsumotory/ngx_mruby/pull/919) (2026-12-03 19:53 JST),
  below; before it, `d16e9e24b`, the merge of
  [#917](https://github.com/matsumotory/ngx_mruby/pull/917) (19:30 JST),
  below; before it, `c6829c803`, the merge of
  [#918](https://github.com/matsumotory/ngx_mruby/pull/918) (18:21 JST),
  below; before it, `45a931c5f`, the merge of
  [#916](https://github.com/matsumotory/ngx_mruby/pull/916) (17:48 JST),
  below; before it, `630b4d411`, the merge of
  [#915](https://github.com/matsumotory/ngx_mruby/pull/915) (17:22 JST),
  below; before it, `435179bd5`, the merge of
  [#913](https://github.com/matsumotory/ngx_mruby/pull/913) (2026-12-01 17:53 JST),
  below; before it, `40296f08c`, the merge of
  [#911](https://github.com/matsumotory/ngx_mruby/pull/911) (17:06 JST),
  below; before it, `a61afcb1b`, the merge of
  [#909](https://github.com/matsumotory/ngx_mruby/pull/909) (15:34 JST),
  below; before it, `2829bfdc3`, the same fix for 3.0.0-alpha.5
  (merged from the advisory's private fork on 2026-12-01 at 14:19 JST) and the tag
  `v3.0.0-alpha.5`, below; before it, `c47d4279c`, the merge of
  [#908](https://github.com/matsumotory/ngx_mruby/pull/908) (2026-12-01 03:02 JST),
  `9ae98dc08`, the merge of
  [#907](https://github.com/matsumotory/ngx_mruby/pull/907) (03:02 JST),
  and `abc5474fc`, the merge of
  [#906](https://github.com/matsumotory/ngx_mruby/pull/906) (03:02 JST),
  all below; before them, `4007aa2dc`, the merge of
  [#902](https://github.com/matsumotory/ngx_mruby/pull/902) (2026-11-30 22:14 JST),
  below; before it, `efe5338c2`, the merge of
  [#899](https://github.com/matsumotory/ngx_mruby/pull/899) (20:34 JST),
  below; before it, `c64514fa1`, the merge of
  [#901](https://github.com/matsumotory/ngx_mruby/pull/901) (14:48 JST),
  below; before it, `96d2dc9a9`, the merge of
  [#898](https://github.com/matsumotory/ngx_mruby/pull/898) (12:24 JST),
  below; before it, `602038de0`, the merge of
  [#897](https://github.com/matsumotory/ngx_mruby/pull/897) (07:04 JST),
  below; before it, `f13bd94af`, the merge of
  [#896](https://github.com/matsumotory/ngx_mruby/pull/896) (2026-11-29 22:56 JST),
  below; before it, `58d4484d6`, the merge of
  [#895](https://github.com/matsumotory/ngx_mruby/pull/895) (22:17 JST),
  below; before it, `c6fe55812`, the merge of
  [#894](https://github.com/matsumotory/ngx_mruby/pull/894) (2026-11-29 20:47 JST),
  which brought `master` at `f0db89962` into `next`, below; before it, `ef4dab2d7`, the merge of
  [#890](https://github.com/matsumotory/ngx_mruby/pull/890) (2026-11-29 16:38 JST),
  below; before it, `03e745417`, the merge of
  [#889](https://github.com/matsumotory/ngx_mruby/pull/889) (15:55 JST),
  below; before it, `d51072294`, the merge of
  [#888](https://github.com/matsumotory/ngx_mruby/pull/888) (2026-11-28 19:08 JST),
  below; before it, `0aadf3f40`, the merge of
  [#886](https://github.com/matsumotory/ngx_mruby/pull/886) (17:40 JST),
  below; before it, `b50be3fb8`, the merge of
  [#885](https://github.com/matsumotory/ngx_mruby/pull/885) (17:28 JST),
  below; before it, `e098a48e0`, the merge of
  [#882](https://github.com/matsumotory/ngx_mruby/pull/882) (17:11 JST),
  below; before it, `6c8e05ba6`, the fix for 3.0.0-alpha.3 (merged from
  the advisory's private fork at 16:32 JST) and the tag `v3.0.0-alpha.3`,
  below; before it, `5191c8e83`, the merge of
  [#880](https://github.com/matsumotory/ngx_mruby/pull/880) (2026-11-27 19:44 JST),
  below; before it, `bf7cfa5a1`, the merge of
  [#881](https://github.com/matsumotory/ngx_mruby/pull/881) (2026-11-27
  19:29 JST), below; before it, `91209c48c`, the merge of
  [#879](https://github.com/matsumotory/ngx_mruby/pull/879) (17:02 JST),
  below; before it, `64da154d8`, the merge of
  [#878](https://github.com/matsumotory/ngx_mruby/pull/878) (2026-11-27
  15:59 JST), below; before it, `2d87575b0`, the merge of
  [#877](https://github.com/matsumotory/ngx_mruby/pull/877) (2026-11-27
  15:12 JST), where `v3.0.0-alpha.2` is tagged, below; before it, `b92e8c0ca`, the merge of
  [#875](https://github.com/matsumotory/ngx_mruby/pull/875) (2026-11-27
  14:22 JST), below; before it, `3f5b1391b`, the merge of
  [#876](https://github.com/matsumotory/ngx_mruby/pull/876) (2026-11-27
  13:55 JST), below; before it, `3747aa37f`, the merge of
  [#874](https://github.com/matsumotory/ngx_mruby/pull/874) (2026-11-26
  20:38 JST), below; before it, `0cf190399`, the merge of
  [#871](https://github.com/matsumotory/ngx_mruby/pull/871) (05:59 JST), after `cc9abca39`, the merge of
  [#870](https://github.com/matsumotory/ngx_mruby/pull/870) (2026-11-25 21:35 JST), `dcc78f038`, the merge of
  [#869](https://github.com/matsumotory/ngx_mruby/pull/869) (20:10 JST), and `380a42f6a`, the merge of
  [#868](https://github.com/matsumotory/ngx_mruby/pull/868) (19:14 JST), all below; before them, `0110ca3f8`, the merge of
  [#867](https://github.com/matsumotory/ngx_mruby/pull/867) (18:59 JST), after `f913a5cbe`, the merge of
  [#866](https://github.com/matsumotory/ngx_mruby/pull/866) (17:21 JST),
  which brought `master` at `9cd91ff26` (#865) into `next`;
  before them, `d6ebb4251`, the merge of
  [#864](https://github.com/matsumotory/ngx_mruby/pull/864) (15:39 JST), after `4e50baf6a`, the merge of
  [#863](https://github.com/matsumotory/ngx_mruby/pull/863) (14:10 JST),
  both below; before them, `574a0e4f6`, the merge of
  [#862](https://github.com/matsumotory/ngx_mruby/pull/862) (04:23 JST),
  with the tag `v3.0.0-alpha.1`, both below; before it,
  `56366c038`, the merge of
  [#855](https://github.com/matsumotory/ngx_mruby/pull/855) (2026-11-25
  02:47 JST), below; before it, `ad77c29bf`, the merge of
  [#861](https://github.com/matsumotory/ngx_mruby/pull/861) (2026-11-25
  01:07 JST, which brought `master` at `7ab993a5c` (2.7.13) into `next`); before it,
  `2072a900b`, the merge of
  [#859](https://github.com/matsumotory/ngx_mruby/pull/859) (2026-11-18
  03:56 JST), which brought `master` at `49d26b879` (2.7.12) into `next`;
  before it, `e8643df33`, the merge of
  [#856](https://github.com/matsumotory/ngx_mruby/pull/856) (2026-11-17
  22:18 JST), which brought `master` at `14bdc5fa6` into `next`; before
  that, `45cf3ae52`, the merge of
  [#854](https://github.com/matsumotory/ngx_mruby/pull/854) (2026-11-17
  19:42 JST), after `4c78c56a3`, the merge of
  [#850](https://github.com/matsumotory/ngx_mruby/pull/850) (18:19 JST),
  which brought `master` at `ea531ad88` into `next`, all below; before
  them, `e9c214de2`, the merge of
  [#849](https://github.com/matsumotory/ngx_mruby/pull/849) (17:52 JST),
  after `b2c312f50`, the merge of
  [#848](https://github.com/matsumotory/ngx_mruby/pull/848) (16:16 JST),
  both below; before them, the merges of
  [#847](https://github.com/matsumotory/ngx_mruby/pull/847) (06:48 JST),
  [#844](https://github.com/matsumotory/ngx_mruby/pull/844) (04:38 JST),
  [#835](https://github.com/matsumotory/ngx_mruby/pull/835) (04:25 JST),
  [#836](https://github.com/matsumotory/ngx_mruby/pull/836) (02:27 JST),
  [#834](https://github.com/matsumotory/ngx_mruby/pull/834) (01:23 JST),
  [#833](https://github.com/matsumotory/ngx_mruby/pull/833) (2026-11-16
  23:55 JST) and
  [#832](https://github.com/matsumotory/ngx_mruby/pull/832) (21:28 JST),
  and `7cbe1664a`, the merge of
  [#830](https://github.com/matsumotory/ngx_mruby/pull/830) (19:30 JST),
  which brought `master` at `2c7e833a0` into `next`.
  [#1008](https://github.com/matsumotory/ngx_mruby/pull/1008)
  (`claude/next-merge-master-v2.8.0`, `next`), merged on 2026-12-14 at
  04:14 JST as `c1ffbcc36`, merges `master` at
  `92518f4ee` (#1003) into `next` without the gems and tests that keep the
  behavior of mruby 3.3 on the v2 line, applies the fix of upstream mruby
  for an exception lost in a `begin` with an empty `ensure`
  (mruby/mruby 5935ee7950) to `mruby/`, and fixes on `next` what #1003
  found in mruby 4.1.1: `Exception#message`, the blocks of `Array.new`,
  `#index` and `#delete` that wait, the limit of 4096 symbols, the full GC
  before the heap grows (see the row of 2026-12-13 under "Decisions"),
  `for_windows?` of the build, and the GC that `test/perf/perf.rb` did not
  count where gcc inlines it. After its review, the Ruby code of
  `mrbgems/core-ext` converts the size of `Array.new` with a block as the
  C function of mruby does (a `Float` is truncated), reads the elements
  without the methods that a subclass of `Array` may override, and is
  private.
  [#1009](https://github.com/matsumotory/ngx_mruby/pull/1009)
  (`master`), merged on 2026-12-13 at 23:34 JST as `df17dbf62`, vendors
  mattn/mruby-http in `mrbgems/mruby-http` with the http_parser of node
  v10.23.1, which has the fix for CVE-2020-8287 (a second
  `Transfer-Encoding` field that is not `chunked` no longer leaves the
  body read as chunked), and builds it through `mrbgems/v2-build.rb`, with
  the case `http_parser_dup_te`. `next` needed no pull request of its own:
  its default build has had no mruby-http since
  [#640](https://github.com/matsumotory/ngx_mruby/pull/640), and only its
  test build took mattn/mruby-http. The merge of `master` into `next` in
  [#1013](https://github.com/matsumotory/ngx_mruby/pull/1013) brings
  `mrbgems/mruby-http` without the case `http_parser_dup_te`
  (`test/conf/conf.d/106-http-parser-dup-transfer-encoding.conf`,
  `test/html/http_parser_dup_te.rb`, `test/t/cases/http_parser_dup_te.rb`),
  whose handler parses with `HTTP::Parser` in nginx, and points the test
  build of `build_config.rb` at `mrbgems/mruby-http` in place of
  mattn/mruby-http, so that `build_config.rb.lock` of `next` has no entry
  for mattn/mruby-http.
  [#1010](https://github.com/matsumotory/ngx_mruby/pull/1010)
  (`claude/v2-test-sh-stop`, `master`), merged on 2026-12-14 at 14:03 JST as
  `9f9156709`, makes the `test.sh` of `master` stop only the nginx that it
  started, by its pid, instead of `killall nginx` (`pkill nginx` on some
  systems), and send SIGTERM again 1, 3, 7, 15 and 31 seconds after the
  first while nginx still runs, then SIGKILL after `NGINX_STOPTIME`, because
  a single nginx process can miss a SIGTERM that arrives right before it
  waits for events. `next` has had the same stop since `b60dc7da1`, so the
  merge in #1013 keeps the `test.sh`, `AGENTS.md`, `CLAUDE.md` and
  `docs/test/README.md` of `next`. No harness test can place the signal
  in that gap, so the run under gdb that the pull request records was
  accepted in place of a regression test in a commit of its own
  ([the comment of the decision](https://github.com/matsumotory/ngx_mruby/pull/1010#issuecomment-7688194003)).
  [#1007](https://github.com/matsumotory/ngx_mruby/pull/1007)
  (`claude/screenshots-live-wait-build`, `next`), merged on 2026-12-13 at
  21:13 JST as `dee9b1675`, makes `site/scripts/screenshots-live.mjs` wait,
  in the browser, for pages that differ from the artifact after a deploy,
  as in run 49102662142 of `site.yml` on 2026-12-13, which passed only when
  the job ran again ("Site CI" in `docs/test/README.md`). The run of
  `site.yml` on the push of the merge
  ([run 49108162213](https://github.com/matsumotory/ngx_mruby/actions/runs/49108162213))
  passed.
  [#1003](https://github.com/matsumotory/ngx_mruby/pull/1003)
  (`claude/v2-mruby-4.1.1`, `master`), merged on 2026-12-13 at 20:14 JST as
  `92518f4ee`, moves the bundled mruby of the v2 line from 3.3.0 to 4.1.1
  for v2.8.0 ("Decisions", 2026-12-12), with `mrbgems/mruby3-compat`,
  `mrbgems/v2-compat`, `mrbgems/v2-build.rb` and
  `mrbgems/ngx-mruby-core.gembox`, which keep the behavior of mruby 3.3 for
  the scripts, gems and `build_config.rb` of v2.7.22, and one fix of
  upstream mruby in `mruby/` (mruby/mruby d26567b5af, `Array#fill` with a
  Range past the end), which `AGENTS.md` lists under "Do not". Its reviews
  are in its comments, and the last one left no "must fix". Two rows of the
  performance comparison were at `WARN` and were accepted for the pull
  request in its comments: `var`, up to but not including +5.0% of the
  judged number in the comparison on linux/arm64 (+4.58% at `97a301bf7`),
  and `sleep`, up to +4.5% in the `perf` job on x86-64 (+3.90%, run
  [49096737328](https://github.com/matsumotory/ngx_mruby/actions/runs/49096737328)).
  v2.8.0 is tagged on `4a06c7940` (below).
  [#1005](https://github.com/matsumotory/ngx_mruby/pull/1005)
  (`claude/after-2-7-22`, `next`), merged on 2026-12-13 at 03:53 JST as
  `9cc5a856c`, merges `master` at `6f20bee98`
  (#1004) into `next`, without the case, the server and the script of the
  auto-ssl mrbgem, which `next` does not have, and with the same change of
  the Japanese release guide and of the two contributing guides; and makes
  `$&`, `$+` and `$1` onward give the values of the current match in the
  blocks of `String#gsub`, `#gsub!` and `#scan` (the review of #1001). Its
  review
  ([comment](https://github.com/matsumotory/ngx_mruby/pull/1005#issuecomment-7657801997))
  left no "must fix". The run of `site.yml` on the push of the merge
  ([run 49012755660](https://github.com/matsumotory/ngx_mruby/actions/runs/49012755660))
  passed.
  [#1004](https://github.com/matsumotory/ngx_mruby/pull/1004)
  (`claude/v2.7.22-advisory-id`, `master`), merged on 2026-12-13 at
  00:19 JST as `6f20bee98`, links
  [GHSA-4657-j3rw-8hg6](https://github.com/matsumotory/ngx_mruby/security/advisories/GHSA-4657-j3rw-8hg6)
  from the notes of v2.7.22 in both languages, and writes the decision of
  2026-12-12 on go-aheads ("Decisions") into `AGENTS.md`, `CLAUDE.md`,
  `CONTRIBUTING.md` and "Security fixes" of `docs/releases/README.md`. The
  push of the merge ran `site-dispatch.yml`
  ([run 48990747018](https://github.com/matsumotory/ngx_mruby/actions/runs/48990747018),
  success), which started `site.yml` on `next` at `4ee99ee9e`
  ([run 48990758051](https://github.com/matsumotory/ngx_mruby/actions/runs/48990758051),
  success).
  [#1001](https://github.com/matsumotory/ngx_mruby/pull/1001)
  (`claude/regexp-match-variables`, `next`), merged on 2026-12-13 at
  00:51 JST as `069337f8d`, fixes a defect of every
  pre-release of v3.0.0 from `v3.0.0-alpha.1` to `v3.0.0-rc.2`: after a
  match with a regular expression, `$&`, `$1` onward, `$+` and the
  variables of the text before and after the match raised `NoMethodError`
  (`undefined method '__group' for OnigMatchData` for `$1`), and a content
  handler that read `$1` answered 500. The compiler of mruby, since
  4.1.0-rc2 (#678), calls methods of `$~` for these names, which the
  `MatchData` of mattn/mruby-onig-regexp does not define. The pull request
  adds the gem `mrbgems/onig-regexp-compat`, which defines them, to the
  default build, and the case `test/t/cases/regexp_match_variables.rb`,
  since no test read these variables. v3.0.0 waits for a pre-release that
  has the fix (the row of v3.0.0 in the queue). Its review
  ([comment](https://github.com/matsumotory/ngx_mruby/pull/1001#issuecomment-7654870597))
  left no "must fix". The run of `site.yml` on the push of the merge
  ([run 48993941035](https://github.com/matsumotory/ngx_mruby/actions/runs/48993941035))
  passed.
  [#1000](https://github.com/matsumotory/ngx_mruby/pull/1000)
  (`claude/merge-master-2026-12-12`, `next`), merged on 2026-12-12 at
  16:50 JST as `f4c17ee31`, merges
  `master` at `74ae974c5` (#999) into `next`, keeps the text of `next` in
  the five files that conflicted (the comments of `site-dispatch.yml` and
  `site-v2.yml`, `docs/DEVELOPMENT.md`, `docs/test/README.md`, and
  `MODULE_VERSION` "3.0.0" in `src/http/ngx_http_mruby_module.h`), adds the
  pins to the release notes of v3.0.0, writes into "Color and typography"
  of `site/DESIGN.md` that tables in the documentation content take the
  size of navigation, and points the comments of five files of `test/`
  that named `docs/proposals/site.md` at `site/README.md` and
  `site/DESIGN.md`. The run of `site.yml` on the push of the merge
  ([run 48949080542](https://github.com/matsumotory/ngx_mruby/actions/runs/48949080542))
  passed.
  [#999](https://github.com/matsumotory/ngx_mruby/pull/999)
  (`claude/master-scorecard-fixes`, `master`), merged on 2026-12-12 at
  11:05 JST as `74ae974c5`, names the base image of `Dockerfile` and
  `misc/Dockerfile.travis_emulate` by its tag and the digest of the tag's
  multi-platform index, which closed the two Pinned-Dependencies alerts of
  OpenSSF Scorecard, adds the release notes of v2.7.22 with that entry and
  `MODULE_VERSION` "2.7.22", and points the comments of `site-dispatch.yml`
  and `site-v2.yml` and three links of `docs/` of `master` at
  `site/README.md` and the archived site proposal on `next`. The push of
  the merge ran `site-dispatch.yml`
  ([run 48916969466](https://github.com/matsumotory/ngx_mruby/actions/runs/48916969466),
  success), which started `site.yml` on `next` at `6f5b3d778`
  ([run 48916991908](https://github.com/matsumotory/ngx_mruby/actions/runs/48916991908),
  success).
  [#998](https://github.com/matsumotory/ngx_mruby/pull/998)
  (`claude/sweep-design-citations`, `next`), merged on 2026-12-12 at
  09:11 JST as `6f5b3d778`, lists every citation of a section of
  `site/DESIGN.md`, `site/README.md` or `AGENTS.md` in the repository
  (527 at its head, with the script and the table in its body), checks
  each against the section it names, and fixes the 74 that did not hold:
  the citation names the section that states the rule, or the rule, which
  a check already enforces, is written into the cited section, or the
  citation is dropped, or a statement that the code contradicts is
  corrected. The run of `site.yml` on the push of the merge
  ([run 48903882850](https://github.com/matsumotory/ngx_mruby/actions/runs/48903882850))
  passed.
  [#997](https://github.com/matsumotory/ngx_mruby/pull/997)
  (`claude/site-comment-followups`, `next`), merged on 2026-12-12 at
  07:49 JST as `705f2439e`, corrects four
  comments of the site that the review of #996 found wrong, without a
  change of the built site: the comment of `site/src/site-nav.mjs` says
  that the menu lists the five section links and the header the first
  three (Docs, Model API relay and Releases); `site/scripts/check-styles.mjs`
  cites "Color and typography" of `site/DESIGN.md`, where the rule against
  `text-wrap: pretty` and `balance` is; `site/scripts/lib/project-badges.mjs`
  cites "The site" in `AGENTS.md` and `check-offline-build.sh` for the
  build that needs no network; and `site/src/components/ProjectBadges.astro`
  says that the home pages show the compact CI line and the `/v2/` index
  pages the strip of badges.
  [#996](https://github.com/matsumotory/ngx_mruby/pull/996)
  (`claude/consume-site-proposal`, `next`), merged on 2026-12-12 at
  07:26 JST as `11b813e5c`, moves the
  content of the site proposal that is now the specification into
  `site/README.md` (the kinds of page and routes, versions and languages,
  diagrams and samples, search, the repository layout and the generator,
  deployment, the rules for the checks) and `site/DESIGN.md` (the homepage
  direction, the rules for code and lists on a phone, the links to the
  rows of the use-case ledger, the sharing cards, "Site design acceptance"
  and "Layout and type hierarchy"), archives the proposal as
  `docs/proposals/archive/site.md`, and points every reference at the new
  places by name. Its re-review
  ([comment](https://github.com/matsumotory/ngx_mruby/pull/996#issuecomment-7636940064))
  left no "must fix" and four "should fix" items on comments, which the
  open pull request above fixes. The run of `site.yml` that the merge
  started on `11b813e5c`
  ([run 48888963439](https://github.com/matsumotory/ngx_mruby/actions/runs/48888963439))
  passed: the jobs `build`, "Deploy to GitHub Pages" and "Verify the
  published site" concluded with success.
  [#995](https://github.com/matsumotory/ngx_mruby/pull/995)
  (`claude/merge-master-proposals`, `next`), merged on 2026-12-12 at
  06:09 JST as `bd8db128d`, merges `master` at `08315ab62` (#994) into
  `next`: the two copies of `proposals.yml` keep
  the same job, with comments that hold on both branches, and
  `docs/test/README.md` keeps one section "Proposals". It also makes
  "Proposals" in `AGENTS.md` read the latest run on `master` (`gh run list
  --workflow proposals.yml --branch master --limit 1`) and run the script
  in a checkout of `next` when that command fails, gives no run or gives
  a run older than seven days, and adds a test of `check_proposals.py`
  that a code fence ends the paragraph before it. The run of `site.yml` that
  the merge started on `bd8db128d`
  ([run 48876310671](https://github.com/matsumotory/ngx_mruby/actions/runs/48876310671))
  passed: the jobs `build`, "Deploy to GitHub Pages" and "Verify the
  published site" concluded with success.
  [#994](https://github.com/matsumotory/ngx_mruby/pull/994)
  (`claude/proposals-workflow-master`, `master`), merged on 2026-12-12 at
  05:47 JST as `08315ab62`, adds `.github/workflows/proposals.yml` to
  `master`, where GitHub runs its weekly schedule (Mondays at 00:53 UTC)
  and its "Run workflow", a sentence in "Session handoff" of the
  `AGENTS.md` of `master` that names that copy, and a section "Proposals"
  in the `docs/test/README.md` of `master`. Its "Run workflow" on
  `master`
  ([run 48872478076](https://github.com/matsumotory/ngx_mruby/actions/runs/48872478076))
  passed, with one warning annotation: `site.md` names no next step and
  no wait. The push of the merge ran `site-dispatch.yml`
  ([run 48872459006](https://github.com/matsumotory/ngx_mruby/actions/runs/48872459006),
  success), which started `site.yml` on `next` at `335dd9487`
  ([run 48872493933](https://github.com/matsumotory/ngx_mruby/actions/runs/48872493933)):
  the jobs `build`, "Deploy to GitHub Pages" and "Verify the published
  site" concluded with success.
  [#993](https://github.com/matsumotory/ngx_mruby/pull/993)
  (`claude/proposals-rules`, `next`), merged on 2026-12-12 at 05:25 JST as
  `335dd9487`, adds the section "Proposals"
  to `AGENTS.md` (a proposal in progress names its next step or what it
  waits for; the pull request that implements it writes it into the
  specification and archives it; a weekly report lists the proposals
  whose date has passed, that no commit changed for more than 14 days, or
  that name no next step and no wait), the script
  `.github/scripts/check_proposals.py` with its test, and the workflow
  `proposals.yml`, which writes the report to its job summary and never
  fails because of what it finds; it writes the wait of the v3 plan and
  the next step of the agent kit into their proposals. The run of
  `site.yml` that the merge started on `335dd9487`
  ([run 48868561093](https://github.com/matsumotory/ngx_mruby/actions/runs/48868561093))
  passed: the jobs `build`, "Deploy to GitHub Pages" and "Verify the
  published site" concluded with success.
  [#992](https://github.com/matsumotory/ngx_mruby/pull/992)
  (`claude/check-live-cdn-cache`, `next`), merged on 2026-12-12 at 04:39 JST
  as `689775661`, makes the job "Verify the
  published site" of `site.yml` wait while the CDN answers with its copy
  of the earlier build: `site/scripts/check-live.mjs` fetches each page
  that `site/scripts/screenshots-live.mjs` compares (the list of
  `site/scripts/lib/live-pages.mjs`, which both scripts read) every 30
  seconds while its body differs from the build, until every page is the
  build or 600 seconds have passed since the first attempt (`--wait`),
  prints each attempt with the headers `x-cache`, `age`, `etag` and
  `last-modified` of the pages that are not the build yet, counts a fetch
  that fails or takes more than 15 seconds as not the build, and fails as
  before when a page still differs after the last attempt;
  `site/scripts/test-check-live.mjs`, which `npm test` runs, checks the
  wait against a local server. Each page has its own cache entry, so `/`
  can be the new build while `/ja/` is still the earlier one. On 2026-12-12 the home page
  answered `cache-control: max-age=600` and `x-cache: HIT` although the
  request sent `cache-control: no-cache`, and a query string that no one
  else requests answered `x-cache: HIT` with the same
  `x-github-request-id` as `/`, so a query string does not avoid the
  cached copy. The run of `site.yml` that the merge started on
  `689775661`
  ([run 48860441206](https://github.com/matsumotory/ngx_mruby/actions/runs/48860441206))
  passed: the jobs `build`, "Deploy to GitHub Pages" and "Verify the
  published site" concluded with success.
  [#991](https://github.com/matsumotory/ngx_mruby/pull/991) (`next`), which merges `master`
  at `4dde1c0f0` (#990) into `next`, corrects the sentence of the release
  notes of v3.0.0 that said that ngx_mruby pins nginx, and records
  v2.7.21, `v3.0.0-rc.2` and the pull requests below in this file, was
  merged on 2026-12-12 at 03:13 JST as `cbadfd60c`.
  [#990](https://github.com/matsumotory/ngx_mruby/pull/990)
  (`claude/v2-docs-release-check`, `master`), which makes
  `docs/releases/v2.7.19.md` and `.ja.md` name the 1.31.8 that
  `nginx_version` named at that release and the 1.30.6 that CI also built,
  where they said that ngx_mruby pinned both, and makes the check after a
  release in "The GitHub release" of `docs/releases/README.md` read
  `data-release` and `data-prerelease` from the home page, was merged on
  2026-12-12 at 02:33 JST as `4dde1c0f0`. The run of `site.yml` on `next`
  that its push started through `site-dispatch.yml`
  ([run 48837686054](https://github.com/matsumotory/ngx_mruby/actions/runs/48837686054)),
  on `fd340397c`, built, deployed and verified the published site, all
  with success, at 02:38 JST. It is the first build after the tag
  `v3.0.0-rc.2`: on 2026-12-12 at 02:40 JST, `https://ngx.mruby.org/` and
  `https://ngx.mruby.org/ja/` both have `data-prerelease="v3.0.0-rc.2"`
  and `data-release="v2.7.21"`.
  [#989](https://github.com/matsumotory/ngx_mruby/pull/989)
  (`claude/release-check-rc2`, `next`, label `full-matrix`), the check of
  "Before the tag" in `docs/releases/README.md` for `v3.0.0-rc.2`, was
  merged on 2026-12-12 at 02:10 JST as `fd340397c`, where the tag
  `v3.0.0-rc.2` is (below). It corrects the statements of
  `docs/releases/v3.0.0.md` and `.ja.md` that did not match their sources
  (the clause on `Array#delete`, the release date and a reference of the
  entry of mruby 4.1.1, the nginx versions of the entry of `mruby_set`, a
  Japanese word in two places and the two links of the Japanese file to
  the migration guide), and the check after a release in "The GitHub
  release" of `docs/releases/README.md` and of its Japanese page. The run
  of `site.yml` that its push started
  ([run 48833306534](https://github.com/matsumotory/ngx_mruby/actions/runs/48833306534))
  succeeded.
  [#988](https://github.com/matsumotory/ngx_mruby/pull/988)
  (`claude/mruby-4.1.1`, `next`), which moves the bundled mruby of `next`
  from 4.1.0 to 4.1.1, the security release of mruby 4.1, with
  `./update-mruby-subtree 4.1.1` and `./vendor-mruby-prism`, and edits
  the entry of the bundled mruby in the release notes of v3.0.0, was
  merged on 2026-12-11 at 23:20 JST as `a8ace3059`; the run of `site.yml`
  that its push started
  ([run 48801336341](https://github.com/matsumotory/ngx_mruby/actions/runs/48801336341))
  succeeded.
  [#987](https://github.com/matsumotory/ngx_mruby/pull/987)
  (`claude/merge-master-3e4763c79`, `next`), which merges `master` at
  `3e4763c79` (#986) into `next` and moves the build, the build matrix
  and the texts of `next` to nginx 1.31.11 and 1.30.9, with the entry in
  the release notes of v3.0.0, was merged on 2026-12-11 at 20:28 JST as
  `67bfe8dd2`; the run of `site.yml` on `next` that its push started
  ([run 48773416417](https://github.com/matsumotory/ngx_mruby/actions/runs/48773416417))
  succeeded.
  [#986](https://github.com/matsumotory/ngx_mruby/pull/986)
  (`claude/nginx-1.31.11-master`, `master`), which moves `nginx_version`
  of `master` to nginx 1.31.11 and its build matrix to 1.31.11, 1.30.9,
  1.28.3 and 1.26.3, for the six vulnerabilities that these versions fix,
  with the entry in the release notes of v2.7.21, was merged on
  2026-12-11 at 17:41 JST as `3e4763c79`; the run of `site.yml` on `next`
  that its push started through `site-dispatch.yml`
  ([run 48747079872](https://github.com/matsumotory/ngx_mruby/actions/runs/48747079872))
  succeeded.
  [#985](https://github.com/matsumotory/ngx_mruby/pull/985)
  (`claude/v3-docs-inventory`, `next`), which brings the v3 plan, the
  ledger of the AI uses, the site and agent kit proposals, two guides
  and this file in line with `next`, archives the handover of the site
  rebuild, and adds the stable v3.0.0 and the other work found on
  2026-12-11 to the queue, was merged on 2026-12-11 at 16:25 JST as
  `394a3d613`; its merge built and deployed the site
  ([run 48736217314](https://github.com/matsumotory/ngx_mruby/actions/runs/48736217314),
  success).
  [#984](https://github.com/matsumotory/ngx_mruby/pull/984)
  (`claude/site-notice-release-rows`, `next`), which gives the Japanese
  development notice one sentence for its link to the v2 documentation
  and keeps the release rows of the English home page on one line on
  phones, was merged on 2026-12-11 at 01:08 JST as `654732f42`.
  [#960](https://github.com/matsumotory/ngx_mruby/pull/960)
  (`codex/site-reading-groups`, `next`), which shortens the home page to
  its current capabilities, one quick start and the documentation grouped
  by task, and moves the three nginx and Ruby examples into a guide of
  their own (the decision of 2026-12-08 on the scope of the home page,
  under "Decisions"), was merged on 2026-12-11 at 00:20 JST as
  `985bc91fb`.
  [#982](https://github.com/matsumotory/ngx_mruby/pull/982)
  (`claude/v2.7.21-notes`, `master`), which adds the release notes of
  v2.7.21, was merged on 2026-12-10 at 19:47 JST as `6d34a18e3`, below.
  [#980](https://github.com/matsumotory/ngx_mruby/pull/980)
  (`claude/remove-home-perf-report`, `next`), which removes the perf
  report that no page reads, was merged on 2026-12-10 at 19:04 JST as
  `baf2e65f9`, below; its merge built and deployed the site
  ([run 48521095642](https://github.com/matsumotory/ngx_mruby/actions/runs/48521095642),
  success).
  [#979](https://github.com/matsumotory/ngx_mruby/pull/979)
  (`claude/after-rc1`, `next`), which records `v3.0.0-rc.1` and presents
  it on the home pages, was merged on 2026-12-10 at 18:16 JST as
  `f67c27f39`, below.
  [#978](https://github.com/matsumotory/ngx_mruby/pull/978)
  (`claude/rc1-check`, `next`, label `full-matrix`), the check of "Before
  the tag" in `docs/releases/README.md` for `v3.0.0-rc.1`, was merged on
  2026-12-10 at 16:02 JST as `23c19fb0e`, where the tag `v3.0.0-rc.1` is
  (the row of rc.1 under "Queue").
  [#968](https://github.com/matsumotory/ngx_mruby/pull/968)
  (`claude/response-body-reader`, `next`), which adds the body reader
  (`mruby_output_body_reader` and `Nginx::Filter::Body`) that step 3 of the
  agent kit needs to read a chunked JSON answer to `tools/list`, was merged
  on 2026-12-10 at 05:15 JST as `e4d09540c`; `v3.0.0-rc.1` is the first
  pre-release that has it.
  [#975](https://github.com/matsumotory/ngx_mruby/pull/975)
  (`claude/merge-master-3d4b7f711`, `next`), which merged `master` at
  `3d4b7f711` into `next`, with the Japanese text of what #972 changed in
  the English pages (the rows under "Queue"), was merged on 2026-12-10 at
  01:44 JST as `92e65724e`.
  [#974](https://github.com/matsumotory/ngx_mruby/pull/974)
  (`claude/public-text-who-decided`, `master`), which makes
  `check_public_text.py` find statements of who decided with words between
  the subject and the verb, was merged on 2026-12-10 at 00:47 JST as
  `3d4b7f711`.
  [#973](https://github.com/matsumotory/ngx_mruby/pull/973)
  (`claude/public-records-next`, `next`), which rewrites the statements of
  who decided a rule that are only on `next` (the row of 2026-12-09 under
  "Decisions"), was merged on 2026-12-10 at 00:33 JST as `3bc65cbe7`.
  [#972](https://github.com/matsumotory/ngx_mruby/pull/972)
  (`claude/public-records-rules`, `master`), which writes what public
  records hold in `AGENTS.md` and adds the check of the text that a pull
  request publishes (`public-text`), was merged on 2026-12-09 at 23:20 JST
  as `853b2286e`.
  [#969](https://github.com/matsumotory/ngx_mruby/pull/969)
  (`codex/release-ja-lines-v2`, `master`), which carries to `master` the
  Japanese headings of the release notes of v2.7.1 and v2.7.4 that #970
  commits to `next`, byte for byte, was merged on 2026-12-09 at 20:21 JST
  as `4dc977b13`.
  [#970](https://github.com/matsumotory/ngx_mruby/pull/970)
  (`codex/site-rc1-readiness`, `next`), which finishes the development
  banner of the site and the empty `NOTES_ONLY` for rc.1, was merged on
  2026-12-09 at 20:20 JST as `f2e003d47`; the site row under "Queue" records the state after it.
  [#971](https://github.com/matsumotory/ngx_mruby/pull/971), which records
  the decisions of 2026-12-09 on the agent kit in this file and in its
  proposal, was merged on 2026-12-09 at 19:28 JST as `8bd505be3`.
  [#961](https://github.com/matsumotory/ngx_mruby/pull/961)
  (`claude/examples-mac-bind-mount`, `next`), below, which makes the steps
  of `examples/start` and their check hold on Docker Desktop for Mac, was
  merged on 2026-12-08 at 22:56 JST as `3e65886c7`.
  [#958](https://github.com/matsumotory/ngx_mruby/pull/958)
  (`claude/openssl4-cell`, `next`), below, which adds the cell of OpenSSL
  4.1.1 to the build matrix, was merged on 2026-12-08 at 20:22 JST as
  `51c59b898`.
  [#959](https://github.com/matsumotory/ngx_mruby/pull/959), the site
  reading-order correction on `codex/site-capabilities-copy`, was merged into `next` on 2026-12-08 at 19:14 JST as
  `9a7efd7ef` and deployed by
  [site run 48037615642](https://github.com/matsumotory/ngx_mruby/actions/runs/48037615642);
  its verification is recorded on that PR. The prior
  [#956](https://github.com/matsumotory/ngx_mruby/pull/956) was merged on
  2026-12-08 at 17:59 JST and deployed; its verification is recorded on
  that PR.
  [#953](https://github.com/matsumotory/ngx_mruby/pull/953), the AI gateway
  section of the home page, was closed without merging on 2026-12-08 after
  the decisions of 2026-12-08 on the site (#954).
  `v2.x` is at the same commit as `master` (#1063).
  The check before the tag v3.0.0-rc.4 ("Before the tag" in
  `docs/releases/README.md`) is
  [#1042](https://github.com/matsumotory/ngx_mruby/pull/1042), with the
  label `full-matrix`, merged as `82f7e2240`: it read the notes against the
  twelve pull requests merged since `v3.0.0-rc.3`, added two missing
  entries (the test cases of #1034 and #1038) and removed two that the v2
  notes have. Every cell of the build matrix ran on `82f7e2240`
  ([run 50869444345](https://github.com/matsumotory/ngx_mruby/actions/runs/50869444345),
  success). The comparison of performance of `v3.0.0-rc.3` with the tree of
  the tag (`sh test/perf/compare.sh`, N=20000, WARMUP=2000, in an
  ubuntu:22.04 container on linux/arm64, judged `w/o GC/const`) has every
  row `ok`, from -1.99% (`auth`, 43125 to 42266) to +1.63% (`headers`,
  24731 to 25134); `match` is +0.48% (27568 to 27701). The check before the
  tag v2.8.2 needed no pull request; it is recorded with the earlier ones
  below.
  The fixes of both releases were merged from the private forks of the two
  advisories on 2026-12-23 at 01:13 JST, first GHSA-wc5q-3w7h-4h55, then
  GHSA-36c9-mj26-mgcf, as `5318a86d9` on `master` and `b2b2fa339` on
  `next`. After the releases, the two advisories were published at 01:18
  and 01:19 JST, without CVE ids:
  - [GHSA-wc5q-3w7h-4h55](https://github.com/matsumotory/ngx_mruby/security/advisories/GHSA-wc5q-3w7h-4h55)
    (high; v1.0.0 to v2.8.1, fixed in v2.8.2, and v3.0.0-alpha.1 to
    v3.0.0-rc.3, fixed in v3.0.0-rc.4): a header or a request value that a
    script set could carry a CR, an LF or a NUL. Both releases raise
    `ArgumentError` for them.
  - [GHSA-36c9-mj26-mgcf](https://github.com/matsumotory/ngx_mruby/security/advisories/GHSA-36c9-mj26-mgcf)
    (high; v2.0.0 to v2.8.1, fixed in v2.8.2, and v3.0.0-alpha.1 to
    v3.0.0-rc.3, fixed in v3.0.0-rc.4): `Nginx::Async::HTTP.sub_request`
    sent the length of the client's request to an upstream without its
    body, or, when the body had been read, a GET with that body. Both releases send a GET without a body and without its length.

  The private forks, with the pull requests of the fixes, are deleted with
  the publication; the body of
  [#1045](https://github.com/matsumotory/ngx_mruby/pull/1045) has the runs and the reviews
  of the fixes in v2.8.2, and the body of the pull request that records this
  state those in v3.0.0-rc.4.
  The checks before the tags v2.8.0 and v3.0.0-rc.3 ("Before the tag" in
  `docs/releases/README.md`) are
  [#1024](https://github.com/matsumotory/ngx_mruby/pull/1024) (`master`)
  and [#1023](https://github.com/matsumotory/ngx_mruby/pull/1023)
  (`next`), both with the label `full-matrix`, merged on 2026-12-19 at
  23:02 JST as `10a3761ec` and `5734d5265`. Each adds the entries under
  "Build and test changes" for the test cases and ports that the merged
  pull requests added without them (18235, 18240, 18241, 18242 and 18255
  in `v2.8.0.md`; 18255 of #1014 in `v3.0.0.md`), in English and in
  Japanese, and the same ports to the list of ports under "Build and test"
  in `AGENTS.md`. #1024 also corrects the sentence of "Upgrading" in
  `v2.8.0.md` on the instructions per request, to the numbers of its
  comparison with v2.7.22. Every other merged pull request has its
  entries or changes nothing that a configuration, script or build can
  observe, the Japanese files have the same sections and entries as the
  English ones, and `MODULE_VERSION` is 2.8.0 on `master` and 3.0.0 on
  `next`. The comparisons of performance with the previous tags have one
  row each that is not `ok`: for v2.8.0, `var` at `WARN` (without the GC,
  19466 to 20235 instructions per request, +3.95%); for v3.0.0-rc.3,
  `filter` at `FAIL` (without the GC and the constant lookups that missed
  the cache, 13021 to 14592, +12.06%, from method lookups that miss the
  method cache of mruby in the head). Both differences were accepted for
  these releases on 2026-12-19; the acceptance is recorded in
  [a comment on #1024](https://github.com/matsumotory/ngx_mruby/pull/1024#issuecomment-7867613272)
  and [a comment on #1023](https://github.com/matsumotory/ngx_mruby/pull/1023#issuecomment-7867612892).
  The runs of every cell on both pull requests passed. The fixes that were
  merged after them were compared with the same releases again (the rows
  of 2026-12-19 and 2026-12-20 under "Decisions").
  The fixes of v2.8.0 and v3.0.0-rc.3 were merged from the private fork
  of GHSA-5wcj-q55x-rvjc on 2026-12-20 at 03:52 JST, as `4a06c7940` on
  `master` and `601408cc8` on `next`, and the four advisories were
  published at 04:01 JST, without CVE ids:
  - [GHSA-g63m-xgrp-5hxw](https://github.com/matsumotory/ngx_mruby/security/advisories/GHSA-g63m-xgrp-5hxw) (high; v1.19.5 to v2.7.22, fixed in v2.8.0): the https client
    of `SimpleHttp`, `HttpRequest` and `PolarSSL::SSL` did not verify the
    server certificate. v2.8.0 verifies it on OpenSSL. The advisory says
    that the pre-releases of v3.0.0 are not affected: their default build
    has none of these gems.
  - [GHSA-5wcj-q55x-rvjc](https://github.com/matsumotory/ngx_mruby/security/advisories/GHSA-5wcj-q55x-rvjc) (medium; v1.0.0 to v2.7.22, fixed in v2.8.0, and
    v3.0.0-alpha.1 to v3.0.0-rc.2, fixed in v3.0.0-rc.3): `$~`, the
    match variables, `Regexp.last_match` and `$?` were shared by the
    requests of a worker. v2.8.0 keeps them for each request (each
    session in the stream module), v3.0.0-rc.3 for each run of a handler.
  - [GHSA-2v3f-v5p6-xw28](https://github.com/matsumotory/ngx_mruby/security/advisories/GHSA-2v3f-v5p6-xw28) (high; v2.5.0 to v2.7.22, fixed in v2.8.0, and
    v3.0.0-alpha.1 to v3.0.0-rc.2, fixed in v3.0.0-rc.3): a handler that
    left the block of a method written in C with `break` or `return` and
    then waited ended the worker. Both releases carry one line of
    `mruby/src/vm.c` that upstream mruby does not have yet (under "Do not"
    in `AGENTS.md`, and the row of 2026-12-13 under "Decisions").
  - [GHSA-ff5w-v76m-56wg](https://github.com/matsumotory/ngx_mruby/security/advisories/GHSA-ff5w-v76m-56wg) (high; v2.6.0 to v2.7.22, fixed in v2.8.0): the end of a
    subrequest after its handler had ended resumed a fiber that the GC may
    have freed. The advisory says that the pre-releases of v3.0.0 are not
    affected: they resume the fiber of a handler only while that fiber
    still waits.
  The private fork, with the pull requests of the fixes and their
  records, is deleted with the publication; the comparisons of
  performance that they recorded are in the body of
  [#1026](https://github.com/matsumotory/ngx_mruby/pull/1026) and the
  rows of "Decisions".
  Before 3.0.0-rc.5, 3.0.0-rc.4: the tag `v3.0.0-rc.4` is on
  `b2b2fa339`, and
  [the release](https://github.com/matsumotory/ngx_mruby/releases/tag/v3.0.0-rc.4)
  was published as a pre-release on 2026-12-23 at 01:17 JST, under
  Immutable Releases (`isImmutable` is true), with
  `ngx_mruby-3.0.0-rc.4.tar.gz` (9,095,768 bytes), which `tarball.yml`
  attached from `b2b2fa339`
  ([run 51106447152](https://github.com/matsumotory/ngx_mruby/actions/runs/51106447152),
  success). Its attestation verifies with the digest `b2b2fa339`, and its
  content is that of `git archive` of the tag, with `bundled_sources.json`
  and the sources of the gems under `mruby/build/` added. The push of the
  tag ran `test.yml`
  ([run 51107276639](https://github.com/matsumotory/ngx_mruby/actions/runs/51107276639),
  16 jobs, success) and `images.yml`
  ([run 51107276709](https://github.com/matsumotory/ngx_mruby/actions/runs/51107276709),
  success). The four images (`3.0.0-rc.4-nginx1.31.11`,
  `3.0.0-rc.4-nginx1.30.9` and the `-alpine` tag of each) can be pulled
  without signing in; the attestation and `dist/check_image.sh` pass
  for `3.0.0-rc.4-nginx1.31.11` and `3.0.0-rc.4-nginx1.30.9-alpine`.
  `site.yml` ran on `next` after the releases
  ([run 51106404831](https://github.com/matsumotory/ngx_mruby/actions/runs/51106404831),
  success), and the home page names both (`data-release="v2.8.2"`,
  `data-prerelease="v3.0.0-rc.4"`).
  Before it, 3.0.0-rc.3: the tag `v3.0.0-rc.3` is on
  `601408cc8`, and
  [the release](https://github.com/matsumotory/ngx_mruby/releases/tag/v3.0.0-rc.3)
  was published as a pre-release on 2026-12-20 at 03:58 JST, under
  Immutable Releases (`isImmutable` is true), with
  `ngx_mruby-3.0.0-rc.3.tar.gz` (8,977,872 bytes), which `tarball.yml`
  attached from `601408cc8`
  ([run 50526336798](https://github.com/matsumotory/ngx_mruby/actions/runs/50526336798),
  success). The push of the tag ran `test.yml`
  ([run 50526811469](https://github.com/matsumotory/ngx_mruby/actions/runs/50526811469),
  16 jobs, success) and `images.yml`
  ([run 50526811375](https://github.com/matsumotory/ngx_mruby/actions/runs/50526811375),
  success). The checks of the asset and the images of steps 3 to 7 of "The
  tarball and the images of a v3 release" in `docs/releases/README.md`
  are not recorded here. `site.yml` ran on `next` at `601408cc8` after the
  releases
  ([run 50526923972](https://github.com/matsumotory/ngx_mruby/actions/runs/50526923972),
  success), and the home page names both (`data-release="v2.8.0"`,
  `data-prerelease="v3.0.0-rc.3"`).
  The previous pre-release is 3.0.0-rc.2: the tag `v3.0.0-rc.2` is on
  `fd340397c`, the merge of #989, and
  [the release](https://github.com/matsumotory/ngx_mruby/releases/tag/v3.0.0-rc.2)
  was published as a pre-release on 2026-12-12 at 02:16 JST, under
  Immutable Releases (`isImmutable` is true). It is the release candidate
  of the decisions of 2026-12-11 under "Decisions": `next` with nginx
  1.31.11 and 1.30.9 (#986, #987) and mruby 4.1.1 (#988). The check of
  "Before the tag" read the release notes on `next` at `a8ace3059` against
  the nine pull requests merged into `next` since `v3.0.0-rc.1` (#979,
  #980, #983, #981, #960, #984, #985, #987 and #988): each has its entry,
  or needs none, as the table in the body of #989 says, and the English
  and the Japanese files have the same entries. The review of the drafted
  release body then found statements of the release notes that were wrong
  or misleading, which #989 corrected (above). The full build matrix ran
  on the head of #989, `9ea64595f`
  ([run 48829213923](https://github.com/matsumotory/ngx_mruby/actions/runs/48829213923):
  the 11 cells and `ci-ok` passed), as it did on its earlier heads
  ([run 48815533481](https://github.com/matsumotory/ngx_mruby/actions/runs/48815533481)
  and [run 48822212018](https://github.com/matsumotory/ngx_mruby/actions/runs/48822212018)).
  The callgrind comparison of `v3.0.0-rc.1` (`23c19fb0e`) with
  `a8ace3059`, with `sh test/perf/compare.sh` (`N=20000 WARMUP=2000`) in
  an `ubuntu:22.04` container on linux/arm64, has all 37 rows `ok`; the
  largest change is `body_plain_64k`, from 21562 to 21871 Ir per request
  without GC and the constant lookups that missed the cache (`w/o
  GC/const`, +309, +1.43%). `fd340397c` differs from `a8ace3059` in
  `docs/` only. Before the release, `tarball.yml` ran on `next` at
  `fd340397c` with `release`
  ([run 48833440772](https://github.com/matsumotory/ngx_mruby/actions/runs/48833440772),
  success) and attached `ngx_mruby-3.0.0-rc.2.tar.gz` (9,697,643 bytes,
  `sha256:273143f8edcf`) to the draft. The released asset was checked on
  2026-12-12 (step 3 of "The tarball and the images of a v3 release" in
  `docs/releases/README.md`): `gh attestation verify` with `--source-ref
  refs/heads/next`, `--source-digest` of `fd340397c` and
  `--signer-workflow` of `tarball.yml` passed; its 1,930 files of `git
  archive fd340397c` have the same contents, byte for byte, and its other
  files are `bundled_sources.json` and 647 files under 16 of the 18 paths
  that it names, none elsewhere. The other two paths, `mruby` and
  `dependence/ngx_devel_kit`, are part of `git archive`. The push of the
  tag ran `test.yml`
  ([run 48834323816](https://github.com/matsumotory/ngx_mruby/actions/runs/48834323816),
  success: the 11 cells of the build matrix and `ci-ok` passed, and
  `perf` was skipped) and `images.yml`
  ([run 48834323981](https://github.com/matsumotory/ngx_mruby/actions/runs/48834323981),
  success). `images.yml` pushed
  `ghcr.io/matsumotory/ngx_mruby:3.0.0-rc.2-nginx1.31.11`,
  `-nginx1.31.11-alpine`, `-nginx1.30.9` and `-nginx1.30.9-alpine`, and an
  anonymous token fetches the four manifests with status 200 (step 6).
  `gh attestation verify oci://...` with `--source-ref
  refs/tags/v3.0.0-rc.2` and `sh dist/check_image.sh` of the tag passed
  on the two images of nginx 1.31.11 (Debian with glibc and Alpine with
  musl; step 5): each attestation names `fd340397c` as the source and
  `images.yml` at the tag as the signer, and in each image the module
  answered 3.0.0 with mruby 4.1.1. The table of the images was added to
  the body of the release after these checks (step 7). No capability was
  added to `next` between `v3.0.0-rc.1` and `v3.0.0-rc.2`, so no pull
  request changed the sentences of the home page on the pre-releases
  (step 8); the run of `site.yml` that the push of #990 started after the
  release (above) built the site with the new tag.
  Before it, 3.0.0-rc.1: the tag `v3.0.0-rc.1` is on
  `23c19fb0e`, the merge of #978, and
  [the release](https://github.com/matsumotory/ngx_mruby/releases/tag/v3.0.0-rc.1)
  was published as a pre-release on 2026-12-10 at 16:10 JST, after the
  go-ahead of the owner, under Immutable Releases (`isImmutable` is
  true). Before the release, `tarball.yml` ran on `next` at `23c19fb0e`
  with `release`
  ([run 48492714412](https://github.com/matsumotory/ngx_mruby/actions/runs/48492714412),
  success, `make` and `attach`) and attached
  `ngx_mruby-3.0.0-rc.1.tar.gz` (9,634,193 bytes, `sha256:536ca952d645`)
  to the draft. The released asset was checked on 2026-12-10 (step 3 of
  "The tarball and the images of a v3 release" in
  `docs/releases/README.md`): `gh attestation verify` with
  `--source-ref refs/heads/next`, `--source-digest` of `23c19fb0e` and
  `--signer-workflow` of `tarball.yml` passed, with one attestation whose
  subject is the SHA-256 of the file (`536ca952d645`); its 1,926 files of
  `git archive 23c19fb0e` have the same contents, byte for byte, and its
  other 649 files are `bundled_sources.json` and the files under 16 of
  the 18 paths that it names: the 14 clones of gems under
  `mruby/build/repos/` (8 under `host/` and 6 under `test/`, 475 files),
  the Onigmo tarball inside the clone of mruby-onig-regexp
  (`onigmo-6.2.0.tar.gz`, one of those 475 files, which the manifest
  names as a path of its own), and the hiredis directory of mruby-redis
  (`hiredis-v1.5.0`, 173 files). The other two paths, `mruby` and
  `dependence/ngx_devel_kit`, are part of `git archive`. The push of the tag ran `test.yml`
  ([run 48493434412](https://github.com/matsumotory/ngx_mruby/actions/runs/48493434412),
  success, finished at 16:30 JST: the 11 cells of the build
  matrix, `soak` and `files` passed, and `perf` was skipped) and `images.yml`
  ([run 48493434286](https://github.com/matsumotory/ngx_mruby/actions/runs/48493434286),
  success, finished at 16:17 JST). `images.yml` pushed
  `ghcr.io/matsumotory/ngx_mruby:3.0.0-rc.1-nginx1.31.11`,
  `-nginx1.31.11-alpine`, `-nginx1.30.9` and `-nginx1.30.9-alpine`, built
  on the official nginx images of 1.31.11 and 1.30.9, and an anonymous
  token fetches the four manifests with status 200 (step 6, checked on
  2026-12-10). `gh attestation verify oci://...` with `--source-ref
  refs/tags/v3.0.0-rc.1` and `sh dist/check_image.sh` of the tag passed
  on the two images of nginx 1.31.11 (Debian with glibc and Alpine with
  musl, pulled as linux/arm64; step 5, checked on 2026-12-10): each
  attestation names `23c19fb0e` as the source and `images.yml` at the tag
  as the signer, and in each image the module answered 3.0.0 with mruby
  4.1.0. The image tags and these commands were then added to the body of
  the release (step 7). `site.yml` was not started after the release; its last
  run, on the push of the merge of #978 (16:02 JST), built the site before
  the tag existed. A build after the tag names 3.0.0-rc.1 in the status
  line of the hero and in the block "v3 in development", which read the
  newest tag, while the text of that block on `23c19fb0e` still puts
  prompt-cache accounting (#945) and the body reader (#968), which
  3.0.0-rc.1 has, on the development branch only. The merge of #979
  (18:16 JST), which rewrites that text, started `site.yml` (step 8 of
  "The tarball and the images of a v3 release" in
  `docs/releases/README.md`): [run 48512867085](https://github.com/matsumotory/ngx_mruby/actions/runs/48512867085)
  on `f67c27f39` built, deployed and verified the published site, all
  with success.
  Before it, 3.0.0-beta.1: the tag `v3.0.0-beta.1` is on
  `30a43c357`, the merge of #935, and
  [the release](https://github.com/matsumotory/ngx_mruby/releases/tag/v3.0.0-beta.1)
  was published as a pre-release on 2026-12-07 at 00:53 JST, after the
  go-ahead of the owner. It is the first release under Immutable Releases
  (`isImmutable` is true), and the first that carries the source tarball
  and publishes images ("The tarball and the images of a 3.x release" in
  `docs/releases/README.md`). Its body is the draft in the comments of
  #935, and the session added the section on the images and the commands
  that check them after the images were checked (step 7). Before the
  release, `tarball.yml` ran on `next` at `30a43c357` with `release`
  ([run 47669178488](https://github.com/matsumotory/ngx_mruby/actions/runs/47669178488),
  success, `make` and `attach`) and attached
  `ngx_mruby-3.0.0-beta.1.tar.gz` to the draft; `gh attestation verify`
  passed on the asset, its 1,884 files of `git archive 30a43c357` have the
  same contents, and its other 649 files are all under the 18 paths that
  its `bundled_sources.json` names. The push of the tag ran `test.yml`
  ([run 47669629075](https://github.com/matsumotory/ngx_mruby/actions/runs/47669629075),
  success) and `images.yml`
  ([run 47669629062](https://github.com/matsumotory/ngx_mruby/actions/runs/47669629062),
  success), which pushed `ghcr.io/matsumotory/ngx_mruby:3.0.0-beta.1-nginx1.31.10`,
  `-nginx1.31.10-alpine`, `-nginx1.30.8` and `-nginx1.30.8-alpine`;
  `gh attestation verify oci://...` and `sh dist/check_image.sh` passed on
  the two images of nginx 1.31.10 (Debian and Alpine). The GHCR package
  was public from these first images, since a package that a workflow
  creates with `GITHUB_TOKEN` inherits the visibility of the repository:
  an anonymous token fetches the four manifests with status 200 (checked
  on 2026-12-07). The step of the release procedure that asked the owner
  to make the package public was not needed, and #936 rewrites it as that
  check. `site.yml` was not started after the release: its build would name
  3.0.0-beta.1 in the status line of the hero, which reads the newest tag,
  while the section on the newest pre-release and the paragraph of the
  parts still name 3.0.0-alpha.5 from the perf report, so the home page
  would show two releases as the newest pre-release. The merge of #936,
  which updates the home page, builds the site (step 8 of the same
  section, as #936 writes it).
  Before it, 3.0.0-alpha.5: the tag `v3.0.0-alpha.5` is
  on `2829bfdc3`, the merge of the `mruby_upstream_keepalive` fixes from the
  advisory's private fork, and
  [the release](https://github.com/matsumotory/ngx_mruby/releases/tag/v3.0.0-alpha.5)
  was published as a pre-release on 2026-12-01 at 14:20 JST. Its body
  starts, in English and in Japanese, with "What 3.0.0-alpha.5 brings"
  and "What comes next" (the first-byte deadline with an example, the
  changes of `mruby_upstream_keepalive` that 2.7.17 has as well, the
  comparison with `v3.0.0-alpha.4` with its table, the local trial of
  `examples/start` and the migration guide, and the planned parts, which
  no longer include the first-byte deadline), then copies the three
  entries of "Behavior changes" that were added since `v3.0.0-alpha.4`,
  all on `mruby_upstream_keepalive`, and links the notes at the tag ("The
  GitHub release" in `docs/releases/README.md`). Right after the release,
  `site.yml` ran on `next`
  ([run 46582271612](https://github.com/matsumotory/ngx_mruby/actions/runs/46582271612),
  success); the home page prints `Latest release: v2.7.17` and links the
  release of `v3.0.0-alpha.5` in its status line, and the banner on the
  release notes of 3.0.0 names `v3.0.0-alpha.5`. The push of the tag
  ran the whole build matrix on `2829bfdc3`
  ([run 46582248927](https://github.com/matsumotory/ngx_mruby/actions/runs/46582248927),
  success). The published advisory
  [GHSA-qq6c-wv62-6wjh](https://github.com/matsumotory/ngx_mruby/security/advisories/GHSA-qq6c-wv62-6wjh)
  lists `3.0.0-alpha.1` to `3.0.0-alpha.4` as affected and
  `3.0.0-alpha.5` as patched for the 3.x line, as for 2.x the releases up
  to `2.7.16` and `2.7.17`; the session added its id to the release body
  after it was published, and #909 adds it to `v3.0.0.md` and `.ja.md`.
  Before it, 3.0.0-alpha.4: the tag `v3.0.0-alpha.4` is
  on `96d2dc9a9`, the merge of #898, and
  [the release](https://github.com/matsumotory/ngx_mruby/releases/tag/v3.0.0-alpha.4)
  was published as a pre-release on 2026-11-30 at 13:28 JST. Its body
  starts, in English and in Japanese, with "What 3.0.0-alpha.4 brings"
  and "What comes next" (the shared dictionary with an example, the
  comparison with `v3.0.0-alpha.3` of the check before the tag with its
  table, the two fixes of `Nginx.redirect` (#891 and #893), the local
  trial of `examples/start` and the migration guide, and the planned
  parts, which no longer include the shared dictionary), then copies the
  two entries of "Behavior changes" whose text changed since
  `v3.0.0-alpha.3` (the body filter entry, to which #885 added the link
  to its advisory, and the entry of #672, which #889 changed) and says
  that no entry was added ("The GitHub release" in
  `docs/releases/README.md`). Right after the release, `site.yml` ran on
  `next`
  ([run 46353523252](https://github.com/matsumotory/ngx_mruby/actions/runs/46353523252),
  success); the home page prints `Latest release: v2.7.16` and links the
  release of `v3.0.0-alpha.4` in its status line, and the banner on the
  release notes of 3.0.0 names `v3.0.0-alpha.4`. The push of the tag ran
  the whole build matrix on `96d2dc9a9`
  ([run 46353500722](https://github.com/matsumotory/ngx_mruby/actions/runs/46353500722),
  success).
  Before it, 3.0.0-alpha.3: the tag `v3.0.0-alpha.3` is
  on `6c8e05ba6`, the merge of the body filter fix from the advisory's
  private fork, and
  [the release](https://github.com/matsumotory/ngx_mruby/releases/tag/v3.0.0-alpha.3)
  was published as a pre-release on 2026-11-28 at 16:35 JST. Its body
  starts, in English and in Japanese, with "What 3.0.0-alpha.3 brings"
  and "What comes next" (the body filter fix, the comparison with
  `v3.0.0-alpha.2` of the check before the tag with its table, nginx's
  own test suite before a pull request is ready (#880), the local trial
  of `examples/start` and the migration guide, and the same planned
  parts as alpha.2), then copies the one entry of "Behavior changes"
  added since `v3.0.0-alpha.2` and says that the other change of the
  notes is the entry of #602 under "Build and test changes" that #880
  rewrote ("The GitHub release" in `docs/releases/README.md`). Right
  after the release, `site.yml` ran on `next`
  ([run 46121960076](https://github.com/matsumotory/ngx_mruby/actions/runs/46121960076),
  success); the home page prints `Latest release: v2.7.15`. The push of
  the tag ran the whole build matrix on `6c8e05ba6`
  ([run 46121941442](https://github.com/matsumotory/ngx_mruby/actions/runs/46121941442),
  success). The published advisory
  [GHSA-5qjv-293c-64f8](https://github.com/matsumotory/ngx_mruby/security/advisories/GHSA-5qjv-293c-64f8)
  lists `3.0.0-alpha.1` and `3.0.0-alpha.2` as affected and
  `3.0.0-alpha.3` as patched for the 3.x line, as for 2.x `2.7.6` to
  `2.7.14` and `2.7.15`; the session added its id to the release body
  after it was published, and #885 adds it to `v3.0.0.md` and `.ja.md`.
  Before it, 3.0.0-alpha.2: the tag `v3.0.0-alpha.2` is
  on `2d87575b0`, the merge of the check before the tag (#877), and
  [the release](https://github.com/matsumotory/ngx_mruby/releases/tag/v3.0.0-alpha.2)
  was published as a pre-release on 2026-11-27 at 15:13 JST. Its body
  starts, in English and in Japanese, with "What 3.0.0-alpha.2 brings"
  and "What comes next" (the `Content-Length` change of #874 and #876,
  the comparison with `v3.0.0-alpha.1` of #877, the tests over HTTP/2
  and HTTP/3, the memory soak, the build with GNU make 3.81, the local
  trial of `examples/start`, and the same planned parts as alpha.1), then copies the two entries of
  "Behavior changes" added or changed in meaning since `v3.0.0-alpha.1`
  (#855 and #874) and says that the other changes of the section are
  the paths of links to archived proposals and the wording of the
  Japanese file (#864) ("The GitHub release" in
  `docs/releases/README.md`). Right after the release, `site.yml` ran
  on `next`
  ([run 45950470440](https://github.com/matsumotory/ngx_mruby/actions/runs/45950470440),
  success); the home page names the newest stable release only, so it
  still prints `Latest release: v2.7.14`. The push of the tag ran the
  whole build matrix on `2d87575b0`
  ([run 45950442680](https://github.com/matsumotory/ngx_mruby/actions/runs/45950442680)):
  the 9 cells, `soak` and `ci-ok` passed (`perf` runs on pull requests
  only). The published advisory
  [GHSA-2cf7-qh69-j29q](https://github.com/matsumotory/ngx_mruby/security/advisories/GHSA-2cf7-qh69-j29q)
  lists `3.0.0-alpha.1` as affected and `3.0.0-alpha.2` as patched for
  the 3.x line, as for 2.x `2.7.13` and older and `2.7.14`.
  Before it, 3.0.0-alpha.1: the tag `v3.0.0-alpha.1` is
  on `574a0e4f6`, and
  [the release](https://github.com/matsumotory/ngx_mruby/releases/tag/v3.0.0-alpha.1)
  was published as a pre-release on 2026-11-25 at 13:17 JST. The two
  sections "Behavior changes: read before upgrading" of `v3.0.0.md` and
  `.ja.md` are together longer than GitHub accepts for a release body,
  so its body lists their 78 headings in each language, each linked to
  its entry in the file at the tag ("The GitHub release" in
  `docs/releases/README.md`). Since 2026-11-25 the body starts, in English
  and in Japanese, with the sections "What 3.0.0-alpha.1 brings" and "What
  comes next" ("3.0.0-alpha.1で得られるもの" and "これから入るもの"),
  before those headings. Right after the release, `site.yml` ran on
  `next`
  ([run 45545801552](https://github.com/matsumotory/ngx_mruby/actions/runs/45545801552),
  success); the home page of ngx.mruby.org names the newest stable
  release only, so it still prints `Latest release: v2.7.13`. The push of
  the tag ran the whole build matrix on `574a0e4f6`
  ([run 45545779294](https://github.com/matsumotory/ngx_mruby/actions/runs/45545779294)):
  the 9 cells, `soak` and `ci-ok` passed (`perf` runs on pull requests
  only).
  Before 2.8.3, 2.8.2:
  the tag `v2.8.2` is on `5318a86d9`, the merge of the fixes from the
  private forks of the two advisories, and
  [the release](https://github.com/matsumotory/ngx_mruby/releases/tag/v2.8.2)
  was published on 2026-12-23 at 01:13 JST, with the release notes
  `docs/releases/v2.8.2.md` and `.ja.md` (`isImmutable` is true, and
  GitHub marked it as the latest release). It has three behavior changes:
  the whole body of a subrequest to an upstream (#1040), the
  `ArgumentError` for a CR, an LF or a NUL, and the GET of `sub_request`
  without a body and its length.
  The push of the tag ran `test.yml`
  ([run 51106432956](https://github.com/matsumotory/ngx_mruby/actions/runs/51106432956),
  21 jobs, success); the run of `site.yml` is the one of v3.0.0-rc.4, above.
  Before it, 2.8.1:
  the tag `v2.8.1` is on `d55740021`, the merge of #1036, and
  [the release](https://github.com/matsumotory/ngx_mruby/releases/tag/v2.8.1)
  was published on 2026-12-21 at 14:43 JST, with the release notes
  `docs/releases/v2.8.1.md` and `.ja.md` (`isImmutable` is true, and
  GitHub marked it as the latest release). It has two behavior changes
  (#1027: an https request of `SimpleHttp` on its `UV` branch raises, and
  `PolarSSL::SSL#read` returns at most 16,384 bytes a call) and, under
  "Build and test changes", the new cases of #1027 and the two changes of
  #1036 (the dependency of the objects on `mruby/presym/id.h`, and
  `compat_flo_to_s`). The check before the tag needed no pull request
  (below). The push of the tag ran `test.yml` on `d55740021`
  ([run 50737457070](https://github.com/matsumotory/ngx_mruby/actions/runs/50737457070),
  21 jobs, success), and `site.yml` ran on `next` after the release
  ([run 50737491770](https://github.com/matsumotory/ngx_mruby/actions/runs/50737491770),
  success); the home page names v2.8.1 (`data-release="v2.8.1"`) and the
  latest pre-release v3.0.0-rc.3 (`data-prerelease="v3.0.0-rc.3"`).
  Before it, 2.8.0:
  the tag `v2.8.0` is on `4a06c7940`, the merge of the fixes from the
  private fork of GHSA-5wcj-q55x-rvjc, and
  [the release](https://github.com/matsumotory/ngx_mruby/releases/tag/v2.8.0)
  was published on 2026-12-20 at 03:53 JST, with the release notes
  `docs/releases/v2.8.0.md` and `.ja.md` (`isImmutable` is true). It
  bundles mruby 4.1.1 in place of 3.3.0 (#1003), with the gems that keep
  the behavior of mruby 3.3 for the scripts and builds of v2, the vendored
  mruby-http (#1009) and mruby-onig-regexp (#1012), the stop of `test.sh`
  (#1010), and the fixes of the four advisories above. The push of the tag
  ran `test.yml` on `4a06c7940`
  ([run 50526303188](https://github.com/matsumotory/ngx_mruby/actions/runs/50526303188),
  21 jobs, success). Before it, 2.7.22:
  the tag `v2.7.22` is on `d74ef0fbd`, the merge of the fix from the
  advisory's private fork, and
  [the release](https://github.com/matsumotory/ngx_mruby/releases/tag/v2.7.22)
  was published on 2026-12-12 at 23:44 JST, with the release notes
  `docs/releases/v2.7.22.md` and `.ja.md`. Its behavior change and fix:
  `Nginx::SSL::ACME::Dehydrated#auto_cert_deploy` of the auto-ssl mrbgem
  accepts only a DNS host name as the server name. It also has #999 (the
  base images of the two Dockerfiles pinned by digest). The advisory
  [GHSA-4657-j3rw-8hg6](https://github.com/matsumotory/ngx_mruby/security/advisories/GHSA-4657-j3rw-8hg6)
  was published at 23:46 JST: critical, ngx_mruby 1.19.2 to 2.7.21
  affected, 2.7.22 patched, without a CVE ID. `next` is not affected: it
  has no auto-ssl mrbgem since #640. The push of the tag ran the whole
  build matrix on `d74ef0fbd`
  ([run 48987194825](https://github.com/matsumotory/ngx_mruby/actions/runs/48987194825),
  21 jobs, success), and `site.yml` ran on `next` right after the release
  ([run 48987220401](https://github.com/matsumotory/ngx_mruby/actions/runs/48987220401),
  success); the home page names v2.7.22 (`data-release="v2.7.22"`). Before
  it, 2.7.21:
  the tag `v2.7.21` is on `3e4763c79`, the merge of #986, and
  [the release](https://github.com/matsumotory/ngx_mruby/releases/tag/v2.7.21)
  was published on 2026-12-12 at 00:40 JST, with the release notes
  `docs/releases/v2.7.21.md` and `.ja.md` (`isImmutable` is true); GitHub
  marks it as the latest release. It carries #986: `nginx_version` names
  nginx 1.31.11 instead of 1.31.10, and CI builds nginx 1.31.11, 1.30.9,
  1.28.3 and 1.26.3, for the six vulnerabilities that these versions of
  nginx fix; and the check of the text that a pull request publishes
  (#972, #974). The notes list no behavior change, no new feature and no
  fix of ngx_mruby. The check before the tag needed no pull request
  (below). The push of the tag ran `test.yml` on `3e4763c79`
  ([run 48816185990](https://github.com/matsumotory/ngx_mruby/actions/runs/48816185990),
  success). Right after the release, `site.yml` ran on `next` at
  `a8ace3059`
  ([run 48816226609](https://github.com/matsumotory/ngx_mruby/actions/runs/48816226609)):
  its job "Verify the published site" failed in the first attempt,
  because the CDN still served the home page of the earlier build of the
  same commit, which differed only in the release that it names and had
  the same length; the job passed when it was run again
  ([#992](https://github.com/matsumotory/ngx_mruby/pull/992) makes the
  check wait while a page that the job compares differs). Before it, 2.7.20:
  the tag `v2.7.20` is on `27d595924`, the merge of #943, and
  [the release](https://github.com/matsumotory/ngx_mruby/releases/tag/v2.7.20)
  was published on 2026-12-07 at 22:24 JST, after the go-ahead of the
  owner ("Decisions", 2026-12-07), with the release notes
  `docs/releases/v2.7.20.md` and `.ja.md` as #943 checked them
  (`isImmutable` is true). It carries #941: `nginx_version` names nginx
  1.31.10 instead of 1.31.8, and CI builds nginx 1.31.10, 1.30.8, 1.28.3
  and 1.26.3, for the vulnerabilities that nginx 1.31.9 and 1.31.10 (and
  1.30.7 and 1.30.8) fix; its behavior change is that nginx 1.31.10
  rejects a header line without a colon and a chunked request body with
  too much framing. The notes list no new feature and no fix of
  ngx_mruby. The push of the tag started `test.yml` on `27d595924`
  ([run 47830184175](https://github.com/matsumotory/ngx_mruby/actions/runs/47830184175)),
  and the push to `master` passed `test.yml`
  ([run 47830131590](https://github.com/matsumotory/ngx_mruby/actions/runs/47830131590))
  and started `site.yml` on `next` through `site-dispatch.yml`
  ([run 47830131253](https://github.com/matsumotory/ngx_mruby/actions/runs/47830131253),
  success). Before it, 2.7.19:
  the tag `v2.7.19` is on `368086187`, the merge of #922, and
  [the release](https://github.com/matsumotory/ngx_mruby/releases/tag/v2.7.19)
  was published on 2026-12-06 at 02:06 JST, with the release notes
  `docs/releases/v2.7.19.md` and `.ja.md`. It carries #921: the vendored
  ngx_devel_kit appends nginx's complex value end code, so that an
  `mruby_set` or `mruby_set_code` argument that interpolates a variable
  does not end the worker or leave the request without a response on
  nginx 1.31.3, 1.30.4 and 1.30.5. The push of the tag ran the whole build
  matrix on `368086187`
  ([run 47545915485](https://github.com/matsumotory/ngx_mruby/actions/runs/47545915485),
  success at 02:20 JST), and the push to `master` started `site.yml` on
  `next`
  ([run 47545885913](https://github.com/matsumotory/ngx_mruby/actions/runs/47545885913),
  success), which published the pages of 2.7.19 in English and Japanese at
  02:11 JST. The body of the release was corrected at 03:46 JST to the text
  of #924, which describes both symptoms before the fix. Before it, 2.7.18:
  the tag `v2.7.18` is on `e95707f99`, the merge of the fixes of
  `Nginx::Async::HTTP` from the advisory's private fork, and
  [the release](https://github.com/matsumotory/ngx_mruby/releases/tag/v2.7.18)
  was published on 2026-12-03 at 01:21 JST, with the release notes
  `docs/releases/v2.7.18.md` and `.ja.md`. The advisory
  [GHSA-hxjh-2qj6-5xc7](https://github.com/matsumotory/ngx_mruby/security/advisories/GHSA-hxjh-2qj6-5xc7)
  (high, 2.0.0 to 2.7.17) was published at 01:36 JST, and #914 added its
  id to the two release-note files (merged at 03:14 JST). The push of the
  tag ran the whole build matrix on `e95707f99`
  ([run 46924728000](https://github.com/matsumotory/ngx_mruby/actions/runs/46924728000),
  success), and the push to `master` started `site.yml` on `next`
  ([run 46924622005](https://github.com/matsumotory/ngx_mruby/actions/runs/46924622005),
  success). Before it, 2.7.17:
  the tag `v2.7.17` is on `407c42962`, the merge of the
  `mruby_upstream_keepalive` fixes from the advisory's private fork, and
  [the release](https://github.com/matsumotory/ngx_mruby/releases/tag/v2.7.17)
  was published on 2026-12-01 at 14:20 JST, with the release notes
  `docs/releases/v2.7.17.md` and `.ja.md`. Its body, in the form of "The
  GitHub release" in `docs/releases/README.md`, copies the three entries
  of "Behavior changes" in English and in Japanese, and links the two
  files at the tag; the published advisory
  [GHSA-qq6c-wv62-6wjh](https://github.com/matsumotory/ngx_mruby/security/advisories/GHSA-qq6c-wv62-6wjh)
  (low) was published on 2026-12-01 at 14:31 JST, the session then added
  its id to the release body, and #910 added it to the two release-note
  files (merged at 14:58 JST). The run of `site.yml` right after the two
  releases is the one named above, and the home page of ngx.mruby.org names v2.7.17
  (`Latest release: v2.7.17`). The push of the tag ran the whole build
  matrix on `407c42962`
  ([run 46582244580](https://github.com/matsumotory/ngx_mruby/actions/runs/46582244580),
  success). Before it, 2.7.16:
  the tag `v2.7.16` is on `6d6d2d265`, the merge of the check before the
  tag (#900), and
  [the release](https://github.com/matsumotory/ngx_mruby/releases/tag/v2.7.16)
  was published on 2026-11-30 at 13:28 JST, with the release notes
  `docs/releases/v2.7.16.md` and `.ja.md`. Its body, in the form of "The
  GitHub release" in `docs/releases/README.md`, says in English and in
  Japanese that there are no behavior changes, and links the two files at
  the tag. The run of `site.yml` right after the two releases is the one
  named above, and the home page of ngx.mruby.org names v2.7.16
  (`Latest release: v2.7.16`). The push of the tag ran the whole build
  matrix on `6d6d2d265`
  ([run 46353479746](https://github.com/matsumotory/ngx_mruby/actions/runs/46353479746),
  success). Before it, 2.7.15:
  the tag `v2.7.15` is on `93b0fcfde`, the merge of the body filter fix
  from the advisory's private fork, and
  [the release](https://github.com/matsumotory/ngx_mruby/releases/tag/v2.7.15)
  was published on 2026-11-28 at 16:35 JST, with the release notes
  `docs/releases/v2.7.15.md` and `.ja.md`, in the form of "The GitHub
  release" in `docs/releases/README.md`, and the published advisory
  [GHSA-5qjv-293c-64f8](https://github.com/matsumotory/ngx_mruby/security/advisories/GHSA-5qjv-293c-64f8)
  (published 2026-11-28 at 16:42 JST); the session then added the
  published advisory id to the release body, and #884 added it to the
  two release-note files (merged at 16:58 JST). Right after the release,
  `site.yml` ran on `next`
  ([run 46121960076](https://github.com/matsumotory/ngx_mruby/actions/runs/46121960076),
  success), and the home page of ngx.mruby.org names v2.7.15
  (`Latest release: v2.7.15`). The push of the tag ran the whole build
  matrix on `93b0fcfde`
  ([run 46121939429](https://github.com/matsumotory/ngx_mruby/actions/runs/46121939429),
  success). Before it, 2.7.14:
  the tag `v2.7.14` is on `cde3facbc`, and
  [the release](https://github.com/matsumotory/ngx_mruby/releases/tag/v2.7.14)
  was published on 2026-11-26 at 03:33 JST, with the release notes
  `docs/releases/v2.7.14.md` and `.ja.md`, in the form of "The GitHub
  release" in `docs/releases/README.md`, and the published advisory
  [GHSA-2cf7-qh69-j29q](https://github.com/matsumotory/ngx_mruby/security/advisories/GHSA-2cf7-qh69-j29q)
  (published 2026-11-26 at 18:34 JST); the session then added the
  published advisory id to the release body (18:51 JST), and #873 added
  it to the two release-note files (merged at 18:53 JST). Right after the release, `site.yml` ran on
  `next`
  ([run 45676373093](https://github.com/matsumotory/ngx_mruby/actions/runs/45676373093),
  success), and the home page of ngx.mruby.org names v2.7.14
  (`Latest release: v2.7.14`). The push of the tag ran the whole build
  matrix on `cde3facbc`
  ([run 45676346224](https://github.com/matsumotory/ngx_mruby/actions/runs/45676346224),
  success). Before it, 2.7.13:
  the tag `v2.7.13` is on `e0b17ec47`, and
  [the release](https://github.com/matsumotory/ngx_mruby/releases/tag/v2.7.13)
  was published on 2026-11-24 at 22:46 JST, with the release notes
  `docs/releases/v2.7.13.md` and `.ja.md`, in the form of "The GitHub
  release" in `docs/releases/README.md`, and the published advisory
  [GHSA-xc5m-h3wm-hcq6](https://github.com/matsumotory/ngx_mruby/security/advisories/GHSA-xc5m-h3wm-hcq6)
  (published 2026-11-24 at 23:02 JST); #860 then added the published
  advisory id to the two release-note files and to the release body
  (2026-11-24 23:22 JST). Right after the release, `site.yml` ran on
  `next`
  ([run 45406966763](https://github.com/matsumotory/ngx_mruby/actions/runs/45406966763),
  success), and the home page of ngx.mruby.org names v2.7.13
  (`Latest release: v2.7.13`). The push of the tag ran the whole build
  matrix on `e0b17ec47`
  ([run 45406925872](https://github.com/matsumotory/ngx_mruby/actions/runs/45406925872),
  success). Before it, 2.7.12: the
  tag `v2.7.12` is on `49d26b879`, and
  [the release](https://github.com/matsumotory/ngx_mruby/releases/tag/v2.7.12)
  was published on 2026-11-18 at 02:56 JST, with the release notes
  `docs/releases/v2.7.12.md` and `.ja.md`, in the form of "The GitHub
  release" in `docs/releases/README.md`. Right after the release,
  `site.yml` ran on `next`
  ([run 44142470100](https://github.com/matsumotory/ngx_mruby/actions/runs/44142470100),
  success), and the home page of ngx.mruby.org names v2.7.12
  (`Latest release: v2.7.12`). The push of the tag ran the whole build
  matrix ([run 44142399585](https://github.com/matsumotory/ngx_mruby/actions/runs/44142399585)):
  17 cells and `ci-ok` passed. Before it, 2.7.11: the
  tag `v2.7.11` is on `7f0f1c564`, and
  [the release](https://github.com/matsumotory/ngx_mruby/releases/tag/v2.7.11)
  was published on 2026-11-17 at 16:26 JST, with the release notes
  `docs/releases/v2.7.11.md` and `.ja.md`, in the form of "The GitHub
  release" in `docs/releases/README.md`. Right after the release,
  `site.yml` ran on `next`
  ([run 44038818769](https://github.com/matsumotory/ngx_mruby/actions/runs/44038818769),
  success), and the home page of ngx.mruby.org names v2.7.11
  (`Latest release: v2.7.11`). The push of the tag ran the whole build
  matrix ([run 44038769049](https://github.com/matsumotory/ngx_mruby/actions/runs/44038769049)):
  17 cells and `ci-ok` passed. Before it, 2.7.10: the
  tag `v2.7.10` is on `8bfe5f987`, and
  [the release](https://github.com/matsumotory/ngx_mruby/releases/tag/v2.7.10)
  was published on 2026-11-16 at 17:46 JST, with the release notes
  `docs/releases/v2.7.10.md` and `.ja.md`, in the form of "The GitHub
  release" in `docs/releases/README.md`. Right after the release,
  `site.yml` ran on `next`
  ([run 43834045818](https://github.com/matsumotory/ngx_mruby/actions/runs/43834045818),
  success), and the home page of ngx.mruby.org names v2.7.10
  (`Latest release: v2.7.10`). The push of the tag ran the whole build
  matrix ([run 43833989570](https://github.com/matsumotory/ngx_mruby/actions/runs/43833989570)):
  17 cells and `ci-ok` passed. Before it, 2.7.9: the tag `v2.7.9` is on `a7800d865`, and
  [the release](https://github.com/matsumotory/ngx_mruby/releases/tag/v2.7.9)
  was published on 2026-11-15 at 23:53 JST, with the release notes
  `docs/releases/v2.7.9.md` and `.ja.md` (#816, #819, #822). Its text
  is the form of "The GitHub release" in `docs/releases/README.md`: the
  section "Behavior changes: read before upgrading" of the English file,
  the same section of the Japanese file, and links to the two files, with
  the relative links of the notes given as links to the files at the tag
  `v2.7.9` (the releases v2.7.7 and v2.7.8 copied the whole files
  instead). Right after the release, `site.yml` ran on `next`
  ([run 43726844028](https://github.com/matsumotory/ngx_mruby/actions/runs/43726844028), success: the build, the deploy and the check of the published site), and the home page of ngx.mruby.org names v2.7.9 (`Latest release: v2.7.9`). The push of the tag ran the whole build matrix
  ([run 43726820701](https://github.com/matsumotory/ngx_mruby/actions/runs/43726820701)): 17 cells and `ci-ok` passed.
- [#1075](https://github.com/matsumotory/ngx_mruby/pull/1075) (`next`,
  merged on 2026-12-25 at 02:14 JST as `1af773f77`):
  `build_config.rb.lock` moves ksss/mruby-stringio to `ce75107c48f4`, which
  checks the arguments of `read`, `seek` and `write` and makes the methods of
  `StringIO` do what they do in Ruby. A row of the queue below has the move
  to mruby's own gem. A v2 build takes the same commit without a lock, and
  the notes of v2.8.3 have the entry.
- [#1074](https://github.com/matsumotory/ngx_mruby/pull/1074) (`next`,
  merged on 2026-12-24 at 21:51 JST as `3a0bc882d`): the npm packages of `site/` that `npm
  audit` listed, at their fixed versions (Astro 7.5.2, and Node.js 22.24.0
  in `site/.node-version`). The built pages and styles do not change. The
  follow-ups are a row of the queue below.
- [#1068](https://github.com/matsumotory/ngx_mruby/pull/1068) (`next`,
  merged on 2026-12-24 at 12:17 JST as `8b23befd5`): what publishes a v3
  release.
  `bundled_sources.json` and the SBOM also list the sources that no gem lock
  records (`dist/vendored_sources.json`: Prism, mruby-onig-regexp, Onigmo
  and others). `images.yml` reads which release is the newest right before
  it moves `latest`, `mainline`, `stable` and their Alpine forms, and fails
  on a release without its tarball; `tarball.yml` attaches the tarball only
  to a draft whose mark of a pre-release fits its tag. CI builds OpenSSL
  3.5.10. What only a release can show is a row of the queue below.
- [#1060](https://github.com/matsumotory/ngx_mruby/pull/1060) (`next`,
  merged on 2026-12-23 at 23:22 JST as `59032e54b`): the cell under
  valgrind of `test.yml` took 59 minutes
  and 51 seconds of its 60 on `next` (run
  [51270130107](https://github.com/matsumotory/ngx_mruby/actions/runs/51270130107)).
  It runs as two jobs, which took 24 min 49 s and 20 min 10 s (run
  [51348008744](https://github.com/matsumotory/ngx_mruby/actions/runs/51348008744))
  (`TEST_SH_PART` of `test.sh`,
  `test/t/cases/_part.rb`), a run with the input `valgrind` splits every cell
  that it runs under valgrind, `test.sh` builds mruby with a limit of 8192
  runtime symbols (`NGX_MRUBY_SYMBOL_MAX`) so that the case of the symbols
  makes thousands instead of tens of thousands, and the waits of the case
  `event_change.rb` are bounded by 180 seconds instead of 60. No check is
  removed; the case of the symbols now also asserts that the limit was
  reached and that a name of the C code kept its id.
- The check before the 2.8.2 tag, recorded here because it needed no
  pull request ("Before the tag" in `docs/releases/README.md`), on
  `master` at `198052695`, before the fixes of the two advisories.
  Nothing needed a correction. One pull request was merged into `master`
  after `v2.8.1` (`git log --first-parent --merges v2.8.1..198052695`):
  [#1040](https://github.com/matsumotory/ngx_mruby/pull/1040), with one entry
  under "Behavior changes: read before upgrading" (the whole body of a
  subrequest to an upstream), which has every line of the template, and one
  under "Build and test changes" (the new case and its ports). The fixes of
  the advisories add their own entries, which their reviews read in both
  languages. `v2.8.2.ja.md` has the same sections as `v2.8.2.md`, and the
  same entries in the same order. `MODULE_VERSION` is 2.8.2. Every cell of
  the build matrix ran on `198052695`
  ([run 50869443303](https://github.com/matsumotory/ngx_mruby/actions/runs/50869443303),
  success).

  The comparison of performance with v2.8.1 (`sh test/perf/compare.sh`,
  base `d55740021` from the tag `v2.8.1`, head the tree of the tag
  `v2.8.2`, in an ubuntu:22.04 container on linux/arm64) has every row at
  `ok`; the largest change of the judged number is `headers`, 26283 to
  26594 instructions per request (+1.18%):

  ```
  perf: N=20000 WARMUP=2000; Ir per request of nginx; WARN from 3.0%, FAIL from 5.0% on the number in the column judged: w/o GC/const (Ir/req minus the GC and the constant lookups that missed the cache), or w/o GC (minus the GC only) where the head clears the constant cache more often, or clears it and misses more lookups (const_clears, const_misses), or where one build has an mruby without a constant cache
  perf: gems: 15 in both builds, 0 at different commits, 0 only in base, 0 only in head
  perf: mruby: base 4.1.1, head 4.1.1; accepted differences (accepted.txt): none apply

  scenario               base Ir/req  head Ir/req  change  base w/o GC  head w/o GC  change w/o GC  base w/o GC/const  head w/o GC/const  change w/o GC/const   GC share        judged  result
  hello                        11026        11026  +0.01%        10687        10688         +0.01%              10687              10688               +0.01%  3.1%/3.1%  w/o GC/const      ok
  headers                      27853        28164  +1.12%        26283        26594         +1.18%              26283              26594               +1.18%  5.6%/5.6%  w/o GC/const      ok
  var                          21424        21429  +0.02%        20370        20375         +0.03%              20370              20375               +0.03%  4.9%/4.9%  w/o GC/const      ok
  filter                       13782        13783  +0.01%        13147        13148         +0.01%              13147              13148               +0.01%  4.6%/4.6%  w/o GC/const      ok
  sleep                        14586        14587  +0.00%        14106        14107         +0.00%              14106              14107               +0.00%  3.3%/3.3%  w/o GC/const      ok
  sub_request                  43757        43756  -0.00%        42997        42996         -0.00%              42997              42996               -0.00%  1.7%/1.7%  w/o GC/const      ok
  file                         13354        13355  +0.01%        12717        12718         +0.01%              12717              12718               +0.01%  4.8%/4.8%  w/o GC/const      ok
  match                        43214        43215  +0.00%        40938        40939         +0.00%              40938              40939               +0.00%  5.3%/5.3%  w/o GC/const      ok
  proxy_plain_2k               21929        21930  +0.00%        21929        21930         +0.00%              21929              21930               +0.00%  0.0%/0.0%  w/o GC/const      ok
  proxy_plain_64k              22249        22255  +0.03%        22249        22255         +0.03%              22249              22255               +0.03%  0.0%/0.0%  w/o GC/const      ok
  proxy_stream_plain_50        53275        53451  +0.33%        53275        53451         +0.33%              53275              53451               +0.33%  0.0%/0.0%  w/o GC/const      ok
  auth                         48013        48020  +0.01%        46186        46193         +0.02%              45550              45557               +0.02%  3.8%/3.8%  w/o GC/const      ok
  route_json_2k               105023       105024  +0.00%       102373       102374         +0.00%             102373             102374               +0.00%  2.5%/2.5%  w/o GC/const      ok
  ruby_call_1                  10826        10839  +0.13%        10485        10499         +0.13%              10485              10499               +0.13%  3.1%/3.1%  w/o GC/const      ok
  ruby_call_10                 37619        37759  +0.37%        34407        34547         +0.41%              34407              34547               +0.41%  8.5%/8.5%  w/o GC/const      ok
  ```
- The check before the 2.8.1 tag, recorded here because it needed no
  pull request ("Before the tag" in `docs/releases/README.md`), on
  `master` at `d55740021`, which is the tag. Nothing needed a
  correction. The pull requests merged into `master` after `v2.8.0`
  (`git log --first-parent --merges v2.8.0..origin/master`, which ends at
  `d55740021`) are:
  - [#1025](https://github.com/matsumotory/ngx_mruby/pull/1025): no entry;
    it links the four published advisories from the notes of v2.8.0 in
    both languages and changes no code.
  - [#1027](https://github.com/matsumotory/ngx_mruby/pull/1027): two entries
    under "Behavior changes: read before upgrading" (an https request of
    `SimpleHttp` on its `UV` branch raises; `PolarSSL::SSL#read` returns at
    most 16,384 bytes a call), and one under "Build and test changes" (the
    new cases and the ports 18267, 18268 and 18269).
  - [#1033](https://github.com/matsumotory/ngx_mruby/pull/1033): no entry;
    it changes `AGENTS.md` only.
  - [#1036](https://github.com/matsumotory/ngx_mruby/pull/1036): two entries
    under "Build and test changes" (the dependency of the objects on
    `mruby/presym/id.h`; `compat_flo_to_s` builds the string of a number
    with an exponent from its parts, and returns the same strings).

  Both entries under "Behavior changes: read before upgrading" have every
  line of the template, "Why it changed" included. `v2.8.1.ja.md` has the
  same sections as `v2.8.1.md`, and the same entries in the same order,
  each saying what its English entry says. `MODULE_VERSION` is 2.8.1.

  The comparison of performance with v2.8.0 (`sh test/perf/compare.sh`,
  base `4a06c7940` from the tag `v2.8.0`, head `d55740021`, in an
  ubuntu:22.04 container on linux/arm64) has every row at `ok`; the largest
  change of the judged number is `auth`, 45588 to 45529 instructions per
  request (-0.13%):

  ```
  perf: N=20000 WARMUP=2000; Ir per request of nginx; WARN from 3.0%, FAIL from 5.0% on the number in the column judged: w/o GC/const (Ir/req minus the GC and the constant lookups that missed the cache), or w/o GC (minus the GC only) where the head clears the constant cache more often, or clears it and misses more lookups (const_clears, const_misses), or where one build has an mruby without a constant cache
  perf: gems: 15 in both builds, 0 at different commits, 0 only in base, 0 only in head
  perf: mruby: base 4.1.1, head 4.1.1; accepted differences (accepted.txt): none apply

  scenario               base Ir/req  head Ir/req  change  base w/o GC  head w/o GC  change w/o GC  base w/o GC/const  head w/o GC/const  change w/o GC/const   GC share        judged  result
  hello                        11029        11029  +0.00%        10691        10691         +0.00%              10691              10691               +0.00%  3.1%/3.1%  w/o GC/const      ok
  headers                      27890        27889  -0.00%        26319        26319         -0.00%              26319              26319               -0.00%  5.6%/5.6%  w/o GC/const      ok
  var                          21430        21430  -0.00%        20376        20376         -0.00%              20376              20376               -0.00%  4.9%/4.9%  w/o GC/const      ok
  filter                       13790        13790  -0.00%        13155        13155         -0.00%              13155              13155               -0.00%  4.6%/4.6%  w/o GC/const      ok
  sleep                        14594        14595  +0.00%        14114        14114         +0.00%              14114              14114               +0.00%  3.3%/3.3%  w/o GC/const      ok
  sub_request                  43825        43825  +0.00%        43052        43052         +0.00%              43052              43052               +0.00%  1.8%/1.8%  w/o GC/const      ok
  file                         13344        13344  +0.00%        12707        12707         +0.00%              12707              12707               +0.00%  4.8%/4.8%  w/o GC/const      ok
  match                        43185        43184  -0.00%        40909        40909         -0.00%              40909              40909               -0.00%  5.3%/5.3%  w/o GC/const      ok
  proxy_plain_2k               22042        22042  +0.00%        22042        22042         +0.00%              22042              22042               +0.00%  0.0%/0.0%  w/o GC/const      ok
  proxy_plain_64k              22351        22351  +0.00%        22351        22351         +0.00%              22351              22351               +0.00%  0.0%/0.0%  w/o GC/const      ok
  proxy_stream_plain_50        54460        54393  -0.12%        54460        54393         -0.12%              54460              54393               -0.12%  0.0%/0.0%  w/o GC/const      ok
  auth                         47927        47991  +0.13%        46101        46165         +0.14%              45588              45529               -0.13%  3.8%/3.8%  w/o GC/const      ok
  route_json_2k               105019       105019  -0.00%       102368       102368         -0.00%             102368             102368               -0.00%  2.5%/2.5%  w/o GC/const      ok
  ruby_call_1                  10871        10871  +0.00%        10531        10531         +0.00%              10531              10531               +0.00%  3.1%/3.1%  w/o GC/const      ok
  ruby_call_10                 37948        37946  -0.00%        34736        34734         -0.00%              34736              34734               -0.00%  8.5%/8.5%  w/o GC/const      ok
  ```

  The run of every cell on `d55740021` is
  [run 50690159711](https://github.com/matsumotory/ngx_mruby/actions/runs/50690159711)
  (`gh workflow run test.yml --ref master`, without the input `base`),
  whose `ci-ok (manual)` passed, with every cell of the build matrix
  (nginx 1.31.11, 1.30.9, 1.28.3 and 1.26.3, static and dynamic, with
  `--with-openssl-src`, and the sanitizer cell). v2.8.1 is tagged on `d55740021` (2026-12-21 at 14:43 JST).
  After the release, `https://ngx.mruby.org/` and `https://ngx.mruby.org/ja/`
  both have `data-release="v2.8.1"` and `data-prerelease="v3.0.0-rc.3"`
  (checked on 2026-12-21 at 14:51 JST, after the run of `site.yml`).
- The check before the 2.7.22 tag, recorded here because it needed no
  pull request ("Before the tag" and "Security fixes" in
  `docs/releases/README.md`), on `master` at `74ae974c5`, the tip before
  the fix. The pull requests merged into `master` since `v2.7.21`:
  [#990](https://github.com/matsumotory/ngx_mruby/pull/990) and
  [#994](https://github.com/matsumotory/ngx_mruby/pull/994) (documentation
  and a workflow) need no entry, and
  [#999](https://github.com/matsumotory/ngx_mruby/pull/999) has its entry
  under "Build and test changes" in English and in Japanese, and creates
  the notes with `MODULE_VERSION` 2.7.22; the fix carries its own entries.
  Every cell of the build matrix passed on `74ae974c5`
  ([run 48964606704](https://github.com/matsumotory/ngx_mruby/actions/runs/48964606704),
  21 jobs). The fix was tested at `8919bcf28`, whose tree is that of
  `d74ef0fbd`: the suite with the static module (nginx 1.31.11 and 1.26.3)
  and the dynamic module (nginx 1.30.9), under the sanitizers and under
  valgrind, with the auto-ssl case against the services of
  `test/auto_ssl/deps.sh`, and `npm run check:ci` with the notes. The
  comparison of `v2.7.21` (`3e4763c79`) with `8919bcf28` has no `WARN`,
  `FAIL` or `ERROR`; the largest change of the judged number is `var`,
  -1.74%, and the largest increase `filter`, +1.09%. The commands, the
  table and the review of the fix are in the body of
  [#1004](https://github.com/matsumotory/ngx_mruby/pull/1004), because the
  private fork with the fix's pull request is deleted with the publication
  of the advisory.
- Replaced by the decision of 2026-12-12 on the bundled mruby of v2
  ("Decisions"), which updates it: whether the bundled mruby 3.3.0 of
  `master` has the defects that mruby
  4.1.1 fixes ([#988](https://github.com/matsumotory/ngx_mruby/pull/988)
  moved `next` to 4.1.1), recorded here because it needed no pull
  request: checked on 2026-12-12. None of the fixes of mruby 4.1.1
  concerns code that a request can reach in v2, so `master` keeps mruby
  3.3.0, with no advisory, no patch and no update.
- The check before the 2.7.21 tag, recorded here because it needed no
  pull request ("Before the tag" in `docs/releases/README.md`), on
  `master` at `3e4763c79`. The pull requests merged into `master` since
  `v2.7.20`: [#972](https://github.com/matsumotory/ngx_mruby/pull/972) and
  [#974](https://github.com/matsumotory/ngx_mruby/pull/974) (the check of the text
  that a pull request publishes) and
  [#986](https://github.com/matsumotory/ngx_mruby/pull/986) (nginx 1.31.11 and
  1.30.9) have their entries under "Build and test changes" in English
  and in Japanese; [#947](https://github.com/matsumotory/ngx_mruby/pull/947) (the
  CodeQL action, CI only), [#950](https://github.com/matsumotory/ngx_mruby/pull/950),
  [#957](https://github.com/matsumotory/ngx_mruby/pull/957) and
  [#969](https://github.com/matsumotory/ngx_mruby/pull/969) (documentation and
  comments only) need none; and
  [#982](https://github.com/matsumotory/ngx_mruby/pull/982) creates the release notes
  and sets `MODULE_VERSION` to 2.7.21. The English and the Japanese files
  were compared: the same five sections in the same order, and the same
  entries with the same content. `MODULE_VERSION` of `master` is
  `2.7.21`. Nothing needed a correction. The whole build matrix ran on
  `master` at `3e4763c79`
  ([run 48802025171](https://github.com/matsumotory/ngx_mruby/actions/runs/48802025171),
  `workflow_dispatch`): 17 cells and `ci-ok (manual)` passed. The
  callgrind comparison of `v2.7.20` with `3e4763c79`, with `sh
  test/perf/compare.sh` (`N=20000 WARMUP=2000`) in an `ubuntu:22.04`
  container on linux/arm64, has all 14 scenarios `ok`; the largest change
  is `proxy_stream_plain_50`, from 54498 to 54651 Ir per request without
  GC (+153, +0.28%).
- The check before the 2.7.11 tag, recorded here because it needed no
  pull request ("Before the tag" in `docs/releases/README.md`). The pull
  requests and merges into `master` since `v2.7.10`:
  [#831](https://github.com/matsumotory/ngx_mruby/pull/831), no entry
  (it adds the advisory id to `docs/releases/v2.7.10.md` and `.ja.md`
  only); [#843](https://github.com/matsumotory/ngx_mruby/pull/843), no
  entry (the pin of the CodeQL action in two workflows and a Dependabot
  group, which a contributor or a packager does not need to know); and
  the two merges from the private forks, `e84d90bd0` (the delete of a
  header) and `7f0f1c564` (the assignment through `Nginx::Var`), which are
  items 2 and 1 of "Behavior changes: read before upgrading" of
  `v2.7.11.md`, with their tests under "Build and test changes". The
  English and the Japanese files were compared: the same sections, and
  the same two entries with the same lines in the same order.
  `MODULE_VERSION` of `master` is `2.7.11`. The callgrind comparison of
  `v2.7.10` (`8bfe5f987`) with a local commit that has the tree of
  `7f0f1c564` (tree `012fb1376`), in the Docker image `ngx-mruby-dev:22.04`
  with `sh test/perf/compare.sh` (`N=20000 WARMUP=2000`), has all 14
  scenarios `ok`; the largest change is `sub_request`, from 47886 to
  47847 Ir per request without GC (-39, -0.08%). The whole build matrix
  ran on `master` at `7f0f1c564`
  ([run 44036969023](https://github.com/matsumotory/ngx_mruby/actions/runs/44036969023),
  `workflow_dispatch`): 17 cells and `ci-ok (manual)` passed. Before the
  fixes were merged, the nightly run on `master` at `4e6494d1c`
  ([run 43998959200](https://github.com/matsumotory/ngx_mruby/actions/runs/43998959200))
  passed every cell and `ci-ok (valgrind)`.
- `e84d90bd0` (`master`, for 2.7.11, from the private fork of the
  advisory GHSA-2gcp-h74q-c9g6): deleting a request or response header
  (`Nginx::Headers_in#delete`, `Nginx::Headers_out#delete` and the
  update by `[]=`) removes the element in place, without moving the other
  elements, keeps `headers->last` and `headers->nalloc` consistent with
  the parts of the list, and matches the exact name. Its test is
  `test/t/cases/header_del.rb` (port 18105). It also adds
  `docs/releases/v2.7.11.md` and `.ja.md` and sets `MODULE_VERSION` of
  `master` to `2.7.11`.
- `7f0f1c564` (`master`, for 2.7.11, from the private fork of the
  advisory GHSA-r7v5-479r-hmqr): `Nginx::Var` (the accessor and `#set`)
  fills the value of a variable that has a set_handler, such as `$args`
  or `$limit_rate`, before it calls the set_handler. Its test is
  `test/t/cases/var_setter_init.rb` (port 18104).
- #850 brings both to `next`. `src/http/ngx_http_mruby_request.c` and
  `src/http/ngx_http_mruby_var.c` merge without a conflict, with the same
  added and removed lines as on `master`. The only conflict is
  `src/http/ngx_http_mruby_module.h`, where `next` keeps its include of
  `src/common/ngx_mruby_code.h` and `MODULE_VERSION` `3.0.0`. The changes
  of #843 were already on `next` through #844.
- The advisories
  [GHSA-2gcp-h74q-c9g6](https://github.com/matsumotory/ngx_mruby/security/advisories/GHSA-2gcp-h74q-c9g6)
  (Medium, 2.7.10 and earlier, patched in 2.7.11; the delete of a
  header) and
  [GHSA-r7v5-479r-hmqr](https://github.com/matsumotory/ngx_mruby/security/advisories/GHSA-r7v5-479r-hmqr)
  (Low, 2.7.10 and earlier, patched in 2.7.11; the assignment through
  `Nginx::Var`) were published on 2026-11-17 at 16:33 and 16:34 JST.
  [#851](https://github.com/matsumotory/ngx_mruby/pull/851) (`master`,
  documentation) links them in the two entries of
  `docs/releases/v2.7.11.md` and `.ja.md`, and brings the Japanese file
  to the conventions of "The Japanese file" in `docs/releases/README.md`;
  it was merged on 2026-11-17 at 17:10 JST as `ea531ad88`. The English
  and the Japanese parts of the text of the GitHub release v2.7.11 link
  the two advisories as well. #850 brings the two files to `next`.
- 2.7.13 (`master`, the fix merged from the advisory's private fork as
  `e0b17ec47`, "Merge commit from fork"): a subrequest no longer shares
  the request header-list parts after the embedded first one with its
  main request. `ngx_mrb_unshare_headers_in` gives a request its own
  copies of the shared part structs (not their arrays, so the element
  addresses nginx caches stay valid) and its own `headers->last` before
  every change, and `ngx_mrb_push_request_header` appends at the true
  tail. Its test is `test/t/cases/headers_in_subrequest.rb` with
  `test/conf/conf.d/75-headers-in-subrequest.conf` (ports 18106 and
  18109, free on `next`). It adds the first entry under "Behavior
  changes: read before upgrading", a "Fixes" entry and a "Build and test
  changes" entry of `docs/releases/v2.7.13.md` and `.ja.md`, sets
  `MODULE_VERSION` of `master` to `2.7.13`, and adds a section on
  subrequest headers to `docs/class_and_method/README.md`. The published
  advisory is
  [GHSA-xc5m-h3wm-hcq6](https://github.com/matsumotory/ngx_mruby/security/advisories/GHSA-xc5m-h3wm-hcq6).
- [#860](https://github.com/matsumotory/ngx_mruby/pull/860) (`master`):
  adds the published advisory id to `docs/releases/v2.7.13.md` and
  `.ja.md` and to the GitHub release body, after the advisory was
  published. Merged on 2026-11-24 at 23:22 JST as `7ab993a5c`, after the
  tag.
- [#861](https://github.com/matsumotory/ngx_mruby/pull/861) (`next`,
  merged on 2026-11-25 at 01:07 JST as `ad77c29bf`): merges `master` at `7ab993a5c` (2.7.13) into `next`.
  `src/http/ngx_http_mruby_request.c` and
  `docs/class_and_method/README.md` merge without a conflict; the fix's
  `ngx_mrb_unshare_headers_in` and `ngx_mrb_push_request_header` land on
  `next`'s 3.0 `ngx_mrb_set_request_header` (which resolves the request
  with `NGX_MRB_REQUEST_ANY` and, like 2.x, allocates a zeroed
  `lowcase_key`), with the unshare at the top of `set` and `del` and
  `headers->last` pointed at the request's own last part, so the fix's
  invariants hold on the 3.x code. The only conflict is `MODULE_VERSION`
  in `src/http/ngx_http_mruby_module.h`, kept at `3.0.0`. #855 (below)
  took `next` in after this merge.
- The check before the 2.7.13 tag, recorded here because it needed no
  pull request ("Before the tag" in `docs/releases/README.md`): the only
  change merged into `master` after `v2.7.12` was the 2.7.13 fix
  (`e0b17ec47`), which adds the first entry under "Behavior changes: read
  before upgrading", a "Fixes" entry and a "Build and test changes" entry
  of `docs/releases/v2.7.13.md` and `.ja.md`; #860, which added the
  advisory id, merged after the tag. The English and the Japanese files
  have the same sections and entries, and `MODULE_VERSION` of `master` is
  `2.7.13`. The callgrind comparison of `v2.7.12` (`49d26b879`) with the
  fix (`e0b17ec47`) (`sh test/perf/compare.sh` in the image
  `ngx-mruby-dev:22.04`, N=20000 WARMUP=2000) has all 14 scenarios `ok`:
  `headers`, the path the fix touches, 34767 → 34782 Ir per request
  without GC (+15, +0.04%); the proxy and stream scenarios vary with
  response-arrival timing, the largest being `proxy_stream_plain_50` at
  +0.03%. Because the fix is published through a private fork, every cell
  of the build matrix ran on `49d26b879`, the tip before the fix
  ([run 45238684578](https://github.com/matsumotory/ngx_mruby/actions/runs/45238684578),
  `workflow_dispatch`): 16 cells and `ci-ok (manual)` passed; the fix
  itself was run on the published tree in the image `ngx-mruby-dev:22.04`
  (the static suite on nginx 1.26.3 and the dynamic suite on nginx
  1.30.6). The push of the tag ran the whole build matrix on the tag
  commit `e0b17ec47`
  ([run 45406925872](https://github.com/matsumotory/ngx_mruby/actions/runs/45406925872),
  success).
- [#858](https://github.com/matsumotory/ngx_mruby/pull/858) (`master`,
  for 2.7.12): `Nginx::Headers_in#[]=` and `Nginx::Headers_out#[]=` set
  the `lowcase_key` and the `next` of the header that they add, so that
  nginx's proxy and grpc modules read no unset value when they look the
  request headers up; the
  `lowcase_key` is as many zero bytes as the name, and the `hash` stays
  `1`. Its test is `test/t/cases/headers_in_proxy.rb` with
  `test/conf/conf.d/74-headers-in-proxy.conf` (ports 18099 and 18100).
  It adds the second entry under "Behavior changes: read before
  upgrading" and an entry under "Fixes" of `docs/releases/v2.7.12.md`
  and `.ja.md`. Merged on 2026-11-18 at 01:19 JST as `49d26b879`.
- [#859](https://github.com/matsumotory/ngx_mruby/pull/859) (`next`,
  merged on 2026-11-18 at 03:56 JST as `2072a900b`): merges `master` at `49d26b879` (2.7.12, #858) into
  `next`. `src/http/ngx_http_mruby_request.c` merges without a conflict,
  with the three changes of #858 in `ngx_mrb_set_request_header`; the
  only conflict is the list of ports of `AGENTS.md`, which gets
  18099-18105.
- The check before the 2.7.12 tag, recorded here because it needed no
  pull request ("Before the tag" in `docs/releases/README.md`): the pull
  requests merged into `master` after `v2.7.11` are #851 (no entry; the
  ids of the advisories in the 2.7.11 notes and the conventions of the
  Japanese file), #852 (no entry; corrections of the 2.7.11 notes and the
  list of ports of `AGENTS.md`), #853 (entry 1 under "Behavior changes:
  read before upgrading", "Fixes", "Build and test changes",
  "Upgrading") and #858 (entry 2 under "Behavior changes", "Fixes",
  "Build and test changes", "Upgrading"). The English and the Japanese
  files have the same sections and entries, and `MODULE_VERSION` of
  `master` is `2.7.12`. The callgrind comparison of `v2.7.11`
  (`7f0f1c564`) with `49d26b879` (`sh test/perf/compare.sh` in the image
  `ngx-mruby-dev:22.04`, N=20000 WARMUP=2000) has all 14 scenarios `ok`;
  the largest change is `headers`, from 34933 to 35022 Ir per request
  without GC (+89, +0.26%). Every cell ran on `49d26b879` in the run
  ([run 44139934199](https://github.com/matsumotory/ngx_mruby/actions/runs/44139934199),
  `workflow_dispatch`): 17 cells of the build matrix and `ci-ok
  (manual)` passed.
- The published advisory
  [GHSA-2gcp-h74q-c9g6](https://github.com/matsumotory/ngx_mruby/security/advisories/GHSA-2gcp-h74q-c9g6)
  was updated on 2026-11-17 at 19:45 JST with the description of one more
  path that 2.7.11 fixes (the delete of the first header of a full last
  part); its severity and its versions did not change.
- [#852](https://github.com/matsumotory/ngx_mruby/pull/852) (`master`,
  documentation): corrections of `docs/releases/v2.7.11.md` and `.ja.md`,
  and ports 18104 and 18105 in the list of ports of `AGENTS.md`; merged
  on 2026-11-17 at 19:40 JST as `dd6f452fc`.
- [#853](https://github.com/matsumotory/ngx_mruby/pull/853) (`master`,
  for 2.7.12): a HEAD, 204 or 304 response through an mruby output
  header filter or body filter keeps its connection, as #848 and #849 did
  on `next`, and the branch of the body filter for a response without a
  length passes nginx's later calls on, so that a header that needs more
  than one write goes out in full. It also stops passing NULL to the copy
  of an empty body in `ngx_http_mruby_read_body`, which `next` already
  did. It creates `docs/releases/v2.7.12.md` and `.ja.md` and sets
  `MODULE_VERSION` of `master` to `2.7.12`. Its tests are
  `test/t/cases/head_header_filter.rb` and `header_only_keepalive.rb`
  (port 18112). Merged on 2026-11-17 at 21:10 JST as `14bdc5fa6`.
- [#856](https://github.com/matsumotory/ngx_mruby/pull/856) (`next`,
  merged on 2026-11-17 at 22:18 JST as `e8643df33`): merges `master` at `14bdc5fa6` (#852, #853) into
  `next`, and makes the branch of `ngx_http_mruby_body_filter` for a
  response without a length pass nginx's later calls on for a response
  that ends at the header (`ngx_http_next_body_filter(r, NULL)`), the
  change of #853 that #849 did not have. Its first commit adds the case
  of #853 with `limit_rate 50` to `test/t/cases/head_header_filter.rb`.
- [#854](https://github.com/matsumotory/ngx_mruby/pull/854) (`next`,
  section 2.3 and decision 3 of `docs/proposals/archive/core-alpha1.md`): one
  function, `ngx_mrb_var_assign`, assigns the variables of
  `Nginx::Var#<name>=`, `Nginx::Var#set` and the end of an `mruby_set`
  handler that waited, and an assignment to a variable that nginx does
  not know raises `NameError`, one to a variable that nginx does not let
  scripts change or keeps no value of raises `RuntimeError`. Its test is
  `test/t/cases/var_assign.rb` (port 18107). It was merged on
  2026-11-17 at 19:42 JST as `45cf3ae52`.
- [#855](https://github.com/matsumotory/ngx_mruby/pull/855) (`next`,
  section 2.2 of `docs/proposals/archive/core-alpha1.md`, without the field of
  `Content-Length`; see "Decisions"): `Nginx::Headers_in#delete` and
  `Nginx::Headers_out#delete` remove every header of the name;
  `Content-Type`, `Location`, `Date` and `Server` set through
  `Nginx::Headers_out` go to nginx's own fields; a name is a String or a
  Symbol, and a value is converted with `to_s`; and a header that `[]=`
  adds has its `lowcase_key` and `next` set, and a request header its
  hash, so `proxy_pass` recognizes it. Its test is
  `test/t/cases/headers_exact.rb` (ports 18095, 18097 and 18098); it also
  changes the expectations of `test/t/cases/headers_in_proxy.rb` (ports
  18099 and 18100, from 2.7.12) to that behavior. Its
  CI run and its review are recorded on the pull request. It was held
  while 2.7.13 was prepared, since both change
  `src/http/ngx_http_mruby_request.c`, and then took the
  latest `next` in (the merge of `next` at `ad77c29bf`, with #861 and
  2.7.13), with the 2.7.13 fix's invariants applied to its
  `ngx_mrb_headers_set` and `ngx_mrb_headers_remove`:
  `ngx_mrb_unshare_headers_in` before every `headers_in` change, and
  `ngx_mrb_push_request_header` for an add, at the true tail. It was
  merged on 2026-11-25 at 02:47 JST as `56366c038`, the last row of
  section 4 of `docs/proposals/archive/core-alpha1.md`: every row of that section
  is merged.
- [#862](https://github.com/matsumotory/ngx_mruby/pull/862) (`next`,
  the check before `v3.0.0-alpha.1` of section 3 of
  `docs/proposals/archive/core-alpha1.md`, with the label `full-matrix`):
  checked `docs/releases/v3.0.0.md` and `.ja.md` against the 204 pull
  requests merged into `next` since `v2.7.13`, the latest 2.x release
  ("Before the tag" in `docs/releases/README.md`), and against the case
  files of `test/t` whose expectations differ from `master`: every
  difference of an expectation has its entry. It added the "Why it
  changed" lines of the 18 entries of #561, removed three entries that
  the 2.x files of 2.7.4 and 2.7.5 already carry, added the line of
  #712 and missing pull request numbers, and brought the Japanese file
  and its heading to the English file and the README. Its comparison of
  the performance with `v2.7.13` reported `FAIL` for `sleep` and
  `stream_sleep` in the judged column (without GC and constant cache
  misses), while both are lower in total and without GC alone; the owner
  accepted both on 2026-11-25 (see "Decisions"). It was merged on
  2026-11-25 at 04:23 JST as `574a0e4f6`, where `v3.0.0-alpha.1` is
  tagged. Left from it: 22 lines of `v3.0.0.ja.md` that put a Japanese
  clause in half-width parentheses (see "Queue").
- [#863](https://github.com/matsumotory/ngx_mruby/pull/863) (`next`,
  after `v3.0.0-alpha.1`): moves the proposal for the rest of the core before alpha.1 to
  `docs/proposals/archive/core-alpha1.md` and points the links of
  `docs/` at it, marks step 4 of section 6 of the plan done, and writes
  in "The GitHub release" of `docs/releases/README.md` and its Japanese
  page how a release body lists the headings when the two sections are
  longer than GitHub accepts. It was merged on 2026-11-25 at 14:10 JST
  as `4e50baf6a`.
- [#864](https://github.com/matsumotory/ngx_mruby/pull/864) (`next`):
  rewrites the Japanese clauses in half-width parentheses of
  `docs/releases/v3.0.0.ja.md` as clauses or sentences of their own
  (see "Queue"). It was merged on 2026-11-25 at 15:39 JST as
  `d6ebb4251`.
- [#865](https://github.com/matsumotory/ngx_mruby/pull/865) (`master`):
  makes `ci-ok` of `master` need the `perf` job, and brings to
  `master`'s `test/perf/perf.rb` the accepted differences of `next`
  (`test/perf/accepted.txt`, the conditions `mruby-version` and
  `pull-request`, their self-test), with an `accepted.txt` that has no
  line. `master` keeps judging the Ir per request without GC: its mruby
  3.3.0 has no constant cache, so the judged number of `next`, which also
  leaves out the lookups that miss that cache, does not apply. It creates
  `docs/releases/v2.7.14.md` and `.ja.md` with one "Build and test
  changes" entry and sets `MODULE_VERSION` of `master` to `2.7.14`. It
  was merged on 2026-11-25 at 16:51 JST as `9cd91ff26`.
- [#866](https://github.com/matsumotory/ngx_mruby/pull/866) (`next`):
  merges `master` at `9cd91ff26` (#865) into `next`.
  The conflicts keep `next`'s content: `MODULE_VERSION` stays `3.0.0`,
  and `test.yml`, `test/perf/perf.rb` and `test/perf/accepted.txt` stay
  as on `next`, which already had what #865 brings to `master`. AGENTS.md
  and `docs/test/README.md` (English and Japanese) now say that `ci-ok`
  needs `perf` on both branches, and that `master` judges the number
  without GC. It was merged on 2026-11-25 at 17:21 JST as `f913a5cbe`.
- [#867](https://github.com/matsumotory/ngx_mruby/pull/867) (`next`): the
  soak test records `Pss` and `Private_Dirty` and bounds their slope (see
  "Queue"). It was merged on 2026-11-25 at 18:59 JST as `0110ca3f8`.
- [#868](https://github.com/matsumotory/ngx_mruby/pull/868) (`next`): adds "Presenting v3" to AGENTS.md and
  the matching text of "The GitHub release" in `docs/releases/README.md`
  and its Japanese page, records the decision of 2026-11-25 below, and
  adds the follow-up for the site pages to "Queue". It was merged on
  2026-11-25 at 19:14 JST as `380a42f6a`.
- [#869](https://github.com/matsumotory/ngx_mruby/pull/869) (`next`): the home page links the 3.0.0-alpha.1
  release and adds a section on what it can be used for now. It was
  merged on 2026-11-25 at 20:10 JST as `dcc78f038`.
- [#870](https://github.com/matsumotory/ngx_mruby/pull/870) (`next`): runs `test/t/ngx_mruby.rb` and the
  case files with CRuby, which sends their requests through
  `test/t/client.rb` (the "Test harness rewrite" row of "Queue"). It was
  merged on 2026-11-25 at 21:35 JST as `cc9abca39`.
- [#871](https://github.com/matsumotory/ngx_mruby/pull/871) (`next`): adds the HTTP/2 and
  HTTP/3 clients and `test/t/cases/http2_http3.rb`, the last item of the
  "Test harness rewrite" row of "Queue". It was merged on 2026-11-26 at
  05:59 JST as `0cf190399`.
- 2.7.14 (`master`, the fix merged from the advisory's private fork as
  `cde3facbc`, "Merge commit from fork"): a `Content-Length` that a
  script sets through `Nginx::Headers_out` is no longer sent as a
  response header line, and nginx sends its own `Content-Length`, as it
  does when the script sets none. Its test is
  `test/t/cases/content_length.rb` with
  `test/conf/conf.d/76-content-length.conf` and
  `test/html/content_length_static.txt`. It adds the entry under
  "Behavior changes: read before upgrading" of `docs/releases/v2.7.14.md`
  and `.ja.md`. The published advisory is
  [GHSA-2cf7-qh69-j29q](https://github.com/matsumotory/ngx_mruby/security/advisories/GHSA-2cf7-qh69-j29q).
- The check before the 2.7.14 tag, recorded here because it needed no
  pull request ("Before the tag" in `docs/releases/README.md`): the pull
  requests merged into `master` after `v2.7.13` were #860 (the advisory
  id of the 2.7.13 notes; no entry, documentation only), #865 (a "Build
  and test changes" entry of `docs/releases/v2.7.14.md` and `.ja.md`) and
  the 2.7.14 fix (`cde3facbc`, the entry under "Behavior changes: read
  before upgrading"); #872 and #873 merged after the tag. The English and
  the Japanese files have the same sections and entries, and
  `MODULE_VERSION` of `master` is `2.7.14`. The callgrind comparison of
  `v2.7.13` (`e0b17ec47`) with the fix as it was in the advisory's private
  fork, whose code differs from the published `0a5b6dbaa` only in a
  comment (`sh
  test/perf/compare.sh`, N=20000 WARMUP=2000) has all 14 scenarios `ok`:
  `headers`, the path the fix touches, 34803 → 34815 Ir per request
  without GC (+12, +0.03%); `proxy_stream_plain_50`, which varies with
  response-arrival timing, +0.01%. Because the fix is published through a
  private fork, every cell of the build matrix ran on `9cd91ff26`, the
  tip before the fix
  ([run 45607745876](https://github.com/matsumotory/ngx_mruby/actions/runs/45607745876),
  `workflow_dispatch`): 17 cells and `ci-ok (manual)` passed; the fix
  itself was checked locally on the tree that was published, as
  "Security fixes" in `docs/releases/README.md` asks, and the tree of
  `cde3facbc` is that tree. The push of the tag ran the whole build matrix
  on `cde3facbc`
  ([run 45676346224](https://github.com/matsumotory/ngx_mruby/actions/runs/45676346224),
  success).
- [#872](https://github.com/matsumotory/ngx_mruby/pull/872) (`master`): sets `MRUBY_PACKAGE_DIR` in `Makefile.in` when
  GNU make 3.81, the make of macOS, leaves it empty (`libmruby.flags.mak`
  sets it with `!=`, which GNU make 4.0 added), so that the module is
  linked with the `libmruby.a` of the build and not `/lib/libmruby.a`.
  No harness test can express a build with GNU make 3.81, so the pull
  request gives the evidence that "Writing tests" in AGENTS.md asks for
  in that case. It creates `docs/releases/v2.7.15.md` and `.ja.md` with a
  "Fixes" entry and sets `MODULE_VERSION` of `master` to `2.7.15`. It was
  merged on 2026-11-26 at 12:39 JST as `8965b836f`.
- [#873](https://github.com/matsumotory/ngx_mruby/pull/873) (`master`): adds the published advisory id to
  `docs/releases/v2.7.14.md` and `.ja.md`, and changes two paragraphs of
  the Japanese file by a few characters, whose last line held two
  characters on the 3.x pages; the same lines are in the release body. It
  was merged on 2026-11-26 at 18:53 JST as `06725f0cc`, after the tag.
  The run of `site.yml` that its push started
  ([run 45796251675](https://github.com/matsumotory/ngx_mruby/actions/runs/45796251675))
  built and deployed the site, but its job "Verify the published site"
  stopped at its limit of 10 minutes in three attempts, while
  `npx playwright install --with-deps` fetched packages from the Ubuntu
  mirror (the same step took about a minute in the run before). The run
  that the push of #874 started
  ([run 45812362899](https://github.com/matsumotory/ngx_mruby/actions/runs/45812362899))
  passed every job, the check of the published site included.
- [#874](https://github.com/matsumotory/ngx_mruby/pull/874) (`next`): `Nginx::Headers_out#[]=` with `Content-Length`
  sets nginx's own field, which ngx_mruby's header filter reconciles with
  the body nginx frames (the `Content-Length` row of "Queue"). It adds its
  entry under "Behavior changes: read before upgrading" of
  `docs/releases/v3.0.0.md` and `.ja.md`, and corrects the line of the
  #855 entry that said `Content-Length` stays a header line. It was
  merged on 2026-11-26 at 20:38 JST as `3747aa37f`.
- [#876](https://github.com/matsumotory/ngx_mruby/pull/876) (`next`): moves
  `docs/proposals/content-length.md`, which #874 implemented, to
  `docs/proposals/archive/`, points the two release-note references at
  the new path, and adds to the #874 entry and to the `Content-Length`
  row of `docs/class_and_method/README.md` that an mruby output body
  filter on a response whose length nginx knows sends the length of the
  body the filter produces, without the reconciliation. It was merged on
  2026-11-27 at 13:55 JST as `3f5b1391b`.
- [#875](https://github.com/matsumotory/ngx_mruby/pull/875) (`next`): merges `master` at `06725f0cc`
  (the 2.7.14 fix, #872 and #873) into `next`. The conflicts keep
  `next`'s side: `src/http/ngx_http_mruby_request.c`,
  `test/t/cases/content_length.rb` and
  `test/conf/conf.d/76-content-length.conf` stay as #874 left them,
  `MODULE_VERSION` stays `3.0.0`, and AGENTS.md keeps `next`'s list of
  the ports of `test.sh`. The merged tree differs from `next` only in
  `Makefile.in` (#872) and the 2.x release notes. Its review had no
  "must fix" item, and its three "should fix" items are fixed in #877.
  It was merged on 2026-11-27 at 14:22 JST as `b92e8c0ca`.
- [#877](https://github.com/matsumotory/ngx_mruby/pull/877) (`next`): the check before the
  `v3.0.0-alpha.2` tag ("Before the tag" in `docs/releases/README.md`),
  from `v3.0.0-alpha.1`. It adds an item for #874 to the migration
  guide (English and Japanese), which still said that `Content-Length`
  stays a header line, updates step 2 of `docs/proposals/v3-plan.md` for
  #874, writes the heading of the #874 entry as the other headings of
  `v3.0.0.md` and `.ja.md`, and adds 18096, 18106 and 18109 to the ports
  of `test.sh` in AGENTS.md. Its body lists the pull requests of the
  range with the section of each entry and quotes the performance
  comparison with `v3.0.0-alpha.1`; its run has the label `full-matrix`.
  Its review found that the migration guide also has no item for nine
  entries of "Behavior changes" that `v3.0.0-alpha.1` already had (#672,
  #751, #758, #789, #796, #799, #847, #848 and #849); #878 adds them.
  It was merged on 2026-11-27 at 15:12 JST as `2d87575b0`, where
  `v3.0.0-alpha.2` is tagged.
- [#878](https://github.com/matsumotory/ngx_mruby/pull/878) (`next`): records `v3.0.0-alpha.2`
  here, and adds to the migration guide (English and Japanese) the items
  of the nine entries above, so that the guide links to all 79 entries
  of "Behavior changes" of `v3.0.0.md`: #789 (build with nginx 1.30 or
  1.31; stay on 2.x for 1.28 or 1.26) at the top of "Builds", #751 and
  #758 (the test and measurement builds of the repository) at its end,
  #672, #847, #848 and #849 next to the item of #835 under
  "Configurations", and #796 and #799 under "Log monitoring". It was
  merged on 2026-11-27 at 15:59 JST as `64da154d8`.
- [#879](https://github.com/matsumotory/ngx_mruby/pull/879) (`next`): the section of the home
  page on what the newest pre-release of 3.0 gives now names
  `v3.0.0-alpha.2`, lists `Content-Length` (#874) among the headers that
  go into nginx's own fields, and reads its table from
  `site/src/data/perf-v3.0.0-alpha.2.txt`, a comparison of
  `v3.0.0-alpha.2` with `v2.7.14` made with `test/perf/compare.sh` for
  the site, which replaces the report of 3.0.0-alpha.1 against 2.7.13.
  It was merged on 2026-11-27 at 17:02 JST as `91209c48c`.
- [#881](https://github.com/matsumotory/ngx_mruby/pull/881) (`next`): the section of the home
  page on 3.0.0-alpha.2 says, for each of its six items, what 2.x did and
  what 3.0 does (#770, #722, #855 and #874, #826 and #854, #832 and #780,
  mruby 4.1), and links the migration guide; the home pages are dated by
  the last commit to their MDX or to the files they show
  (`HOME_SOURCES`); and the checks measure short last lines of Japanese
  text on headings only (the decision of 2026-11-27 in "Decisions"). It
  was merged on 2026-11-27 at 19:29 JST as `bf7cfa5a1`.
- [#880](https://github.com/matsumotory/ngx_mruby/pull/880) (`next`): nginx-tests runs locally
  before a code pull request is marked ready, and nightly instead of in
  the CI of each pull request (the decision of 2026-11-27 in
  "Decisions"): `test/nginx-tests/compare.pl` exits 1 when a test file
  fails on nginx with ngx_mruby and not without it, `run.sh` exits 3
  when it stops before the comparison, `self-test.sh` checks both, and
  `nginx-tests.yml` runs by dispatch only until a workflow on `master`
  starts it nightly (the row of "Queue"). It was merged on 2026-11-27 at
  19:44 JST as `5191c8e83`.
- [#882](https://github.com/matsumotory/ngx_mruby/pull/882) (`next`): the entry
  `nginx-environment-at-exit` of `test/valgrind.supp` also matches
  indirectly lost blocks. nginx 1.30.6, built with `--with-http_v3_module`
  since #871, adds `NGINX_BPF_MAPS=` to the environment of every worker
  even when `quic_bpf` is off, and its copy, which only the suppressed
  environment array points to, failed the `workers` cases in the four
  cells of 1.30.6 of the nightly runs 45876222175 and 46049657554. It
  was merged on 2026-11-28 at 17:11 JST as `e098a48e0`.
- [#890](https://github.com/matsumotory/ngx_mruby/pull/890) (`next`): the sanitizer cell
  of `test.yml` and the local sanitizer commands of `docs/test/README.md`
  and `docs/ja/test/README.md` build nginx with `-DNGX_DEBUG_PALLOC
  -DNGX_DEBUG_MALLOC`, so that ASan reports an access that runs from one
  pool allocation into the next. The suite passed with them without a
  sanitizer report on Linux aarch64 (OpenSSL 3.0.2) and on an emulated
  x86-64 (OpenSSL 3.5.9) on 2026-11-29. It was merged on 2026-11-29 at
  16:38 JST as `ef4dab2d7`. [#892](https://github.com/matsumotory/ngx_mruby/pull/892) does the same on
  `master`.
- [#891](https://github.com/matsumotory/ngx_mruby/pull/891) (`master`): `Nginx.redirect` with a URL sets
  `lowcase_key` and `next` of the `Location` element that it adds, as
  nginx does for its own. nginx does not use the stored values, so the
  responses are unchanged. No test of the harness can fail without it;
  the owner accepted the reading of the code and a comparison of the
  responses as the evidence on 2026-11-29. It starts the release notes
  of 2.7.16 (`MODULE_VERSION` 2.7.16). It was merged on 2026-11-29 at
  17:40 JST as `c4b625593`.
- [#892](https://github.com/matsumotory/ngx_mruby/pull/892) (`master`): #890 on `master`, with the entry
  under "Build and test changes" of 2.7.16. Its first commit makes two
  cases read only the end of `error.log`, as on `next`, because the log
  of such a build is longer than the string that the test build of mruby
  can read. The suite passed with the macros without a sanitizer report
  on Linux aarch64 and on an emulated x86-64 (OpenSSL 1.1.1w), with the
  auto-ssl case. It was merged on 2026-11-29 at 18:29 JST as
  `6d7fb83bf`.
- [#893](https://github.com/matsumotory/ngx_mruby/pull/893) (`master`): `Nginx.redirect` checks that its
  target is at least as long as `http://`, `https://` or `$scheme` before
  it compares them, and checks the allocation of the copy of the target
  (`next` checked it already). The test commit fails in the sanitizer
  build of #892 and the fix commit passes. It adds the case
  `test/t/cases/redirect_prefix_length.rb` (port 18201 on `master`, 18175
  on `next`) and the entry under "Fixes" of 2.7.16. It was merged on
  2026-11-29 at 19:49 JST as `f0db89962`.
- [#894](https://github.com/matsumotory/ngx_mruby/pull/894) (`next`): merges `master`
  at `f0db89962` into `next`: #887 (the copy of its workflow on `next`
  runs only by "Run workflow", as its comment says), #891, #892 and #893
  with the release notes of 2.7.16. On `next`, the new case listens on
  18175, because the ports of the suite are 18080-18199 there.
  `src/http/ngx_http_mruby_core.c` takes #891 and the length checks of
  #893. It was merged on 2026-11-29 at 20:47 JST as `c6fe55812`.
- [#895](https://github.com/matsumotory/ngx_mruby/pull/895) (`next`): a 3.x page
  of release notes whose version has no git tag (2.7.16 and 3.0.0 when it
  was merged) carries a banner that the version is not released yet, with links to the
  GitHub releases of the newest stable release (whose notes may not be on
  `next` yet) and of the newest pre-release of that version; the build
  stops when the tags are incomplete. The sidebar and the previous and
  next links list the release notes from the newest version, on the 3.x
  and the 2.x pages. On a wide screen, the sidebar now scrolls to the row
  of the current page when a page opens; its script took a hidden row of
  the menu. `check-v2.mjs` checks all three. The banner of a version goes
  with the run of `site.yml` after its release. It recorded the decision of 2026-11-29 to release 2.7.16 and
  3.0.0-alpha.4 together, carried out on 2026-11-30. It was merged on 2026-11-29 at 22:17 JST
  as `58d4484d6`.
- [#896](https://github.com/matsumotory/ngx_mruby/pull/896) (`next`): the build cells
  (one make job since 2023, "THREAD has to be 1 to get through CI" in
  `5ffc104a7`), the soak and the perf jobs of `test.yml` build with four
  make jobs, and the OpenSSL builds of the workflow, three in the cell
  with `--with-openssl-src`, leave out OpenSSL's own test programs. That
  cell took 1231 to 1437 s in the runs of #890 and #894, beside 393 to
  777 s of the other cells; in the two runs of #896 it took 493 and 809 s,
  beside 470 to 740 s of the other cells, and the first run 12 minutes 35
  seconds in all. It was merged on 2026-11-29 at 22:56 JST as `f13bd94af`.
- [#897](https://github.com/matsumotory/ngx_mruby/pull/897) (`next`): the build of
  the site no longer loses files of the search index on a busy machine,
  and stops when an index has no file or an empty one, on the 3.x pages
  and in the copy of the 2.x pages under `/v2/`. One local build of
  2026-11-29 had an empty `wasm.unknown.pagefind` there, and Pagefind
  reported no error: its service (1.5.2) answers `writeFiles` while a
  write can still be queued, and `close()` kills it without waiting. The
  build now takes the files with `getFiles` and writes them from Node.
  Under CPU load, the old form left empty files in 8 of 960 indexes, the
  new form in none of 960; on the 3.x pages both write the same 139 files.
  It was merged on 2026-11-30 at 07:04 JST as `602038de0`.
- [#902](https://github.com/matsumotory/ngx_mruby/pull/902) (`next`): the
  three should fix items of
  [the last re-review of #899](https://github.com/matsumotory/ngx_mruby/pull/899#issuecomment-7277203454):
  the first-byte case also fails when the deadline of a reused connection
  ends late, `_workers.rb` sends SIGKILL to the other children of a master
  only when the master did not end by itself, and section 6 of
  `docs/proposals/archive/upstream-peer-hook.md` says where a late end shows and
  where it does not. It changes tests and documents only. Its review
  found no must fix. It was merged on 2026-11-30 at 22:14 JST as
  `4007aa2dc`.
- Dependabot: [#903](https://github.com/matsumotory/ngx_mruby/pull/903), [#904](https://github.com/matsumotory/ngx_mruby/pull/904) and
  [#905](https://github.com/matsumotory/ngx_mruby/pull/905)
  (`master`, 2026-12-01 03:01 JST, as `525392cf6`, `9657bbbc3` and
  `ba62ed133`) raise the pins of the CodeQL action (three updates, in
  `codeql.yml` and `scorecard.yml`), of `zizmor-action` (0.9.2) and of
  `scorecard-action` (2.6.0); [#906](https://github.com/matsumotory/ngx_mruby/pull/906), [#908](https://github.com/matsumotory/ngx_mruby/pull/908) and
  [#907](https://github.com/matsumotory/ngx_mruby/pull/907)
  (`next`, 03:02 JST, as `abc5474fc`, `c47d4279c` and `9ae98dc08`) raise
  the same pins there. They change workflows only.
- [#899](https://github.com/matsumotory/ngx_mruby/pull/899) (`next`): the hook on
  the upstream peers and the first-byte deadline, part (c) of step 7 of the
  plan. `mruby_upstream_first_byte_timeout TIME;`, designed in
  [upstream-peer-hook.md](proposals/archive/upstream-peer-hook.md) and implemented in
  `src/http/ngx_http_mruby_upstream_peer.c`; its test is
  `test/t/cases/upstream_first_byte_timeout.rb` with the mode `first_byte` of
  `_workers.rb`, and it has a soak scenario (`agent_first_byte`) and the
  `peer_hook_*` and `first_byte_*` scenarios of the comparison. The status of
  no use in the ledger changes: `llm-api-fallback` changes its status with the
  recipe that uses the deadline. The home page does not change here, because
  it presents the published pre-release, and 3.0.0-alpha.4 (the tag is on the
  merge of #898) does not have the deadline; #909, after the release of
  3.0.0-alpha.5, adds it there and takes it out of the planned
  parts ("Presenting v3" in AGENTS.md). It also does what the review of #901
  left for files that both change: the legends of the agent proxy diagrams
  without the ring of the next step, the rows of the ledger and of the site
  proposal that still planned what `next` has, a case of
  `log_before_access_log.rb` with `mruby_variable` and the request store, and
  the ports of the suite up to 18299. Its two must fix items are closed (the
  second one by [the last re-review](https://github.com/matsumotory/ngx_mruby/pull/899#issuecomment-7277203454)).
  It was merged on 2026-11-30 at 20:34 JST as `efe5338c2`.
- [#898](https://github.com/matsumotory/ngx_mruby/pull/898) (`next`): the shared
  dictionary, part (a) of step 7 of the plan. `mruby_shared_dict NAME SIZE
  [evict];` and `Nginx::SharedDict`, designed in
  [shared-dict.md](proposals/archive/shared-dict.md) and implemented in
  `src/http/ngx_http_mruby_shared_dict.c`; its test is
  `test/t/cases/shared_dict.rb` (port 18174) with the mode `shared_dict` of
  `_workers.rb`, and it has a soak scenario and the `dict_*` scenarios of the
  comparison. The comparison shows a scenario as `n/a` when the base does not
  know an ngx_mruby directive of its template, except in the three templates
  with which every base starts. The status of no use in the
  ledger changes: a use that needs the dictionary changes its status with the
  recipe that uses it. The home page does not change here, because its section
  shows what the published 3.0.0-alpha.3 has; #901, after the release of
  3.0.0-alpha.4, adds the dictionary to it ("Presenting v3" in
  AGENTS.md). The review also led to a suite that starts, and passes, with
  pages of 16 KB and of 64 KB: two zones of 64k of the upstream checks, which
  nginx refused there, have 512k. It was merged on 2026-11-30 at 12:24 JST as
  `96d2dc9a9`.
- 2.7.15 (`master`, the fix merged from the advisory's private fork as
  `93b0fcfde`, "Merge commit from fork", on 2026-11-28 at 16:32 JST): an
  `mruby_output_body_filter(_code)` no longer runs a second time on the
  empty last buffer that an upstream sends after a response whose
  length is known, after an earlier handler left `Nginx.rputs` or
  `Nginx.echo` output and declined, so a body filter that adds to an
  empty body sends no bytes past the response's `Content-Length`. Its
  test is two rows of `test/t/cases/body_filter_leftover_chain.rb` with
  two locations of `test/conf/conf.d/90-body-filter-leftover-chain.conf`.
  It adds the entry under "Behavior changes: read before upgrading" of
  `docs/releases/v2.7.15.md` and `.ja.md`. The published advisory is
  [GHSA-5qjv-293c-64f8](https://github.com/matsumotory/ngx_mruby/security/advisories/GHSA-5qjv-293c-64f8).
- The check before the 2.7.15 tag, recorded here because it needed no
  pull request ("Before the tag" in `docs/releases/README.md`): the pull
  requests merged into `master` after `v2.7.14` were #872 (the "Fixes"
  entry of `docs/releases/v2.7.15.md` and `.ja.md`, which also set
  `MODULE_VERSION` to `2.7.15`), #873 (the advisory id of the 2.7.14
  notes; no entry, documentation only) and the 2.7.15 fix (`93b0fcfde`,
  the entry under "Behavior changes: read before upgrading"); #883 and
  #884 merged after the tag. The English and the Japanese files have
  the same sections and entries. The callgrind comparison of `v2.7.14`
  (`cde3facbc`) with `06725f0cc`, the tip before the fix (`sh
  test/perf/compare.sh`, N=20000 WARMUP=2000, run locally in an
  `ubuntu:22.04` container on an arm64 Mac; the session's local record,
  not published elsewhere), has all 14 scenarios `ok`; the largest change is `proxy_stream_plain_50`, which varies with
  response-arrival timing, 54300 → 54333 Ir per request (+0.06%). The
  fix itself was compared with `06725f0cc` in the private pull request:
  every scenario `ok`, `filter`, the path it touches, 13497 → 13500 Ir
  per request without GC (+0.02%). Because the fix is published through
  a private fork, every cell of the build matrix ran on `06725f0cc`
  before the fix
  ([run 45981598660](https://github.com/matsumotory/ngx_mruby/actions/runs/45981598660),
  `workflow_dispatch`, success); the fix was checked locally on the tree
  that was published (the suite with the static module on nginx 1.31.8
  and 1.26.3 and with the dynamic module on 1.30.6, the sanitizer build
  and valgrind), as "Security fixes" in `docs/releases/README.md` asks,
  and the tree of `93b0fcfde` is that tree.
- 3.0.0-alpha.3 (`next`, the same fix merged from the advisory's
  private fork as `6c8e05ba6`, "Merge commit from fork", on 2026-11-28 at
  16:32 JST), with its entry under "Behavior changes: read before
  upgrading" of `docs/releases/v3.0.0.md` and `.ja.md`.
- The check before the 3.0.0-alpha.3 tag, recorded here because it
  needed no pull request ("Before the tag" in `docs/releases/README.md`):
  the pull requests merged into `next` after `v3.0.0-alpha.2` were #878
  (the migration guide; no entry), #879 and #881 (the home pages; no
  entry), #880 (it rewrites the entry of #602 under "Build and test
  changes") and the fix (`6c8e05ba6`, the entry under "Behavior changes:
  read before upgrading"); #882 merged after the tag. The callgrind
  comparison of `v3.0.0-alpha.2` (`2d87575b0`) with `5191c8e83`, the tip
  before the fix, has all 16 scenarios `ok`; the largest change is
  `responses_stream_plain_50`, 55312 → 55339 Ir per request (+0.05%).
  The fix itself was compared with `5191c8e83` in the private pull
  request: every scenario `ok`, the largest change +0.02% (`filter`
  12852 → 12855 and `sub_request` 42245 → 42252 Ir per request without
  GC and the missed constant lookups). Every cell of the build matrix
  ran on `5191c8e83` before the fix
  ([run 45984715116](https://github.com/matsumotory/ngx_mruby/actions/runs/45984715116),
  `workflow_dispatch`, success); the fix was checked locally on the tree
  that was published (the suite with the static module on nginx 1.31.8
  and 1.30.6 and with the dynamic module on 1.30.6, the sanitizer build,
  valgrind, the soak test, `examples/start` and nginx-tests), and the
  tree of `6c8e05ba6` is that tree.
- [#883](https://github.com/matsumotory/ngx_mruby/pull/883) (`master`): the download of dehydrated in
  `test/auto_ssl/deps.sh` retries (`--retry 4 --retry-all-errors`) and
  bounds each attempt (`--max-time 60`), after the nightly run
  45876232605 on `master` failed when one request of GitHub's release
  download returned an error. It was merged on 2026-11-28 at 16:59 JST as
  `a09385e24`.
- [#884](https://github.com/matsumotory/ngx_mruby/pull/884) (`master`): links the published advisory
  GHSA-5qjv-293c-64f8 from the entry of the body filter fix in
  `docs/releases/v2.7.15.md` and `.ja.md`. It was merged on 2026-11-28 at
  16:58 JST as `bdd031850`.
- [#885](https://github.com/matsumotory/ngx_mruby/pull/885) (`next`): links the same
  advisory from the entry in `docs/releases/v3.0.0.md` and `.ja.md`,
  records 2.7.15 and 3.0.0-alpha.3 here, and moves the home pages to
  3.0.0-alpha.3: the section on the newest pre-release of 3.0 reads
  `site/src/data/perf-v3.0.0-alpha.3.txt`, the comparison of
  `v3.0.0-alpha.3` with `v2.7.15` (15 of 16 scenarios run fewer
  instructions per request; the output body filter +2.64%), which
  `HOME_PERF_REPORT` in `site/scripts/lib/perf-report.mjs` names. It was
  merged on 2026-11-28 at 17:28 JST as `b50be3fb8`.
- [#886](https://github.com/matsumotory/ngx_mruby/pull/886) (`next`): merges `master`
  at `a09385e24` (the 2.7.15 fix `93b0fcfde`, #883 and #884) into
  `next`. The fix is on `next` already from the same advisory's merge
  (`6c8e05ba6`), and git merges the two copies of the guard and of the
  test rows into one. `test/auto_ssl/` and the section "Testing the
  auto-ssl mrbgem" of `docs/test/README.md` are not on `next`, so both
  conflicts keep `next`'s side. The merged tree differs from `next` only
  in `docs/releases/v2.7.15.md` and `.ja.md`. It was merged on
  2026-11-28 at 17:40 JST as `0aadf3f40`.
- [#887](https://github.com/matsumotory/ngx_mruby/pull/887) (`master`): adds
  `.github/workflows/nginx-tests-nightly.yml`, which starts
  `nginx-tests.yml` on `next` every day at 19:23 UTC (04:23 JST) and on
  "Run workflow", waits for that run and fails when that run fails, and moves
  the comment of the category `code` in `test/ci/changes.sh` to the text
  of `next`. It was merged on 2026-11-28 at 18:20 JST as `2ff1ea053`.
  The first run was a "Run workflow" on `master` right after the merge:
  [run 46129998426](https://github.com/matsumotory/ngx_mruby/actions/runs/46129998426)
  of `nginx-tests-nightly` started
  [run 46130007844](https://github.com/matsumotory/ngx_mruby/actions/runs/46130007844)
  of `nginx-tests.yml` on `next` at `0aadf3f40`; both passed, and the run
  of `nginx-tests.yml` took 9 minutes 30 seconds.
- [#888](https://github.com/matsumotory/ngx_mruby/pull/888) (`next`): the comment at the top of
  `.github/workflows/nginx-tests.yml`, "nginx-tests in CI" and the list of
  the other workflows in `docs/test/README.md` and
  `docs/ja/test/README.md`, and the entry of #602 under "Build and test
  changes" of `docs/releases/v3.0.0.md` and `.ja.md` say that
  `nginx-tests-nightly.yml` on `master` starts the nightly run, in place
  of the dispatches by hand until #887. The entry of #676 there says
  that `nginx-tests` runs only on "Run workflow", not on pull requests
  (#880); that entry and the list of the other workflows in both test
  READMEs say that `examples` and `zizmor` run on pull requests and on
  "Run workflow", not on pushes; and the row of #882 here drops "writes
  this entry". It was merged on 2026-11-28 at 19:08 JST as `d51072294`.
- [#889](https://github.com/matsumotory/ngx_mruby/pull/889) (`next`): `examples/start`
  gets a log handler, `log.rb`, that assigns the id of a request, the
  model and the upstream to nginx variables, and a `log_format` that
  writes them in the access log line of `/v1/responses` (the order of
  #770). The walkthrough (`examples/start/README.md` and
  `docs/ja/start/README.md`) reads that line for a routed and for a
  rejected request, and the first item of "What 3.0.0-alpha.3 gives you
  now" on the home pages links to it. With the same files, 2.7.15 leaves
  the three values empty. The entry of #672 in `docs/releases/v3.0.0.md`
  and `.ja.md` says what changed. It adds the row on Docker Desktop for
  Mac to the queue. It was merged on 2026-11-29 at 15:55 JST as
  `03e745417`.
- [#900](https://github.com/matsumotory/ngx_mruby/pull/900) (`master`): the check before the
  `v2.7.16` tag ("Before the tag" in `docs/releases/README.md`), from
  `v2.7.15`. It adds the missing entry of #893, the case
  `redirect_prefix_length.rb` and its port 18201, under "Build and test
  changes" of `docs/releases/v2.7.16.md` and `.ja.md`. Its body lists the
  pull requests of the range with the section of each entry and quotes
  the callgrind comparison of `v2.7.15` (`93b0fcfde`) with `f0db89962`:
  all 14 scenarios are `ok`, and the largest change is
  `proxy_stream_plain_50`, 54418 → 54270 Ir per request (-0.27%). Every
  cell of the build matrix ran on its head by the label `full-matrix`
  ([run 46351945200](https://github.com/matsumotory/ngx_mruby/actions/runs/46351945200),
  success). It was merged on 2026-11-30 at 13:28 JST as `6d6d2d265`,
  where `v2.7.16` is tagged.
- The check before the 3.0.0-alpha.4 tag, recorded here because it
  needed no pull request ("Before the tag" in `docs/releases/README.md`).
  The range is `v3.0.0-alpha.3` (`6c8e05ba6`) to `96d2dc9a9`.
  - The pull requests merged into `next`, with the section of
    `docs/releases/v3.0.0.md` and `.ja.md` that has their entry: #898
    ("New features" and "Build and test changes"); #890 ("Build and test
    changes"); #882, which completes the entry of #634, and #888, which
    updates those of #602 and #676, in the same section; #885, which adds
    the advisory to the body filter entry, and #889, which updates the
    entry of #672, under "Behavior changes: read before upgrading". #895
    and #897 (the site) and #896 (`test.yml`) need no entry.
  - #886 and #894 bring `master`: #891 and #893 ("Fixes" of
    `docs/releases/v2.7.16.md` and `.ja.md`), #892 ("Build and test
    changes" there), and the 2.7.15 fix (`docs/releases/v2.7.15.md` and
    `.ja.md`; `next` has the fix since `v3.0.0-alpha.3`). #883, #884 and
    #887 need no entry. The entries of #891, #892 and #893 are copied
    into `v3.0.0.md` and `.ja.md` before the 3.0.0 tag, not before a
    pre-release.
  - The English and the Japanese files have the same sections and the
    same entries in the same order: 80 under "Behavior changes", 9 under
    "New features", 6 under "Fixes", 70 under "Build and test changes"
    and 72 under "Upgrading". No entry was missing or different.
  - The callgrind comparison of `v3.0.0-alpha.3` with `96d2dc9a9` (`sh
    test/perf/compare.sh`, N=20000 WARMUP=2000, in an `ubuntu:22.04`
    container on an arm64 Mac; its table is in the release body): the 16
    scenarios that both builds have are `ok`, and the largest change of
    the number that is judged is `route_json_2k`, 97087 → 97849 Ir per
    request (+0.78%). The four `dict_*` scenarios are `n/a (base: unknown
    directive)`. The comparison with `v2.7.16` is in #901.
  - Every cell of the build matrix ran on `96d2dc9a9`
    ([run 46347372132](https://github.com/matsumotory/ngx_mruby/actions/runs/46347372132),
    `workflow_dispatch`): the 9 cells, `soak`, `files` and
    `ci-ok (manual)` passed (`perf` runs on pull requests only).
- [#901](https://github.com/matsumotory/ngx_mruby/pull/901) (`next`): merges `master`
  at `6d6d2d265` (#900) into `next`, records 2.7.16 and 3.0.0-alpha.4
  here, and moves the home pages to 3.0.0-alpha.4: the section on the
  newest pre-release of 3.0 reads
  `site/src/data/perf-v3.0.0-alpha.4.txt`, the comparison of
  `v3.0.0-alpha.4` with `v2.7.16` (15 of the 16 scenarios that both
  releases can run take fewer instructions per request; the output body
  filter +2.05%), its list starts with the shared dictionary, and the
  list of the planned parts leaves the dictionary out. The diagrams of the model API
  relay guide and the row on telemetry of the ledger of the uses no longer plan what
  `next` has. `check-cta-edges.mjs` reads the rim of a button that starts at
  half a CSS pixel, which the new height of the English home page brought
  about. It was merged on 2026-11-30 at 14:48 JST as `c64514fa1`.
- 2.7.17 (`master`, the fixes merged from the advisory's private fork as
  `407c42962`) and the same fixes on `next` (`2829bfdc3`, for
  3.0.0-alpha.5), both "Merge commit from fork" on 2026-12-01 at 14:19
  JST: `mruby_upstream_keepalive` no longer keeps a connection whose
  request body was not fully sent, passes `notify` on to the peer it
  wraps, replaces the two TLS session functions under the condition under
  which nginx declares them, and does not keep a TLS connection that a
  module built without SSL cannot shut down. The tests are
  `test/t/cases/upstream_keepalive_earlyresp.rb` and
  `upstream_keepalive_notify.rb`. The entries are three under "Behavior
  changes: read before upgrading" and two under "Fixes", in
  `docs/releases/v2.7.17.md` and `v3.0.0.md` and in their Japanese
  versions. The published advisory, of the first of these, is
  [GHSA-qq6c-wv62-6wjh](https://github.com/matsumotory/ngx_mruby/security/advisories/GHSA-qq6c-wv62-6wjh).
- The checks before the `v2.7.17` and the `v3.0.0-alpha.5` tags, recorded
  here because they needed no pull request ("Before the tag" in
  `docs/releases/README.md`).
  - Every cell of the build matrix ran on the tip that each base had
    before the fix was merged, by `workflow_dispatch`:
    `ba62ed133` of `master`
    ([run 46480981244](https://github.com/matsumotory/ngx_mruby/actions/runs/46480981244),
    success) and `c47d4279c` of `next`
    ([run 46480987977](https://github.com/matsumotory/ngx_mruby/actions/runs/46480987977),
    success).
  - The pull requests merged since `v2.7.16` (`6d6d2d265`): #903, #904 and
    #905, which change workflows only and need no entry. Since
    `v3.0.0-alpha.4` (`96d2dc9a9`): #899 ("New features" and "Build and
    test changes" of `docs/releases/v3.0.0.md` and `.ja.md`); #901, #902
    and #906 to #908 need no entry. The changes of
    `mruby_upstream_keepalive` carry their own entries in `v2.7.17.md` and
    `v3.0.0.md` and in their Japanese versions.
  - `v3.0.0.md` and `.ja.md` have the same number of entries: 83 under
    "Behavior changes", 10 under "New features", 8 under "Fixes", 74 under
    "Build and test changes" and 72 under "Upgrading"; `v2.7.17.md` and
    `.ja.md` have 3, none, 2, 3 and 3.
  - The callgrind comparison of `v3.0.0-alpha.4` with the tree of
    `v3.0.0-alpha.5` (its table is in the release body): the 20 scenarios
    that both builds have are `ok`, and the largest change is `file`, 12370
    → 12375 Ir per request without the GC and the missed constant lookups
    (+0.03%). The scenarios `peer_hook_*` and `first_byte_*` are `n/a
    (base: unknown directive)`. The comparison of `v3.0.0-alpha.5` with
    `v2.7.17` is in #909.
- [#910](https://github.com/matsumotory/ngx_mruby/pull/910) (`master`): links
  GHSA-qq6c-wv62-6wjh from the entry of the early-response fix in
  `docs/releases/v2.7.17.md` and `.ja.md`, and shortens its Japanese
  heading. It was merged on 2026-12-01 at 14:58 JST as `629a2b57b`.
- [#983](https://github.com/matsumotory/ngx_mruby/pull/983) (`next`, merged
  on 2026-12-10 at 20:09 JST as `26813890b`): merges `master` at `6d34a18e3` (#982) into `next`,
  as #975 did for `3d4b7f711`. The merge brings `docs/releases/v2.7.21.md`
  and `v2.7.21.ja.md`. `src/http/ngx_http_mruby_module.h` conflicted,
  where #982 set `MODULE_VERSION` to `2.7.21`: the merge keeps `3.0.0`, as
  "Who writes the entries, and when" in `docs/releases/README.md` asks,
  and the file is the same as on `next`. `test/t/cases/module_and_request.rb`
  compares `MODULE_VERSION` with the newest `docs/releases/vX.Y.Z.md`,
  which on the merged tree is `v3.0.0.md` (2.7.20, 2.7.21, 3.0.0 in its
  order). `test/ci/changes.sh` gives `docs` only and `build=none`.
- [#982](https://github.com/matsumotory/ngx_mruby/pull/982) (`master`,
  merged on 2026-12-10 at 19:47 JST as `6d34a18e3`): creates
  `docs/releases/v2.7.21.md` and its Japanese version, with "None." under
  "Behavior changes: read before upgrading", "New features" and "Fixes",
  and under "Build and test changes" the entry of #972 and #974 (the
  workflow `public-text` and the command that the author of every pull
  request runs before marking it ready), and sets `MODULE_VERSION` to
  `2.7.21` on `master`. Its push started, through `site-dispatch.yml`
  ([run 48528732778](https://github.com/matsumotory/ngx_mruby/actions/runs/48528732778),
  success), the run of `site.yml` on `next` that builds `/v2/` from the
  new `master`, with the pages of v2.7.21
  ([run 48528791530](https://github.com/matsumotory/ngx_mruby/actions/runs/48528791530): build, deploy and the check of the published site, all with success).
- [#980](https://github.com/matsumotory/ngx_mruby/pull/980) (`next`, merged
  on 2026-12-10 at 19:04 JST as `baf2e65f9`): removes `site/src/data/perf-v3.0.0-rc.1.txt`, its
  reader `site/scripts/lib/perf-report.mjs` (`HOME_PERF_REPORT`) and the
  assertions of `site/scripts/test-release-state.mjs` on them, which were
  the only reader left after the home page of 2026-12-08 ("Homepage
  direction adopted on 2026-12-08" in `docs/proposals/site.md`, item 4:
  measured comparisons stay in the release evidence and the guides).
  Step 8 of "The tarball and the images of a v3 release" in
  `docs/releases/README.md` and its Japanese version no longer ask the
  pull request after a v3 pre-release to replace the file, and
  `docs/proposals/site.md` says that the site keeps no perf report. That
  step was the only one that asked for a comparison of a pre-release
  with the newest 2.x release; #978 keeps the comparison of rc.1 with
  `v2.7.20`.
- [#979](https://github.com/matsumotory/ngx_mruby/pull/979) (`next`, merged
  on 2026-12-10 at 18:16 JST as `f67c27f39`): records `v3.0.0-rc.1` (above) and presents it on the
  home pages, as [#936](https://github.com/matsumotory/ngx_mruby/pull/936)
  did for `v3.0.0-beta.1`. In the block "v3 in development" of the home
  pages (`site/src/components/HomeV3.astro`), the sentences on
  prompt-cache accounting and on the body reader say that the pre-release
  has them, in place of the development branch; the link to the guide of
  the body reader stays. The guide of the body reader, in both languages,
  says that it can be tried since `v3.0.0-rc.1`, and the agent proxy guide
  names `v3.0.0-rc.1` as the release that its recipes run on.
  `site/src/data/perf-v3.0.0-rc.1.txt`, which `HOME_PERF_REPORT` named,
  replaced the comparison of beta.1 with `v2.7.19`: it held the header
  lines and the table of the comparison of `70c821a6e` with `v2.7.20`
  that #978 quoted (15 of the 16 scenarios that both releases can run
  take fewer instructions per request in total; the output body filter
  takes more, +2.83%; `sleep` and `stream_sleep` are `FAIL` in the
  judged column, accepted on 2026-12-10 under "Decisions"). No page
  showed it: the home page of 2026-12-08 keeps measured comparisons in
  the release evidence and the guides, and only `test-release-state.mjs`
  read the file. Step 8 of "The tarball and the images of a v3 release"
  in `docs/releases/README.md` and its Japanese version named that block
  and that file in place of the section on the newest pre-release and the
  paragraph of the parts, which the home page of 2026-12-08 no longer has.
  #980 removes the file, its reader and the sentence of step 8 that named
  the file.
  Step 3 of `docs/proposals/agent-kit.md`, the row of the agent kit under
  "Queue" and step 8 of section 6 of `docs/proposals/v3-plan.md` record
  the release.
- [#978](https://github.com/matsumotory/ngx_mruby/pull/978) (`next`, label
  `full-matrix`): the check of "Before the tag" in
  `docs/releases/README.md` before `v3.0.0-rc.1` (the row of rc.1 under
  "Queue"). It was merged on 2026-12-10 at 16:02 JST as `23c19fb0e`,
  where the tag `v3.0.0-rc.1` is.
- [#965](https://github.com/matsumotory/ngx_mruby/pull/965) (`next`,
  merged on 2026-12-09 at 15:16 JST as `a04f55b74`, wrote this entry): adds the case of the observability guide
  (`test/t/cases/guide_observability.rb`), which `test.sh` runs with
  `TEST_SH_OTEL=1` after it has built `ngx_otel_module` from
  nginx/nginx-otel at `e3b6c98` against the nginx of the run and started
  an OTLP receiver, the guide `docs/guides/observability.md` and its
  Japanese page, and the link from the home page. CI runs the case only in
  the runs of the full matrix, in the cell of nginx 1.30.8 with the
  dynamic module; it writes the decision of 2026-12-08 on that into
  `AGENTS.md`, `docs/test/README.md` and `test.yml`, and decision 2 of
  2026-12-07 (no `-otel` images) into Pillar D of the plan and the guide.
- [#964](https://github.com/matsumotory/ngx_mruby/pull/964) (`next`,
  merged on 2026-12-09 at 01:20 JST as `8ba42f606`, wrote this entry): adds `docs/proposals/agent-kit.md`, the proposal of
  the agent kit, and records the decisions of 2026-12-08 on the kit and on
  where the test of `ngx_otel_module` runs in CI, with a Queue row for the
  kit.
- [#963](https://github.com/matsumotory/ngx_mruby/pull/963) (`next`,
  merged on 2026-12-09 at 00:50 JST as `364e37e89`, wrote this entry): merges `master` at `1d4ecdb2b` (#957) into `next`.
  The two files of #957 under `.github/` already equal their copies on
  `next`. Conflicts: in `README.md`, the paragraph on what v3 changes keeps
  the wording of `next` and takes from `master` its sentence on the nginx
  versions that v2 builds with (1.28 and 1.26, and 1.24 only without
  stream), which `master` states since 4cd0aac1e and an earlier merge had
  left out; in `docs/releases/README.md`, "Image rebuilds" keeps the text
  of `next`, which links to the heading in the same file.
- [#962](https://github.com/matsumotory/ngx_mruby/pull/962) (`next`, wrote
  this entry): adds the certificate-lookup guide of 3.2 of the site
  proposal, a condition of `v3.0.0-rc.1`, in English and Japanese
  (`docs/guides/certificate-lookup.md`), with the sample that
  `test/t/cases/guides.rb` runs on port 18227
  (`test/conf/conf.d/86-guide-certificate.conf`): the server reads the
  PEM of two names in `mruby_server_context_handler_code`, and its
  handshake handler sets `certificate_data=` and `certificate_key_data=`
  for the SNI name; the case compares the subject of the certificate that
  four `openssl s_client` connections get. `test.sh` makes three more
  self-signed certificates for it. The guide says that v2 has the same
  handler, so the sample carries no development label, and that the
  handler must not be combined with variables in `ssl_certificate`.
  It was merged on 2026-12-09 at 00:25 JST as `3bf58d187`.
- [#961](https://github.com/matsumotory/ngx_mruby/pull/961) (`next`, wrote
  this entry): makes the steps of `examples/start` and
  `examples/check_example.py` hold on Docker Desktop for Mac (the Queue
  row, a condition of `v3.0.0-rc.1`). The Linux VM of Docker Desktop keeps
  what it read of a file of the bind mount for a moment after the file
  changes on the host: right after `sed -i.orig` or `mv`, a request could
  open the previous file (the old route, or after `mv` a file that no
  longer exists, an empty reply), and right after a write of another size
  into the same file, read it with the old size (a 500). Every edit and
  restore of a mounted script in `examples/start/README.md` and
  `docs/ja/start/README.md` is now followed by `sleep 1`, with one
  sentence that says why; the check does not change. It was merged on
  2026-12-08 at 22:56 JST as `3e65886c7`.
- [#958](https://github.com/matsumotory/ngx_mruby/pull/958) (`next`, wrote
  this entry): adds to the full `build` matrix of `.github/workflows/test.yml`
  the cell of nginx 1.31.10 with the static module and
  `--with-openssl-src` that builds OpenSSL 4.1.1, the newest release of
  4.x, installs it and builds it into nginx (the decision of 2026-12-07
  under "Decisions"). The matrix has the axis `OPENSSL_SRC_VERSION` with
  the one value `""`, so that the include that sets it makes a cell of its
  own; the other cells keep the 3.5.9 of the workflow's `env`. The four
  standard cells of a pull request do not change. The docs of the matrix,
  the install docs (3.5 tested and recommended) and the v3.0.0 release
  notes say so. It was merged on 2026-12-08 at 20:22 JST as `51c59b898`.
- [#957](https://github.com/matsumotory/ngx_mruby/pull/957) (`master`):
  states the OpenSSL requirement of v3 in the README as decided on
  2026-12-07 (3.0 or later, 3.5 tested and recommended, 1.1.1 dropped),
  and quotes the renamed heading "The tarball and the images of a v3
  release" in two comments of the image-rebuild workflow
  (`.github/scripts/image_rebuilds.sh`, `.github/workflows/image-rebuilds.yml`)
  and in `docs/releases/README.md`. It was merged on 2026-12-08 at 17:19
  JST as `1d4ecdb2b`; it reaches `next` with the merge of `master` in
  [#963](https://github.com/matsumotory/ngx_mruby/pull/963).
- [#951](https://github.com/matsumotory/ngx_mruby/pull/951) (`next`, merged
  on 2026-12-08 at 06:52 JST as `e95f5631c`, wrote this entry): merges `master` at `ec10e9fce`
  (#950 and #947) into `next`. One file conflicted: in
  `docs/class_and_method/README.md`, the `mruby_set_code` example keeps
  the paragraph on `mruby_variable` of `next` above it; in the script it
  takes `lookup_pass_for(backend_user)` from `master`, and writes the last
  line in the `pack("m0")` form of `next` with the double quotes of
  `master` (`next` had single quotes, which end the single-quoted argument
  of `mruby_set_code`). `set $backend_user foo;` of #950 replaces
  `set $backend_user = "foo"` of `next` without a conflict. The other
  changes of #950 to `docs/` were already on `next`; the merge brings the
  reworded Japanese headings of the 2.7.1, 2.7.2, 2.7.3, 2.7.6
  and 2.7.18 notes with an `<a id>` for each old anchor. The update of the
  CodeQL action of #947 is already on `next` through #948. The review
  found no must fix; its three should fix items, all in this file, were
  fixed before the merge.
- [#950](https://github.com/matsumotory/ngx_mruby/pull/950) (`master`): the
  2.x pages of the site (`/v2/`) that #949 found. It tags the fences of
  code in `docs/directives/README.md`, `docs/class_and_method/README.md`,
  `docs/DEVELOPMENT.md` and `docs/test/README.md` with their language,
  makes four Ruby blocks compile with the `mrbc` of 2.x, rewrites the
  nginx example of `mruby_set_code $auth` so that nginx loads it, and
  in the Japanese 2.7.1, 2.7.2, 2.7.3, 2.7.6 and 2.7.18 notes rewords the
  headings whose last line held one character, and names the section of
  the behavior changes as the template of `docs/releases/README.md` does,
  with an `<a id>` for each old anchor. It was merged on 2026-12-08 at 06:19 JST as
  `ec10e9fce`.
- [#947](https://github.com/matsumotory/ngx_mruby/pull/947) (`master`) and
  [#948](https://github.com/matsumotory/ngx_mruby/pull/948) (`next`):
  Dependabot's update of the pins of `github/codeql-action` to v4.39.5.
  #947 was merged on 2026-12-08 at 04:21 JST as `0fdfd966c`, #948 at
  04:22 JST as `7492fa08a`.
- [#949](https://github.com/matsumotory/ngx_mruby/pull/949) (`next`, merged
  on 2026-12-08 at 05:26 JST as `3c6b53777`): the follow-up of #946. It fixes the "should fix"
  items of the last check of #946 (the language of code fences in the
  reference and contributing pages, the result mark that broke inside a
  constant on phones, four sentences of the home page), writes the
  shared dictionary as "shared dict" in the Japanese texts with the
  explanation of `docs/ja/glossary.md`, links the diagrams of the
  agent-proxy guide by their sections, and gives the job that verifies
  the published site 25 minutes instead of 10.
- [#946](https://github.com/matsumotory/ngx_mruby/pull/946) (`next`, merged
  on 2026-12-08 at 04:02 JST as `27c596524`): the rebrand of the site. One palette of steel
  neutrals and a ruby accent, Schibsted Grotesk, flat surfaces, radii 0,
  4, 8 and 999 px, a short traced example in the first screen of the home
  pages, and `site/DESIGN.md` as the single source of the design rules
  (it replaces section 4 of `docs/proposals/site.md`); the checks of the
  site follow it (`contrast.py`, `check-design-md.mjs`, `check-styles.mjs`,
  `check-home.mjs` and others).
- [#945](https://github.com/matsumotory/ngx_mruby/pull/945) (`next`, merged
  on 2026-12-08 at 02:35 JST as `e033810af`): records the run of Claude Code 2.1.221 and Codex CLI
  0.174.0 through `examples/agent-proxy` against the Anthropic and OpenAI
  APIs on 2026-12-07, and makes the corrections that it showed. The
  example counts and prices the tokens of prompt caching of both APIs
  (`prices` with five kinds in `tables.rb`, in millionths of a dollar per
  million tokens; a model without them stops the workers at the start),
  clears `Accept-Encoding` so that the event filter reads the stream,
  logs nginx's `$request_id` when the client sends no `X-Request-Id`,
  sends the 529 of the Claude models to a third mock provider that takes
  the Messages API only, and lets a key carry its own credential for a
  provider. `test/soak/mock_llm.rb` gets opt-in headers for cache tokens
  and gzip, and `agent_reference.rb` six more requests (the expectation of
  the count of log lines becomes `25 + N`, with the owner's approval of
  2026-12-07). The shared image of `examples/start/Dockerfile` gets
  `--with-http_ssl_module`. The agent proxy guide leads with the reference
  proxy, has a section on the providers' terms, and its diagrams lose
  the legend and show the steps in their order; `AGENTS.md` "Presenting
  v3" asks for the check of a provider's terms and brand rules. The
  fixed proxy (its code at `7dd0231e9`) was run with both clients and
  curl against the real APIs on 2026-12-08, with the owner's permission
  for that run: every stream was read and charged, and the prompt-cache
  tokens were charged as the clients' own records show them. The owner
  approved on 2026-12-08 the two other changed expectations (the models
  of `trial` and the 529 fallback to provider `c`).
- [#944](https://github.com/matsumotory/ngx_mruby/pull/944) (`next`): merges
  `master` at `27d595924` (#943) into `next`. No file conflicted; the
  merge brings the two corrections of #943 to `docs/releases/v2.7.20.md`
  and `.ja.md`, and its entry records #943 and the release of 2.7.20. It
  was merged on 2026-12-07 at 22:52 JST as `9f38be6fb`.
- [#943](https://github.com/matsumotory/ngx_mruby/pull/943) (`master`): the
  check pull request of "Before the tag" (`docs/releases/README.md`) for
  2.7.20, from `v2.7.19` to `f58d07541`. In `docs/releases/v2.7.20.md`
  and `.ja.md` it writes the cited links of the Japanese notes as
  sentences, and says that CVE-2026-120993 affects only nginx 1.31.4 to
  1.31.8, not the 1.30 line. It was merged on 2026-12-07 at 22:23 JST as
  `27d595924`, where the tag `v2.7.20` is.
- [#942](https://github.com/matsumotory/ngx_mruby/pull/942) (`next`,
  label `full-matrix`): merges `master` at `f58d07541`
  (#941) into `next`. Five files conflicted. `.github/workflows/test.yml`
  keeps the matrix of `next` (two nginx lines, the `NDK_LINKED` cell, soak)
  with the versions moved to 1.31.10 and 1.30.8;
  `src/http/ngx_http_mruby_module.h` keeps `MODULE_VERSION` `3.0.0`;
  `docs/test/README.md` and `docs/releases/README.md` keep the text of
  `next` with the new versions; `docs/install/README.md` keeps the text of
  `next`. A commit of its own moves the documents that only `next` has
  (`AGENTS.md`, the testing guide, the build reference, the migration
  guide, the 3.0.0 release notes and their Japanese pages) from 1.31.8
  and 1.30.6 to 1.31.10 and 1.30.8, and the install walkthrough of `next`
  to `release-1.31.10` with a new validation record. Records of earlier
  runs keep their versions. `docs/releases/v3.0.0.md` gets no entry for
  the new nginx: the 2.7.20 notes record it, and "File names" in
  `docs/releases/README.md` copies it into `v3.0.0.md` only if 3.0.0 is
  tagged before 2.7.20, which did not happen. It was merged on 2026-12-07
  at 21:32 JST as `38641532c`.
- [#941](https://github.com/matsumotory/ngx_mruby/pull/941) (`master`): moves
  `nginx_version` from nginx 1.31.8 to 1.31.10 and the build matrix of
  `.github/workflows/test.yml` from 1.31.8 and 1.30.6 to 1.31.10 and
  1.30.8, for the vulnerabilities that nginx 1.31.9 and 1.31.10 (and
  1.30.7 and 1.30.8) fix, and opens `docs/releases/v2.7.20.md` and
  `.ja.md` with `MODULE_VERSION` 2.7.20. Its behavior change: nginx 1.31.9
  rejects a header line without a colon (also in a trailer under
  `proxy_pass_trailers on`) and a chunked request body with too much
  framing, which nginx 1.30.8 does not. It was merged on 2026-12-07 at
  18:33 JST as `f58d07541`.
- [#940](https://github.com/matsumotory/ngx_mruby/pull/940) (`next`): sorts
  "Queue" after a check of each row against the merged pull requests and
  the code, and records the four decisions of 2026-12-07 on what
  `v3.0.0-rc.1` waits for under "Decisions". It was merged on 2026-12-07
  at 16:45 JST as `b5166df5f`.
- [#939](https://github.com/matsumotory/ngx_mruby/pull/939) (`next`): the six readability problems of the site at
  402 px that the review of the screens of #934 found (inline names,
  wrapped code, the home table, the line height of code, the order of the
  guides, the use-case links), with the owner's four decisions of
  2026-12-07 under "Decisions"; its review asked for three must fix and
  eleven should fix items and its re-review for one must fix and five
  should fix items, which the branch takes, which the branch took. It was merged on
  2026-12-07 at 16:12 JST as `bd922b723`.
- [#938](https://github.com/matsumotory/ngx_mruby/pull/938) (`next`): merges `master` at `22ae1ec47` (#937) into `next`.
  `docs/releases/README.md` conflicted in the item of "Image rebuilds" on
  the read of the GHCR package: it keeps the text of `next`, which links
  to step 6 of "The tarball and the images of a 3.x release" in the same
  file, so the merge changes no file of `next` but this one. It was merged
  on 2026-12-07 at 02:35 JST as `b3794ed11`.
- [#937](https://github.com/matsumotory/ngx_mruby/pull/937) (`master`):
  corrects the item of "Image rebuilds" in `docs/releases/README.md` that
  said that the run on a machine fails until the GHCR package is public:
  the package was public from the first push of `v3.0.0-beta.1`, so the
  item says what #936 says on `next`, with a link to that section on
  `next`. It was merged on 2026-12-07 at 02:22 JST as `22ae1ec47`.
- [#936](https://github.com/matsumotory/ngx_mruby/pull/936) (`next`): records `v3.0.0-beta.1` (above) and presents it on
  the home pages, as #909 did for `v3.0.0-alpha.5`. The section on the
  newest pre-release (`V3Now.astro`) reads
  `site/src/data/perf-v3.0.0-beta.1.txt`, the table of the comparison of
  the head of #935 with `v2.7.19` that #935 quoted, in place of the
  comparison of alpha.5 with 2.7.17; 15 of the 16 scenarios that both
  releases can run take fewer instructions per request in total, and the
  output body filter takes more (+2.49%). Its capabilities are two lists,
  since one would have eight items and `docs/proposals/site.md` keeps a
  list to six: the three that beta.1 adds (`Nginx::Request#body_json`,
  `mruby_output_event_filter` and the reference agent proxy), each with
  its guide, and the five that the pre-releases up to alpha.5 changed. The
  paragraph of the parts on `next` (`PlannedUseCases.astro`) no longer
  lists those three, which are in beta.1, and names the part of step 7
  that is still a design (the non-blocking socket API with Redis). The
  lines that said that `body_json` and the event filter are in no
  pre-release (README.md and the two guides in both languages) and the
  first paragraph of the agent proxy guide name 3.0.0-beta.1. Steps 6 and
  8 of "The tarball and the images of a 3.x release" in
  `docs/releases/README.md` and its Japanese version follow what happened
  with beta.1 (above). It was merged on 2026-12-07 at 02:09 JST as
  `968753952`.
- [#935](https://github.com/matsumotory/ngx_mruby/pull/935) (`next`, label `full-matrix`): the check of "Before the tag"
  in `docs/releases/README.md` before `v3.0.0-beta.1`, the next
  pre-release (see "Decisions"). It compares every pull request merged
  into `next` since `v3.0.0-alpha.5`, #909 to #934, and the pull requests
  of `master` that the merges of `master` in #909, #913, #915, #923, #925
  and #928 brought (#903 to #905, #910, the fix of 2.7.17, #912, #914,
  the fix of 2.7.18, #921, #922, #924 and #927), with
  `docs/releases/v3.0.0.md` and `.ja.md`. Two entries were missing and are
  added in both files: under "Build and test changes", that of #927 (the
  daily rebuild of the images on `master`, which pushes the same tags with
  new digests); and under "Behavior changes", with a line in "Upgrading",
  that the two `RuntimeError`s that 2.7.18 added for `Nginx::Async` (a
  second operation from a handler that a subrequest resumed, and writing
  the response after a subrequest that follows a sleep) are not raised by
  3.0.0, which runs both sequences since #722; the review of the pull
  request found the second. Every entry under "Behavior changes" has each
  line of the template, and the two files have the same 87 entries in the
  same order. The migration guide had no
  item for five entries of "Behavior changes" (the three of
  `mruby_upstream_keepalive`, the body filter on the empty buffer at the
  end of a proxied response, and `Nginx::Async::HTTP.last_response` of
  #915); it adds them, and an item for the new entry, in English and in
  Japanese, so that the guide links all 87. It compares its head with
  `v3.0.0-alpha.5` and with `v2.7.19` under callgrind (the tables are in
  its body), and its comment holds the draft of the release body in
  English and in Japanese. The comparison with `v3.0.0-alpha.5` has no
  `WARN` or `FAIL`; the one with `v2.7.19`, which the home page shows
  after the tag, has `FAIL` in `sleep` (+6.25%) and `stream_sleep`
  (+5.56%) on the judged number, where mruby 3.3.0 of the base misses the
  constant cache and the subtraction makes the base smaller, as #909 had
  with 2.7.17 (`WARN` and `FAIL`). The owner accepted the two rows on
  2026-12-06 (see "Decisions"), and the pull request was marked ready.
  It was merged on 2026-12-07 at 00:20 JST as `30a43c357`, where the tag
  `v3.0.0-beta.1` is.
- [#934](https://github.com/matsumotory/ngx_mruby/pull/934) (`next`): explains each capability that only v3 has on
  its own, as decided on 2026-12-06 (see "Decisions"). The home
  page gets a section on the shared dictionary below the hero
  (`SharedDictHome.astro`), with the tested example of a daily limit per
  API key; the rate-limit guide gets the section with that example and
  when to use `limit_req` instead; seven guides in English and Japanese,
  each with an example that `test/t/cases/guides.rb` runs (ports 18214 to
  18219 and 18221 to 18226), explain the first-byte deadline, the access
  log with `Nginx::Request#store` and `mruby_variable`, `sub_request` in a
  content handler, the request headers of an upstream, the syntax of
  mruby 4.1, `Nginx::Request#body_json` and `mruby_output_event_filter`;
  the list of the newest pre-release on the home page links to the first
  five and has five items; the paragraph of the parts on `next` links to
  the guides of `body_json` and of the event filter, and to the guide of
  the reference implementation of the agent proxy. README.md lists the
  capabilities of v3, each with its guide, the shared dictionary first. AGENTS.md ("Presenting v3" and the review
  checklist) and "The GitHub release" in `docs/releases/README.md` ask for
  such an explanation with each new capability. It was merged on
  2026-12-06 at 22:13 JST as `8e1381c06`.
- [#933](https://github.com/matsumotory/ngx_mruby/pull/933) (`next`): adds the reference agent proxy of part (e) of step 7 of the
  plan, designed in
  [agent-proxy-example.md](proposals/archive/agent-proxy-example.md):
  `examples/agent-proxy/` (nginx and two mock providers in `compose.yaml`;
  keys, model allowlists, token and money budgets in a shared dictionary,
  usage read from the stream by the event filter and charged by the log
  handler, the credential and Host of each provider, a fallback on 529,
  `GET /v1/models`), run by the job `example (agent-proxy)` of `examples.yml`; the
  case `test/t/cases/agent_reference.rb` (the mode `agent_reference` of
  `_workers.rb`, ports 18180 and 18185, mocks on 12372 and 12373), which
  runs the files of the example with two workers and one provider on
  https; the perf and soak scenario `reference_stream_50`; and the
  sections of the guide on Claude Code, Codex and `ngx_otel_module`.
  Neither client has been run against the proxy. It was merged on
  2026-12-06 at 19:21 JST as `f345bb4e3`, which finishes part (e).
- [#932](https://github.com/matsumotory/ngx_mruby/pull/932) (`next`): brings
  this file up to date after the merge of #931: the heads, the entry of
  #931, the row of step 7 in "Queue", and a row for the conversion of
  `String#to_i` at the lower bound of a 64-bit integer. It was merged on
  2026-12-06 at 16:03 JST as `e3264b676`.
- [#931](https://github.com/matsumotory/ngx_mruby/pull/931) (`next`): adds the SSE event filter of part (b) of step 7 of the plan,
  designed in [sse-event-filter.md](proposals/archive/sse-event-filter.md):
  `mruby_output_event_filter` and `mruby_output_event_filter_code` with
  `events=` and `max_size=`, `Nginx::Filter::Event` with `#name`, `#data`
  and `#json`, and the variables `$mruby_event_count`, `$mruby_event_last`,
  `$mruby_event_first_time` and `$mruby_event_oversize`. The filter frames
  a `text/event-stream` response in C and runs Ruby once per listed event,
  and only reads: every byte goes on unchanged. It adds the case
  `test/t/cases/event_filter.rb` (ports 18208, 18209 and 18213), the perf
  scenarios `event_*` and `responses_event_filter_50`, and the soak
  scenarios `agent_event_filter` and `agent_event_oversize`. The C-side
  measures of named JSON fields and the count of the characters of text
  deltas stay in the plan's row (section 7 of the design says why). It was
  merged on 2026-12-06 at 15:31 JST as `d0444d22d`.
- [#930](https://github.com/matsumotory/ngx_mruby/pull/930) (`next`): adds `Nginx::Request#body_json`, the JSON body read of part
  (b) of step 7 of the plan, designed in
  [json-body-read.md](proposals/archive/json-body-read.md): one value of the
  JSON request body, read in C from memory or from nginx's temporary file,
  with `Nginx::JSONError` for an invalid body and for a repeated name of the
  path. It adds the perf scenarios `json_read_*` and the soak scenario
  `agent_json_read_file`. It was merged on 2026-12-06 at 11:55 JST as
  `947ffb5f9`.
- [#929](https://github.com/matsumotory/ngx_mruby/pull/929) (`next`): moves the proposals of the shared dictionary and of the
  upstream peer hook, parts (a) and (c) of step 7 of the plan, to
  `docs/proposals/archive/`, after each of their sections was checked
  against `src/`, `test/` and the reference documentation with its
  Japanese pages: everything shipped in #898 and #899, and the reference
  pages already had it. The references to the two files (the comments of
  two headers and of three test files, the plan and this file) point at
  the new paths; no code changes. It was merged on 2026-12-06 at 08:55 JST
  as `a53aa959f`.
- [#928](https://github.com/matsumotory/ngx_mruby/pull/928) (`next`): merges `master` at `c9c5c655d` (#927) into `next`.
  `docs/test/README.md` conflicted in the paragraph on the workflows that
  decide on their own when they run: it keeps the paragraph of `next` and
  adds the sentence on `image-rebuilds` after the one on `nginx-tests`,
  with the reason why it runs from `master`; `docs/ja/test/README.md` gets
  the same sentence. In `docs/releases/README.md`, the last paragraph of
  "The tarball and the images of a 3.x release", which still had the
  session start `images.yml` by hand for a rebuild, now links to "Image
  rebuilds", and that section links back for the steps of a release
  instead of repeating them; `docs/ja/releases/README.md` gets the same
  paragraph and the section "イメージの作り直し". The copy of
  `image-rebuilds.yml` on `next` does not run on the schedule, which runs
  only on the default branch; after v3 is promoted to `master`, both
  branches have the same file (section 5.2 of
  [the distribution proposal](proposals/archive/distribution.md)). It
  was merged on 2026-12-06 at 08:21 JST as `a7b9c3acf`.
- [#927](https://github.com/matsumotory/ngx_mruby/pull/927) (`master`):
  implements the pull request to `master` of section 12 of
  [the distribution proposal](proposals/archive/distribution.md):
  `.github/workflows/image-rebuilds.yml` with
  `.github/scripts/image_rebuilds.sh`, every day at 03:47 UTC (12:47 JST)
  and on "Run workflow" (a dry run unless the input `dispatch` is on), and
  "Image rebuilds" in `docs/releases/README.md`. Among the 3.x tags that
  have `images.yml`, it compares the images of the newest and of the newest
  without a pre-release part with the digests of the official nginx images,
  and starts `images.yml` on the tag for the cells whose base changed or
  whose image is missing; while the newest run of `images.yml` on one of
  the two tags failed, was cancelled or timed out, it fails and starts
  nothing. Decision 3 names only the newest 3.x tag; the second tag keeps
  the images behind `latest` and `stable` on the current base when a
  pre-release follows a release, which is what the decision is for. It
  adds no category `dist` to `test/ci/changes.sh` of `master`: `master` has
  no `dist/`, so the output would not change, and `test/ci/changes.sh`
  stays a different file on `master` and `next`. It was merged on
  2026-12-06 at 07:29 JST as `c9c5c655d`. "Run workflow" with the input
  `dispatch` off (its default) ran once on `master` at `c9c5c655d`
  ([run 47577252792](https://github.com/matsumotory/ngx_mruby/actions/runs/47577252792),
  success at 07:30 JST): the step "Compare the bases and start the
  rebuilds" printed `no 3.x tag has .github/workflows/images.yml: nothing
  to build (the newest 3.x tag: v3.0.0-alpha.5)` and started nothing. The
  first run on the schedule is due on 2026-12-06 at 12:47 JST.
- [#925](https://github.com/matsumotory/ngx_mruby/pull/925) (`next`): merges `master`
  at `409105d0b` (#924) into `next`. The paragraph of the vendored
  ngx_devel_kit under "Do not" in `AGENTS.md` conflicted; it keeps the facts
  of `next` (the bundled NDK is 0.3.4, and `docs/releases/v3.0.0.md`
  records the patch) and takes the two symptoms from `master`. The entry of
  #921 and #923 in `docs/releases/v3.0.0.md` and `.ja.md` and both
  migration guides describe both symptoms as the 2.7.19 notes do, and two
  sentences of the Japanese notes that were in parentheses are written
  outside them. It was merged on 2026-12-06 at 04:13 JST as `afaa8a24c`.
- [#924](https://github.com/matsumotory/ngx_mruby/pull/924) (`master`): the paragraph of the vendored
  ngx_devel_kit in `AGENTS.md` says that the NDK of `master` is 0.2.15 and
  that, without the end code, the worker ends or the request gets no
  response, depending on the memory layout; `docs/releases/v2.7.19.md` and
  `.ja.md` describe both symptoms before the fix: the worker ends with
  signal 11, or it stays alive and the connection closes after about 75
  seconds with no reply. It was merged on 2026-12-06 at 03:45 JST as
  `409105d0b`.
- [#923](https://github.com/matsumotory/ngx_mruby/pull/923) (`next`): merges `master`
  at `368086187` (#921, #922 and 2.7.19) into `next`. The vendored
  ngx_devel_kit of `next` (0.3.4) takes the change of #921 to
  `src/ndk_rewrite.c` and `src/ndk_rewrite.h` without a conflict, `AGENTS.md`
  gets the same exception under "Do not" and the port 18220 of
  `test/t/cases/ndk_complex_value_set.rb`, and `docs/releases/v3.0.0.md`
  and `.ja.md` and both migration guides get the entry of the change.
  Its body has the runs of the reviewer on nginx 1.31.3 and 1.30.4 as well,
  the evidence that the decision of 2026-12-04 asks for. It was merged on
  2026-12-06 at 03:21 JST as `d972d2314`.
- [#922](https://github.com/matsumotory/ngx_mruby/pull/922) (`master`): the
  check before the tag of 2.7.19, with corrections of the release notes
  (one or more extra arguments for `mruby_set_code`, and one or more
  interpolated arguments). It was merged on 2026-12-06 at 02:06 JST as
  `368086187`, the commit of the tag `v2.7.19`.
- [#921](https://github.com/matsumotory/ngx_mruby/pull/921) (`master`): the
  vendored ngx_devel_kit appends `ngx_http_script_complex_value_end_code` in
  `ndk_http_rewrite_value`, guarded by
  `NDK_HAVE_HTTP_SCRIPT_COMPLEX_VALUE_END_CODE` (nginx 1.30.4 and later
  1.30.x, 1.31.3 and later; not freenginx), with the test case on port
  18220, the release notes of 2.7.19 and the exception under "Do not" of
  `AGENTS.md`. It was merged on 2026-12-06 at 01:17 JST as `ebdf95833`.
- [#926](https://github.com/matsumotory/ngx_mruby/pull/926) (`next`):
  implements the pull request to `next` of section 12 of
  [the distribution proposal](proposals/archive/distribution.md), which it
  archives. It first checked the point of section 2.4 that the proposal had
  left unverified: on 2026-12-06, ngx_mruby with NDK loaded as a dynamic
  module (`ndk_http_module.so`) passed `nginx -t` and answered from
  `mruby_content_handler_code` and `mruby_set_code` in the official images
  of nginx 1.31.10 and 1.30.8, on Debian and Alpine (arm64). It adds
  `dist/` (the Dockerfile on the official nginx images, the script of the
  source tarball with the gems of the lock and hiredis inside, the check of
  an image, the SBOM additions), the workflows `images.yml` and
  `tarball.yml`, whose jobs that publish have the write permissions and do
  not run on `pull_request`, NDK as a dynamic module in the dynamic cell of
  `test.sh` (the make variable `NDK_CONFIG_ADD_MODULE_OPT_NAME`), the
  category `dist` of `test/ci/changes.sh`, "Installing the image" and
  "Building from the source tarball" in the install guide, "Images and the
  source tarball" in `docs/test/README.md`, the release steps of "The
  tarball and the images of a 3.x release" in `docs/releases/README.md`,
  and the entry under "Build and test changes" of the 3.0.0 notes. It was
  merged on 2026-12-06 at 06:43 JST as `23d3bef9b`. Right after the merge,
  `tarball.yml` ran once on `next` without the input `release`
  ([run 47572872400](https://github.com/matsumotory/ngx_mruby/actions/runs/47572872400),
  success; the job `attach` skipped), so the dispatch of the workflow is
  known to be accepted before a draft release waits for it.
- [#920](https://github.com/matsumotory/ngx_mruby/pull/920) (`next`): adds
  [the proposal for the distribution](proposals/archive/distribution.md), the design of
  step 5 of section 6 of the plan (Pillar D): images on GHCR built on the
  official nginx images, which carry the modules for their nginx version, a
  source tarball on each 3.x release, attestations and Immutable Releases. Its
  section 11 records the seven decisions of 2026-12-03 and 2026-12-04, which
  "Decisions" below has too. It also brought this file to the state after the
  merge of #919. It was merged on 2026-12-04 at 12:53 JST as `f5550c58f`.
- [#919](https://github.com/matsumotory/ngx_mruby/pull/919) (`next`): the Japanese migration guide says in step 2
  what the English one says since #917: 4.1.0 differs from 4.1.0-rc2 only in
  its version string, release date and documentation. It also brought this file
  to the state after the merge of #917. It was merged on 2026-12-03 at 19:53 JST
  as `090f45dd7`.
- [#917](https://github.com/matsumotory/ngx_mruby/pull/917) (`next`): moves the bundled mruby
  from 4.1.0-rc2 to 4.1.0, the tag `4.1.0` of mruby (commit `ee059445af5f`,
  2026-12-02): the subtree merge, the Prism sources again (the same ruby/prism
  commit as 4.1.0-rc2), and the release notes, install guide, migration guide
  and plan. mruby changed only `include/mruby/version.h` and its
  documentation between the two tags. It was merged on 2026-12-03 at 19:30 JST
  as `d16e9e24b`.
- [#918](https://github.com/matsumotory/ngx_mruby/pull/918) (`next`): wrote the
  decision of 2026-12-03 on the order inside step 7 of section 6 of the plan
  and the condition of `v3.0.0-rc.1` for the agent proxy (item 16 of
  section 7 of `docs/proposals/v3-plan.md`, the row of "Decisions" below),
  and the Queue rows of step 7 and of step 5. It was merged on 2026-12-03
  at 18:21 JST as `c6829c803`.
- [#916](https://github.com/matsumotory/ngx_mruby/pull/916) (`next`): brought this file to the
  state after the merge of #915: the time of the state, the head of `next`,
  the open pull request and the entry of #915. It was merged on 2026-12-03
  at 17:48 JST as `45a931c5f`.
- [#915](https://github.com/matsumotory/ngx_mruby/pull/915) (`next`): merges `master`
  at `f7466c1f7` (2.7.18 and #914) into `next`, and sets the response of
  `Nginx::Async::HTTP.last_response` on every subrequest of `next`, as
  2.7.18 does (the entry under "Behavior changes" of
  `docs/releases/v3.0.0.md` and `.ja.md`). The two `RuntimeError`s of 2.7.18
  for an asynchronous operation after a subrequest resumed a handler stay on
  2.x: `next` runs those sequences, and `test/t/cases/async_nested_reentry.rb`
  and `async_sleep_subrequest.rb` check that on `next`. It was merged on
  2026-12-03 at 17:22 JST as `630b4d411`.
- [#914](https://github.com/matsumotory/ngx_mruby/pull/914) (`master`): links
  GHSA-hxjh-2qj6-5xc7 from the three entries of `docs/releases/v2.7.18.md`
  and `.ja.md`. It was merged on 2026-12-03 at 03:14 JST as `f7466c1f7`.
- The fix for 2.7.18 (`master`, merged from the advisory's private fork on
  2026-12-03 at 01:20 JST as `e95707f99`): a second
  `Nginx::Async::HTTP.sub_request` or `Nginx::Async.sleep` from a handler
  that a subrequest resumed, and writing the response after a subrequest
  that follows `Nginx::Async.sleep`, raise a `RuntimeError`; and
  `Nginx::Async::HTTP.last_response` reports the status, an empty body and
  the headers of a subrequest that ended before a response header. The
  three behavior changes of `docs/releases/v2.7.18.md` describe them.
- [#913](https://github.com/matsumotory/ngx_mruby/pull/913) (`next`): merges `master`
  at `ca0dcb7b9` (#912) into `next` and records #909, #911 and #912. It has no
  conflict. It was merged on 2026-12-01 at 17:53 JST as `435179bd5`.
- [#912](https://github.com/matsumotory/ngx_mruby/pull/912) (`master`): the download of the OpenSSL
  source in `test.yml` has four retries on any error and an upper bound of 120
  seconds for each attempt, as the download of `test/auto_ssl/deps.sh` has
  since #883. The cell of nginx 1.28.3 of the run of the tag `v2.7.17`
  ([46582244580](https://github.com/matsumotory/ngx_mruby/actions/runs/46582244580)) failed in
  it and passed when it was rerun. It was merged on 2026-12-01 at 17:28 JST as
  `ca0dcb7b9`.
- [#911](https://github.com/matsumotory/ngx_mruby/pull/911) (`next`): the run of `test.yml` under
  valgrind that `valgrind-nightly.yml` started on `next` on 2026-12-01 at 03:30 JST
  ([46484983771](https://github.com/matsumotory/ngx_mruby/actions/runs/46484983771)) failed in the four
  cells that build OpenSSL from source, with "Source and destination overlap
  in memcpy_chk" in mruby's `mrb_float_to_str()`. The call is a `memmove`, so
  it is valgrind that takes it for a `memcpy`; `test/valgrind.supp` has an
  entry for it. Every cell of a run of `test.yml` under valgrind on the
  branch, started by hand ([46601155121](https://github.com/matsumotory/ngx_mruby/actions/runs/46601155121)) passed. It was
  merged on 2026-12-01 at 17:06 JST as `40296f08c`.
- [#909](https://github.com/matsumotory/ngx_mruby/pull/909) (`next`): merges `master`
  at `407c42962` (2.7.17) and at `629a2b57b` (#910) into `next`, which
  brings the release notes `v2.7.17.md` and `.ja.md`; `next` has the fixes since the
  merge from the advisory's private fork, and the workflow updates of #903 to #905 since
  #906 to #908. It links the advisory from the
  entry in `docs/releases/v3.0.0.md` and `.ja.md`, records 2.7.17 and 3.0.0-alpha.5 here and moves the home pages to
  3.0.0-alpha.5: the section on the newest pre-release of 3.0 reads
  `site/src/data/perf-v3.0.0-alpha.5.txt`, the comparison of
  `v3.0.0-alpha.5` with `v2.7.17` (15 of the 16 scenarios that both
  releases can run take fewer instructions per request; the output body
  filter +1.82%; in the judged column `stream_sleep` is `FAIL` (+5.50%) and
  `sleep` `WARN` (+4.99%), where the comparisons of the three pre-releases before
  had `FAIL` on both (mruby 3.3 of 2.x misses the constant cache in these two scenarios and
  mruby 4.1 does not), while their totals fall by 4.98% and 3.58%), its list has the first-byte
  deadline after the shared dictionary, and the list of the planned parts
  leaves the deadline out. The list has six items at most, so the item on
  headers and the one on mistakes that raise are one. It was merged on
  2026-12-01 at 15:34 JST as `a61afcb1b`.
- The check before the 2.7.10 tag, recorded here because it needed no
  pull request ("Before the tag" in `docs/releases/README.md`): the
  release notes `v2.7.10.md` and `.ja.md` list under "Fixes" #827, #829
  and the fix of a shared file handler recompiled by a location without
  `mruby_cache` (below), with their tests under "Build and test
  changes"; #824 changes documentation only. The callgrind comparison of
  `v2.7.9` with the tree of `dd147ab83` has all 14 scenarios `ok`; the
  largest change is `ruby_call_10`, from 36203 to 36214 Ir per request
  without GC (+11, +0.03%). The two commits of that fix were merged into
  `master` as `8bfe5f987` without a pull request that runs CI, so the
  whole build matrix ran on `master` at `8bfe5f987` after the merge and
  before the tag
  ([run 43831182947](https://github.com/matsumotory/ngx_mruby/actions/runs/43831182947),
  `gh workflow run test.yml --ref master`): 17 cells and
  `ci-ok (manual)` passed, and the step "Check the valgrind reports" of
  `build (1.31.8)` passed with `ERROR SUMMARY: 0 errors from 0 contexts`.
  The release was published after that run.
- [#829](https://github.com/matsumotory/ngx_mruby/pull/829) (`master`,
  for 2.7.10): a location with `mruby_add_handler on` and `mruby_cache on`
  ended the worker on a request to a script under it, because the code
  that `mruby_add_handler` makes from the request path on every request
  ran as cached and reached the fiber without a compiled proc. The content
  handler now runs that code as not cached. Its test is
  `test/t/cases/add_handler_cache.rb` (port 18120).
- `8bfe5f987` (`master`, for 2.7.10; `ecf876042` and `dd147ab83`): a
  file-based mruby handler shared by locations with different
  `mruby_cache` settings (a server-level handler without the `cache`
  keyword, inherited by a location with `mruby_cache on` and one without)
  keeps its recompiled proc valid for the location that caches it;
  before, that location could run a proc that was no longer valid.
  `master` keeps the recompiled proc with `mrb_gc_register`. Its test is
  `test/t/cases/shared_handler_cache.rb` (port 18121).
- #830 brings both to `next`. The change of #829 to the content handler
  merges as on `master`. For the shared handler, `next` keeps its own
  code: since #825, `ngx_mrb_code_reload` in
  `src/common/ngx_mruby_code.c` puts a recompiled proc in the GC root
  slot of its code, so the change of `master` to
  `ngx_http_mruby_state_reinit_from_file` and `ngx_mrb_code_t`, which are
  not on `next`, is not brought in; the test of `master` comes to `next`
  and runs on `next`'s code. `MODULE_VERSION` of `next` stays `3.0.0`.
- The advisory
  [GHSA-2hc3-r8g9-9f9x](https://github.com/matsumotory/ngx_mruby/security/advisories/GHSA-2hc3-r8g9-9f9x)
  (Low, 2.7.9 and earlier, patched in 2.7.10) was published on 2026-11-16
  at 18:14 JST. It is the shared file handler above, fixed on `master` by
  `8bfe5f987`; on `next`, the GC root slot of #825 keeps the recompiled
  proc, as the previous item says.
  [#831](https://github.com/matsumotory/ngx_mruby/pull/831) (`master`,
  documentation) links it in the two entries of `docs/releases/v2.7.10.md`
  and `.ja.md` on that fix, and on 2026-11-16 at 18:48 JST the English and
  the Japanese parts of the text of the GitHub release v2.7.10 got the same
  reference. #830 brings the two files to `next`.
- [#825](https://github.com/matsumotory/ngx_mruby/pull/825) (`next`,
  merged on 2026-11-16 at 18:03 JST) moves the code of a directive (`ngx_mrb_code_t`), its
  compile and the reload of a handler file without `cache`, which the http
  and the stream modules had as two copies, into
  `src/common/ngx_mruby_code.{h,c}`, the row of section 2.6 of
  [the proposal for the rest of the core before alpha.1](proposals/archive/core-alpha1.md).
  The compiled proc is kept in a slot of the GC root holder until the
  `mrb_state` is closed, and a reload replaces it there. No behavior changes.
  Its test is `test/t/cases/code_reload.rb` (port 18125).
- [#826](https://github.com/matsumotory/ngx_mruby/pull/826) (`next`,
  merged on 2026-11-16 at 13:52 JST): the execution context and the
  phases of the Ruby API, the row of section 2.1 of
  [the proposal for the rest of the core before alpha.1](proposals/archive/core-alpha1.md).
- [#832](https://github.com/matsumotory/ngx_mruby/pull/832) (`next`):
  `Nginx::Request#store`, the Hash of a request that every handler and
  filter of the request gets and that stays after an internal redirect,
  the row "Per-request store" of section 2.1 of
  [the proposal for the rest of the core before alpha.1](proposals/archive/core-alpha1.md).
  Its test is `test/t/cases/request_store.rb` (port 18094).
- [#834](https://github.com/matsumotory/ngx_mruby/pull/834) (`next`,
  merged on 2026-11-17 at 01:23 JST as `5b65b1277`): the
  directive table and one duplicate check, the row of section 2.5 of
  [the proposal for the rest of the core before alpha.1](proposals/archive/core-alpha1.md).
  The directives with Ruby code of each module are rows of an X-macro
  table, and `ngx_mrb_code_set` sets the code of every such directive of
  both modules. Behavior change: `nginx -t` refuses a stream hook given
  twice in one context (decision 4). Its test is
  `test/t/cases/stream_duplicate_hooks.rb` (`nginx -t` only, port 12398).
- [#835](https://github.com/matsumotory/ngx_mruby/pull/835) (`next`,
  merged on 2026-11-17 at 04:25 JST as `a739bda78`): the
  filter handlers, the row of section 2.4 of
  [the proposal for the rest of the core before alpha.1](proposals/archive/core-alpha1.md).
  The header filter handler has the type of nginx's header filters, the
  merge of the location configuration copies the filter handlers with
  their code, and postconfiguration adds only the phase handlers that a
  directive uses. Behavior change: an output filter given at `http` or
  `server` level, or in a location, runs in the locations below it. Its
  test is `test/t/cases/filter_inherit.rb` (port 18108).
- [#836](https://github.com/matsumotory/ngx_mruby/pull/836) (`next`,
  merged on 2026-11-17 at 02:27 JST as `558a2c3a8`): the check
  of the published site after a deploy (`site/scripts/screenshots-live.mjs`
  in the `verify-live` job of `site.yml`) checks a browser context again,
  once, when its only errors are 5xx answers of ngx.mruby.org, after the
  URLs answer 200 (at most 240 seconds in a run). From 2026-10-29 to
  2026-11-16, 8 of the 14 failed or re-run runs of `site.yml` on `next`
  failed on such a 503 alone. Its test is
  `site/scripts/test-screenshots-live.mjs`, in `npm run check:ci`.
- [#843](https://github.com/matsumotory/ngx_mruby/pull/843) into `master`
  as `4e6494d1c` on 2026-11-17 at 04:02 JST, and
  [#844](https://github.com/matsumotory/ngx_mruby/pull/844) into `next`
  as `89c61e3d2` on 2026-11-17 at 04:38 JST:
  github/codeql-action 4.39.3 for `init`, `analyze` and
  `upload-sarif` together, and a Dependabot group that updates these
  steps in one PR per branch.
- [#847](https://github.com/matsumotory/ngx_mruby/pull/847) (`next`,
  merged on 2026-11-17 at 06:48 JST as `f9ea754a5`): in a location with an mruby header filter and no body
  filter, ngx_mruby no longer sets `r->filter_need_in_memory`, so nginx
  no longer reads the files of the responses there into memory before it
  sends them. Since #835, a header filter given at `http` or `server`
  level runs in every location below it, so one such filter made nginx
  read every static file of the server into memory (the note of the
  review of #835). With `sendfile on`, nginx sent such a file with
  `sendfile` already, from the memory buffers that kept its position.
  Behavior change: such a location no longer reads the files of its
  responses into the buffers of `output_buffers`. Its test is
  `test/t/cases/filter_sendfile.rb`, with the mode `http_sendfile` of the
  second nginx of `test/t/cases/_second_instance.rb` (port 18116). It
  replaces [#846](https://github.com/matsumotory/ngx_mruby/pull/846),
  closed, whose regression test passed before the fix.
- [#848](https://github.com/matsumotory/ngx_mruby/pull/848) (`next`,
  merged on 2026-11-17 at 16:16 JST as `b2c312f50`): a HEAD request to a location with an mruby header
  filter and no body filter, or to a location with an mruby body filter
  whose response has no `Content-Length`, no longer closes its
  connection after the header. Both paths returned `NGX_ERROR` when
  nginx had set `r->header_only` for the HEAD response, and nginx closed
  the connection that the header kept alive; since #835, a header filter
  at `http` or `server` level put every HEAD request of the server on
  the first path. They now return the result of sending the header, as
  the known-length body filter path does. Behavior change, `next` only;
  the fix of the known-length path is on `master` as well (2.7.5). Its
  test is `test/t/cases/head_header_filter.rb` (port 18112).
- [#849](https://github.com/matsumotory/ngx_mruby/pull/849) (`next`,
  merged on 2026-11-17 at 17:52 JST as `e9c214de2`): a 204 or 304 response that passes an mruby output
  header or body filter, such as the 304 of a conditional GET of a
  static file or `return 204;`, no longer closes its connection after
  the header. The three places that pass the header on
  (`ngx_http_mruby_header_filter_send`, the branch of
  `ngx_http_mruby_body_filter` for a response without a length, and
  `ngx_mrb_finalize_body_filter`) returned `NGX_ERROR` when nginx had set
  `r->header_only` for a request other than HEAD; they now return the
  result of sending the header for every method and pass no body on;
  the branch without a length marks the dropped buffers as sent, so that
  the copy filter can read the rest of a file larger than
  `output_buffers` instead of waiting for `send_timeout` (also for HEAD
  since #848). Since #835, a header filter at `http` or `server` level put every
  conditional GET of a static file that nginx answered with 304 on the
  first place. Behavior change, `next` only. Its test is
  `test/t/cases/header_only_keepalive.rb` (port 18112).
- The advisory
  [GHSA-8j8w-mcp5-xp3h](https://github.com/matsumotory/ngx_mruby/security/advisories/GHSA-8j8w-mcp5-xp3h)
  (Low, patched in 2.7.8) was published on 2026-11-15 at 15:39
  JST. [#817](https://github.com/matsumotory/ngx_mruby/pull/817)
  (documentation of `master`) links it in the entry of `Nginx.redirect`
  of `docs/releases/v2.7.8.md` and `.ja.md`, and makes line 23 of
  `docs/releases/v2.7.7.ja.md` use the word アドバイザリ. The texts of the
  GitHub releases carry the same changes: the release v2.7.8 links the
  advisory in English and in Japanese, and the Japanese part of the
  release v2.7.7 uses アドバイザリ. #818 brought the three files to
  `next`.
- [#816](https://github.com/matsumotory/ngx_mruby/pull/816) (`master`,
  for 2.7.9): `Nginx::Upstream#keepalive_cache`, `#keepalive_cache=`,
  `#server` and `#server=`, and `Nginx::Stream::Connection#upstream_server`
  and `#upstream_server=` raise `ArgumentError` on an object that holds no
  upstream (one created with `allocate`, or one whose `initialize`
  raised); up to 2.7.8 they returned `nil` or ended the worker process.
  `initialize` keeps the context only when it found the upstream and its
  server. The case is `test/t/cases/upstream_uninitialized.rb` with
  `test/conf/conf.d/97-upstream-uninitialized.conf` (port 18093) and
  `test/conf/conf.d/stream/53-upstream-uninitialized.conf` (port 12397),
  the same ports on both branches. On `next`, the case builds the expected
  text of the exception with `ArgumentError#inspect` of the runner, as
  `argument_types.rb` does, because mruby 4.1 shows an exception as
  `#<ArgumentError: message>`. The entries are in
  `docs/releases/v2.7.9.md` and `.ja.md`, which #816 created. 2.7.9 is
  released (above).
- [#819](https://github.com/matsumotory/ngx_mruby/pull/819) (`master`,
  for 2.7.9; tests and documentation, no file under `src/`):
  `upstream_uninitialized.rb` also calls the upstream methods on copies
  made with `dup` and `clone` of an object that `.new` returned, on the
  servers of ports 18093 and 12397: they raise `ArgumentError`, and the
  original keeps its upstream. The entries of #816 in
  `docs/releases/v2.7.9.md` and `.ja.md` and the sections of
  `Nginx::Upstream.new` and `Nginx::Stream::Connection.new` in
  `docs/class_and_method/README.md` name the copies. On `master`, the
  server of `argument_types.rb` moved from port 18200 to 18092 (its port on
  `next`), and `worker_connections` of `test/conf/nginx.conf` is 1024, as
  on `next`. "Writing tests" of AGENTS.md and `docs/test/README.md` say
  that a new case takes a port that is free on both branches (`git grep`
  on `origin/master` and `origin/next`), from 18080 to 18199 for HTTP and
  from 12345 to 12399 for stream, ports below 18110 included; #820 brought
  the rule to `next`, where it replaced the ranges 18110-18199 and
  12353-12399 of those texts and of `docs/ja/test/README.md`.
- [#822](https://github.com/matsumotory/ngx_mruby/pull/822) (`master`,
  for 2.7.9): `MODULE_VERSION` in `src/http/ngx_http_mruby_module.h`, which
  `Nginx.module_version` returns and the `mechanism enabled` line of
  `error.log` shows, is `2.7.9` instead of `2.7.1`; 2.7.2 to 2.7.8 gave
  `2.7.1`. A new assertion of `test/t/cases/module_and_request.rb` fails
  when the value differs from the newest `docs/releases/vX.Y.Z.md`, and
  `docs/releases/README.md` says that the pull request that creates that
  file sets the value, and that "Before the tag" checks it. The entries
  are in `docs/releases/v2.7.9.md` and `.ja.md`. On `next`, where the
  newest file is `v3.0.0.md`, #823 set the value to `3.0.0` and added the
  entry of that value to `docs/releases/v3.0.0.md` and `.ja.md`, and
  `docs/ja/releases/README.md` got the two passages of #822. 2.7.9, the
  release of #822, is published (above).
- [#824](https://github.com/matsumotory/ngx_mruby/pull/824) (`master`,
  documentation): `docs/install/README.md` and `README.md` of `master` say
  that the stream module of 2.x needs nginx 1.25.5 or later since v2.7.0,
  and how to build 2.x with nginx 1.24 without `--with-stream`. On `next`,
  #828 keeps the text of `next`: the install guide of `next` is for 3.x,
  which supports nginx 1.30 and 1.31 and stops with nginx 1.24 also
  without `--with-stream`, and its "Prerequisites" already say what 2.x
  does with nginx 1.24; the section of `README.md` that #824 edits is not
  on `next`.
- [#827](https://github.com/matsumotory/ngx_mruby/pull/827) (`master`,
  for 2.7.10): an SSI page that includes, after another include, a
  location with an mruby body filter whose body was written with
  `Nginx.rputs` or `Nginx.echo` gets its whole response; before, the
  response stopped until `send_timeout`. `ngx_mrb_finalize_rputs` and the
  body filter keep a context for a subrequest whose output nginx holds in
  `r->postponed`. The cases are three more pages of
  `test/conf/conf.d/91-ssi-body-filter.conf` in
  `test/t/cases/ssi_body_filter.rb`; the notes are in
  `docs/releases/v2.7.10.md` and `.ja.md` (under "Fixes"; no behavior
  change), and `docs/directives/README.md` has a paragraph on SSI
  includes. `MODULE_VERSION` of `master` is `2.7.10`; on `next` it stays
  `3.0.0`. #828 brought the fix to `next`, with the same condition in both
  places of `src/http/`.
- The check before the 2.7.9 tag, recorded here because it needed no
  pull request ("Before the tag" in `docs/releases/README.md`): the pull
  requests merged into `master` from `v2.7.8` (`976015c48`) to
  `a7800d865` are [#817](https://github.com/matsumotory/ngx_mruby/pull/817),
  [#816](https://github.com/matsumotory/ngx_mruby/pull/816),
  [#819](https://github.com/matsumotory/ngx_mruby/pull/819) and
  [#822](https://github.com/matsumotory/ngx_mruby/pull/822). #816 has its
  entries under "Behavior changes", "Fixes" and "Build and test changes" in
  `v2.7.9.md` and `.ja.md`; #819 adds the copies made with `dup` and
  `clone` to the "Behavior changes" and "Fixes" entries of #816, and has
  its own entries under "Build and test changes"; #822 has its entries
  under "Behavior changes", "Build and test changes" and "Upgrading"; #817
  changes the notes of 2.7.7 and 2.7.8 only and needs no entry. The first
  check, on `8f204e061`, found two points, which #822 corrected: a line of
  `v2.7.9.ja.md` with parentheses around words that are not identifiers,
  and `MODULE_VERSION` in `src/http/ngx_http_mruby_module.h`, which was
  still `2.7.1`. The check was repeated on `a7800d865`: every "Behavior
  changes" entry has every line of the template, the two files have the
  same sections and entries in the same order and say the same, and
  `MODULE_VERSION` is `2.7.9`, the version of the tag. Nothing else needed
  a correction, so no check pull request was opened. The callgrind
  comparison of `v2.7.8` with `a7800d865` has all 14 scenarios `ok`; the
  largest change is `sleep`, from 15138 to 15139 Ir per request without
  GC (+1, +0.01%), and no other scenario changes by more than 1 Ir. The
  whole build matrix ran on the public `master` at `a7800d865` before the
  tag ([run 43725196090](https://github.com/matsumotory/ngx_mruby/actions/runs/43725196090),
  `gh workflow run test.yml --ref master`): 17 cells and `ci-ok (manual)`
  passed, and the step "Check the valgrind reports" of the cell under
  valgrind (`build (1.31.8)`) passed with `ERROR SUMMARY: 0 errors from 0
  contexts`.
- The check before the 2.7.8 tag, recorded here because it needed no
  pull request ("Before the tag" in `docs/releases/README.md`): the pull
  requests merged into `master` from `v2.7.7` (`f736bae0c`) to
  `976015c48` are [#811](https://github.com/matsumotory/ngx_mruby/pull/811),
  [#812](https://github.com/matsumotory/ngx_mruby/pull/812),
  [#814](https://github.com/matsumotory/ngx_mruby/pull/814) and
  [#813](https://github.com/matsumotory/ngx_mruby/pull/813). #813 has its
  entries under "Behavior changes", "Fixes" and "Build and test changes" in
  `v2.7.8.md` and `.ja.md`; #811, #812 and #814 change documentation only
  and need no entry. The two files were compared, and nothing needed a
  correction, so no check pull request was opened. The callgrind
  comparison of `v2.7.7` with `976015c48` has all 14 scenarios `ok`; the
  largest change is `proxy_stream_plain_50`, a scenario that runs no Ruby
  code, from 54311 to 54379 Ir per request without GC (+68, +0.13%). The
  whole build matrix ran on the public `master` at `976015c48` before the
  tag ([run 43678321490](https://github.com/matsumotory/ngx_mruby/actions/runs/43678321490),
  `gh workflow run test.yml --ref master`): 17 cells passed.
- [#812](https://github.com/matsumotory/ngx_mruby/pull/812) and
  [#814](https://github.com/matsumotory/ngx_mruby/pull/814) (documentation
  of `master`) add to the release procedure what the 2.7.7 release showed
  ("Before the tag", "The GitHub release" and "Security fixes" in
  `docs/releases/README.md`, `AGENTS.md`, `docs/test/README.md` and the PR
  template): the check before the tag opens a pull request only when
  something needs a correction, and is otherwise recorded in this file;
  every cell of the build matrix runs on the tip of the base before the
  tag; the session starts `site.yml` on `next` right after the release and
  checks the home page; the commit messages, test names and comments of a
  fix in an advisory's private fork are neutral and name no advisory id;
  the private pull request checks the release notes it changes as 3.x
  pages, in a local commit of a checkout of `next` (#814), and runs the
  suite on the oldest nginx of the matrix with the static module and on
  the nginx of the dynamic cell; and the session checks the patched
  versions and the text of an advisory draft against the release before
  the advisory is published. On `master`, a pull request with `build`
  `standard` or `full` also runs the suite with the static module on the
  oldest nginx of the matrix (1.26.3), which its four cells do not run.
  `next` does not take that rule: its oldest nginx, 1.30.6, is the nginx
  of the dynamic standard cell. The merge of `master` into `next` writes
  the rest into `next`'s documents and their Japanese pages.
- [#813](https://github.com/matsumotory/ngx_mruby/pull/813) (`master`,
  for 2.7.8): `Nginx.redirect` with a URL and a second argument that is
  not an Integer raises `TypeError` and makes no redirect, a third
  argument raises `ArgumentError`, and `Nginx::Server#add_listener` and
  `Nginx::Stream.add_listener` raise `TypeError` for a missing `:address`
  or one that is not a String, which stops nginx while it reads the
  configuration. Its case is `test/t/cases/argument_types.rb` with
  `test/conf/conf.d/96-argument-types.conf`. Its port is 18200 on
  `master` and 18092 on `next`, where the ports of the suite are
  12345-12399 and 18080-18199, the ranges that `TEST_SH_PORT_OFFSET`
  moves. On `next`, the case builds the expected text of the exception
  with `TypeError#inspect` of the runner, because mruby 4.1 shows an
  exception as `#<TypeError: message>`. The entries are in `docs/releases/v2.7.8.md` and `.ja.md`.
- The release 2.7.7: the tag `v2.7.7` is on `f736bae0c`, and
  [the release](https://github.com/matsumotory/ngx_mruby/releases/tag/v2.7.7)
  was published on 2026-11-15 at 02:06 JST. Two advisories were published
  with it at 02:43 JST:
  [GHSA-cjxv-4q9m-62pf](https://github.com/matsumotory/ngx_mruby/security/advisories/GHSA-cjxv-4q9m-62pf)
  (Moderate; the setters of `Nginx::Request`, the path of
  `Nginx::Async::HTTP.sub_request` and `Nginx::Headers_in/out#[]=` read
  an argument that is not a String without checking its type; they now
  raise `TypeError`) and
  [GHSA-pmjr-f94r-j47g](https://github.com/matsumotory/ngx_mruby/security/advisories/GHSA-pmjr-f94r-j47g)
  (Low; the store of `Nginx::Upstream#server=` and
  `Nginx::Stream::Connection#upstream_server=` across a reload with
  `master_process off`). Both fixes were merged from their advisory pages
  into `master` (`7a2724265`, `f736bae0c`) and into `next` (`4fbe72294`,
  `fef20e671`, in `next`'s form, with the stores in
  `src/common/ngx_mruby_upstream.c` and the test on port 18172 instead of
  18192, which `exception_log.rb` uses on `next`). The tree of
  `f736bae0c` is the tree of the head of the second fix's pull request,
  which contains the head of the first. The check before the tag: the pull
  requests merged into `master` from `v2.7.6` to `cc829db6e` (`master`
  before the fixes) are [#800](https://github.com/matsumotory/ngx_mruby/pull/800),
  [#801](https://github.com/matsumotory/ngx_mruby/pull/801),
  [#803](https://github.com/matsumotory/ngx_mruby/pull/803),
  [#804](https://github.com/matsumotory/ngx_mruby/pull/804),
  [#807](https://github.com/matsumotory/ngx_mruby/pull/807) and #809; the
  release notes needed no correction for them. The callgrind comparison of
  `v2.7.6` with `7a72306bb` has all 14 scenarios `ok`; the largest change
  is -2 instructions per request without GC. The whole build matrix at
  `7a72306bb`
  ([run 43594266917](https://github.com/matsumotory/ngx_mruby/actions/runs/43594266917))
  failed in the four cells of nginx 1.26.3: nginx before 1.27.1 does not
  accept a stream server without a content handler, which the stream
  servers that #803 added to `test/conf/conf.d/stream/52-exception-log-script-methods.conf`
  were. #809 gave them a `return` directive (a change of the test
  configuration only), and its run on its head passed in all 17 cells. The
  push of the tag ran the whole matrix at `f736bae0c`
  ([run 43619287702](https://github.com/matsumotory/ngx_mruby/actions/runs/43619287702)):
  17 cells passed. #811 (`91499f767`) added the links of the two
  advisories to `docs/releases/v2.7.7.md` and `.ja.md`, and reworded two
  lines of the Japanese file whose last line held two characters on the
  site (`check-japanese-lines.mjs`); the release body links both
  advisories in English and Japanese. The site: `site.yml` was started on
  `next` after the release at 03:27 JST
  ([run 43626723963](https://github.com/matsumotory/ngx_mruby/actions/runs/43626723963),
  success), and the home page of ngx.mruby.org names v2.7.7 since 03:31
  JST.
- [#807](https://github.com/matsumotory/ngx_mruby/pull/807) (merged into
  `master` on 2026-11-14 at 19:02 JST as `7a72306bb`) brings the decision
  of 2026-11-12 under "Decisions" (local checks first) to the documents
  of `master`: `AGENTS.md`, `.github/PULL_REQUEST_TEMPLATE.md`,
  `docs/test/README.md` and `docs/DEVELOPMENT.md`. Its two reviews found
  that the local list missed the `files` job and `gem-heads`, that CodeQL
  ran in CI with no reason written down, and that the condition of the
  sanitizer and valgrind runs ("C code and build changes") was not
  defined; #807 fixed these on `master`. #808 (merged on 2026-11-14 as
  `dc6a6a6cd`) merged it into `next` and made the same fixes in `next`'s
  text: the check of the added files and
  `gem-heads` in the local list, CodeQL as the one check kept in CI with
  its reason, the sanitizer and valgrind runs when `test/ci/changes.sh`
  gives `build` `standard` or `full`, the OpenSSL of the docker forms
  (3.0.2 of Ubuntu 22.04) against the OpenSSL 3.5.9 of the cells, and how
  to read `vm.mmap_rnd_bits` from a container. On `master`, the auto-ssl
  case is a second check kept in CI for changes outside its paths; `next`
  has no auto-ssl gem or case.
- The site: the deploy of ngx.mruby.org works again. The run of `site.yml`
  on the push of `9cf8f8a4e`
  ([run 43188350847](https://github.com/matsumotory/ngx_mruby/actions/runs/43188350847))
  had failed in `node scripts/check-japanese.mjs` on
  `docs/releases/v2.7.6.ja.md` and `docs/ja/releases/README.md`. #804
  (base `master`) and #805 (base `next`) fixed both pages, and #805 added
  to "Site CI" of `docs/test/README.md` (and its Japanese page) that a
  merge of `master` into `next` runs `npm run check:ci` on its own head,
  and to condition 2 of "Review and merge" in `AGENTS.md` that the
  session that merges reads the run of `site.yml` that the merge started.
  The run of `site.yml` on the push of `246877177`
  ([run 43572439640](https://github.com/matsumotory/ngx_mruby/actions/runs/43572439640))
  succeeded.
- [#803](https://github.com/matsumotory/ngx_mruby/pull/803) (merged into
  `master` on 2026-11-14 at 17:00 JST as `66b284a94`) brings to 2.x the
  protection of the `inspect` and `backtrace` calls that ngx_mruby makes
  when it writes an exception to `error.log` (the 2.x counterpart of #796
  and #799), with its cases (`test/t/cases/exception_log_script_methods.rb`,
  ports 18091, 12383 and 12389) and the entries of
  `docs/releases/v2.7.7.md` and `.ja.md`. Its re-review found no must fix
  and no should fix. [#806](https://github.com/matsumotory/ngx_mruby/pull/806), which merged it into `next`,
  keeps `next`'s `src/` (which has the same protection in
  `src/common/ngx_mruby_log.c`), runs the new cases on `next`'s code, and
  adds the three ports to the list of `AGENTS.md`. Its body has the state
  and the checks.
- The release 2.7.6: the tag `v2.7.6` is on `a8ef5ecb8` (2026-11-12 15:53
  JST), and [the release](https://github.com/matsumotory/ngx_mruby/releases/tag/v2.7.6)
  is published. Two advisories were published with it at 15:58 JST:
  [GHSA-r6wq-r8rh-6rc3](https://github.com/matsumotory/ngx_mruby/security/advisories/GHSA-r6wq-r8rh-6rc3)
  (Moderate; an HTTP log handler's `Nginx.rputs`/`Nginx.echo` could write an
  extra response on a persistent connection) and
  [GHSA-79vp-37cx-547v](https://github.com/matsumotory/ngx_mruby/security/advisories/GHSA-79vp-37cx-547v)
  (Moderate; an mruby content handler or body filter in an SSI subrequest
  could split the parent HTTP response). The release body links both
  advisories in English and Japanese.
  [#801](https://github.com/matsumotory/ngx_mruby/pull/801) (`298e0dd11`)
  added the two advisory ids to `v2.7.6.md`, `.ja.md` and the release body;
  its independent review found no must-fix, the 2.x pages check passed, and
  `ci-ok` passed. [#800](https://github.com/matsumotory/ngx_mruby/pull/800)
  (`aa3d9798a`) added to the "Security fixes" of `docs/releases/README.md`
  how a security fix is merged from the advisory page and the temporary
  `protected-lines` bypass that merge needs. Both #801 and #800 are
  documentation only, and reached `next` with #802. The
  check before the tag: the pull requests merged into `master` from `v2.7.5`
  to the release are #768, #772, #773, #774, #775, #778, #781, #784, #786,
  #790 and #792; each has its entry under "Behavior changes", "Fixes" or
  "Build and test changes" in `v2.7.6.md`/`.ja.md`, or changes nothing a
  configuration, script or build observes (docs, CI and `test.sh`), so no
  separate public check pull request was opened. The whole build matrix ran
  at `65ce972e1` (master before the security fixes) in
  [run 43018470114](https://github.com/matsumotory/ngx_mruby/actions/runs/43018470114)
  (success); the tag push ran the whole matrix at `a8ef5ecb8` in
  [run 43171298562](https://github.com/matsumotory/ngx_mruby/actions/runs/43171298562)
  (success). The callgrind comparison of `v2.7.5` (`801d78b48`) with the
  release tree (`master` + both security fixes, `13195fc71`) has every
  scenario `ok`, the largest change `ruby_call_10` at +0.84% without GC
  (below the 3% WARN threshold); the fixes add a subrequest branch to three
  finalization sites and one read-body check and touch no measured
  scenario's hot path. The two fixes were merged from their advisory pages
  (the log-handler fix, then the SSI subrequest fix) with the
  `protected-lines` admin bypass set to `always` for the merges and
  restored to "pull request only" afterwards.
- The release 2.7.5: [the release](https://github.com/matsumotory/ngx_mruby/releases/tag/v2.7.5)
  was published on 2026-11-04 at 14:49:05 JST. Its tag points to
  `801d78b4831965326adb1f9b216a99740b5ab92e`.
  [GHSA-wx6w-gpg3-cmc3](https://github.com/matsumotory/ngx_mruby/security/advisories/GHSA-wx6w-gpg3-cmc3)
  was published at 15:08:25 JST (Moderate, CVSS 3.1: 5.3): additional
  datagrams could restart a sleeping UDP stream handler and postpone its
  pending wait. The advisory confirms 2.7.4 as affected and 2.7.5 as fixed;
  earlier versions have not been established. The release and advisory
  contain both English and Japanese text. Public access and reference links
  were checked. The site's release-version update
  [passed](https://github.com/matsumotory/ngx_mruby/actions/runs/41781763136).
  The GitHub release body links the advisory in both languages. The
  release-note references for `master` were merged in
  [#763](https://github.com/matsumotory/ngx_mruby/pull/763) at 15:58:32 JST
  as `1a2e97ee1aa1426ade91d833be6472842b81aa04`. Its independent review and
  ready CI passed; the automatic site update started. The 2.7.5 changes
  reached `next` in [#765](https://github.com/matsumotory/ngx_mruby/pull/765).
- The release 2.7.3: the tag `v2.7.3` is on `591147b01` (2026-11-01 00:08
  JST), and [the release](https://github.com/matsumotory/ngx_mruby/releases/tag/v2.7.3)
  is published. Two advisories were published with it:
  [GHSA-86wx-fcwx-m3vh](https://github.com/matsumotory/ngx_mruby/security/advisories/GHSA-86wx-fcwx-m3vh)
  (High; the stream `Nginx::Stream::Async.sleep` use-after-free, fixed by [#645](https://github.com/matsumotory/ngx_mruby/pull/645)) and
  [GHSA-8r78-rxqq-5gp5](https://github.com/matsumotory/ngx_mruby/security/advisories/GHSA-8r78-rxqq-5gp5)
  (Low; a string with a NUL byte in `Nginx::Upstream#server=` and
  `Nginx::Stream::Connection#upstream_server=`, fixed by `591147b01`,
  entry 9 of [the 2.7.3 release notes](releases/v2.7.3.md)).
  #699 added the two advisory ids to the 2.7.3 release notes.
- The release 2.7.4: the tag `v2.7.4` is on `e2aeb5ddd` (2026-11-02 01:04
  JST), and [the release](https://github.com/matsumotory/ngx_mruby/releases/tag/v2.7.4)
  is published. One advisory was published with it:
  [GHSA-xjh6-6vgm-56wj](https://github.com/matsumotory/ngx_mruby/security/advisories/GHSA-xjh6-6vgm-56wj)
  (Moderate; the stream module: the reads of a session whose code waits in
  `Nginx::Stream::Async.sleep` on a `listen ... proxy_protocol`, and
  `proxy_protocol_addr` for a connection without a PROXY source address).
  `master` has it as entries 1 and 2 of
  [the 2.7.4 release notes](https://github.com/matsumotory/ngx_mruby/blob/master/docs/releases/v2.7.4.md)
  ([Japanese](https://github.com/matsumotory/ngx_mruby/blob/master/docs/releases/v2.7.4.ja.md)),
  which reach `next` with the merge of `master` at `0f865ed4a`; `next` got the same
  fix in its own form, with the two entries in
  [the 3.0.0 release notes](releases/v3.0.0.md). The check before the tag:
  the pull requests merged into `master` from `v2.7.3` to the fix are
  [#699](https://github.com/matsumotory/ngx_mruby/pull/699) (the advisory
  ids of 2.7.3, docs only), [#704](https://github.com/matsumotory/ngx_mruby/pull/704)
  (CI, its entry under "Build and test changes"),
  [#703](https://github.com/matsumotory/ngx_mruby/pull/703) and
  [#716](https://github.com/matsumotory/ngx_mruby/pull/716) (docs only);
  none changes an input of the measured binary, and the fix changes
  `src/stream/` only, which the callgrind lane does not build
  (`--with-stream` is not given), so 2.7.4 and 2.7.3 measure as the same
  binary. "Security fixes" in `docs/releases/README.md` asks for a public
  check pull request before the fix; none was opened, although
  `v2.7.4.md` had existed since #704 and the check could have been made
  before the fix. The check was made with the private pull request of
  the fix instead, and is recorded in
  [#731](https://github.com/matsumotory/ngx_mruby/pull/731), which adds the
  advisory id to `master`.
- [#729](https://github.com/matsumotory/ngx_mruby/pull/729) (the terms of
  the AI gateway on the site) was merged at 01:33 JST, and
  [#733](https://github.com/matsumotory/ngx_mruby/pull/733), the
  should-fix items of its review, at 02:14 JST.
- [#731](https://github.com/matsumotory/ngx_mruby/pull/731) (base
  `master`, 01:51 JST) and [#732](https://github.com/matsumotory/ngx_mruby/pull/732)
  (base `next`, 01:56 JST) are merged: the advisory id of 2.7.4, and the
  decision of 2026-11-02 that a release is published after the owner's
  go-ahead, written into AGENTS.md, CLAUDE.md,
  `docs/releases/README.md` and `docs/DEVELOPMENT.md`.
- [#734](https://github.com/matsumotory/ngx_mruby/pull/734), the merge of
  `master` at `0f865ed4a` into `next`, is merged (`3dfe8d05f`).
- [#737](https://github.com/matsumotory/ngx_mruby/pull/737) (base
  `next`) is merged: `site.yml` runs on the push to `next` only, without
  the browser lanes, and `npm run check:ci` in `site/` runs its checks and
  every browser check locally (the decision of 2026-11-02 under
  "Decisions").
- The core stabilization is done with #735, and its proposal is archived
  (`docs/proposals/archive/core-stabilization.md`).
- [#739](https://github.com/matsumotory/ngx_mruby/pull/739) (base
  `master`) is merged (`5440e7a0e`): `site-v2.yml` runs only on
  `workflow_dispatch`, and a pull request to `master` checks the 2.x pages
  locally. It is included in `next` through #746.
- [#740](https://github.com/matsumotory/ngx_mruby/pull/740) is merged on
  `master`: a rewrite handler that returns `Nginx::DECLINED` after
  `Nginx::Async.sleep` keeps the status of the request.
- [#751](https://github.com/matsumotory/ngx_mruby/pull/751), the repeated
  HTTP sleep regression, merged as `63c6b7152` at 03:41 JST. Its local
  validation, independent review, CI and publication checks passed.
- [#756](https://github.com/matsumotory/ngx_mruby/pull/756) merged the HEAD
  connection fix into `next` as `f1f102966` at 04:09 JST. Its combined suite
  passed 759 cases, local soak/performance/nginx-tests/site/example checks
  passed, and the independent review and all 15 CI checks passed. The
  automatic publication and exact public revisions were verified
  ([checkpoint](https://github.com/matsumotory/ngx_mruby/pull/756#issuecomment-6586223151)).
- [#754](https://github.com/matsumotory/ngx_mruby/pull/754) merged into
  `master` as `382639258` at 04:18 JST. It updates the pinned workflow-analysis
  Action from v0.7.1 to v0.8.0 while retaining zizmor 1.31.1 and the existing
  policy. The PR records the local audit, independent review and CI.
- [#757](https://github.com/matsumotory/ngx_mruby/pull/757) merged the
  workflow-analysis Action pin into `next` at 04:38 JST. Publication and
  cleanup are complete. The equivalent next proposal in
  [#755](https://github.com/matsumotory/ngx_mruby/pull/755) was closed.
- [#758](https://github.com/matsumotory/ngx_mruby/pull/758) merged stream
  sleep measurement as `8beaaa381` at 05:10 JST. The 13-scenario soak,
  16-scenario performance comparison, independent review, CI and publication
  checks passed; cleanup is complete
  ([checkpoint](https://github.com/matsumotory/ngx_mruby/pull/758#issuecomment-6587499248)).
- [#759](https://github.com/matsumotory/ngx_mruby/pull/759) merged the public
  2.7.5 release-note check as `f058927cb` at 05:30 JST. The seven preceding
  PRs and English/Japanese notes were compared. Local checks, the 14-scenario
  cumulative performance comparison, all 17 build configurations,
  independent review and publication checks passed; cleanup is complete
  ([checkpoint](https://github.com/matsumotory/ngx_mruby/pull/759#issuecomment-6587883874)).
  The check did not publish a release or create a tag.
- [#760](https://github.com/matsumotory/ngx_mruby/pull/760) merged as
  `60ba72f86` at 14:16 JST. It preserves every copper CTA edge and balances
  the Japanese hero text and logo. The automatic site publication passed.
- [#765](https://github.com/matsumotory/ngx_mruby/pull/765) merged `master`
  at `1a2e97ee1` into `next` as `ec8efde7c` on 2026-11-04 at 17:08 JST. It
  keeps the fiber state machine of `next` for the UDP waiting behavior and
  brings the expanded regression tests, the current references and both
  2.7.5 release-note files.
- [#767](https://github.com/matsumotory/ngx_mruby/pull/767) merged into
  `next` as `ea3c5996e` on 2026-11-09 at 18:33 JST. It adds
  [the proposal for the rest of the core before alpha.1](proposals/archive/core-alpha1.md).
- [#766](https://github.com/matsumotory/ngx_mruby/pull/766) merged into
  `next` as `46bf09566` on 2026-11-09 at 19:21 JST: the `build_config.rb`
  rewrite of the queue. `ENV` and `Process` come from mruby's core gems,
  and mruby-vedis and mruby-localmemcache leave the default build. The
  owner accepted its `perf` row `stream_sleep` (`FAIL`, +6.05% without GC)
  on the PR. The replacement of `SecureRandom` and `Digest` is the queue
  row that follows it.
- [#768](https://github.com/matsumotory/ngx_mruby/pull/768) merged into
  `master` as `40578dd63` on 2026-11-09 at 19:25 JST: the 2.x form of the
  protected conversion with `to_s` of an `mruby_set` value and of the
  values of the setter of `Nginx::Var` and `Nginx::Var#set`. Its entries
  are in `docs/releases/v2.7.6.md` and `.ja.md`. On 2.x, a value that
  cannot be converted leaves the variable empty before a wait, as an
  exception of the code does; `next` answers 500 there (#735).
- [#769](https://github.com/matsumotory/ngx_mruby/pull/769) merged
  `master` at `40578dd63` into `next`. It keeps the implementation of
  `next` in `src/`, brings `test/t/cases/var_value_to_s.rb` on port 18189
  with the expectations of `next` for the values that the handler returns,
  and rewrites the "Before" line of the #735 entry in the 3.0.0 release
  notes from what #768 ran on 2.x. Its merge commit is `e8d9ff52f`
  (2026-11-09, 20:27 JST).
- [#773](https://github.com/matsumotory/ngx_mruby/pull/773) merged into
  `master` as `94d8cd84e` on 2026-11-09 at 20:58 JST: `docs/directives/README.md`
  of 2.x says that an `mruby_set` handler that waits in `Nginx::Async.sleep`
  ends the request without a response, unless an earlier handler declined,
  and points to 3.0.0 or to a rewrite or access handler with
  `Nginx::Var#set`. The 2.x code is not changed.
- [#772](https://github.com/matsumotory/ngx_mruby/pull/772) merged into
  `master` as `a52a19dcd` on 2026-11-09 at 21:14 JST: on 2.x, the timer of
  `Nginx::Async.sleep` runs the posted requests of the connection after
  every outcome, so a subrequest that the request posts after the sleep
  starts at once. Its test is `test/t/cases/async_sub_request_after_sleep.rb`
  (port 18190) and its entry is in `docs/releases/v2.7.6.md` and `.ja.md`.
- [#774](https://github.com/matsumotory/ngx_mruby/pull/774) merged into
  `master` as `1001b8b20` on 2026-11-09 at 21:34 JST: the category comments
  of `test/ci/changes.sh` on `master` match those of `next`, and "The 2.x
  pages of the site" in `docs/test/README.md` names the Node.js of
  `site/.node-version`.
- [#770](https://github.com/matsumotory/ngx_mruby/pull/770) merged into
  `next` as `d3fb11439` on 2026-11-09 at 22:28 JST: mruby log handlers run
  before `access_log` and keep the status that was sent, and a local
  `Nginx.redirect` raises in a log handler.
- [#771](https://github.com/matsumotory/ngx_mruby/pull/771) merged into
  `next` as `6196a49f1` on 2026-11-09 at 23:00 JST, the rest of the
  `build_config.rb` rewrite: `Digest` and `SecureRandom` from
  `mrbgems/digest` and `mrbgems/secure-random` on OpenSSL 3, and OpenSSL
  3.5.9 in the build matrix of CI.
- [#775](https://github.com/matsumotory/ngx_mruby/pull/775) merged into
  `master` as `915076528` and [#776](https://github.com/matsumotory/ngx_mruby/pull/776)
  into `next` as `6b642bb0e`, both on 2026-11-09 at 23:40 JST:
  `Nginx.rputs`, `Nginx.echo`, `Nginx.redirect` and `Nginx::Filter#body=`
  raise `TypeError` when `to_s` of the argument does not return a String.
  Their test is `test/t/cases/output_value_to_s.rb` (port 18191), and
  their entries are in `docs/releases/v2.7.6.md` and `v3.0.0.md` with the
  Japanese files.
- [#777](https://github.com/matsumotory/ngx_mruby/pull/777) merges `master`
  through `915076528` into `next`, with #772, #773, #774 and #775. It keeps the implementation of `next` in `src/` and its
  `test/t/cases/output_value_to_s.rb`, brings the test of #772 on port
  18190, and leaves the paragraph of #773 out of the `docs/` of `next`,
  which describe 3.0.0.
- [#778](https://github.com/matsumotory/ngx_mruby/pull/778) merged into
  `master` as `af51f9dbe` on 2026-11-10 at 01:28 JST: the two Japanese
  lines of `docs/releases/v2.7.6.ja.md` that #777 changed on `next`, and
  "The 2.x pages of the site" in `docs/test/README.md` without the number
  of the Node.js version.
- [#781](https://github.com/matsumotory/ngx_mruby/pull/781) into `master`
  as `5bb40f5d9` and [#782](https://github.com/matsumotory/ngx_mruby/pull/782)
  into `next` as `9a09deaeb`, both on 2026-11-10 at 15:00 JST:
  zizmor-action 0.8.1.
- [#784](https://github.com/matsumotory/ngx_mruby/pull/784) merged into
  `master` as `13153ae22` on 2026-11-10 at 20:02 JST: in a location with
  an mruby body filter, a response that a handler wrote with
  `Nginx.rputs` no longer stops after its first write when nginx needs
  more than one write to send it (`limit_rate`, `sendfile_max_chunk`, a
  slow client). Its test is `test/t/cases/body_filter_split_write.rb`
  (port 18141) and its entry is in `docs/releases/v2.7.6.md` and `.ja.md`.
- [#786](https://github.com/matsumotory/ngx_mruby/pull/786) merged into
  `master` as `10c4cd927` on 2026-11-10 at 23:13 JST: in a location with
  an mruby body filter, with or without an mruby header filter, a
  response no longer stops after its first write when an earlier handler
  wrote with `Nginx.rputs` and returned `Nginx::DECLINED`, so that its
  output stayed in the module context. The body filter run drops that
  context; `ngx_http_mruby_body_filter_handler_inner` now gives the
  request an empty context that passes the writer's later calls on. Its
  test is `test/t/cases/body_filter_leftover_chain.rb` (port 18145) and
  its entry is in `docs/releases/v2.7.6.md` and `.ja.md`.
- [#790](https://github.com/matsumotory/ngx_mruby/pull/790) merged into
  `master` as `b9e42c3ad` on 2026-11-11 at 04:31 JST: the README says that
  2.x builds with nginx 1.28 and 1.26, and with nginx 1.24 only without
  the stream module (without `--with-stream`).
  [#792](https://github.com/matsumotory/ngx_mruby/pull/792) merged into
  `master` as `65ce972e1` on 2026-11-11 at 14:34 JST: the lines of
  `test.sh` that make the certificates run in a subshell, and `test.sh`
  stops and names the certificate (localhost or dummy) when `openssl req`
  fails. Neither adds an entry to the release notes.
- [#787](https://github.com/matsumotory/ngx_mruby/pull/787) (merged into
  `next` as `bbd88868f` on 2026-11-11 at 00:01 JST) merged `master` through
  `10c4cd927` into `next`, with #786. The PR body says why the fix works
  the same on `next`, where `ngx_mrb_finalize_rputs` has more branches than
  on `master`.
- [#793](https://github.com/matsumotory/ngx_mruby/pull/793) (merged into
  `next` as `1c80abaa9` on 2026-11-11 at 15:12 JST) merged `master` through `65ce972e1` into `next`, with #790 and
  #792. `README.md` conflicted in the paragraph on the promotion; `next`'s
  text is kept, because `next` already says in the paragraph after it
  that 2.x with nginx 1.24 builds only without the stream module. The
  lines of `test.sh` that make the certificates came from `master`.
- [#785](https://github.com/matsumotory/ngx_mruby/pull/785) (merged into
  `next` as `76ebd2fac` on 2026-11-10 at 21:33 JST) merged `master`
  through `13153ae22` into `next`, with #778, #781 and #784. A test commit before the merge,
  `test/t/cases/body_filter_split_write_status.rb` (port 18142), shows
  the same stop on `next` for output sent with a status set before or
  after it (#779, #783); the merge applies the fix of #784 to the branch
  of `ngx_mrb_finalize_rputs` on `next` that sends the output. The PR
  body has the state, the checks and the other places that clear the
  module context.
- [#799](https://github.com/matsumotory/ngx_mruby/pull/799) (merged
  2026-11-12 17:11 JST at `1791b8bf1`, base `next`) protects the calls of
  `inspect` and `backtrace` in the logging
  of an exception (`src/common/ngx_mruby_log.c`) with `mrb_protect_error`,
  as `ngx_mrb_fiber_resume` protects a resumed fiber, so that a script
  that redefines them so that they raise does not send that exception past
  the nginx functions when the handler runs inside another mruby call. An
  exception whose `inspect` raises or does not return a String is logged
  with its class (an entry under "Behavior changes" of
  `docs/releases/v3.0.0.md` and `.ja.md`). Its test is
  `test/t/cases/exception_log_raising_methods.rb` (port 18198 and the
  stream port 12382). The PR body has the state and the checks.
- [#796](https://github.com/matsumotory/ngx_mruby/pull/796) (merged into
  `next` as `e6d2efdae` on 2026-11-12 at 02:20 JST) moves the logging of an exception of Ruby code, seven functions of
  the HTTP and the stream modules, and the two copies of `Nginx.log` into
  `src/common/ngx_mruby_log.{h,c}`, the row of section 2.8 of
  [the proposal for the rest of the core before alpha.1](proposals/archive/core-alpha1.md).
  The lines of `error.log` keep their text and their level; stream also
  logs the backtrace in a build with `--with-debug` (its entry under
  "Behavior changes" of `docs/releases/v3.0.0.md` and `.ja.md`), and an
  element of a redefined `backtrace` that is not a String is skipped (a
  "Fixes" entry). Its tests are `test/t/cases/exception_log.rb` (ports
  18192, 18193 and 12380) and a case of `test/t/cases/config_hooks.rb`. The
  PR body has the state and the checks.
- [#788](https://github.com/matsumotory/ngx_mruby/pull/788) (merged into
  `next` as `ae8df760e` on 2026-11-11 at 01:51 JST) moves the checks, the parse and the per-peer store that
  `Nginx::Upstream#server=` and `Nginx::Stream::Connection#upstream_server=`
  shared as two copies into `src/common/ngx_mruby_upstream.{h,c}`, the row
  of section 2.7 of
  [the proposal for the rest of the core before alpha.1](proposals/archive/core-alpha1.md).
  No behavior changes. The PR body has the state, the checks and the table
  of what is shared and what each setter keeps.
- [#780](https://github.com/matsumotory/ngx_mruby/pull/780) (merged into
  `next` as `f14cceaeb` on 2026-11-10 at 02:48 JST) adds the directive `mruby_variable` of section 2.11 of
  [the proposal for the rest of the core before alpha.1](proposals/archive/core-alpha1.md),
  the agent proxy row on variable declarations. Its test is
  `test/t/cases/mruby_variable.rb` (port 18171), and its entries are under
  "New features" of `docs/releases/v3.0.0.md` and `.ja.md`.
- [#761](https://github.com/matsumotory/ngx_mruby/pull/761) merged the
  unchanged empty-subrequest response clarification as `8cbdf7748`.
  [#762](https://github.com/matsumotory/ngx_mruby/pull/762) merged the
  capability-based agent model and reasoning-effort guidance as `4eb847421`.
- [#750](https://github.com/matsumotory/ngx_mruby/pull/750) added current
  3.x documentation before the existing 2.x footer link in both languages.
  It merged as `c440a15dc`; local checks, independent review, CI and
  [publication verification](https://github.com/matsumotory/ngx_mruby/pull/750#issuecomment-6581730560)
  passed.
- [#752](https://github.com/matsumotory/ngx_mruby/pull/752) merged into
  `master` as `9acbd8530` at 02:22:44 JST. A successful known-length HEAD
  response finalized by the output body filter keeps an otherwise reusable
  connection for the following GET. Author and independent suites matched:
  the test-only commit failed the three new filtered-HEAD cases, and the fix
  passed all 362 tests. All CI checks and both performance comparisons passed;
  [the independent review](https://github.com/matsumotory/ngx_mruby/pull/752#issuecomment-6583615939)
  has no outstanding findings. The automatic site publication and the
  public 2.x revision were verified ([checkpoint](https://github.com/matsumotory/ngx_mruby/pull/752#issuecomment-6584119833)).
- [#753](https://github.com/matsumotory/ngx_mruby/pull/753) groups the
  Japanese homepage introduction into two paragraphs without changing its
  CSS or English text. Its full site checks, independent review, CI and
  [published-page checks](https://github.com/matsumotory/ngx_mruby/pull/753#issuecomment-6584456285)
  passed. The integration retains that component unchanged.
- [#747](https://github.com/matsumotory/ngx_mruby/pull/747), the homepage
  reading-order and local-trial correction, merged at 2026-11-02 23:59:24
  JST as `fad853820`. Its local checks, independent review and CI passed.
  The [site run](https://github.com/matsumotory/ngx_mruby/actions/runs/41467177215)
  passed and published `fad853820`. The public documentation index matched
  that clean revision; twelve live-page checks and the English/Japanese
  desktop/mobile views passed ([publication checkpoint](https://github.com/matsumotory/ngx_mruby/pull/747#issuecomment-6580515876)).
- [#746](https://github.com/matsumotory/ngx_mruby/pull/746) imported the
  earlier master changes and aligned the shared recording and coordination
  rules. Its Linux suite passed with nginx 1.31.8 (Total 753, OK 753,
  KO 0, Crash 0); its full local site check passed on `1f5cc482c` in
  446 seconds. Independent review, all four CI build cells, `ci-ok`, CodeQL
  and zizmor passed.
- [#748](https://github.com/matsumotory/ngx_mruby/pull/748) aligned the
  master recording rules and summarized existing decisions in CI guidance
  and the English/Japanese 2.7.3 release notes. Its full local site check
  passed in 464 seconds without skips, and independent review and CI passed.
  [#749](https://github.com/matsumotory/ngx_mruby/pull/749) brought these
  changes into `next`, retaining its CI guidance and both release-note
  corrections.
- The onigmo security fix for the regexp vulnerabilities
  (CVE-2026-110264, CVE-2026-89078) replaces the onigmo 6.2.0 of
  mattn/mruby-onig-regexp with the onigmo that carries the Ruby regexp
  security fixes, in two pull requests, both merged. With them, both
  bundled components with published vulnerabilities ("Decisions",
  2026-12-12, bundled components with a known vulnerability) are fixed:
  http_parser by [#1009](https://github.com/matsumotory/ngx_mruby/pull/1009)
  (the v2 build of `master`, `mrbgems/mruby-http`) and
  [#1013](https://github.com/matsumotory/ngx_mruby/pull/1013) (the `test`
  build of `next`), and Onigmo by #1012 (`master`) and #1014 (`next`). On
  both branches, the default build and the `test` build take each of the
  two gems that they build from `mrbgems/`, which holds the gem with the
  fixed sources.
  [#1012](https://github.com/matsumotory/ngx_mruby/pull/1012) (base
  `master`), merged at 2026-12-14 22:16 JST as `829ad7d80`, vendors the
  gem in `mrbgems/mruby-onig-regexp` and builds it from there for v2.8.0
  through `mrbgems/v2-build.rb`, with the entry under "Behavior changes:
  read before upgrading" of `docs/releases/v2.8.0.md` and its Japanese
  version. It was merged at head `bffe786aa`, which merged `origin/master`
  (`9f9156709`) into the branch so that CI ran again on the moved base, as
  condition 2 of "Review and merge" asks; the merge-ref base was
  `9f9156709` and `test.yml` passed.
  [#1014](https://github.com/matsumotory/ngx_mruby/pull/1014) (base `next`),
  merged at 2026-12-15 02:17 JST as `128b893d7`, brings the same vendored
  gem to the default build of `next`: `build_config.rb` takes
  `mrbgems/mruby-onig-regexp`, and `build_config.rb.lock` drops
  mattn/mruby-onig-regexp. It adds the entry under "Behavior changes: read
  before upgrading" of `docs/releases/v3.0.0.md` and
  `docs/releases/v3.0.0.ja.md`, with the Fixes and build-and-test entries
  and the updated clone count. Its regression test fails at the test
  commit (`5f0c035aa`) and passes at the fix commit (`0ae86d72e`) (nginx
  1.31.11, the static module, in an ubuntu:22.04 container on
  linux/arm64). Head `4a87491e5` passed CI (`ci-ok`, merge-ref base
  `194d65c3b`, the `test.yml` run), with the suite under the sanitizers and
  valgrind, the comparison with `next` and the soak quoted in its body.
  The [comparison of the vendored files with their sources](https://github.com/matsumotory/ngx_mruby/pull/1012#issuecomment-7696938714)
  found the files of both pull requests equal to mattn/mruby-onig-regexp
  at `4962d7eb42de` and to mrbgems/Onigmo at `aecae04baf98` with the
  generated files of the onigmo 6.2.0 release, and the same
  `onigmo-6.2.0.tar.gz` in both.
  [#1015](https://github.com/matsumotory/ngx_mruby/pull/1015) merges
  `master` at `829ad7d80` into `next`: the vendored files and the case
  `onig_regexp_cve` have the same SHA-256 on both branches, so the merge
  adds only the entries of #1012 to `docs/releases/v2.8.0.md` and
  `.ja.md`.

## How to use this file

This file records where the work on ngx_mruby stands, so that any session,
clone or contributor can continue it: the open pull requests, the decisions
that are not written down elsewhere yet, the work in progress and the queue.

- It records state, not rules. The rules are in [AGENTS.md](../AGENTS.md).
  The plan for v3 and the decisions about it are in
  [docs/proposals/v3-plan.md](proposals/v3-plan.md). Where this file
  disagrees with them, they win, with the one exception that AGENTS.md
  "Session handoff" sets: a dated row under "Decisions" holds over their
  older text until a pull request writes it there, but only when the row
  records an adopted decision, its date, scope, rationale and constraints,
  and the older rule it replaces. Proposals are labeled separately and
  change no rule.
- A decision of the owner that is not written there yet is recorded under
  "Decisions", in short, with its date, rationale, technical constraints and the
  place where it will be written. Where the sessions apply a decision with
  a procedure of their own, the row names that procedure separately.
- A pull request on `next` updates this file in the same pull request when
  it changes what the file records, its own row and the queue item that it
  finishes included. A pull request on `master` cannot, because the file is
  only on `next`: the session that merged it into `master` opens a small
  pull request on `next` that updates the file, or updates the file in the
  merge of `master` into `next` if that comes first. A release is recorded
  in the same way by the first session that finds its tag missing here.
  Link pull requests and issues instead of copying their text.
- Remove an item when its pull request is merged or closed, when its issue
  is closed, or when it is written in the place that its row names. The
  pull requests and issues keep the history (see the `gh` commands below).
- The file lives on `next`. From a checkout of another branch, read it with
  `git fetch origin next` and `git show origin/next:docs/HANDOFF.md`.
- The statements about branches, pull requests and issues were checked with
  `gh` and `git` at the time in the next heading. Check them again before
  you act on them: other sessions merge pull requests all the time.

## Decisions

These records state the agreed requirements, rationale and technical
constraints, with dates. Proposals are identified separately from adopted
decisions. Conversation quotations and attribution are not a substitute for
checking whether a decision fits the evidence and requirements.

- **2027-01-01, which files may stay in the history after a later commit removed
  them.** Adopted: `test/check_added_files.sh` fails for a file with a forbidden path
  that only an earlier commit has when it can hold what must not be seen outside in a
  form that the check does not find (the lines with `+` in `test/forbidden_paths.txt`),
  when it holds a secret or a local path, or when all such files add more than 1 MiB to
  a clone. Any other one is named and passes. What the head has fails as before.
  Rationale: no new commit takes a file out of the history, and a check that fails for a
  harmless log asks for a rewrite, which is only for what must not be seen outside.
  Constraints: a new line of `test/forbidden_paths.txt` needs the answer whether its
  files list names or hold contents that the check does not read, and then a `+`; the
  name of each file that passes is printed. Written in "Files that do not belong in the
  repository" of `docs/test/README.md`.
- **2026-12-30, a phone and a computer each get the best picture of the home page.**
  Adopted: neither has fewer pixels or smaller pictures because of the other, and what
  makes a device late is made lighter where one does not see it. Only a device that is
  late all the time draws fewer pixels. Rationale: a lower quality on all screens for the
  sake of some of them is seen by everybody, and what took the longest was work for places
  that are dark. Constraints: measure each on its own screen, a computer with its 120
  frames a second as well, and compare the pictures before and after. Written in "The way
  through the home page" and "The weight of the home page" of `site/DESIGN.md`.
- **2026-12-27, no date and no period for v3.0.0.** Adopted: when v3.0.0 is
  released is decided at that time, from the state of the last release
  candidate and the reports against it. It replaces the two weeks that the
  decisions of 2026-12-11, 2026-12-20 and 2026-12-21 below name. The
  condition that stays: no defect reported against the last release
  candidate blocks the release. Rationale: a period set in advance does not
  show whether the release candidate is ready. Written in condition 1 and
  "Decisions on the promotion" of `docs/DEVELOPMENT.md`, in item 19 of
  section 7 of the plan, in `README.md` and in the row of v3.0.0 of the
  queue.
- **2026-12-26, scripts of v2.8.3 on v3.** Adopted, for `v3.0.0-rc.6`:
  - `mruby_set` and `mruby_set_code`: when a call that could answer or end
    the request on v2 raises on v3 and an exception ends the code, that of
    the call or another one, the request gets 500, as for a value that
    cannot be converted to a String (#735). The calls are
    `Nginx::Async::HTTP.sub_request`, `Nginx.redirect` with a path,
    `Nginx.rputs`, `Nginx.echo`, and `exit` when its `SystemExit` ends the
    code. The same holds after the calls that worked or did nothing on v2
    and raise on v3: `Nginx::Filter#body` (#826), an assignment that nginx
    does not take (#854), `Nginx::Upstream#server=` with a host name (#680)
    and a `Content-Length` of `Nginx::Headers_out` that is not one length
    (#874). Reason: on v2 the code can
    refuse a request with these calls or after them, and with an empty
    variable the request went on to the upstream. Code that rescues the
    exception and ends without one goes on, and other exceptions keep the
    empty variable, which is the behavior of both versions.
  - `mrbgems/core-ext` gives the results of v2.8.3 where they are also those
    of Ruby: the number of arguments of `Array#concat`, `String#concat`,
    `Hash#merge` and `#update`, `nil` for an argument that is left out,
    `Array#fill` with a start behind the end, the names of
    `Proc#parameters`, and methods that do not call a `[]` of a subclass.
    Constraint: the calls without such arguments or such a `[]` keep their
    speed. Results of mruby 3.3 that Ruby does not give stay out.
  - A wait in the block of `Array#sort` and `#sort!` stays an exception:
    they are C functions of mruby 4.1, and the block of `sort_by` can wait
    on both versions. The documentation says so.
- **2026-12-26, the suite against the `master` of mruby.** Adopted:
  `mruby-master.yml` starts on "Run workflow" only, on both branches, in
  place of the nightly schedule of
  [#1055](https://github.com/matsumotory/ngx_mruby/pull/1055). Reason: the
  run prepares the next update of `mruby/`, so its result is needed when
  such an update is made and not every night.
- **2026-12-25, the performance of v2.8.3.** Adopted: the two rows at
  `WARN` of the comparison of v2.8.3 with v2.8.2 (the table in the state
  above) are accepted for this release: `sub_request`, 43335 to 44695
  instructions per request of the judged number (+3.14%), and
  `ruby_call_10`, 34548 to 35731 (+3.42%). Rationale: the instructions
  belong to the fixes. A subrequest gets request headers of its own,
  without the length of the client's body, and the request goes on from an
  event after nginx has finished the subrequest; the end of each
  `mruby_set_code` handler, of which `ruby_call_10` runs ten, does about 60
  instructions more, and the rest is in malloc of glibc, which is called as
  often as before with other sizes. Scope: this comparison of the tag only;
  a later `WARN` or `FAIL` is decided anew ("Design principles" in
  `AGENTS.md`).
- **2026-12-27, the owner approves the pull requests of others only.**
  Adopted: a pull request to `master` or `next` needs the approval of the
  owner of the code (`.github/CODEOWNERS`) when another person opened it. The
  ruleset `owner-approves` asks for it and exempts the administrator, and
  `protected-lines` keeps `ci-ok`, the pull request, and the refusal of a
  force push and a deletion. A session merges without `--admin`. Rationale:
  nearly all pull requests come from the owner's account, so the approval of
  a second person never came, and every merge passed over all rules, `ci-ok`
  included. A single account of someone else still cannot change a line
  alone. It replaces the approval of the decision
  of 2026-12-23 below and the merge with the exception of administrators.
  Written in "Review and merge" of `AGENTS.md` and in "Promoting v3 to
  master" of `docs/DEVELOPMENT.md`; #1086 writes it on `master`, whose
  pull requests read `CODEOWNERS` from there.
- **2026-12-29, the pictures of the home page are first as they should be, and
  get lighter afterwards.** Adopted: the way around the machine has the pixels
  and the frames of the reader's screen, on a computer and on a phone, for the
  whole way. Then motion that is not needed goes, and with it the weight. A
  reader who sees all of it may load up to 45 MB, none of it comes before the
  photograph of the first screen, and the pictures come from a host for large
  files (`site/art/README.md`). Rationale: on a computer the pictures were 1.8 to
  2.4 times too small for the screen and moved as a flat plane 23 times a second,
  which one takes for lost frames, most of all where the way goes slowly behind a
  heading; the photograph of the first screen beside them made it worse. Fewer
  bytes had been the aim before the quality was there. Constraints: the look and
  the scenes stay, the page does not become a video, and the browser draws no
  machine of its own: it has the shape, and every color comes from the pictures.
  Written in "The way through the home page" and "The weight of the home page" of
  `site/DESIGN.md`.
- **2026-12-29, all pictures of the home page come before its way opens.** Adopted:
  the first screen waits for them, 35 MB and 3 seconds at 100 Mbit/s, and shows how many
  are there with what is on it anyway: the light of the ruby, and a light that goes round
  the button. Nobody waits for more than 15 seconds, and whoever comes back to a place on
  the way does not wait. Rationale: the slightest hitch on the way is what one remembers
  of it, and while the pictures came on it, one could not tell the line from the device.
  It replaces what the line and the reader's pace decided before, which stays for a slow
  line. Constraints: the photograph, the title, the header and the asks are there from
  the first paint, and none of them waits. What
  makes a device late is measured on the device, with one thing left out at a time
  (`#measure`), before anything is made lighter. Written in "The weight of the home page"
  of `site/DESIGN.md`.
- **2026-12-29, fewer words on the home page, and good ones.** Adopted: a word that a
  picture or another word says already goes, the same action has the same words, and a
  new word is read by a native reader of its language, or by two models that write it
  well, before it is published. Rationale: `Play (40 s)` or `Consult your agent` read like
  a specification and a translation, which takes more from the page than the word gives.
  Written in "The words of the home page" of `site/DESIGN.md`.
- **2026-12-29, the asks of the home page talk something over.** Adopted: an ask
  starts a conversation with the reader's agent. The agent asks how the system of
  the reader is, compares ways to do it, shows the configuration and the Ruby of
  the one that the reader has chosen, and runs and changes nothing before the
  reader agrees. Six topics stand at the end of the page: the use for one's own
  system, the routing to model APIs, a limit for tokens, limits for MCP tools, the
  installation into one's own nginx, and the trial in Docker. The button of the
  header opens the same list with some more, from everywhere, and that of a scene
  the ask about what has been seen. Rationale: who meets the software here wants to
  know what it could do for their system before they run a container, and what
  else one could ask for stood behind a small link that nobody found.
  Constraints: no agent or app of another maker stands in a heading, and what a
  reader can press at the end has the same weight in every line. The text of an
  ask can have 200 characters in Japanese and 360 in English; the page itself has
  the same limits as before. It replaces, of the next decision, the trial as the
  one thing that every button leads to, and the list behind a link. Written in "The
  home page" of `site/DESIGN.md`.
- **2026-12-28, a scene of the home page begins with what the reader wants and
  ends with one button.** Adopted: the first line of a scene says what the
  reader wants or has, the second one is the answer and comes when it has
  happened, and then a white button comes, with which the reader's agent tries
  exactly that in Docker, without an API key. Every button that hands over an
  ask opens its card, where the text is read, changed, copied or given to an
  app. At the end the ruby says one thing, the trial, and what else one can ask
  for is a list behind one link. The trial has an example and a guide of its
  own, `examples/gateway/`, with the rules of the test behind the pictures.
  Rationale: a reader who did not know the software saw a fine machine, but
  could not say which problem of theirs it solves, or what to press; the answer
  stood there before it was to be seen; and ten names at the end asked for a
  choice before the reader knew what for. Constraints: the title and the pictures
  stay; what a part says is two plain statements, without a question mark, a full
  stop or a figure of speech; no agent or app of another maker stands in a
  heading. The button of the header is a thin line, so that the white one is what
  the page offers at that moment. The most characters of the page rise from 255 to 370 in
  Japanese and from 375 to 580 in English. It replaces, of the two decisions of
  2026-12-27 below, the second line that waits in gray, the names and the field
  in the ruby, and the sheet below the button of the header. Written in "The
  home page" of `site/DESIGN.md`.
- **2026-12-27, the home page is one machine that moves with the scroll
  position.** Adopted: one stage stays in the window, and the scroll position
  moves a camera around the engine, through three scenes and into its ruby,
  where the asks are. In each scene a line of Ruby is changed or another key
  is used, and the next request gets something else: another model API, a
  refusal when the budget of tokens is used up, a tool that passes. A button
  lets the page go on by itself, through all of it in about a minute, and
  whatever the reader does stops it. It is not a video. All pictures are
  rendered from the model of the engine before; the browser takes them apart
  with WebCodecs, and nothing is drawn while the page is read. They are in
  the repository, but not in its source archives and tarballs. The header has
  the logo, the documentation, the other language and a button that hands
  over the ask of the scene, and a plain footer has the versions and the
  links. Rationale: what a browser drew did not have the quality of the first
  photograph, three places that looked alike did not show three different
  uses, and controls and words that looked like parts of the machine competed
  with it. Constraints: the parts of the page below each other say everything
  without JavaScript, in print, with reduced motion, for a reader who saves
  data, and without WebCodecs or a graphics processor; every picture is there
  in two sizes, and the speed of the line chooses; the limits of words, links
  and weight. It replaces the three acts, the inside that the browser draws
  and the button that stops the motion of the decision of 2026-12-26 below,
  and the menu, the cover, the header and the footer of the next one. Written
  in "The home page" of `site/DESIGN.md`.
- **2026-12-27, everything on the home page is asked of an agent.**
  Adopted: what can be pressed for something that a person wants to do gives
  a text for an agent: a trial with Docker, the installation, the three uses
  of the scenes, a rule of one's own, an upgrade, the search for a fault, and
  questions. Each text is seen in full before it is copied, and a field takes
  the reader's own words. The link to Docs left the header, the scenes no
  longer lead to guides, and the command left the cover. The header has the
  logo, the link to the other language and the menu. The menu is the cover of
  the engine, which closes over the page; its button says that it closes, and
  the browser's step back closes it as well, because a reader who pressed an
  ask does not know that a menu has opened. The footer is the metal plate of
  the engine. Rationale: text
  is read by agents, so a link to a document in the middle of the page gave
  a person something to read. The documents stay reachable from the menu and
  the plate at the foot. It replaces the setup prompt, the command and the
  header and the footer of every page in the decisions of 2026-12-26 and
  2026-12-24 below. Written in "The asks of the home page" of
  `site/DESIGN.md`.
- **2026-12-26, the home page shows one machine.** Adopted: an engine,
  painted all over, with a ruby at its center, takes the place of the line
  drawings of 2026-12-24. The page has three acts: the engine with the
  title, the setup prompt, the versions and three paints; its inside, in
  which the scroll position moves requests through the ruby and each of
  three scenes shows the line of Ruby that decides; and its cover with the
  prompt and the command. The title says that the gateway runs in nginx and
  is written in Ruby. The page has one palette, the dark studio, and faces
  of its own. Rationale: the drawings were understood, but they could have
  stood on the page of another gateway and gave no reason to look twice;
  what has to be read is read by agents. Constraints: the limits of words,
  links and weight in "The home page" of `site/DESIGN.md`; the finished
  pictures say everything without JavaScript, in print, with reduced motion
  and without a graphics processor; no library, no video, nothing from
  another origin; a button stops the motion; no mark or shape of a real
  maker. It replaces the pictures, the reading order and the limits of the
  decision of 2026-12-24 below. What stays from it: no sentence that
  explains, no list of documents, and the header and the footer of every
  page.
- **2026-12-24, a page of the documentation hands itself to an agent.**
  Adopted: below the title of every page made from a Markdown source, in
  both versions and languages, one row copies a request for an agent or the
  page's Markdown, and opens the request in Claude Code or Codex; `llms.txt`
  starts with three tasks (try or install, write a configuration, move from
  v2). Rationale: the pages are long, and the exports for agents existed
  without a visible entry. Scope and constraints: "Handing a page to an
  agent" in `site/DESIGN.md`; no logo of another company, only link forms
  that their makers document, and no instruction to an agent in the Markdown
  itself. The documentation is not shortened. The home page is changed by a
  pull request of its own.
- **2026-12-24, the home page shows what ngx_mruby does in pictures.**
  Adopted: the home page has the title, two buttons, a picture of the whole,
  three scenes (the model decides the destination, the budget of tokens
  stops the next request, the allowed MCP tools pass), the prompt for an
  agent, one command and the status of the versions, in both languages. It
  has no sentence that explains and no list of documents. Words are the last
  means: a picture that is not understood is redrawn. In the pictures only,
  gradients, red outside a control and a motion of up to five seconds are
  allowed; the documentation pages keep the flat rules of 2026-12-08. The
  header holds Docs, search, the theme, the language and GitHub, and the
  footer one or two lines, on every page. A new guide is linked from the
  documentation index, not from the home page. Rationale: the home page had
  become a page of text whose list of documents grew with every guide, and
  the details are read by agents, for which every page has its Markdown.
  Constraints: the pictures show only what the newest pre-release does; the
  still picture says everything without JavaScript, in print and with
  reduced motion; no performance figure and no external load. It replaces
  the reading order of the home page of 2026-12-08, and the requirement to
  link a new capability from the home page. Written in "The home page" of
  `site/DESIGN.md` and "Presenting v3" of `AGENTS.md`.
- **2026-12-23, one approval on `master` and `next`, and `v2.x` updated
  by administrators only.** Adopted: the ruleset `protected-lines` asks for
  one approval by someone other than the author and the last person who
  pushed, `v2x-update-by-admin` lets only administrators update `v2.x`, and
  `no-tag-shaped-branches` keeps a branch from being named like a release
  tag. The default permission of `GITHUB_TOKEN` is read, and GitHub Actions
  cannot approve a pull request. A merge that meets the conditions of
  "Review and merge" is made with the exception of these rules for
  administrators. Rationale: no single account with write access can change
  a line alone, or publish a branch that looks like a release tag.
  Constraint: a ruleset of a repository that a personal account owns cannot
  exempt GitHub Actions, so the workflow that pushed `v2.x` became a check
  (#1063). Written in "Branches and pull requests" and "Review and merge"
  of `AGENTS.md`, and in "Promoting v3 to master" of `docs/DEVELOPMENT.md`.
- **2026-12-21, `v3.0.0-rc.4` before the four AI gateway capabilities are
  complete.** Adopted: `v3.0.0-rc.4` is published with the first of the four
  capabilities, the MCP gateway parts (#1034, #1038), and the other changes
  since `v3.0.0-rc.3`, and `v3.0.0-rc.5` is the release candidate that has
  all four. It replaces parts 1 and 2 of the decision of 2026-12-20 below
  where they name `v3.0.0-rc.4`; v3.0.0 still follows two weeks after the
  last release candidate, now `v3.0.0-rc.5` or a later one. Rationale: the
  capabilities that are left change the binary and take their own reviews
  and measurements, and the changes that are ready should reach users
  without waiting for them. `v3.0.0-rc.4` also carries the fixes of
  GHSA-wc5q-3w7h-4h55 and GHSA-36c9-mj26-mgcf, which both lines get
  together (v2.8.2). Written in the rows of section 4, step 9 of
  section 6 and item 20 of section 7 of the plan and in the rows of the queue.
- **2026-12-20, four AI gateway capabilities before v3.0.0, the release
  candidate that precedes v3.0.0, and fixes of third-party gems.**
  Adopted, in three parts:
  1. v3 adds four capabilities, implemented on `next` one after another in
     this order: the MCP gateway parts, `Nginx::MCP`, a Ruby library in the
     default build without new C, first part A for operators who run their
     own MCP service (the check of a request, a limit per principal and
     tool, the detection of repeated calls, a cache of the discovery
     answers, a record without the values of the arguments, and the
     answers when the service is slow or down), then part B for operators
     who put nginx in front of MCP servers that others run (the refusals,
     the authorization of a tool per tenant, the pinning of `tools/list`,
     and the credentials toward the backend)
     ([mcp-gateway.md](proposals/archive/mcp-gateway.md) has the form and the
     scope); `Nginx::Async::HTTP.sub_request` with a
     method, a body and headers, through a location whose `proxy_pass`
     calls the external API; the event filter that replaces or removes an
     event or ends the stream after a last event; and an API that verifies
     a JWT, an Ed25519 signature and an HTTP Message Signature of RFC 9421
     with the OpenSSL that nginx links. Rationale, from a survey of primary
     sources on 2026-12-20: external guardrails, a semantic cache and the
     validation of tokens, which most model API and MCP gateways offer,
     need a call from Ruby to another service with a method, a body and
     headers, or the verification of a signature in Ruby, and `next` has
     neither (`sub_request` sends a GET with query arguments to a location,
     and `auth_request` leaves the validation to another service); the body filters of OpenResty, njs, Envoy and
     Pingora give a script chunks, not SSE events, while the event filter
     of `next` frames the events in C; and the documentation of the MCP
     gateway products surveyed shows no standard feature that pins the
     answer of `tools/list` (Zuplo writes that its gateway does not do it
     today). Written in the
     plan: step 9 of section 6, item 20 of section 7 and the rows of
     section 4, which move `sub_request` with a method, a body and headers
     from after v3.0.0 to before `v3.0.0-rc.4`.
  2. `v3.0.0-rc.4` is tagged when the four are on `next`, and v3.0.0
     follows when rc.4, or a later release candidate, has been out for two
     weeks without a defect that blocks the release. The date 2027-01-03,
     two weeks after `v3.0.0-rc.3`, no longer applies. Rationale: the four
     change the binary, and the decision of 2026-12-11 brings each such
     change to users in a release candidate before the stable tag. Written
     in item 20 of section 7 of the plan and in the row of the queue.
  3. ngx_mruby opens no pull requests on libraries that the owner of this
     repository does not maintain, such as mattn/mruby-onig-regexp and
     mattn/mruby-json. A fix that ngx_mruby needs in such a gem goes into
     its copy under `mrbgems/`, which the build uses. Rationale: whether
     those upstreams are maintained is not known, and a fix should land
     when ngx_mruby decides and releases it. For mruby itself
     (mruby/mruby), a pull request is offered only for the fix of a
     serious defect, and whether to offer it is decided with the owner for
     each fix. Written in "Other repositories" of `AGENTS.md` on `next` by
     the pull request that records this decision, and on `master` by a
     pull request of its own.
- **2026-12-20, the performance of the tree of v2.8.0.** Adopted: the
  owner accepted both rows for v2.8.0. The comparison of v2.7.22 with
  `4f9846a30` (the code and tests of the tag `v2.8.0`; `sh
  test/perf/compare.sh`, N=20000, WARMUP=2000, in an ubuntu:22.04
  container on linux/arm64, judged without the GC because the mruby 3.3.0
  of v2.7.22 has no constant cache) has two rows that are not `ok`: `var`
  at `WARN`, 19431 to 20381 instructions per request (+4.89%), above the
  +3.95% accepted for the check before the tag (#1024); and `match` at
  `FAIL`, 33085 to 40904 (+23.63%), a scenario that the fix of
  GHSA-5wcj-q55x-rvjc added to the comparison, so that #1024 did not
  measure it. Rationale: of `match`, the fix accounts for +3.43% (the
  next row); the rest comes from the changes of `master` before the fix,
  whose cost was not split by function. "Upgrading" in
  `docs/releases/v2.8.0.md` and `.ja.md` gives these numbers.
- **2026-12-19, the comparisons before the tags of v2.8.0 and
  v3.0.0-rc.3, and the fixes of the advisories.** Adopted: the owner
  accepted each difference for its release.
  - The check before v2.8.0 (#1024): `var` at `WARN`, 19466 to 20235
    instructions per request without the GC (+3.95%),
    [recorded on #1024](https://github.com/matsumotory/ngx_mruby/pull/1024#issuecomment-7867613272).
  - The check before v3.0.0-rc.3 (#1023): `filter` at `FAIL`, 13021 to
    14592 without the GC and the constant lookups that missed the cache
    (+12.06%), from method lookups that miss the method cache of mruby in
    the head with the same number of lookups,
    [recorded on #1023](https://github.com/matsumotory/ngx_mruby/pull/1023#issuecomment-7867612892).
    The comparison of v3.0.0-rc.2 with the tree of the tag (`9ad8f9d58`,
    in the same container) has every measured row `ok`, `filter` +0.20%
    (13013 to 13039).
  - The fix of GHSA-5wcj-q55x-rvjc on `master`, compared with
    `10a3761ec` (judged without the GC and the constant lookups that
    missed the cache): `match` at `WARN`, 39536 to 40893 (+3.43%), within
    the +4.0% accepted for this change on 2026-12-14, and `ruby_call_10`
    at `WARN`, 33513 to 34728 (+3.63%), within the +4.0% accepted on
    2026-12-19. Its records were on the pull request of the private fork,
    which is deleted with the publication; the body of #1026 has them.
  - The fixes for builds that take `Regexp` from mruby's own
    mruby-regexp (`68685b093` on `master`, `15bf56669` on `next`) have no
    commit of a failing test: the suite runs the default build, whose
    `Regexp` is mattn/mruby-onig-regexp. A comparison before and after
    each change with a mruby-regexp build was accepted in its place.
- **2026-12-13, fixes of the bundled mruby that upstream does not have.**
  Adopted, and written into "Do not" in `AGENTS.md` by the fix of
  GHSA-2v3f-v5p6-xw28 (`4f9846a30` on `master`, `9ad8f9d58` on `next`).
  `mruby/` may carry a fix of a defect that was confirmed in ngx_mruby
  and that upstream mruby does not have yet, as a change of this
  repository in a commit of its own, with its test in the suite of this
  repository, and with an entry under "Do not" that names the files, the
  reason and how to tell that a release of mruby has the fix; the update
  of `mruby/` to such a release removes it. Published fixes of upstream
  are applied as they are (mruby/mruby d26567b5af, 5935ee7950).
  Rationale: a defect that ends a worker cannot wait for a release of
  mruby, and the entry keeps the change visible for the next update. The
  pull request to upstream mruby with the fix and a test of mruby's own
  suite was prepared on 2026-12-20, after the publication of the
  advisory, and was not submitted, because it is not established that
  upstream mruby wants the change for its own users; offering it waits
  for that and for a new decision under "Decisions". Whether or not it
  is offered, the fix stays in `mruby/` until a release of mruby has it
  (the row in the queue).
- **2026-12-13, the GC settings of mruby 4.1 on `next`.** Adopted, as
  recorded on [#1008](https://github.com/matsumotory/ngx_mruby/pull/1008#issuecomment-7674523179),
  which implements it. It replaces the first sentence of the row
  "2026-10-31, mruby performance" below (keep mruby's default GC settings);
  the rest of that row holds. Scope: the http and the stream modules of
  `next`, with the settings that `master` has had since #1003. The states
  turn off the full GC that mruby 4.1 runs before it adds a heap page
  (`ngx_mrb_gc_settings()` and `ngx_mrb_gc_check_memory()` in
  `src/http/ngx_http_mruby_gc_roots.h`), so that the heap grows when it is
  full and the incremental GC runs as before mruby 4.1. Rationale: with
  mruby's defaults, the cost of an allocation grows with the number of
  objects that a worker keeps: with a Hash of 200000 Strings kept,
  1,000,000 short Strings took 2.4 s instead of 0.09 s in the mruby of
  `mruby/` built alone. The row of 2026-10-31 kept the defaults because the
  remedies measured then (a larger heap page, a heap made larger at the
  start) raised the work without the GC by up to 17%; these settings add no
  page in advance, and the callgrind comparison of #1008 kept every
  scenario `ok`. Constraints: a worker keeps a larger heap; a later pull
  request reverts the settings if a measurement shows a cost.
- **2026-12-12, go-aheads and the work after them.** Adopted. The merge of
  a security fix from an advisory's private fork, the release with its tag,
  and the publication of an advisory each need a go-ahead of the owner.
  The operation after a go-ahead is a step of the release like the others,
  also when it is made on the page of the advisory. Scope: both lines of
  the repository. Rationale: what needs a go-ahead is the decision to make
  something public; the clicks after it decide nothing, and as manual steps
  for the owner they add work and no check. Constraints: the go-ahead for
  the merge and for the release is asked for before the merge, and names
  the change of the ruleset `protected-lines`; the one for the advisory
  after the release. Without a go-ahead, the operation is not made. It
  replaces, in the rows "2026-11-02, development coordination" and
  "2026-11-02, release publication" below, that the owner publishes
  advisories. Written in `AGENTS.md`, `CONTRIBUTING.md` and "Security
  fixes" of `docs/releases/README.md` by [#1004](https://github.com/matsumotory/ngx_mruby/pull/1004)
  on `master`, and on `next`, with the Japanese pages, by
  [#1005](https://github.com/matsumotory/ngx_mruby/pull/1005).
- **2026-12-12, the bundled mruby of the v2 line.** Adopted: it moves from
  3.3.0 to 4.1.1 in v2.8.0
  ([#1003](https://github.com/matsumotory/ngx_mruby/pull/1003)).
  Rationale: mruby 3.3.0 has published memory-safety defects
  (CVE-2025-7207 in the code generator, fixed in 3.4.0, and the
  use-after-free of `sprintf` of mruby/mruby#6781, fixed in 4.0.0), and
  mruby makes no maintenance releases of 3.x that would fix them.
  Constraints: what the update changes for scripts, configurations and
  builds of v2 is restored in ngx_mruby, and not in `mruby/`; security
  comes before compatibility, so that nothing is restored that brings a
  fixed defect back, and what cannot be restored gets its entry in the
  release notes. It replaces the result of 2026-12-12 in the state above
  that `master` keeps mruby 3.3.0, and "v2.7.21 is the last v2 release on
  `master`" of the row of 2026-12-11 below, of item 19 of section 7 of the
  plan and of "Decisions on the promotion" in `docs/DEVELOPMENT.md`:
  v2.7.22 followed it, and v2.8.0 comes from `master` as well. It is
  written in `docs/releases/v2.8.0.md` by #1003, and these sentences of the
  plan and of `docs/DEVELOPMENT.md`, with its Japanese page, are changed by
  [#1006](https://github.com/matsumotory/ngx_mruby/pull/1006).
- **2026-12-12, bundled components with a known vulnerability.** Adopted: a
  bundled component (mruby, ngx_devel_kit, an mrbgem that the build takes,
  or a library inside one) with a published vulnerability is updated on
  every supported line to a version that fixes it. Rationale: which Ruby
  code runs in a user's nginx cannot be known, so an analysis that
  ngx_mruby itself does not reach the defect does not show that a user is
  safe, and compatibility is no reason to keep the defect. Constraints: the
  incompatibilities that the update brings to v2 are handled as defects of
  the update. To be written in "Branches and pull requests" of `AGENTS.md`
  and in `SECURITY.md` by #1003, which reach `next` with the next merge of
  `master`.
- **2026-12-11, the stable v3.0.0 and the promotion of v3 to `master`.**
  Adopted; recorded as item 19 of section 7 of the plan and in
  "Decisions on the promotion" of `docs/DEVELOPMENT.md`. After the
  promotion, `next` stays the development branch of v3.1. nginx 1.31.11
  and 1.30.9 and mruby 4.1.1 land on `next`, then `v3.0.0-rc.2` is
  tagged, and v3.0.0 follows when the last release candidate has been
  out for two weeks without a defect that blocks the release. v2.7.21,
  with the update to nginx 1.31.11 and 1.30.9, is the last v2 release
  on `master`. After the promotion, a fix that both lines need goes to
  `master` first and is backported to `v2.x`; the owner gives the go and
  makes the repository settings that need admin rights. Rationale: the
  updates of the binary reach users in a release candidate before the
  stable tag; `master` stays the released line that the default branch
  builds; merging `v2.x` into `master` would bring changes made only for
  v2. This replaces the "Open questions" of that section, which gave
  these as recommendations, retiring `next` as the alternative, and left
  the length of the last release candidate open.
- **2026-12-10, the performance of the check before `v3.0.0-rc.1`.**
  The two `FAIL` rows of the comparison of `70c821a6e` with `v2.7.20`,
  which [#978](https://github.com/matsumotory/ngx_mruby/pull/978) quotes,
  are accepted: `sleep`,
  13429 → 14200 Ir per request in the judged column (without the GC and
  the constant lookups that missed the cache), +5.74%, and
  `stream_sleep`, 10699 → 11282 Ir per session, +5.45%. `70c821a6e` and
  the tag commit `23c19fb0e` build the same measured binary (`sh
  test/ci/changes.sh 70c821a6e 23c19fb0e` gives `perf=false`). Scope:
  this comparison only; a later `perf` job or check before a tag that
  reports `FAIL` goes to the owner again (AGENTS.md "Design principles").
  Rationale: in both scenarios the head runs fewer instructions in total
  (15896 → 15448, −2.82%; 12873 → 12226, −5.03%) and without the GC alone
  (−6.26%, −6.80%); the judged column grows because only the base, with
  mruby 3.3.0, which has no constant cache, misses constant lookups (4
  per request, 1720 and 1406 Ir), which that column subtracts from the
  base, while mruby 4.1.0 of the head misses none. The same cause is why
  the same two rows were accepted on 2026-11-25 (against `v2.7.13`) and on
  2026-12-06 (against `v2.7.19`), each for its comparison only (below).
  The comparison that "Before a tag" asks for, the head against
  `v3.0.0-beta.1`, has no `WARN`, `FAIL` or `ERROR`. It replaces no rule.
  The record is this entry.
- **2026-12-09, what public records hold.** Adopted decision of the owner.
  Scope: every branch, and everything that the repository publishes (tracked
  files, commit messages, the text of pull requests and issues and their
  comments, release notes, CI logs). They hold what changed, why it is
  correct and how it was checked, and never secrets, the developer's
  environment (local paths, user and host names, the machine and tools) or
  information about people (e-mail addresses, quotes, who said or decided
  something, how the work was divided, keys and billing). Where a result
  depends on the environment, the record gives the CPU architecture, the OS
  or container image and the versions. A rule is written with its reason,
  and the date of the decision stays in this file; a procedure may name the
  role that acts. Rationale: the work can be continued from anywhere, and a
  reader who judges or repeats a result needs the content and the reasons;
  the name of who decided does not show that a rule is right. Constraints:
  `.github/scripts/check_public_text.py` and the workflow `public-text`
  check the added lines, the commit messages, and the title and body of
  every ready pull request, and nothing turns a finding off. It extends the
  row "2026-11-02, public records" below. Written in "What public records
  hold" of `AGENTS.md` by [#972](https://github.com/matsumotory/ngx_mruby/pull/972)
  on `master`, which reaches `next` with the merge of `master` into `next`;
  [#973](https://github.com/matsumotory/ngx_mruby/pull/973) rewrote the lines that are only on `next`, and
  [#975](https://github.com/matsumotory/ngx_mruby/pull/975), the merge of `master` into `next`, brought #972 and
  [#974](https://github.com/matsumotory/ngx_mruby/pull/974) and the Japanese text of what #972 changed.
- **2026-12-09, the agent kit: Codex on the subscription track, the plan
  usage of the status line, the plugin for Antigravity CLI, and the Gemini
  API in the protocols of the v3 plan.** Adopted decisions of the owner. Scope: the agent
  kit (`matsumotory/ngx-mruby-agent-kit`) and its proposal. (1) The
  subscription track supports Codex as well as Claude Code. Rationale:
  both agents document, as features of their own, sending their telemetry
  and hook events to a destination that the user chooses; neither
  provider's terms address a local destination; what Anthropic forbids is
  collecting, storing or intermediating claude.ai credentials, which the
  kit never does. The two agents are in the same state and are treated
  alike: if either provider forbids this use, the kit drops it for both.
  The kit's README says that the kit uses documented features and that the
  terms do not address a local destination, not that a provider approved
  it. The receiver drops `user.email`, `user.account_id`, and the
  arguments and output of tools from Codex's log records before it stores
  anything, because Codex puts them in every log record and in its tool
  records. (2) Case 3 (a warning before the limit) uses the plan usage
  that Claude Code passes to the status line command (`rate_limits`), only
  when the user chooses it in the setup: the setup shows the exact lines
  that it would write to `statusLine` in the user's settings, writes them
  only after the user agrees, keeps the output of a status line that is
  already there, and the undo restores the file; the kit never changes the
  status line without that agreement, and the thresholds on tokens and
  estimated cost stay. Rationale, the sessions' reading of the sources:
  the status line's input is the only documented source of the plan usage
  that the kit can read without standing between the agent and the
  provider (telemetry and hooks carry none; the
  `anthropic-ratelimit-unified-*` response headers reach only a gateway
  between Claude Code and Anthropic, which the subscription track never
  is), and a plugin cannot set the status line, which lives in the user's
  settings file. (3) The plugin for Antigravity CLI starts with the tool
  rules and the record of tool calls of the subscription track, through
  its hooks, and needs Antigravity CLI 1.5.27 or later; on the
  subscription track it shows no token counts or cost (the API key track
  of decision (5) shows them). Rationale, the sessions' reading of the sources: the CLI
  offers `command` hooks and documents no telemetry export, and before
  1.5.27 a deny on a tool without static permission resources is not
  honored; from 1.5.27 it is a prompt that the user can approve in an
  interactive session, and a denial in a headless or autonomous run. (4)
  Before deciding whether the protocols of the v3 plan include the Gemini
  API (the API key track for Antigravity CLI), a session checks with a
  Gemini API key, in a few calls, whether the CLI accepts
  `http://127.0.0.1` and a path in `GOOGLE_GEMINI_BASE_URL`; a key of the
  free tier is allowed for that check. Rationale, the sessions' reading of
  the sources: the documentation shows only an https origin without a
  path. (5) After that check, also on 2026-12-09: the protocols in the
  scope of the v3 plan include the Gemini API (`generateContent` and
  `streamGenerateContent` of the Gemini Developer API), and the agent kit
  builds an API key track for Antigravity CLI, in the same plugin as its
  tool rules and record of decision (3). Scope: item 13 of section 7 of
  `docs/proposals/v3-plan.md` (the protocols of the plan, and the
  paragraph "Protocol scope" of its section 4) and the agent kit. The
  check, run by a session with Antigravity CLI 1.5.26 in API key mode
  (`modelProvider` `gemini` in the settings of that session only,
  `GEMINI_API_KEY`, `GOOGLE_GEMINI_BASE_URL`) and one request on a key of
  the free tier: the CLI accepted `http://127.0.0.1` with and without a
  path as the base URL, and sent `POST
  <base>/v1beta/models/<model>:streamGenerateContent?alt=sse` with the key
  in `X-Goog-Api-Key` and `Accept-Encoding: gzip`; through a local
  pass-through that removed `Accept-Encoding`, the Gemini API answered 200
  with `text/event-stream`, uncompressed, every event carried
  `modelVersion` and `usageMetadata` (the prompt, candidates and total
  token counts), and the CLI printed the answer. Rationale: the CLI's API
  key mode points at a local proxy as its documentation describes, and
  the stream carries the usage that the kit needs, so the API key track
  of Antigravity CLI has the same shape as those of Claude Code and Codex
  and reads the usage with the SSE event filter that the API key track
  already uses; nothing has to be added to ngx_mruby for it. It replaces
  the exclusion of the Gemini API from the protocols of the plan, and the
  statements that the API key track of Antigravity CLI waits for that
  widening (section 7 of the proposal, and the entry of 2026-12-08
  below). Written in section 1 (decisions 7 to 10; decision 10 holds
  decisions (4) and (5)) of [the proposal](proposals/agent-kit.md), with
  the sources read on 2026-12-09 and the facts of the check in its
  section 4.1.
  Decision (1) replaces the open point of section 7 of the proposal on
  OpenAI's terms. The sessions' reading of what the decisions change
  elsewhere: decision (2) closes the open point of section 7 on the status
  line, and, in the entry of 2026-12-08 below, the plugin for Antigravity
  CLI no longer waits as a whole for the two things that it names: its
  subscription track goes ahead through the hooks, which relay no
  credential, so item 6(a) of Antigravity's Additional Terms (credentials
  such as OAuth tokens used outside the official runtime) does not concern
  it; its API key track is decided by decision (5). The sessions' procedure, not
  decisions of the owner: the credential of an upstream MCP server stays
  in the agent's MCP settings and the kit relays it unchanged; the OTLP
  receiver's refusal of compressed exports stays an open point of the
  proposal, because the default build of ngx_mruby has nothing that
  inflates a request body and adding it is a change of the default build
  that the owner decides.
- **2026-12-08, the scope of the home page and its reading groups.**
  Adopted; the rendered pages of #960 were approved for the merge on
  2026-12-10. The home page holds the current capabilities, one quick
  start and the documentation grouped by task: "Get started",
  "Reference" and "Features and topics". The detailed builds stay in the
  install guide, and the three nginx and Ruby examples of routing,
  streamed usage and accounting move to the bilingual guide
  `docs/guides/proxy-examples.md`, whose introduction and numbered
  headings follow the order of a request. The header, the home content
  and the footer share the edges of one container
  (`--content-width-home`); prose and code keep the reading measure on
  its left edge. The release labels and their values stay close and wrap
  together when the text is enlarged. Navigation links have no resting
  underline, while links in prose keep a quiet one. The spacing of
  `site/DESIGN.md` is 96px between sections, 36px before subsections
  and 12px below headings. Headings keep the weight 700, for which the
  headings of the Japanese release notes are worded so that no last
  line holds one or two characters. Rationale: reading down the page, a reader
  sees what the page covers and what comes next, and keeps their place
  without reading through detail that belongs to a guide. This replaces
  the centered home column of #959 and the requirement to show the three
  examples on the home page. The guides that a pull request links from
  the home page for a capability that v2 does not have (the body reader
  of #968, the token counts in OpenTelemetry spans of #965) are in the
  group "Features and topics". The development notice of the home page
  takes the same container as the home content.
- **2026-12-08, ngx_mruby beside coding agents (the agent kit).** Adopted
  decisions of the owner. A developer who already runs a coding agent
  installs a plugin that starts ngx_mruby locally and lets them see and
  control what the agent does, and the agent extends it with Ruby
  handlers. (1) The plugins live in one repository of their own,
  `matsumotory/ngx-mruby-agent-kit`, whose name is also the plugins'
  name; ngx_mruby keeps the capabilities and their tests. The plugins for
  Claude Code and Codex come first and one for Antigravity CLI follows;
  what depends on a provider lives in a directory per provider. The
  plugin for Antigravity CLI waits for two things, which the entry of
  2026-12-09 above settles (its decisions (3) and (5)): its API key track
  needs a decision to widen the protocols of the v3 plan, which then left
  the Gemini API out, and section
  6(a) of its terms forbids using credentials that Antigravity's services
  issue, such as OAuth tokens, in third-party software outside the official
  runtime, so ngx_mruby does not relay them. Its subscription track has
  only its `command` hooks to work with, because its CLI has no other kind
  of hook and no documented telemetry export. (2) Two
  tracks, kept apart and each within the providers' published terms: the
  API key track, in which ngx_mruby sits between the agent and the
  provider and forwards the developer's key without storing it, and the
  subscription track, in which ngx_mruby sits beside the agent and uses
  only the agent's telemetry, its hooks and remote MCP servers; ngx_mruby
  never relays a subscription sign-in. (3) The first prototype is the API
  key track; the model traffic comes before MCP. (4) It proceeds next to
  the work for `v3.0.0-rc.1` and is not a condition of it. Rationale: a
  developer billed per token wants first to see what their agent sends and
  costs; Anthropic forbids third parties to intermediate a subscription's
  credentials (Claude Code's legal and compliance page); Anthropic forbids
  the Claude Code and Anthropic names in a product name, and OpenAI the GPT
  brand and model names, so the name does not name an agent and one
  repository holds the plugins and their common parts. Written in
  [the proposal](proposals/agent-kit.md), with the sources read on
  2026-12-08. Scope: the new repository, and on `next` the capabilities
  and tests that the kit uses. It replaces nothing adopted.
- **2026-12-08, where the test of `ngx_otel_module` runs in CI.** Adopted
  decision of the owner. The test of the observability guide, which builds
  nginx/nginx-otel against the nginx of `test.sh`, runs only in the runs of
  the full matrix (the nightly run, the check before a tag, the label
  `full-matrix` and "Run workflow"), in one cell: nginx 1.30.8 with the
  dynamic module, OpenSSL 3.5.9 installed and no `--with-openssl-src`.
  That cell is also one of the four cells of a pull request's run, so the
  test is chosen by the kind of run, not by the cell: the run of a pull
  request without the label does not run it. The author of a change that
  touches the log phase or variables runs it locally in a Linux container;
  which files make a change touch them is decided by the pull request
  that adds the test. Rationale, measured on 2026-12-08 in a Linux container
  on arm64: building the module took 3 min 39 s, of which 1 min 11 s
  fetched about 630 MB (gRPC and opentelemetry-cpp); gRPC v1.49.4, which
  nginx-otel pins, does not build with OpenSSL 4.1.1; with
  `--with-openssl-src`, two OpenSSL libraries load in one process; and the
  rules of CI run locally what can run locally. Spans arrived with the
  values that an mruby log handler set, and valgrind with the options of
  CI reported 0 errors. The measurement used `ubuntu:22.04` on arm64 (11
  CPUs, 4 parallel jobs as in CI), `next` at `51c59b898`, nginx-otel at
  `e3b6c98` (gRPC v1.49.4, opentelemetry-cpp v1.23.0), `cmake
  -DNGX_OTEL_NGINX_BUILD_DIR=<objs>` and `make -j4`; the pull request that
  adds the test measures the time again on the x86-64 runner and quotes
  it. Scope: `.github/workflows/test.yml`, `test.sh` and the test of the
  observability guide on `next`. It replaces nothing adopted. To be
  written into `AGENTS.md` (the local checks and the checks that a pull
  request's run leaves out, with this reason, as for nginx-tests),
  `docs/test/README.md` and `.github/workflows/test.yml` by the pull
  request that adds the test. Written by
  [#965](https://github.com/matsumotory/ngx_mruby/pull/965), which
  lists in those files the changes whose authors run the test locally:
  `src/http/ngx_http_mruby_module.c`, `src/http/ngx_http_mruby_var.c`,
  `src/http/ngx_http_mruby_event.c`, the versions of nginx, and the files
  of the test.
- **2026-12-08, how the documents write versions.** Adopted decision of
  the owner. A line of releases is written as v2 or v3 in English and as
  v2系 or v3系 in Japanese, also where a Japanese text wrote v2 or v3 alone
  (安定版のv2系 and 開発中のv3系 where the text says whether it is stable
  or in development), and a single release
  starts with v (v2.7.20, v3.0.0, v3.0.0-beta.1). "3.0", "2.7", "2.x" and
  "3.x" alone no longer name a line. File names, URLs and anchors, tags,
  branch names, identifiers, command arguments, the values that code
  prints and the versions of other software stay as they are. Scope:
  `docs/` and `docs/ja/` on `next` (guides, concepts, references, test
  documents, the glossaries, `docs/releases/v3.0.0.md` and
  `v3.0.0.ja.md`), the root `README.md`, the rules of `AGENTS.md`, the rules and plans of
  `docs/proposals/`, the label of v3 samples and diagrams, the components
  of `site/src/` that are not only on the home page (the banner, the
  footer, the notices, the navigation) and the site checks that read their
  text. Not changed: the home page, which a separate pull request rewrites;
  the release notes of v2 (`docs/releases/v2.*` from `master`); headings of
  `master` that `next` quotes; the records of earlier decisions (this
  section, section 7 of `docs/proposals/v3-plan.md` and of
  `docs/proposals/site.md`); and `docs/proposals/archive/`. Rationale:
  "3.0" alone does not tell a reader whether the v3 line or the release
  v3.0.0 is meant. Recorded in `docs/glossary.md` and
  `docs/ja/glossary.md`.
- **2026-12-08, the site as the site of a middleware OSS.** Adopted
  decisions of the owner, taken after the rebranded home page went live.
  ngx_mruby is middleware, and its site is the site of a middleware OSS,
  not a product landing page: it is designed from what its users need and
  how they use ngx_mruby, and from the sites of comparable middleware
  projects. The home page shows a quick install, what ngx_mruby can do and
  samples, large; it has no demo whose meaning the reader has to work out
  and no control that the reader has to operate (the short traced example
  of the first screen, the marks that follow a value with their legend,
  and the model switch go), and no section that invites the reader to try
  the software without an API key. The hero is rebuilt short, with clean
  layout and spacing; the layout of the whole site is rebuilt so that
  text is not a narrow column at the left of wide code and the sections
  share their edges; the footer becomes a full-width band with the name,
  columns of links under headings and a closing line. Versions are named
  so that the line is clear: 「v2系」 and 「v3系」 in Japanese, "v2" and
  "v3" in English, and releases with a leading v (v2.7.20,
  v3.0.0-beta.1); "3.0" alone does not name a line. Scope: every page of the site, the home page first.
  Rationale: the readers are operators and developers who build nginx
  with the module and write Ruby handlers; the rebranded home page put
  demos and controls before what they need, its text sat in 608 px at the
  left of 1032 px code at 1440 px, and the twelve middleware sites
  surveyed have no such demos. It replaces, from the decisions of
  2026-12-07 and of the morning of 2026-12-08, the short traced example
  in the first screen, the traced marks of every example, the primary
  button "try it locally" and the order of the home page in
  `site/DESIGN.md` apart from the section of the shared dictionary and the
  planned uses. The decision of 2026-12-06 on the section of the shared
  dictionary below the hero ("Presenting v3" in AGENTS.md), decision 2 of
  2026-12-07 on the planned uses, the colors and the faces stay in force
  until the owner decides otherwise (questions of 3.5 of the proposal). Written in
  [the proposal](proposals/archive/site-middleware-oss.md), which hands the site
  over; the pull request that rebuilds the site rewrites `site/DESIGN.md`.
- **2026-12-08, the Japanese word for the log phase handler.** Adopted
  decision of the owner. The handler of nginx's log phase is written
  logハンドラ in Japanese, in the same form as accessハンドラ and
  contentハンドラ. "log handler" stays in English only in the name of a
  kind of traffic, 「log handlerのテレメトリ」, and the "log handler" in
  the list of words kept in English of the decision of 2026-11-02 refers
  to that name. Scope: `docs/ja/`, the Japanese strings of `site/src/` and
  `docs/releases/v3.0.0.ja.md`. Rationale: about 60 places in the Japanese
  documents already write logハンドラ, in the same form as accessハンドラ
  and contentハンドラ, and keeping the name of the traffic in English
  keeps it distinct from the phase handler. It replaces the reading of 2026-11-02 under which the pages of
  the AI gateway wrote the phase handler as log handler. Written into
  `docs/ja/glossary.md` by [#952](https://github.com/matsumotory/ngx_mruby/pull/952),
  which also rewrites the places that said log handler or ログハンドラ for
  the phase handler.
- **2026-12-08, the rebrand of the site.** Three decisions of the owner,
  adopted, on rendered prototypes of the home pages and two guides.
  1. The design of prototype v4 is the design of the site: cool steel
     neutrals with one accent, flat surfaces (no gradient, shadow or glow),
     radii 0, 4, 8 and 999 px, and every example read as one request in
     which the same value is followed from what the client sends to the
     line of Ruby that reads it and the status that comes back. The first
     screen of the home pages carries a short version of that example (the
     same API key sent three times: 200, 200, 429), beside the hero text on
     PC and below the primary button on phones (decided on 2026-12-07 after
     the prototype v3, confirmed on v4 on 2026-12-08). Scope: every page of
     the site. Rationale: the reader sees what the software does in the
     first screen, and the design serves the order of judgment of the
     decision of 2026-12-07 below. It replaces the navy, copper and
     metallic look of 2026-10-29 and palette A of 2026-10-19. Written into
     `site/DESIGN.md` by [#946](https://github.com/matsumotory/ngx_mruby/pull/946).
  2. The English face is Schibsted Grotesk (decided on 2026-12-07 on the
     rendered English home page, against Source Sans 3). It replaces Inter.
     Written into `site/DESIGN.md` by #946.
  3. The accent is ruby (decided on 2026-12-07, against a wine red), which
     ties the site to Ruby. It replaces the copper accent. Written into
     `site/DESIGN.md` by #946.
- **2026-12-08, AI gateway specialization and the site rebuild.** Adopted
  decision. The working hypothesis is that HTTP forwarding becomes basic
  infrastructure and that more of the control operators need moves to the
  layer that combines an AI application's models, agents and MCP
  components. ngx_mruby's goal is to be optimized for that layer and to
  support it, so v3 specializes in that AI gateway layer. The model API
  relay in v3.0.0-beta.1 is the first implementation, and MCP tool policy
  remains planned. The
  [public beta.1 report](https://research.sakura.ad.jp/blog/ngx-mruby-v3-beta1-report)
  describes the earlier research framing and the measured implementation.
  [The plan](proposals/v3-plan.md#1-purpose) records the development
  direction. The site explains that direction, uses the new heading and
  replaces the earlier dedicated shared dictionary section and planned-use
  listing with a budget example and a short roadmap entry. The rebuild
  may replace the palette and faces of #946, and uses the middleware OSS
  layout, static code samples and documentation
  paths set out in the [current homepage direction](../site/DESIGN.md#homepage-direction-adopted-on-2026-12-08).
  The owner reviews the rendered pages before approving a merge. Scope:
  v3's positioning and the site. The code work follows the existing plan.
- **2026-12-08, acceptance and deployment of the rebuilt site.** The shown
  design was approved, with verification of the pages in a browser and a
  deployment as the next steps. This supplies the screen approval required
  for [#956](https://github.com/matsumotory/ngx_mruby/pull/956). Final browser
  acceptance, independent review and the normal merge checks still apply.
  Rationale: inspect the real reader journeys before publishing the
  accepted design. The PR records the verification and deployment result.
- **2026-12-08, continuous reading order and copy feedback.** The
  deployed site separated headings from their explanations, made the
  sample order unclear and used gaps that did not express the content's
  boundaries. The site focuses on reading: hierarchy comes from size,
  weight and spacing only, not from color or decoration, with these values
  from a reference article: 17px body, line height 2, a centered 680px
  column, system Japanese faces, 30/22/19px headings, 24px paragraph gaps
  and 56px section gaps. These guide the corrected home and document
  typography in `site/DESIGN.md`. The implementation follows one column
  from heading through explanation, nginx configuration, Ruby handler and
  sources. The copy icon becomes compact and its success message cannot
  reflow the title or code. Rationale: readers must follow the material
  without searching across the page; aligned outer boxes alone do not
  establish a readable order. This supersedes the paired home columns of
  #956. The new rendered layout is subject to the existing screen approval
  before merge; the earlier approval applied to #956.
- **2026-12-07, the hero and the planned uses of the home page, and the
  design of the site.** Three decisions of the owner, adopted.
  1. The hero of the home page: its primary button becomes "try it
     locally" and leads to the section on trying the example, and its
     third paragraph is rewritten to lead into the sections that follow;
     the h1 and the first two paragraphs stay. Scope: the hero of the
     English and Japanese home pages. Rationale: the first action that the
     hero offers is the one that lets a reader see ngx_mruby work, and the
     paragraph before the sections should tell what comes next. It narrows
     the decision of 2026-12-06 on how v3 is presented, which kept the
     text of the hero unchanged, to the h1 and the first two paragraphs.
     Written by [#946](https://github.com/matsumotory/ngx_mruby/pull/946).
  2. The planned uses on the home page: a few representative items, with
     a link to the full list in the guide on the uses that v3 widens.
     Scope: the section of planned uses on the English and Japanese home
     pages. Rationale: a summary keeps the home page on one path from the
     top down, and the guide already holds the full list. It replaces the full list on the home page. Written by
     #946.
  3. The design of the site: its purpose is that a reader reads each page
     from the top down along one obvious path and understands ngx_mruby
     well enough to use it. The design should be distinctive rather than
     the median of other sites, and free of patterns that come from habit
     rather than from a survey (for example cards marked by a one-sided
     accent bar, glows, gradients). The colors and the rest of the design
     are decided with the owner on rendered prototypes and written in
     `site/DESIGN.md`. Scope: every page of the site. Rationale: the
     site is where a reader first learns ngx_mruby, so its design serves
     reading and understanding; a choice made on rendered prototypes rests
     on how the pages look, and one file for the design rules keeps the
     site and its checks from following two sources.
     It replaces section 4 ("Visual direction") of
     `docs/proposals/site.md` as the source of the site's design rules:
     `site/DESIGN.md` becomes the single source. Written by
     [#946](https://github.com/matsumotory/ngx_mruby/pull/946), which
     leaves in section 4 of `docs/proposals/site.md` a pointer, the map of
     its old numbers to the sections of `site/DESIGN.md`, the open work and
     the dated subsections that `site/DESIGN.md` cites.
- **2026-12-07, the OpenSSL 4 cell, the images of 3.0.0, the run of
  real clients, the release of 2.7.20, and the Japanese word for the
  shared dictionary.** Five decisions of the owner, adopted.
  1. The cell for OpenSSL 4 that the OpenSSL row of "Queue" adds before
     `v3.0.0-rc.1` builds the newest release of OpenSSL 4.x, 4.1.1 now,
     not 4.0. Scope: the `build` matrix of `.github/workflows/test.yml` on
     `next`. Rationale: a user who builds with OpenSSL 4 takes its newest
     release, and the support of 4.0 ends on 2027-05-14 (3.4 of the
     plan), before the end of the 3.x line. It replaces "CI also tests
     4.0" of decision 3 of the entry below and the planned cell for 4.0
     in `docs/proposals/v3-plan.md`. Written into the plan by #942: the
     introduction, the Pillar A row of OpenSSL, the matrix row of Pillar
     E, step 3 of section 6 and item 3 of section 7; in this file, the
     OpenSSL row and the row of the test harness under "Queue". The cell
     is added by #958.
  2. v3.0.0 publishes no `-otel` images: the images of 3.0.0 stay as
     `images.yml` builds them, with ngx_mruby and NDK on the official
     nginx image and without `ngx_otel_module`. Scope: v3.0.0. Rationale:
     `ngx_otel_module` is not part of ngx_mruby; nginx.org packages it as
     `nginx-module-otel`, and the observability guide builds it against
     the nginx that loads it ("Trace requests with OpenTelemetry" in
     `docs/guides/agent-proxy.md`), while each image variant adds builds
     and checks to every release. It replaces nothing adopted. Written
     into the image row of Pillar D of the plan and into the observability
     guide by [#965](https://github.com/matsumotory/ngx_mruby/pull/965).
  3. The condition of `v3.0.0-rc.1` on real clients (item 4 of the entry
     below, item 17 of section 7 of the plan) is met by running Claude
     Code and Codex through the reference proxy against the real provider
     APIs within the credits that the accounts include, not with a paid
     setup. Rationale: the run checks that the two clients work through
     the proxy, which the included credits cover. It replaces the part of
     item 4 that asked for an estimate of the cost of a billed run. Run
     on 2026-12-07 with Claude Code 2.1.221 and Codex 0.174.0 through
     `examples/agent-proxy` to the real Anthropic and OpenAI APIs. Both
     clients worked through the proxy. The run showed that the example
     does not count the cache tokens of the usage, and does not read the
     events of a compressed stream, which a client gets when it sends
     `Accept-Encoding` and the provider compresses; it also showed
     corrections to the steps of "Real providers" and to the client
     settings of the guide.
     [#945](https://github.com/matsumotory/ngx_mruby/pull/945) makes
     these corrections and records the run.
     The owner also allows a second run with the corrected proxy.
     #945 writes it into section 8 and item 17 of the plan and step 8 of
     the site proposal; the second run, of the fixed proxy, was done on
     2026-12-08.
  4. v2.7.20, the release that moves the default nginx to 1.31.10
     (#941), is published once the check pull request of "Before the
     tag" for 2.7.20 is merged. If that check finds a problem, the
     release is not published and the owner is asked again. Scope:
     v2.7.20 only. Rationale: "Branches and pull requests" in `AGENTS.md`
     publishes a release after the owner's go-ahead for that release and
     after its check; the go-ahead is given ahead of the check and holds
     only for the tree that the check passes. It replaces nothing. The
     check pull request, #943, was merged on 2026-12-07 at 22:23 JST, and
     v2.7.20 was published from `27d595924` at 22:24 JST; "State" records
     the release.
  5. The Japanese texts (the site under `/ja/`, `docs/ja/` and the
     Japanese release notes) write the shared dictionary as "shared
     dict", in English, not as 「共有辞書」. The first mention on a page
     explains it as a key-value store in nginx's shared memory that every
     worker reads and writes. The English texts keep "shared dictionary".
     Scope: the Japanese texts on `next`. Rationale: Japanese nginx
     engineers call OpenResty's `lua_shared_dict` "shared dict", and
     OpenResty's Japanese article says 「共有メモリ」; 「共有辞書」 appears
     in neither, so it is a coined translation; "shared dict" also
     matches the identifiers `mruby_shared_dict` and `Nginx::SharedDict`.
     It replaces the word 「共有辞書」 of the Japanese pages. To be written
     into `docs/ja/glossary.md` and the 11 Japanese files on `next` that
     use the old word, by the pull request in "Queue".
- **2026-12-07, what `v3.0.0-rc.1` waits for, the target of the event
  filter, the OpenSSL floor, and the run of real clients against the
  reference proxy.** Four decisions for `next`, adopted as recommended.
  They are written into `docs/proposals/v3-plan.md` (the introduction,
  the Pillar A row of OpenSSL, step 8 of section 6, items 3, 16 and 17 of
  section 7, and section 8) and `docs/proposals/site.md` (step 8 of
  section 6).
  1. `v3.0.0-rc.1` also waits for the site and the examples to be
     complete, which means five things: the banner of 3.4 of the site
     proposal that says that 3.x is in development; the observability
     guide (`ngx_otel_module`) and the certificate-lookup guide; an empty
     `NOTES_ONLY` in `site/scripts/check-japanese-lines.mjs` (five pages
     on that day); `examples/check_example.py` that does not stop on Docker
     Desktop for Mac; and the run of item 4. The condition of item 16 of
     the plan (parts (a), (b) and (c) and the reference proxy) holds:
     [#898](https://github.com/matsumotory/ngx_mruby/pull/898), [#930](https://github.com/matsumotory/ngx_mruby/pull/930) and
     [#931](https://github.com/matsumotory/ngx_mruby/pull/931), [#899](https://github.com/matsumotory/ngx_mruby/pull/899) and
     [#933](https://github.com/matsumotory/ngx_mruby/pull/933). Rationale: while the condition of step 8 was
     a proposal without a list, when rc.1 could be tagged stayed open, the
     same problem that item 16 avoided by not making part (d) a
     condition; a list can be checked item by item, and a later decision
     can change it. It replaces the text of step 8 and of item 16 that
     called this condition a proposal.
  2. The target of the Ruby share of the event filter (at most 1 H, section
     8 of the plan) is not a condition of `v3.0.0-rc.1`. The check pull
     request of rc.1 measures the current values and records them; the
     C-side measures of named JSON fields come after rc.1. Rationale: part
     (b) is merged and meets item 16, and the targets of section 8 are
     proposals; the measures that would reach the target are not designed
     in C yet. It replaces nothing adopted: item 16 left the targets of
     section 8 as proposals, and this one stays a proposal.
  3. OpenSSL: the build keeps requiring 3.0 or later; CI tests 3.5, which
     the docs recommend; CI also tests 4.0; 1.1.1 is dropped. Rationale:
     requiring 3.5 would mean that a system whose OpenSSL is of the 3.0
     series builds ngx_mruby only with an OpenSSL built from source, and
     the soak and perf jobs run on the OpenSSL 3.0.2 of their runner. It
     replaces item 3 of section 7 of the plan, "3.5 LTS baseline, 4.0
     tested, 1.1.1 and 3.0 dropped", and the Pillar A row that required
     3.5.
  4. Before `v3.0.0-rc.1`, a session runs Claude Code and Codex against
     the reference proxy. Before the run, it states the keys, the models,
     the number of requests and the estimated cost, and asks the owner for
     permission for that run. Rationale: the run calls billed model APIs,
     and the docs name the two clients as supported only after both have
     run (section 8 of the plan, 3.3 of the site proposal). It replaces the
     text of section 8 and of step 8 of the site proposal, which did not
     say who runs it or when.
- **2026-12-07, how the site sets identifiers, code and tables on a
  phone.** Four decisions for the site (`site/` on `next` and the 2.x
  pages that it builds under `/v2/`), adopted as recommended. They are
  written into `docs/proposals/site.md` ("Code, identifiers and lists that
  read the same on a phone" in section 4, and 4.3, 4.4, 4.6 and 4.9).
  1. A Latin name inside Japanese text is not broken inside the word, and
     this comes before the right edge of the line. Rationale: `it` broke
     into i and t and mruby_shared_dict into mruby_shared_di and ct, which
     a reader reads as two words; JLREQ 3.1.10 item 6 and 3.2.6 item 1 keep
     a Western word whole except at hyphenation points. It replaces the
     older text of 4.4 and site.css that let a Latin run break anywhere so
     that lines reach the right edge: the right-edge rule of 4.9 now
     passes a line that ends 2 em or more from the edge when the next line
     starts with a name.
  2. The column headers of tables are in the text face, version numbers
     included; the monospace face is for the numbers of the data cells.
     Rationale: the header row of the home table mixed two faces; GOV.UK
     Frontend sets tabular figures on numeric cells only and right-aligns a
     numeric header. It narrows item 2 of 4.3, which put the numbers of
     tables, headers included, in the monospace face.
  3. Code blocks on Japanese pages take the line height of the English
     pages, 1.5, instead of the inherited 1.7 (`--leading-code`); the title
     row of a block keeps 1.7. Rationale: no line of code on the site has
     kana or kanji, the Digital Agency design system sets its Mono styles
     at 150%, and the same example was about 12% longer on the Japanese
     page.
  4. A wrapped line of code continues with a hanging indent, right of the
     text of its own line, and the site shows more visual lines for it.
     Rationale: a continued line started at the left edge, where a new
     line starts. The amount is not part of the decision: three characters
     were chosen by measurement, on images of 1, 2 and 3 and on how often
     a continued line starts where another line starts its text (2, 560
     and 4 on the 3.x pages at 402 px), since the examples indent by 2 and
     4.
  Constraints: no horizontal scroll at 402 px and at 200% code text (4.9);
  copying keeps the source.

- **2026-12-06, the next pre-release is 3.0.0-beta.1.** The pre-release
  after `v3.0.0-alpha.5` is prepared as `v3.0.0-beta.1`, the first beta.
  Scope: `next`, and the release of 3.0.0. Rationale: step 6 of section 6
  of [the plan](proposals/v3-plan.md) tags `v3.0.0-beta.1` when the
  migration guide and the examples exist, and `next` has both:
  `docs/migration/README.md` and `docs/ja/migration/README.md`, which link
  every entry of "Behavior changes" of the 3.0.0 notes, and
  `examples/start` and `examples/agent-proxy`; the parts of step 7 that
  `v3.0.0-rc.1` waits for, (a), (b), (c) and the reference proxy (e), are
  merged as well. Constraints: the release is published after the check
  before the tag ([#935](https://github.com/matsumotory/ngx_mruby/pull/935))
  is merged and after the go-ahead of the owner for that release, as for
  every release. It is the first release that carries the source tarball
  and publishes the images ("The tarball and the images of a 3.x release"
  in `docs/releases/README.md`), so Immutable Releases is turned on before
  it (done on 2026-12-06, below). Written in: this file; the plan already has the condition of the
  tag.
- **2026-12-06, the performance of the check before `v3.0.0-beta.1`.**
  The two `FAIL` rows of the comparison of the head of
  [#935](https://github.com/matsumotory/ngx_mruby/pull/935) with
  `v2.7.19`, which the home page shows after the tag, are accepted:
  `sleep`, 13357 → 14192 Ir per request in the judged column (without
  the GC and the constant lookups that missed the cache), +6.25%, and
  `stream_sleep`, 10701 → 11296 Ir per session, +5.56%. Scope: this
  comparison only; a later `perf` job or check before a tag that reports
  `FAIL` goes to the owner again (AGENTS.md "Design principles").
  Rationale: in both scenarios the head runs fewer instructions in total
  (15825 → 15444, −2.41%; 12875 → 12240, −4.94%) and without the GC alone
  (−5.87%, −6.70%); the judged column grows because only the base, with
  mruby 3.3.0, misses the constant cache (4 lookups per request, 1720 and
  1406 Ir), which that column subtracts from the base, while mruby 4.1.0
  of the head misses none. This is the cause for which the same two rows
  of the comparison of `v3.0.0-alpha.1` with `v2.7.13` were accepted on
  2026-11-25 (below); the decision of 2026-11-25 covered that comparison
  only, so this one needed its own. The comparison that "Before a tag"
  asks for, the head against `v3.0.0-alpha.5`, has no `WARN`, `FAIL` or
  `ERROR`. It replaces no rule. The record is
  [the comment on #935](https://github.com/matsumotory/ngx_mruby/pull/935#issuecomment-7458645731).
- **2026-12-06, Immutable Releases is on.** Immutable Releases was
  turned on for the repository before `v3.0.0-beta.1`, the first release
  that carries the source tarball, as "The tarball and the images of a
  3.x release" in `docs/releases/README.md` asks;
  `gh api repos/matsumotory/ngx_mruby/immutable-releases` gives
  `{"enabled":true,"enforced_by_owner":false}` (checked on 2026-12-06).
  Releases published from then on keep their assets and their tag. The
  record is the same comment on #935.
- **2026-12-06, how v3 is presented: the shared dictionary first, and one
  explanation per capability.** The shared dictionary is put forward as
  the capability that 3.0 adds, in a section of its own directly below the
  hero of the home page, with an example added to the rate-limit guide and
  one sentence in the README; the text of the hero stays on the AI
  gateway. #934 writes that sentence as the first item of a list in the
  README of the capabilities of v3, each with its guide, which also
  explains each capability on its own. Each capability that only v3 has is explained on its own. Scope:
  the home page, the guides, README.md, and the rules for pull requests to
  `next` in AGENTS.md ("Presenting v3"). Rationale: `body_json` (#930) and
  the SSE event filter (#931) reached no page of the site that presents
  v3, because no review item asked for it, a link from any page satisfied
  the rule, and the home page was updated once per pre-release.
  Constraints: what is in a pre-release, what is only on `next` and what is
  planned stay apart. Written in: AGENTS.md "Presenting v3" and the review
  checklist, by [#934](https://github.com/matsumotory/ngx_mruby/pull/934).
- **2026-12-06, release 2.7.19.** 2.7.19 is released with the fix of the
  vendored ngx_devel_kit for nginx's complex value end code (#921), after
  the check before the tag (#922). Scope: `master` at `368086187`.
  Rationale: on nginx 1.31.3, 1.30.4 and 1.30.5 a configuration with such
  a directive ended the worker or left the request without a response,
  and those versions were published nginx releases that users may build
  on. Constraints: the release notes say what
  a build on each nginx version observes, and that the response on the
  1.31.8 that `nginx_version` named and the 1.30.6 that CI also built is
  the same.
- **2026-12-04, the evidence for the fix of the complex value end code.**
  The fix is shown with builds on nginx 1.31.3 (and 1.30.4): with a minimal
  configuration (a master process and one worker), a request to a location
  whose `mruby_set` argument interpolates a variable ends the worker before
  the fix and is answered after it. The suite gets a case that runs this
  configuration on the nginx versions that CI builds, where it passes
  before the fix as well. Scope: #921 and the merge of it into `next`
  (#923). Rationale: the suite runs on the nginx versions that CI builds,
  where the end code changes no response, and with the suite's `nginx.conf` the case passes before the fix
  even on 1.31.3, so a test that fails at the first commit and passes at the
  second cannot be written in the harness ("Writing tests" in `AGENTS.md`
  asks the owner what evidence to use in that case). Constraints: the pull
  request quotes the commands, the results and the lines of `error.log` of
  both builds. Record: the author's runs on nginx 1.31.3 and the
  reviewer's on 1.31.3 and 1.30.4 are in the body of #923; before the fix,
  the worker ended with signal 11 in one build and, in the others, stayed
  alive while the request got no response, which depends on the memory
  layout.
- **2026-12-04, distribution (step 5 of the plan): which releases get
  images and what else is published.** Images are built and published from
  the first 3.x pre-release after the implementing pull requests are
  merged, with fixed tags only; the tags that move (`mainline`, `stable`,
  `latest` and their `-alpine` forms) start with 3.0.0. 2.x gets no images
  and no tarball. Each 3.x release carries a source tarball with the
  third-party mrbgems and hiredis inside. The GHCR package is made public
  once, after the first push and right before the first images are
  announced. Outcome on 2026-12-07: nothing was to be switched, since the
  package was public from the first push (`v3.0.0-beta.1`): `images.yml`
  creates it with `GITHUB_TOKEN`, and such a package inherits the
  visibility of the repository, so the rationale below that a package
  under a personal account starts private does not hold for it. Scope: decisions 4 to 7 of section 11 of
  [the distribution proposal](proposals/archive/distribution.md). Rationale: most
  problems that users report are build failures, and images remove the
  build for users of the official nginx image; this was weighed against
  the work of keeping images up, and the alternative, no images and a
  documented Dockerfile that users build, was not chosen. 2.x puts
  compatibility first and has no gem lock for the provenance to name. The
  tarball is the input that the provenance names and that the images are
  built from, builds without network, and holds hiredis, which the build
  otherwise clones by its tag outside the lock. A package first published
  under a personal account is private. Constraints: a public package
  cannot be made private again, and a version with more than 5,000
  downloads cannot be deleted. Replaces: the Pillar D rows of section 4 of
  the plan where they differ (the `.so` artifacts on releases, deb and rpm
  through `build_module.sh`, Alpine `_add_module` and the
  `docker-nginx/modules` definition, which are not taken up now); the pull
  request to `next` that implements the proposal rewrites those rows.
- **2026-12-03, the complex value end code of the vendored ngx_devel_kit.**
  The defect, a worker that ends or a request that gets no response on
  nginx 1.31.3, 1.30.4 and 1.30.5 when an `mruby_set` or `mruby_set_code`
  argument interpolates a variable, is fixed
  in an ordinary public pull request (#921). Upstream ngx_devel_kit has not
  fixed it, so the vendored tree carries a patch guarded by the nginx
  version, the same patch that pkg-oss carries on NDK 0.3.4, and `AGENTS.md`
  records it under "Do not" as the one exception to the rule against hand
  edits of `dependence/ngx_devel_kit/`. Scope: `src/ndk_rewrite.c` and
  `src/ndk_rewrite.h` of the vendored ngx_devel_kit on `master` and
  `next`. Rationale: the cause and the fix are public in nginx (commits
  a8289aa69c74 and 4b90ec769235, nginx PR #1601), and waiting for a release
  of ngx_devel_kit would leave builds on those nginx versions without a
  fix. Constraints: the patch stays minimal and guarded, so that
  `./update-devkit-subtree` keeps it, and goes away when upstream
  ngx_devel_kit ships the fix. Replaces: for these two files, the rule of
  "Do not" that `dependence/ngx_devel_kit/` is changed only through
  `./update-devkit-subtree`.
- **2026-12-03, distribution (step 5 of the plan): how the modules reach
  users, Immutable Releases and rebuilds.** The `.so` of each nginx version
  is delivered in images on GHCR built on the official nginx images, not
  as release assets. Immutable Releases are turned on before the first 3.x
  release that carries the tarball. When the digest of an official base
  image changes, a daily check rebuilds and publishes the images of the
  newest 3.x tag without the owner's go-ahead; releases and tags are still
  published after the owner's go-ahead. Scope: decisions 1 to 3 of section
  11 of [the distribution proposal](proposals/archive/distribution.md). Rationale:
  nginx had nineteen versions between 2026-04-14 and 2026-11-23, and an
  immutable release takes no asset after it is published; Immutable
  Releases lock the tarball and the tag that the attestations name and
  enforce "never rename a tag" (#527); the rebuilds bring nginx's security
  releases and the base's package updates into the images within a day,
  with the module of the release that the owner let out. Constraints: a
  `schedule` runs only on the default branch, so the rebuild workflow is on
  `master` and dispatches the images workflow on the newest 3.x tag; releases
  published while Immutable Releases are on stay immutable, and their tag
  names cannot be used again. Replaces: the Pillar D row of section 4 of
  the plan that lists `.so` artifacts on the releases.
- **2026-12-03, the order inside step 7 of the plan (the agent proxy) and
  the condition of `v3.0.0-rc.1` for it.** Part (b), the SSE event filter and
  the JSON body read, is the next part to start. Part (e), the reference
  proxy and its how-to, is built on parts (a), (b) and (c).
  `v3.0.0-rc.1` waits for parts (a), (b) and (c) and the reference proxy
  built on them. Part (d), the non-blocking socket API with worker timers,
  Redis on it and budgets shared across hosts, holds back neither
  `v3.0.0-rc.1` nor v3.0.0; until (d) lands, the reference proxy keeps its
  budgets in the shared dictionary of one host. Scope: step 7 of section 6
  and item 16 of section 7 of `docs/proposals/v3-plan.md`. Rationale: what
  (b) waits for, step 4, is done in `v3.0.0-alpha.1`, so nothing holds it
  back; the design of the socket API has not been evaluated, and making (d)
  a condition of `v3.0.0-rc.1` would leave open when rc.1 can be tagged.
  Constraints: the condition of step 8 (`v3.0.0-rc.1` when the site and the
  examples are complete), its statement that the reference proxy is among
  those examples, and the targets in section 8 of the plan are still
  proposals and are not decided here. Replaces: the text of the plan and of
  the Queue row of step 7 that called the order inside step 7 and the
  conditions of `v3.0.0-rc.1` proposals of the 2026-10-04 amendment.
- **2026-12-03, `Nginx::Async::HTTP.last_response` on `next`.** `next` gets
  the change of `last_response` of 2.7.18 (the status nginx finalized a
  subrequest with, an empty body and the subrequest's own headers for a
  subrequest that ended before a response header) through the public pull
  request [#915](https://github.com/matsumotory/ngx_mruby/pull/915), as a
  behavior change of 3.0.0 in `docs/releases/v3.0.0.md` and `.ja.md`.
  Scope: `ngx_mrb_async_http_sub_request_done` on `next`; the published
  advisory
  [GHSA-hxjh-2qj6-5xc7](https://github.com/matsumotory/ngx_mruby/security/advisories/GHSA-hxjh-2qj6-5xc7)
  keeps its range, 2.0.0 to 2.7.17. Its text on 3.0.0-alpha was corrected
  on 2026-12-03: the two sequences of 2.x that end the worker process are
  not in 3.0.0-alpha, and the behavior of `last_response` is, and is fixed
  on the 3.0 line as an ordinary change. Rationale: how the behavior works
  and its fix are public in the 2.7.18 release notes, and the two
  sequences that were the reason to keep the 2.x fix private are not on
  `next`. Constraints: the public text of `next` names the behavior and
  links the 2.7.18 notes and the advisory, and says nothing beyond them.
- **2026-11-27, nginx-tests runs locally.** The author of a change that
  touches an input of the nginx binary (`test/ci/changes.sh` gives `code`
  `true`), `test.sh` or `test/nginx-tests/` runs `sh
  test/nginx-tests/run.sh` locally before the PR is marked ready (in a
  Linux container on macOS), and the check fails when a test file fails
  on nginx with ngx_mruby and not on nginx without it; the author fixes
  the change. PRs no longer run `nginx-tests.yml` in CI, which keeps
  nginx-tests only as a nightly run of the tip of `next`. Scope: `next`,
  where nginx-tests exists; `master` gets only the workflow that starts
  the nightly run, because GitHub runs a schedule only from the default
  branch; until that workflow is on `master`, the only runs of
  `nginx-tests.yml` are dispatches by hand. Rationale: the CI rules of 2026-10-31 and 2026-11-02 (below)
  run locally what can run locally and do not repeat it in CI, and
  nginx-tests runs in Docker; a PR's CI run loses a job of about 8
  minutes, and the local checks of a code PR gain about 6 minutes (in a container
  on an arm64 Mac on 2026-11-27: 30 seconds for the packages and 5
  minutes 13 seconds for `run.sh`, both builds included). This
  replaces the row "nginx-tests run against nginx with ngx_mruby loaded"
  of Pillar E in `docs/proposals/v3-plan.md`, which recorded the results
  first and made the job required in CI once they were stable. Written in
  AGENTS.md ("Branches and pull requests", "Build and test"), the PR
  template, `docs/test/README.md` and `docs/proposals/v3-plan.md` in
  #880.
- **2026-11-27, short last lines of Japanese text on the site.** The rule
  that no Japanese text of the site ends with a last line of one or two
  characters applies to headings only (h1 to h4). Scope: `site/`, both
  checks that measured it (`check-styles.mjs` and
  `check-japanese-lines.mjs`); paragraphs, list items, captions, table
  cells and the notice above an English page under `/ja/` are not
  measured for it any more. Rationale: a short last line of body text
  does not keep a reader from reading it, while the rule made sessions
  reword sentences and run the checks again many times for it. Replaces
  the text of AGENTS.md, of the two scripts and of section 5.4 of
  `docs/proposals/site.md` that applied the rule to body text.
- **2026-11-25, how v3 is presented.** v3 is presented so that users see what it gives now and where it is heading, and do not conclude that 2.x is enough. This concerns how the work is shown, not its order, which stays: stability before new capabilities, and parts (a) and (c) of step 7 of the plan still wait for the rest of the safety net. Scope: the GitHub releases of `next` and the pages of the site that present v3. Rationale: the body of `v3.0.0-alpha.1` first listed only the headings of the behavior changes, which shows the cost of moving from 2.x and not what 3.0 gives; it now starts with what the release brings and what comes next. Constraints: planned capabilities are written as planned. Written in "Presenting v3" in AGENTS.md and in "The GitHub release" of `docs/releases/README.md`.
- **2026-11-25, the performance of `v3.0.0-alpha.1`.** The two `FAIL`
  rows of the comparison of `v3.0.0-alpha.1` with `v2.7.13` in #862,
  `sleep` (+5.91% per request in the judged column, without GC and
  constant cache misses) and `stream_sleep` (+5.45% per session), are
  accepted. Scope: this comparison of the tag only; a later `perf` job or
  check before a tag that reports `FAIL` goes to the owner again
  (AGENTS.md "Design principles"). Rationale: in both scenarios the head
  runs fewer instructions in total and without GC alone; the judged
  column grows because only the base misses the constant cache, and the
  rest is the fiber functions that resume the Ruby code after a wait,
  which v3 changed; alpha.1 is a pre-release. Constraints: the
  instructions that the fiber functions add stay in the measured binary.
  It replaces no rule. The record is
  [the comment on #862](https://github.com/matsumotory/ngx_mruby/pull/862#issuecomment-7152686137).
- **2026-11-17, `Content-Length` through `Nginx::Headers_out`.** The
  field of `Content-Length` in section 2.2 of
  `docs/proposals/archive/core-alpha1.md` is left out of the pull request of 2.2
  ([#855](https://github.com/matsumotory/ngx_mruby/pull/855)) and handled
  separately; until then, `headers_out["Content-Length"]` adds a header
  line, as on 2.x. Scope: `Nginx::Headers_out#[]=`, `#[]` and `#delete`
  with `Content-Length` on `next`. Rationale: `Nginx.rputs` adds the
  length of its output to `content_length_n`, so a length that a script
  set before the output would be sent as the sum of the two, and section
  2.12 has `Content-Length` count the output. Constraints: the relation
  of such a length to the output of `Nginx.rputs` is designed first (see
  "Queue"); it is not a condition of `v3.0.0-alpha.1`. It replaces the
  `Content-Length` part of the table of `Headers_out` in the design of
  section 2.2, which section 2.2 now records.
- **2026-11-15, the version of the pre-releases of 3.0.0.** On `next`,
  `MODULE_VERSION` in `src/http/ngx_http_mruby_module.h` is `3.0.0` for
  the whole 3.0.0 cycle, and the builds of the alpha, beta and rc
  pre-releases add no suffix to it. Scope: the value that
  `Nginx.module_version` returns and the line
  `ngx_mruby/<version> (mruby/<version>) mechanism enabled` that nginx
  logs while it reads the configuration. Rationale: the value keeps the
  form X.Y.Z, so scripts that compare it in that form and the assertion
  of `test/t/cases/module_and_request.rb`, which accepts only X.Y.Z, stay
  as they are; Ruby's `RUBY_VERSION` also gives the numbers only in its
  preview and rc builds. Constraints: the value does not tell a
  pre-release build from the build of 3.0.0, or one pre-release from
  another; the tag or the commit of the build does. The decision can
  change before the 3.0.0 tag. It replaces no earlier rule (there was
  none), and it is what #822 wrote in "Who writes the entries, and when"
  and "Before the tag" of `docs/releases/README.md`; #823 wrote the same
  in `docs/ja/releases/README.md` and in the entry of `v3.0.0.md` and
  `.ja.md`.
- **2026-11-12, local checks first.** CI is the final check in a clean
  environment. Every kind of check that CI runs for a change is run
  locally by the author before the PR is marked ready, and its failures
  are found there: the suite with the static and the dynamic module, the
  suite under AddressSanitizer and UndefinedBehaviorSanitizer and under
  valgrind (for C code and build changes), the callgrind comparison, the
  soak, the steps of `examples/start`, nginx-tests, the site's checks and
  the static analysis of the workflows. On macOS the Linux-only checks
  run in a Linux container. CI keeps only the spread to what one machine
  does not hold: the other nginx versions and link modes of the build
  matrix, the x86-64 runner and a clean environment. Rationale: a check
  whose first run is in CI is found failing there, and each fix costs a
  push and a CI wait; when the runner itself fails, a local result of the
  same check is what separates a code defect from a runner problem. #796
  ran all of these on an arm64 Mac in Docker while three CI attempts on
  the same head stopped in the package installation. This replaces the
  text of 2026-10-31 and 2026-11-02 that sent the sanitizers, valgrind and
  the callgrind comparison to CI as environments a machine does not have;
  the limits on CI time and the base-move condition stay. Written in
  AGENTS.md ("Design principles", "Branches and pull requests", "Review
  and merge", "Build and test"), the PR template and `docs/test/README.md`
  on `next`, and on `master` in #807.
  The following is the sessions' procedure, not part of the decision of
  2026-11-12: #807 (on `master`) and #808 (on `next`) settled it after the
  reviews of #807, and AGENTS.md "Branches and pull requests" and "Build
  and test" hold its current text. The author runs the check of the added
  files for every PR, and the suite with the static and the dynamic
  module, under the sanitizers and under valgrind, when
  `test/ci/changes.sh` gives `build` `standard` or `full`. Besides what
  one machine does not hold, CI keeps the checks whose reason AGENTS.md
  writes down: CodeQL on `next`, and CodeQL and, for changes outside its
  paths, the auto-ssl case on `master`.
- **2026-11-03, agent assignment.** Choose Codex models and reasoning effort
  by role and task complexity, using currently available capabilities rather
  than fixed model names. Routine work uses a sufficient faster, lower-cost
  model; difficult analysis uses stronger reasoning. The task leader keeps
  scope, ownership and validation gates, with independent review. The shared
  coordination rules apply across operating systems and tools; Codex model
  controls do not become requirements for other tools. This adds selection
  guidance to the existing coordination procedure without replacing its
  tests or review and merge gates. The rule is in
  [Assigning agent work](../AGENTS.md#assigning-agent-work).
- **2026-11-02, public records.** Public commits, PRs, issues and documents
  contain only the relevant decision and technical requirements. Working
  documents and handoffs, whether public or private, record intent, reasons,
  constraints and decisions without quoting conversations or using attribution
  to justify a conclusion. Do not copy
  private conversation text, message identifiers or personal environment
  details. Link an already-public decision when available. Existing public
  git history is not rewritten without an explicit decision; any sensitive
  historical content is reported privately.
- **2026-11-02, homepage follow-up.** Review the entire page, including the
  hero, section introductions, use cases, local trial steps, documentation
  links and footer.
  Shared styles give each content role a consistent readable width,
  alignment and spacing. Continuous introductory prose stays in one column;
  individual use-case articles may share a row. The four documentation
  links form a compact ordinary list. Keep meaningful paragraphs, glossary
  terms and technical explanations without promotional language. Inspect
  the complete desktop and mobile pages independently; passing mechanical
  checks alone does not establish visual quality. The local trial follows
  prerequisites, startup, request, expected result and further instructions.
  The homepage PR can progress independently of the master-to-next merge.
- **2026-11-02, development coordination.** (Replaced on 2026-12-12 in its
  last clause, on the publication of advisories: the row "go-aheads and the
  work after them" above.) PR preparation, independent
  review, eligible merges, handoff maintenance, release preparation and
  contributor work follow AGENTS.md, whoever does them. Independent PRs may
  progress in parallel with the owner of each PR, its remaining work,
  blockers and next actions recorded. Serialize dependencies, conflicting edits and competing
  expensive checks; use agents where they shorten completion time without
  duplicating work. Review and merge gates remain unchanged. Release
  publication needs permission for that release;
  advisory publication remains with the owner.
- **2026-11-02, release publication.** (Replaced on 2026-12-12 where it
  says who publishes advisories: the row "go-aheads and the work after
  them" above.) After the release check and permission
  for that release, the session publishes the release and its tag; the owner
  publishes advisories. #731 and #732 record the procedure in AGENTS.md,
  `docs/releases/README.md` and `docs/DEVELOPMENT.md`. The earlier permission
  of 2026-10-29 applied to 2.7.2 only and was carried out by #624.
- **2026-11-02, CI.** Local checks must be thorough; CI covers other build
  environments and deployment without repeating local browser checks.
  PRs run neither `site.yml` nor `site-v2.yml`. The push to `next` builds,
  checks and deploys the site; a push to `master` dispatches that run.
  `npm run check:ci` supplies the local site and browser checks. A changed
  base requires another PR run only when both sides changed code or tests.
  The build matrix, sanitizers, valgrind and performance lane remain. #737
  and #739 implement this decision. The category comment remains in Queue.
- **2026-11-02, terminology.** Models, agents, their requests and the AI
  gateway use the terms in the glossary and section 7 of the site design.
  Japanese uses katakana for the glossary terms and preserves identifiers
  in English. The homepage heading follows the same terms.
- **2026-11-01, site implementation.** Use Astro and repository-owned
  components in place of Starlight, as section 5.4 of the site design
  describes (#700, #708, #713). Work that can be completed together is not
  split into unnecessary stages. The mobile layout pattern is 402px;
  root sizing follows section 4.4 of that design.
- **2026-11-01, build coverage and next work.** Code/test PRs run four
  standard matrix cells: nginx mainline static, stable dynamic, the
  sanitizer cell and the valgrind cell. Nightly runs, tag runs and the
  pre-tag check with `full-matrix` retain full coverage (#702, #704).
  The harness extension for multiple workers and reload precedes the
  core stability work. Discussions are enabled and the wiki is disabled.
- **2026-11-01, handler semantics.** Q1 to Q6 are recorded in section 9 of
  [the core stabilization proposal](proposals/archive/core-stabilization.md)
  (#710): support the specified waits, apply redirects at handler completion,
  preserve HTTP/1.x continuation after client close and discard a waiting
  fiber without running ensure when its request ends, execute the UDP
  handler once while it waits, raise RuntimeError for sub_request inside
  mruby_set while preserving sleep, and isolate handler results so a
  server rewrite without a result advances to the next phase.
- **2026-10-31, local verification.** Test locally before making a PR ready;
  CI is not the place to discover avoidable implementation errors (#692,
  #693). CodeQL excludes vendored upstream trees, whose existing alerts
  were dismissed as upstream code rather than reported without a confirmed
  defect and patch.
- **2026-10-31, mruby performance.** Its first decision, to keep mruby's
  default GC settings, is replaced by the row "2026-12-13, the GC settings
  of mruby 4.1 on `next`" above. The accepted mruby 4.1 differences are
  recorded in #678 and "Known differences" in the test guide. #696
  implements the specific 4.0-to-4.1 auth allowance in
  `test/perf/accepted.txt`; it does not authorize a 3.3-to-4.1 allowance
  before the first v3 tag. Other WARN/FAIL results still need the owner's
  acceptance on the pull request ("Design principles" in AGENTS.md).
- **2026-10-31, upstream reports.** Report a confirmed mruby defect only
  when it warrants an upstream fix beyond ngx_mruby's convenience and a
  patch can be provided. This belongs in AGENTS.md's other-repository rules
  when that subsection is next updated.
- **2026-10-31, completed 2.7.3 publication.** The separately published
  stream advisory and the regression fix of #698 shipped with 2.7.3.
  The published releases and advisories are linked in State.
- **2026-10-29, maintained gems.** Update owner-maintained gems when that
  resolves compatibility; removal is acceptable when an underlying library
  is no longer maintained. AGENTS.md records this rule (#637, #639).
- **2026-10-29, v3 scope.** The decisions on mruby 4.1.0-rc2, removal of
  auto-ssl from next, agent-proxy work, subrequest empty responses and empty
  output filters are in items 1, 6 and 15 of section 7 of the v3 plan.
  GitHub releases include the behavior changes in English and Japanese.
  HANDOFF remains English with a Japanese notice.
- **2026-10-04, async behavior, amended 2026-10-29.** Support sleep in a
  content handler. On next, a rewrite handler with neither output nor an
  explicit result proceeds to the next phase (#720); master keeps the
  compatible 2.x behavior. The broader resume rewrite belongs on next,
  while master receives the minimum stability fixes. #715, #722 and #728
  implement the main rewrite; waits inside another mruby call remain queued.
  The plan is updated as the remaining decisions are implemented.
- **2026-10-29, a fix that changes behavior used as specified.** Adopted
  decision of the owner. When someone used the behavior being fixed as if
  it were specified, and the fix changes it, the fix needs an entry under
  "Behavior changes: read before upgrading", also when the old behavior was
  the defect itself. Rationale: someone may have built on the old
  behavior. Written in "What counts as a behavior change" of
  `docs/releases/README.md`.
- **2026-10-04, the design principles.** Adopted decision of the owner. One
  `mrb_state` per worker, shared by the requests of that worker; no
  blocking; keep the existing performance; measure performance regularly.
  Rationale: a state per request would be safer but slow, and sharing
  objects between states is costly. They change only with the owner's
  agreement. Written in "Design principles" of `AGENTS.md`.
- **2026-10-04, the 2.x line.** Adopted decision of the owner. The 2.x line
  puts compatibility first: stability and security fixes, and behavior
  changes only as far as the fix of a defect requires, with an entry under
  "Behavior changes: read before upgrading"; new behavior, API cleanups and
  features go to `next`. Rationale: an upgrade within 2.x keeps what
  configurations, scripts and builds rely on. Written in "Branches and pull
  requests" of `AGENTS.md`.
- **2026-10-04, the owner's gem repositories.** Adopted decision of the
  owner. The mrbgem repositories that the owner maintains
  (`matsumotory/mruby-*`), mruby-uname included, may be changed through
  pull requests on them, under the procedure of "Other repositories" in
  `AGENTS.md`. Rationale: what ngx_mruby needs from such a gem is changed in
  the gem itself instead of being worked around in ngx_mruby.
- **2026-10-04, public records of the work in the repository.** Adopted
  decision of the owner. The information about the work that may be public
  is kept in the repository: the state in this file, the rules in
  `AGENTS.md`. Rationale: the work can be continued from the repository
  alone, by anyone. Written in "Session handoff" of `AGENTS.md`.
- **2026-10-04, mruby-encoding left out of the default build.** Adopted
  decision of the owner. The default build of v3 leaves out mruby-encoding,
  which a build can add. Rationale: the gem defines `MRB_UTF8_STRING` for
  the whole build, so `String#size`, `#[]` and `#index` count characters
  instead of bytes, while request and response data are bytes, and a script
  that computes a `Content-Length` from `String#size` would get another
  number. Cost: `String#valid_encoding?`, which only mruby-encoding defines
  since mruby 3.4, raises `NoMethodError`. Written in "Core gems" of
  `docs/install/README.md`, in the comment of `build_config.rb` and in the
  entry on `String#valid_encoding?` of `docs/releases/v3.0.0.md`.
- **2026-10-04, why a behavior changed.** Adopted decision of the owner.
  Every entry under "Behavior changes: read before upgrading" says why the
  fix had to change the behavior, in a form that convinces a reader who
  built on the old behavior, and the release notes are written precisely,
  in English and in Japanese. Written in `docs/releases/README.md`.
- **Earlier recorded decisions.** The mruby steps and bilingual
  "Why it changed" entries are recorded in the v3 plan and release-note
  guide (#561, #575). The Nginx::Var method-lookup and introspection choice
  is recorded in its archived proposal and v3 notes (#610). The master
  performance lane brings measurement and CI without Nginx::Debug (#601).
  The selected site specimens are recorded in the site design (#607).

- **2026-12-12.** The English and Japanese site design in
  [#1002](https://github.com/matsumotory/ngx_mruby/pull/1002) passed the
  [rendered design review](../site/DESIGN.md#site-design-acceptance).
  The home page separates version selection from the gateway introduction.
  Both documentation indexes group guides by task. Both versions have
  localized page descriptions and links to their sitemaps in `robots.txt`.
  The pull request tracks the checks and deployment to ngx.mruby.org.

## Work in progress

- **How to find out what a frame of the home page costs.** `site/scripts/home-lab.mjs`
  measures it, and
  [the section of that name](../site/art/README.md#how-to-find-out-what-a-frame-costs)
  has the order of the work: from the late second on a device to the part of the frame
  that takes the time, the places of the picture that need it, the comparison of the
  picture before and after, the look at it in Safari, and the checks, of which it
  replaces none. It also says how a card or a button is designed anew.

- **The way around the machine on the home page.** Since #1124, its pictures have
  the pixels of the screen, and the browser draws the machine between them. #1126 to
  #1153 followed: how it starts, stops and goes fast, the light that leads down on the
  first screen, less work for each frame, a run of 40 seconds, pictures for a phone and
  for a computer with a third of the blur of the camera (35 and 36 MB), fewer words, a
  first screen that waits for all pictures, everything that the graphics processor
  needs once only done there, and a run that keeps the screen on.
  `https://ngx.mruby.org/#measure` says for each second how many frames are late. With the
  version of #1145, an iPhone 17 Pro (402 x 690 px at 3 pixels each) had none for 19
  seconds, and then late ones until the end of each run: 83 of 2283, 151 of 2149 and, with
  fewer pixels from the start, 32 of 2338. In the 19th
  second the token limit bursts, with eight lights at once. The number of pixels, which
  #1145 took for the reason, changed only after the first late frames. #1146
  takes 21 to 43 % off the time of the heavy scenes on a phone, and up to 33 % on a
  computer, with the same picture: the dark beyond the edge of a picture had taken up to
  half of it. On a screen with 120 frames a second and 3024 x 1714 pixels, 2 of 4793
  frames were late with it, and with #1150 none of 4800 in a window of 2564 x 1426.
  With it, the iPhone had no late frame in a first run of 40 seconds, and in a second and a
  third one right after it 108 of 2264 and 89 of 2307. #1149 gives one new picture at a time
  to the graphics processor, in two halves: 0, 41 of 2325 and 29 of 2328, in the seconds 19
  to 25 and 30 to 32. The first run had none in both measurements.
  With #1150, no frame gets more than one new picture where the page goes on by itself,
  the card of an ask has one row of buttons, and the first paint has the letters of the
  page on a system without Hiragino Sans, too. #1151 keeps the size of the title when all
  pictures are there, where a scrollbar takes its place from the page.
  With #1152, the iPhone had 4 late frames of 2389 in the first run, and 49 of 2306 and 36
  of 2324 in the two right after it. The longest gap was 39 ms, and 74 before.
  Most of what is left is where some 40 new pictures come in a second, at the
  film times 75 to 81 and 97 to 101. Two ways out of it were tried:
  - Every other picture at these places, on a phone only. At the moment of a picture that
    is left out, the one in its place has 28 to 34 dB, and 39 is the least for one that
    looks the same. So all pictures stay.
  - Less work for a new picture. Of its 0.95 ms on the processor of a computer, the shaders
    of the page take some 0.3, and the browser's copy of the frame most of the rest: a few
    per cent of a frame could be won at most.

  Whoever looks once sees a run like the first one. A timetable that is slower at these two
  places would help the later ones, and change the rhythm of the run: only if a reader sees
  late frames in a first run.
  `site/art/README.md` says how the pictures are made again.

## Queue

| Follow-up | Target branch | Waits for |
|---|---|---|
| Merge `master` into `next` after each merge into `master`. Model: #573. | `next` | The next merge into `master`: `next` has `master` up to `690e0c1d8c` |
| `String#tr`, `#delete`, `#squeeze` and `#count` in a build with mruby-encoding, which the default build does not have, take the bytes of a character for characters. The other methods that differed from Ruby there have the fixes of mruby ("Do not" in [AGENTS.md](../AGENTS.md)). The commit 160079367 of mruby supports these four, but writes them anew for every build, and the default one, where they work, would become slower | `next` | A release of mruby that has the commit |
| The pictures of the home page, when they are made again from the model (`site/art/`). The change of 2026-12-28 kept all of them. (a) `"tokens" => 200` on the machine can be read as the status 200 of HTTP: show a number that cannot, with whose limit it is and for which period, also in `test/html/home_gateway.rb` and `examples/gateway/`. (b) On a phone, the letters on the name plates of the tools are about 6px high, and in a wide window the header covers the plate of `search`. (c) The scenes of the route, the limit and the tools have the same composition and the same weight: tell them apart, with a short one, a long one and a close one. (d) Where the machine runs at full speed, light its cylinders one after another, the first three for the route, the limit and the access, and the fourth for the name | `next` | The next change of the model or of a scene that needs new pictures |
| The time of the job `perf` of `test.yml`: 32 minutes and 47 seconds in the run of [#1071](https://github.com/matsumotory/ngx_mruby/pull/1071) ([run 51503678082](https://github.com/matsumotory/ngx_mruby/actions/runs/51503678082)), of the 40 of its `timeout-minutes`: 4.5 minutes for the two builds and 28 for the scenarios, 8 of them for `event_change_pass_50` and `event_change_data_50`. These two measure a tenth of `PERF_N` now, as the `jwt_*` scenarios do, which by estimate leaves about 25 minutes. Ways to make it shorter, before a new scenario brings it near the limit again: measure the base and the head at the same time (the runner has four CPUs, and the counts are instructions, not times; the scenarios with an upstream vary with when its response arrives, so compare two such runs of one build first), or run the scenarios in two jobs | `next` | Ready to start |
| The agent kit ([the proposal](proposals/agent-kit.md), the decisions of 2026-12-08 under "Decisions"): a plugin for coding agents that starts ngx_mruby locally, in the repository `matsumotory/ngx-mruby-agent-kit` | the new repository; `next` for the capabilities and their tests | Step 1 of section 5 of the proposal (the API key track for one developer, with Claude Code and Codex) is built in the repository, which is public: its pull requests 1 (rules, README, first check; 2026-12-09 at 03:40 JST, `f3aa8ac25`), 2 (the proxy for API keys, the dashboard, and the setup and undo of both plugins; 2026-12-09 at 03:48 JST, `b2c806d25`), 3 (an Anthropic key of any form is forwarded and a sign-in is refused by its marks; 2026-12-09 at 15:04 JST, `f133abe5f`) and 4 (refusals counted on the dashboard by reason: sign-in, no key, another credential; 2026-12-09 at 15:25 JST, `cbb74288e`) are merged into its `main`. On 2026-12-09 it ran against the real APIs: Codex CLI 0.174.0 with an OpenAI API key, and Claude Code 2.1.221 from the Claude Agent SDK 0.2.190 with an Anthropic API key; the proxy recorded the tokens, which for Claude Code equal the SDK's report, and refused a request marked as a sign-in with 401. Step 2 of section 5 (the subscription track, cases 1 to 3, for Claude Code only) is built in its pull request 5 (2026-12-09 at 16:34 JST, `18be0bb6d`): the OTLP/HTTP JSON receiver (`POST /otlp/v1/logs`), the hook endpoint and the Ruby rules (`no-push-to-main` in force by default), the day's threshold on `UserPromptSubmit`, the dashboard section and its design document, and the setup and undo. The plugin's hooks are `command` hooks that call the endpoint with `curl`, and the receiver is under `/otlp/`. On 2026-12-09 it ran with Claude Code 2.1.221 from the Claude Agent SDK 0.2.190, the kit as a local plugin and an Anthropic API key: the telemetry arrived as JSON, the hook's session equals the telemetry's, the token counts equal the SDK's report, and `no-push-to-main` stopped `git push origin main`. It was not run with a subscription sign-in. Step 3 of section 5 (MCP, case 4 of section 4.2) is built in its pull request 6 (2026-12-09 at 19:58 JST, `10043f287`): the relay to a remote MCP server that takes a token in a header (`/mcp/<name>`, both revisions of the protocol, the token passed unchanged and never stored), the allow-list per server, the pinned descriptions and input schemas with `agent-kit-mcp diff` and `accept`, the record of calls per server, tool and day, the dashboard section, and the setup and undo of the URL for Claude Code and Codex. Its body records a run with Claude Code 2.1.221 from the Claude Agent SDK 0.2.190 through the kit to the kit's mock MCP server: an allowed tool ran, a tool outside the allow-list was stopped with its reason, and a changed description stopped the calls of its tool; it was not run against a real remote MCP server. With the image of `v3.0.0-beta.1` that it uses, the kit reads a `tools/list` answer sent as SSE or as JSON with a `Content-Length`; after an answer that it could not read, such as JSON in chunks, it stops every call to that server, with the reason, until it reads a list (`--allow-unpinned` lets those calls run). The body reader, which reads such an answer, is on `next` with [#968](https://github.com/matsumotory/ngx_mruby/pull/968), merged on 2026-12-10 at 05:15 JST as `e4d09540c`; `v3.0.0-rc.1` and its images have it, and the kit reads such an answer once it uses an image of `v3.0.0-rc.1` or a later release. By the decisions of 2026-12-09 under "Decisions": its pull request 7 (2026-12-09 at 21:03 JST, `5830e6ecd`) adds the plugin for Antigravity CLI, with the tool rules and the record of tool calls through its `PreToolUse` hook, and the API key track for the Gemini API (`/v1beta/`, only a request with `X-Goog-Api-Key` forwarded, the tokens read from `usageMetadata`) with its setup and undo; it was checked against the mock upstream of the kit's tests and with `agy plugin validate` of Antigravity CLI 1.5.27, not against the real Gemini API. Its pull request 8 (2026-12-09 at 23:40 JST, `7a8f80f6e`) adds Codex to the subscription track (its OTLP log events, of which the receiver keeps only the attributes that it reads, so that `user.email`, `user.account_id` and the arguments and output of tools are dropped, and its `PreToolUse` and `UserPromptSubmit` hooks), and the option of case 3 that reads the plan usage from Claude Code's status line, written to `statusLine` only after the user agrees; its tests use the events of one `codex exec` run in the order and with the attributes that Codex logs, and it was not checked with a real Claude Code session on this track, a real subscription's `rate_limits`, or a real Codex session with the counts of the merged code. Its pull request 9 (2026-12-09 at 20:53 JST, `e2412ba58`) lets the reader stop the dashboard's automatic reload (WCAG 2.2 success criterion 2.2.2), keeps what the reader opened and the focus across readings, and marks what needs action with the words "Error:" and "Warning:" instead of color alone; its pull request 10 (2026-12-09 at 22:35 JST, `4a65a4100`) makes the tests' tokens and keys at run time and fails a run when a tracked file holds a value in the form of a key or token, or when the run's output holds a value made for it. Its pull request 11 (2026-12-10 at 06:44 JST, `2032533ac`) adds the section "What public records hold" to its `AGENTS.md` and the check of the text that a pull request publishes, as ngx_mruby has them: `test/check_public_text.py` with its tests, run by the new workflow `public-text` on every pull request that is ready for review. Its pull request 13 (2026-12-23, `79ecc5cdc`) moves the image to v3.0.0-rc.4. Its pull request 14 (2026-12-26 at 02:31 JST, `5d356b8c8`) is version 0.2.0, on the image of v3.0.0-rc.5: it reads a `tools/list` answer in chunks with the body reader, compares every list of tools that an agent may hold with the pins, judges a tool call by what the kit could read of its input, and writes the settings only inside the project; pull request 12 was closed for it. No pull request of the kit is open. What remains: the check that matches a `tool_use` of the model's stream with the `tools/call` that the agent sends, which section 5 of the proposal keeps for later; the skills that add a metric or a control (section 3.3 of the proposal); and the runs that the pull requests name as not done (a subscription sign-in, a real remote MCP server, Antigravity CLI against the real Gemini API, a real subscription's `rate_limits`, real sessions of Claude Code and Codex with the changes of pull request 8, and the update of an installed plugin to 0.2.0) |
| A phase indicator on the documentation pages of one request phase (where in the request the page's handler or directive works), proposed in the rebrand survey and listed as open work of the archived [site proposal](proposals/archive/site.md#4-visual-direction); not built. Without it, a reader of such a page finds the phase only in its text or in the request phases diagram of `/concepts/request-phases/` | `next` | Ready to start: the design goes through [Site design acceptance](../site/DESIGN.md#site-design-acceptance) |
| The patch of the vendored ngx_devel_kit for nginx's complex value end code (`src/ndk_rewrite.c`, `src/ndk_rewrite.h`, guarded by `NDK_HAVE_HTTP_SCRIPT_COMPLEX_VALUE_END_CODE`; #921, #923) is replaced by upstream's fix: when vision5/ngx_devel_kit ships it, `./update-devkit-subtree` on `master` and on `next` takes the upstream tree, the patch and its exception under "Do not" in `AGENTS.md` are removed, and the release notes say so | `master` and `next` | A commit or release of vision5/ngx_devel_kit that appends the end code in `ndk_http_rewrite_value` |
| An end-to-end benchmark scenario: throughput and p50 and p99 latency with `oha` or `h2load`, planned in AGENTS.md "Design principles" and in section 8 of the plan, which also records the reference proxy end to end | `next` | Ready to start; where the results are recorded is decided when it is added (AGENTS.md) |
| The commit of nginx-tests that `test/nginx-tests/run.sh` pins (`ec44bc80c4bf`, 2026-10-16) is older than nginx 1.31.11: `control_api.t`, `http_resolver.t` and `stream_ssl_preread_protocol.t` fail on nginx with and without ngx_mruby. At `a4a6bbd1163e` (2026-12-22) the three pass on nginx without ngx_mruby. To do: move the pin in a pull request of its own, with the summaries before and after ("The pinned commit of nginx-tests" in `docs/test/README.md`), and check the subtests in `known.txt` against the new files | `next` | Ready to start |
| Test harness rewrite (step 2 of section 6 of the plan; Pillar E): done by [#635](https://github.com/matsumotory/ngx_mruby/pull/635) (stopping only its own nginx), [#641](https://github.com/matsumotory/ngx_mruby/pull/641) (`TEST_SH_PORT_OFFSET`), [#706](https://github.com/matsumotory/ngx_mruby/pull/706) (several workers and reloads), [#870](https://github.com/matsumotory/ngx_mruby/pull/870) (requests from CRuby) and [#871](https://github.com/matsumotory/ngx_mruby/pull/871) (HTTP/2 and HTTP/3 clients); `docs/test/README.md` describes each. Left: Encrypted Client Hello, the other half of the plan's item on HTTP/3 and ECH | `next` | Ready to start: the cell of the full `build` matrix that [#958](https://github.com/matsumotory/ngx_mruby/pull/958) added builds OpenSSL 4.1.1, which has ECH; the other cells build 3.5.10, so a test of ECH runs in that cell only and is skipped elsewhere |
| The comments in `src/` and `test/` that name `docs/proposals/core-stabilization.md` (19 places, `git grep -n proposals/core-stabilization -- src test`; two more already name `archive/`) and `docs/proposals/core-alpha1.md` (49 places, `git grep -n proposals/core-alpha1 -- src test`): the two proposals are now in `docs/proposals/archive/`. To do: point them at the new paths, or at the section "How a handler waits" of `docs/DEVELOPMENT.md` | `next` | Ready to start (a change of `src/`, even of its comments alone, makes `test/ci/changes.sh` give `build=standard`, so the run builds four cells and starts `soak` and `perf`) |
| Step 7 of section 6 of the plan, the agent proxy, parts (a) to (e); (a), the shared dictionary, is done in [#898](https://github.com/matsumotory/ngx_mruby/pull/898), (c), the upstream peer hook and the first-byte deadline, is done in [#899](https://github.com/matsumotory/ngx_mruby/pull/899), their proposals are archived by [#929](https://github.com/matsumotory/ngx_mruby/pull/929) ([shared-dict.md](proposals/archive/shared-dict.md), [upstream-peer-hook.md](proposals/archive/upstream-peer-hook.md)), the JSON body read of (b) (`Nginx::Request#body_json`) is done in [#930](https://github.com/matsumotory/ngx_mruby/pull/930) ([json-body-read.md](proposals/archive/json-body-read.md)), the SSE event filter of (b) is done in [#931](https://github.com/matsumotory/ngx_mruby/pull/931) ([sse-event-filter.md](proposals/archive/sse-event-filter.md)), (e), the reference proxy and its how-to, is done in [#933](https://github.com/matsumotory/ngx_mruby/pull/933) ([agent-proxy-example.md](proposals/archive/agent-proxy-example.md)), and (d) does not exist on `next` | `next` | Order decided on 2026-12-03 (see "Decisions"): (b) is done with #930 and #931. What is left of it is in the plan: the C-side measures of named JSON fields and the count of text-delta characters (the SSE event filter row of section 4 of [the plan](proposals/v3-plan.md)), and bringing the Ruby share of the event filter to its target of 1 H (the Ir targets of the agent proxy in section 8 of the plan). (e) is built on (a), (b) and (c) in #933. What is left of it: the run of Claude Code and Codex was recorded in the plan and the guide by #945, with the corrections it showed; the corrected proxy was run with both clients on 2026-12-08 (the last item of section 8 of the plan). `v3.0.0-rc.1` waits for (a), (b), (c) and the reference proxy. Decided on 2026-12-07 (see "Decisions"): what is left of (b) is not a condition of `v3.0.0-rc.1`; the check pull request of rc.1 measures the Ruby share of the event filter and records it, and the C-side measures come after rc.1. Claude Code and Codex were run through the reference proxy against the real provider APIs on 2026-12-07, within the credits that the accounts include (the decision of 2026-12-07 under "Decisions"); #945 records the run and makes the corrections it showed (the row on that run above), and records the run of the corrected proxy on 2026-12-08, which meets that condition of rc.1. (d) waits for the evaluation of the socket API design (the Pillar C row of the plan) and holds back neither rc.1 nor v3.0.0; until then the reference proxy keeps its budgets in the shared dictionary of one host. The `serves:` notes on the rows of the plan name the uses of [the ledger](proposals/edge-control.md#use-cases-and-the-features-they-need) that each part serves |
| The conversion of decimal strings at the lower bound of a 64-bit integer in mruby 4.1.1, which both branches bundle: `String#to_i` returns -9223372036854775808 for a negative number whose absolute value starts with the digits of 9223372036854775808 and has more digits after them, and `Integer("-9223372036854775808")`, the lower bound itself, raises `ArgumentError`. Upstream mruby fixed both on its `master` branch in commit `b182e5b65e4b`, which neither 4.1.0 nor 4.1.1 contains. `Nginx::Request#body_json` does not go through this conversion since [#930](https://github.com/matsumotory/ngx_mruby/pull/930), so it is not affected. The results are limited to the narrow inputs above | `master` and `next` | A release of mruby that contains `b182e5b65e4b`; the update of `mruby/` with `./update-mruby-subtree` takes it |
| The AI uses of v3 beyond the agent proxy: the next work comes from [the ledger of the uses](proposals/edge-control.md#use-cases-and-the-features-they-need), first its row at `designing` ([MCP progressive retrieval](proposals/edge-control.md#mcp-progressive-retrieval)), then its rows at `direction`. [Loop and burst protection](proposals/edge-control.md#mcp-burst-control) and [interaction trajectories](proposals/edge-control.md#mcp-trajectory-logging) are at `next` since part A of the MCP gateway parts (#1034), and [MCP tool authorization](proposals/edge-control.md#mcp-tool-authorization) since part B (#1038). [MCP tool profiles](proposals/edge-control.md#mcp-tool-profiles) is at `next` since [#1057](https://github.com/matsumotory/ngx_mruby/pull/1057), with [its guide](guides/mcp-tool-profiles.md), for the tools of each profile by the route and by the token; a backend MCP server for each profile is at `direction`. [Guardrails on streamed responses](proposals/edge-control.md#streamed-response-guardrails) are at `next` since #1049, and [the control of AI crawlers and bots](proposals/edge-control.md#ai-crawler-and-bot-control) since #1052, for the limit of each agent that signs its requests. [Model API fallback](proposals/edge-control.md#llm-api-fallback) is at `next` since #933, for the fallback after a 529 that the reference proxy runs; the fallback after a 429 or a 5xx and the cooldown are at `direction`, in the section "LLM fallback, bot policy and semantic cache" of the proposal, with no test. [Telemetry from the log handler](proposals/edge-control.md#log-handler-telemetry) is at `next` for the export through `ngx_otel_module` (#965). This row copies the ledger; when they disagree, the ledger holds | `next` | The row of the ledger at `designing`: MCP progressive retrieval, ready to start. The recipes of MCP tool authorization, of loop and burst protection and of interaction trajectories run on `next` since the MCP gateway parts of [mcp-gateway.md](proposals/archive/mcp-gateway.md) (#1034, #1038) |
| The case of the UDP session (`test/t/cases/stream_async_sleep_udp_session.rb`, `test/t/cases/_udp_wait_session.rb`) in a sanitizer build on a busy machine: the limit of 15 seconds for the exit of nginx includes the check of LeakSanitizer at the exit, and the helper waits 3 seconds for the start of nginx. In a sanitizer build in an ubuntu:22.04 container on linux/arm64 with 3 CPUs, the exit took 1.3 to 1.7 seconds idle and 14.2 to 22.0 seconds beside 12 to 24 busy loops, and nginx logged `exiting` 0.1 to 0.3 seconds after the signal in every run that measured it (the review of [#1054](https://github.com/matsumotory/ngx_mruby/pull/1054#issuecomment-7985554403)). To do: measure the time until nginx logs `exiting`, and give the helper the limits of the other helpers that start an nginx (30 or 60 seconds) | `master` | The approval that "Writing tests" in AGENTS.md asks for a change of an expectation; CI is not affected so far (the case takes 2 seconds there) |
| The generated reference of the site (Pillar F of the plan): the directives from the `ngx_command_t` tables, the Ruby API with YARD and yard-mruby, the C API with Doxygen. `site/scripts/check-reference.mjs` checks, among other things, that each directive name has a heading in `docs/directives/README.md`; the pages are written by hand | `next` | Ready to start; no step of the archived site proposal produced it |
| ClusterFuzzLite with a fuzzer that drives request headers, variables and SNI through mruby handlers (the Pillar E row of the plan, 3.7); there is no `.clusterfuzzlite/` yet. Without it, no check feeds generated input to the C code that passes these values to mruby, and a defect there is found only by reading the code or by a report | `next` | Ready to start |
| The suite of `next` against the `master` branch of mruby (the Pillar E row of the plan, 3.1 and 3.7): done by [#1055](https://github.com/matsumotory/ngx_mruby/pull/1055) and [#1056](https://github.com/matsumotory/ngx_mruby/pull/1056) (`test/mruby-master/run.sh`, the workflow `mruby-master`). Since v3.0.0-rc.5, the workflow runs on "Run workflow" only: it is started by hand when it is needed, such as before an update of `mruby/`. `test/mruby-master/known.txt` lists the tests that fail because the `master` of mruby behaves differently: `Process.fork` and `Kernel#fork` exist since mruby `d5c27922d463`, and `unpack("m")` decodes base64 without its padding, as Ruby does, since mruby `757217c2aa94`. The run of 2026-12-25 with mruby `6397ac1592f2` ([run 51661444806](https://github.com/matsumotory/ngx_mruby/actions/runs/51661444806)), on `next` before v3.0.0-rc.5, had one more, which the list does not have: `test/t/cases/regexp_match_variables.rb` | `next` | The next update of `mruby/`: run it by hand first, and decide the listed tests and this one |
| The stable `v3.0.0` and the promotion of v3 to `master` ([Promoting v3 to master](DEVELOPMENT.md#promoting-v3-to-master)): the conditions there (no defect reported against the last release candidate blocks the release; the migration guide and the release notes complete); then the check of "Before the tag" for v3.0.0 on the tip of `next`, from the last `v3.0.0-rc.N` tag (every cell of the build matrix, the comparison with that tag, the release notes of the pull requests merged since it), the tag, and the steps of the promotion | `next`, then `master` | The decision to release it, which is made at that time: no date and no period is set (the decision of 2026-12-27 under "Decisions"). All capabilities planned for v3.0.0 are in `v3.0.0-rc.5`. Condition 3 of the promotion, the last v2 release tagged on `master`, is met by v2.8.3 (2026-12-26). The check of "Before the tag" for v3.0.0 can be prepared before the decision; the tag of v3.0.0 and each step of the promotion follow the owner's go-ahead. Since [#1059](https://github.com/matsumotory/ngx_mruby/pull/1059), step 4 of the promotion lists the workflows, scripts and documents that name a branch; they are searched again before the promotion |
| What only a real release shows of [#1068](https://github.com/matsumotory/ngx_mruby/pull/1068), whose tests run the shell of the steps with fake commands (`.github/scripts/test_release_workflows.rb`). Done at `v3.0.0-rc.5`: the job `attach` of `tarball.yml` checked the draft and attached the tarball ([run 51819539082](https://github.com/matsumotory/ngx_mruby/actions/runs/51819539082)). Left: the job `manifest` of `images.yml` moving `mainline`, `latest`, `stable` and their Alpine forms on GHCR; and two `manifest` jobs of different tags, of which one waits for the other. To do: read the log of each at the first release that has it, and compare the digest of each tag that moved with that of `<release>-nginx<version>`. The daily comparison of the tags that move is in the copy of `image_rebuilds.sh` that runs from `master`, so it starts with the promotion | `next` | `v3.0.0`, the first release with the tags that move |
| `StringIO` from mruby's own gem. ksss/mruby-stringio has moved into mruby as `mrbgems/mruby-stringio` ([mruby/mruby#8053](https://github.com/mruby/mruby/pull/8053)). mruby 4.1.1 does not have the gem, so the build takes the copy in `mrbgems/mruby-stringio` of this repository, made from the commit `ce75107c48f4`, which `mrbgems/rack-based-api` depends on. To do in the update of `mruby/` to a release that has it: depend on `core: 'mruby-stringio'` in `mrbgems/rack-based-api/mrbgem.rake`, remove the copy with its entry in `dist/vendored_sources.json` and the name in `dist/check_image.sh`, and compare what the methods return, because mruby's gem has changed since | `next` and `master` | A release of mruby with `mrbgems/mruby-stringio` |
| The line of `mruby/src/vm.c` that keeps the context's `vmexec` flag when a `break` or `return` passes a method written in C ([GHSA-2v3f-v5p6-xw28](https://github.com/matsumotory/ngx_mruby/security/advisories/GHSA-2v3f-v5p6-xw28)) stays in `mruby/` until a release of mruby has the fix; the update of `mruby/` on `master` and `next` that takes such a release removes it and its entry under "Do not" in `AGENTS.md`. A pull request to mruby/mruby with the fix and a test in `mrbgems/mruby-fiber/test/fiber2.rb`, which resumes a fiber from C after a `break` or a `return` through `Proc.c_tunnel`, was prepared on 2026-12-20 and not submitted: on the `master` of mruby/mruby at `7aa431f9d277` (2026-12-19), the test ended `mrbtest` with a segmentation fault, and with the fix every test of `build_config/default.rb` passed (3433 in all, 3305 OK, 0 KO, 0 crashes), in an ubuntu:22.04 container on linux/arm64 | `master` and `next` | A release of mruby whose `mrb_vm_exec` no longer clears `vmexec` where it throws a break to the C caller; until then, each update of `mruby/` applies the line again, as "Do not" in `AGENTS.md` asks. Submitting the pull request to mruby/mruby is not ready to start: it waits until it is established that upstream mruby wants the change for its own users, and for a new decision under "Decisions" |
| `$+` in the copy of mruby-onig-regexp (`mrbgems/mruby-onig-regexp`) is the last group of the expression also when that group took no part in the match, and the whole match without a group, where CRuby gives the last group that took part, and `nil`; and `$~` after `String#gsub` and `#scan` is mostly `nil`. `docs/class_and_method/README.md` describes both. The groups of `$~` in the block of these methods, which this row had, are those of the match of the block since v2.8.3 and v3.0.0-rc.5 | `master` and `next` | Ready to start, as a change of the copy on `master`, which reaches `next` by the merge; on the v2 line, it needs its entry under "Behavior changes" |
| The npm packages of `site/`: (a) `overrides` in `site/package.json` gives svgo 4.1.0 the fixed css-select 7.0.0 and css-what 8.1.0; remove it when the lock has a release of svgo that asks for them ("The site" in [AGENTS.md](../AGENTS.md)). (b) A weekly check. `site/` is only on `next`, so the alerts of GitHub, which read the default branch, do not name its packages. `.github/dependabot.yml` of `master` can open update pull requests for `/site` with `target-branch: next`, but for npm it updates only the packages that `package.json` names; a published vulnerability in one that only the lock names needs `npm audit` on a checkout of `next`, in a workflow on `master` | (a) `next`, (b) `master` | (a) A release of svgo with css-select 7 and css-what 8.1; (b) ready to start |

## How a session continues

Use [Continuing shared work](DEVELOPMENT.md#continuing-shared-work) for
startup, ownership, checkpoints, temporary files and resumption. The rules
are in [AGENTS.md](../AGENTS.md#session-handoff); this file records the
queue and decisions, while each PR records its current head and evidence.
The procedure applies to Claude, Codex and human contributors alike.

## Private material

Vulnerability reports and their fixes are handled privately as
[SECURITY.md](../SECURITY.md) describes; this file does not record them.
