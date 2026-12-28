# Release notes

Each release of ngx_mruby has a file in this directory, `vX.Y.Z.md`, that says
what changed in it. Its first section, "Behavior changes: read before
upgrading", lists every change that makes the same `nginx.conf`, Ruby script
or build behave differently from the previous release, why it changed, who
is affected, and what to do. Before you upgrade, read that section in every
file newer than the version you run. `vX.Y.Z.ja.md`, next to the file, has
the same notes in Japanese. A file that has no Japanese version yet gets one
from the next pull request that adds to it or edits it (see "Who writes the
entries, and when").

日本語版のリリースノートは、同じディレクトリの`vX.Y.Z.ja.md`です。日本語版がまだ無いときは、英語版の`vX.Y.Z.md`を読んでください。英語版が原文です。

Releases up to v2.7.0 have no file here: their
[GitHub release pages](https://github.com/matsumotory/ngx_mruby/releases) list
the merged pull requests.

Every entry under "Behavior changes: read before upgrading" also says why
the fix had to change the behavior, in a form that convinces a reader who
built on the old behavior, and the release notes are written precisely, in
English and in Japanese: a reader who built on the old behavior decides from
them whether and how to upgrade. The "Why it changed" lines of the template,
the Japanese file, the GitHub release body and the check before the tag
below carry that out.

## Branches and support

`master` holds the v2 line until v3 is promoted to it at v3.0.0, and
`next` the development of v3 with its pre-releases;
[Branch strategy](../../README.md#branch-strategy) says which branch or tag
to build from to stay on v2. v2 stays supported for twelve months after
v3.0.0, and only its latest release is supported
([Supported versions](../../SECURITY.md#supported-versions)).

## What counts as a behavior change

A behavior change is a difference from the previous release that a
configuration, a Ruby script or a build can observe, and that someone may have
built on. The list below gives examples and is not complete: any such
difference counts.

- the status, headers or body of a response;
- the data that an `mruby_stream` handler sends, and when it closes the
  connection;
- what a Ruby method returns or raises, and which classes and methods exist;
- which handler runs, in which phase and order, and what its return value does;
- the value of an nginx variable set by `mruby_set`, `mruby_set_code` or
  `Nginx::Var`, as other directives and `log_format` read it;
- whether `nginx -t` accepts a configuration, and what a directive's arguments mean;
- lines in `error.log` at level `notice` and above that are added, removed or
  logged at another level, because operators alert on them;
- a build requirement that is raised (for example a newer minimum OpenSSL), a
  stable nginx line or a platform that is no longer supported (see "Supported
  nginx versions" below), a build option that is removed or changes meaning,
  and a change of the bundled mruby or of the mrbgems that the default
  `build_config.rb` includes.

An addition that leaves every existing configuration, script and build
behaving as before is not a behavior change: for example a new directive, a
new Ruby class or method, or a new value that a directive accepts. It goes
under "New features" (additive build changes go under "Build and test
changes").

When someone used the behavior being fixed as if it were specified, and
the fix changes it, the fix needs an entry. A bug fix is a behavior change
when a configuration or script that used the code being
fixed sees a difference after the fix: for example, a response whose status
or headers differ, or a method that returned a value or accepted an argument
and now raises. This holds also when the old behavior was the defect itself,
because someone may have built on it. A fix is not a behavior change in one
case only: it removes a crash, a hang or a leak, and nothing else that a
configuration or script sees changes, so no one could have built on the old
behavior. A fix that turns some uses into an exception or a new result while
it removes a crash for others changes those uses, and is one. When in doubt,
record it as a behavior change.

"Previous release" means the last release tag `vX.Y.Z`, not the previous
commit. Pre-release tags (`-alpha.N`, `-beta.N`, `-rc.N`) are not releases in
this sense: `v3.0.0.md` compares v3.0.0 with the latest v2 release. A behavior
that was added and then changed again between two releases was never
released: edit its entry instead of adding a second one.

Supported nginx versions: ngx_mruby supports the nginx mainline and stable
lines that [README.md](../../README.md) names (for v3, 1.30 stable and 1.31
mainline, raised every April), built as [`docs/install/`](../install/)
describes. Moving from a superseded mainline version to a newer one (in CI or
in `nginx_version`) does not drop a supported version: record it under "Build
and test changes". Dropping support for a stable line (an even minor version,
such as 1.28) or for a platform is a behavior change.

Changes to tests, CI or documentation only, and refactoring with no observable
difference, need no entry under "Behavior changes: read before upgrading".
Test or CI changes that contributors or packagers need to know (for example
new test ports) go under "Build and test changes"; other test or CI changes,
documentation changes and refactoring need no entry at all.

## Who writes the entries, and when

- The pull request that makes a change also records it, in the same pull
  request:
  - a behavior change goes under "Behavior changes: read before upgrading".
    This includes the build changes in the last item of the list above; they
    may also be listed under "Build and test changes";
  - an addition to the directives, the Ruby API or the handlers that leaves
    existing configurations and scripts behaving as before goes under "New
    features";
  - other fixes go under "Fixes";
  - additive build changes (a newly supported nginx version, a new build
    option), and test or CI changes that contributors or packagers need to
    know (for example new test ports), go under "Build and test changes".
- The first pull request of a release cycle that has something to record
  creates the file and its Japanese version from the template below. Later
  pull requests of the cycle add to both, so the files always describe the
  version that will be tagged next.
- The pull request that creates `vX.Y.Z.md` also sets `MODULE_VERSION` in
  `src/http/ngx_http_mruby_module.h` to `X.Y.Z`, which `Nginx.module_version`
  returns and nginx logs at startup. A test of the suite
  (`test/t/cases/module_and_request.rb`) compares the value with the newest
  `vX.Y.Z.md` in this directory, so the suite fails on a pull request that
  creates the file without the value. A pull request that renames the files
  to another version (see "File names") changes the value with them. On
  `next`, `v3.0.0.md` is the one file of the whole v3.0.0 cycle, its alpha,
  beta and rc pre-releases included (see "File names"), so the value there
  is `3.0.0`, and the pull request that merges `master` into `next` keeps
  it at `3.0.0`.
- A release file that has no Japanese version yet, because it was created
  before the Japanese version was required, gets one from the first pull
  request that adds to it or edits it. That pull request translates the
  whole English file, the entries of earlier pull requests included, so that
  the two files have the same entries.
- The same pull request updates [`docs/directives/`](../directives/),
  [`docs/class_and_method/`](../class_and_method/) or
  [`docs/install/`](../install/) so that they describe the new behavior. The
  release notes say what changed; those docs say how it works now.
- In review ([AGENTS.md](../../AGENTS.md#review-and-merge)), a behavior change
  without its entry under "Behavior changes: read before upgrading" is a
  "must fix" and blocks the merge. So is such an entry that lacks a line of
  the template ("Why it changed" included), and so is one whose Japanese
  version is missing or says something other than the English entry. A
  reviewer may supply the Japanese text to an author who does not write
  Japanese. A missing "New features", "Fixes" or "Build and test changes"
  entry is a "should fix", and so is a missing Japanese version of one, or
  one that says something other than the English entry. The review checks
  the entries of the pull request itself. When that pull request creates the
  Japanese file of a release file created before the Japanese version was
  required (see above), a Japanese version of an earlier entry that is
  missing, or says something other than the English entry, is rated like one
  of the pull request's own: a "must fix" under "Behavior changes: read
  before upgrading", a "should fix" in the other sections. An earlier entry
  that lacks "Why it changed" is left to "Before the tag" below and is not a
  finding of that pull request.
- Before each tag, the session checks the file against every pull request
  merged since the previous release, in a pull request when something needs
  a correction (see "Before the tag" below).

## File names

The file is named after the version that will be released. If the release
is published under a different version, rename the file and its Japanese
version with `git mv` before the release. Such a rename reaches `next`
before the tag is created: otherwise `next` still has the notes under the
old name, without a tag, and the build of the site right after the release
stops.

- `master`, before v3 is promoted: the next v2 patch release. After the tag
  `v2.<minor>.<patch>`, the file is `v2.<minor>.<patch+1>.md`. A release that
  raises a build requirement or changes the C API that mrbgems use is a minor
  release: the file is `v2.<minor+1>.0.md`.
- `next`: one file, `v3.0.0.md`, for the whole v3.0.0 cycle, including its
  alpha, beta and rc pre-releases. It compares v3.0.0 with the latest v2
  release. Changes that reach `next` by merging `master` are recorded in the
  v2 file of the release that ships them, not again in `v3.0.0.md` (if v3.0.0
  is tagged before that v2 release, copy the entry into `v3.0.0.md`).
- After v3 is promoted, `master` names its file after the next v3 release,
  and `v2.x` after the next v2 release.

Users who upgrade from v2 to v3.0.0 read the v2 files newer than their
version, then `v3.0.0.md`.

The Japanese version of `vX.Y.Z.md` is `vX.Y.Z.ja.md` in the same directory,
for example `v2.7.1.ja.md` next to `v2.7.1.md`. It is a translation of the
English file, which is the source: it has the same sections and the same
entries in the same order, and each entry says what its English entry says
(see "The Japanese file" below). Everything in this README about creating,
adding to, editing, moving, copying or renaming the file of a release or its
entries applies to the Japanese file as well, in the same pull request.

[The v3 migration guide](../migration/README.md) is built on the "Behavior
changes" section of `v3.0.0.md`: it covers every entry of that section,
links to it, and adds the steps and examples. It does not keep a second list,
so each behavior change of v3.0.0 is recorded once, in `v3.0.0.md`.

## Template

Copy this into `docs/releases/vX.Y.Z.md`. Keep every section, and write
"None." in a section that has no entries. For `docs/releases/vX.Y.Z.ja.md`,
copy it with the Japanese headings and labels of "The Japanese file" below.

```markdown
# ngx_mruby vX.Y.Z

## Behavior changes: read before upgrading

### <The change, in one line> (#<pull request>)

- Before: <what a configuration, script or build observed on the previous release>
- Now: <what it observes on this release>
- Why it changed:
  - The defect: <what the old behavior got wrong, with the issue or pull request that reports it>
  - Why the old behavior could not be kept: <what keeping it would have left
    broken; in an entry with "The reason:", what keeping it would have cost>
  - What the documentation promised: <what the docs said about it before this
    release, with a link, or that they described the old behavior or said nothing>
- Affected: <the directives, handlers, methods, configurations or builds that see the difference>
- What to do: <the change to make, or "nothing", with the reason>

## New features

- <The addition, in one line> (#<pull request>)

## Fixes

- <The fix, in one line> (#<pull request>)

## Build and test changes

- <A newly supported nginx version, a new build option, a test or CI change> (#<pull request>)

## Upgrading

<Supported nginx versions, whether rebuilding the module is enough, and the
"What to do" lines above in one list.>
```

A raised build requirement, a dropped stable nginx line or platform, a removed
build option and a change of the bundled mruby or of the default mrbgems go
under "Behavior changes: read before upgrading", not only under "Build and
test changes".

Write "Why it changed" for an operator who built on the old behavior and asks
why the release did not keep it. Each of its three lines gives evidence that
the reader can check, not only the statement that the old behavior was wrong:

- The defect: what the old behavior got wrong, with the issue or pull request
  that reports it. An entry that does not fix a defect (a raised build
  requirement, a dropped nginx line or platform, an update of the bundled
  mruby or of the default mrbgems, or a change that v3 makes on purpose)
  writes "The reason:" in this line instead, with the reason for the change.
- Why the old behavior could not be kept: why fixing the defect needed the
  difference that "Now" describes, that is, what keeping the old behavior
  would have left broken. In an entry that writes "The reason:", this line
  says what keeping the old behavior would have cost, for example the fixes
  that an older dependency no longer gets, or the goal of the v3 change that
  the old behavior would not meet.
- What the documentation promised: what `docs/`, or the nginx documentation
  for behavior that nginx defines, said about it before this release, with a
  link. This is usually the behavior that the fix brings back. If the
  documentation described the old behavior, or said nothing about it, say so.

An entry may end with one more line, "Not changed by this release:", that
names a related behavior that stays as it was, when readers may expect the
change to cover it. The line is optional and is not part of the template.

## The Japanese file

`vX.Y.Z.ja.md` is written from the English text of `vX.Y.Z.md`, entry by
entry. It follows these conventions:

- The headings, the line labels and "None." are the ones in the table below,
  so that the two files can be compared entry by entry and label by label.
  A label that the table does not list, such as "Unchanged:" inside an
  "Affected" line, gets a Japanese label of the author's choice, followed by
  the full-width colon.
- No space is typed between Japanese characters and Latin letters, digits or
  code spans.
- Japanese punctuation: 、 and 。, 「」 around quoted words, and the
  full-width colon ： after a line label.
- No em dash (U+2014), kome mark (U+203B) or emoji.
- What the English text explains in parentheses becomes a clause or a
  sentence of its own. Parentheses stay only around identifiers, such as the
  pull request number in `(#566)`, and around an abbreviation at its first
  use, after the full name.
- Code, directive, class and method names, `error.log` lines, commands, file
  paths, issue and pull request numbers and links stay as they are in the
  English text.
- Each paragraph and each list item is one line of the source, with no `<br>`
  or `<wbr>`. How body text wraps on a narrow screen (Japanese wraps by
  character) is up to what renders it, GitHub or the ngx.mruby.org site, not
  up to the Markdown. A line break inside a Japanese paragraph also reaches
  the HTML that GitHub renders from the file, and Chromium shows it as a
  space between the two characters.

| In `vX.Y.Z.md` | In `vX.Y.Z.ja.md` |
|---|---|
| `# ngx_mruby vX.Y.Z` | `# ngx_mruby vX.Y.Z` |
| `## Behavior changes: read before upgrading` | `## 更新前に確認する挙動の変更` |
| `- Before:` | `- 変更前：` |
| `- Now:` | `- 変更後：` |
| `- Why it changed:` | `- 変更の理由：` |
| `- The defect:` | `- 不具合：` |
| `- The reason:` | `- 背景：` |
| `- Why the old behavior could not be kept:` | `- 前の挙動を残せなかった理由：` |
| `- What the documentation promised:` | `- ドキュメントが示していた挙動：` |
| `- Affected:` | `- 影響の範囲：` |
| `- What to do:` | `- 必要な対応：` |
| `- Not changed by this release:` | `- このリリースで変わらない挙動：` |
| `## New features` | `## 新機能` |
| `## Fixes` | `## 不具合の修正` |
| `## Build and test changes` | `## ビルドとテストの変更` |
| `## Upgrading` | `## アップグレード` |
| `None.` | `ありません。` |

## Before the tag

Before a release is published, the session checks the file and its
Japanese version against what was merged. It lists every pull request merged
into the branch since the previous release (`git log --first-parent --merges <previous tag>..origin/<branch>`),
confirms for each one that it has its entry or changes nothing that a
configuration, script or build can observe, and finds the entries that are
missing. It looks for each entry under "Behavior changes: read before
upgrading" that lacks a line of the template ("Why it changed" included). It
compares the Japanese file with the English one: the same sections, and the
same entries in the same order, each saying what its English entry says.
It checks that `MODULE_VERSION` in `src/http/ngx_http_mruby_module.h` is
the version of the tag; the suite's test in
`test/t/cases/module_and_request.rb` fails when the value differs from the
newest `vX.Y.Z.md`, so the run of every cell below checks it on the commit
of the release, as long as the file is named after the version of the tag.
For a pre-release tag (`v3.0.0-alpha.N`, `-beta.N`, `-rc.N`), the check
compares the value with the version of the tag without its pre-release
suffix.
This catches pull requests merged before this convention, pull requests
whose author did not follow it, and entries that a review missed.

The installation guide and the examples name a version to install: the tag
of `git clone --branch` or of `--source-ref`, the name of a tarball, the tag
of an image. The check raises them to the version that is about to be
released, in [docs/install](../install/README.md) (and its Japanese page,
where the branch has one) and wherever else `git grep -F <previous version>`
finds such a command (release notes and sentences about an earlier version
stay). This counts as a correction. The check pull request that raises them
is merged right before the tag, and the tag and the release are published
right after it, so that the site names a version that does not exist yet only
for a short time; if the tag is delayed, put the previous version back. The
image of `examples/gateway/compose.yaml` is the exception: the `examples`
workflow pulls it, and it is there only when `images.yml` has published the
release. The pull request that records the release in `docs/HANDOFF.md` raises
it, in the two pages that name it as well (`examples/gateway/README.md` and
`docs/ja/guides/gateway/README.md`). The
record of a validation run at the end of the guide is not such a command: it
keeps the version and the date of that run until the walkthrough is run
again.

When something needs a correction, a pull request (the check pull request)
makes it: it adds the missing entries, completes the entries that lack a
line of the template, creates the Japanese file by translating the English
one if the release has none yet, adds the Japanese entries that are missing
and corrects those that differ, and renames both files if the release will
be a different version. Its body lists each pull request with the section
of its entry, or "no entry" and the reason, and says that the two files were
compared. It is merged before the release.

After the tag, `site/scripts/check-reference.mjs` (`npm run check` in
`site/`) fails on a command of `README.md`, `docs/` or `examples/` that
installs a v3 version older than the newest stable v3 tag, or, before the
first stable v3 release, older than the newest v3 pre-release. A
pre-release after a stable release does not replace the stable version in
the guides: the check pull request of such a pre-release leaves their
versions as they are.

When nothing needs a correction, the session opens no pull request, since
it would change no file. After the release, the session records the check
in `docs/HANDOFF.md` on `next` instead, in the pull request that records the
release there ("Session handoff" in [AGENTS.md](../../AGENTS.md#session-handoff)):
the list of pull requests with the section of each entry, or "no entry" and
the reason, and that the two files were compared; the performance
comparison with the previous release ("Design principles" in
[AGENTS.md](../../AGENTS.md#design-principles)); and the run of every cell
below. A `WARN` or `FAIL` of the comparison still goes to the owner before
the tag.

Before the tag, every cell of the build matrix runs on the tip of the base
branch, the commit where the check ends. The four cells of a pull request
and the local checks do not run the other nginx versions and link modes,
so a change that fails only in one of them (for example a test
configuration that an older nginx refuses) would otherwise first fail in
the run that the push of the tag starts, after the release is out. The
check pull request has the label `full-matrix`, given when it is opened
(`gh pr create --draft --label full-matrix`; `gh label create full-matrix`
adds the label once, if the repository has none), so that its run of
`test.yml` builds every cell and runs `soak`, where other pull requests run
four cells ("Which jobs a run starts" in
[docs/test/README.md](../test/README.md)). Without a check pull request,
the session starts the run on the base with `gh workflow run test.yml
--ref <branch>`: "Run workflow" without the input `base` builds every
cell, and reports its result as the job `ci-ok (manual)`. A cell that
fails is fixed before the tag, by a pull request of its own, and every
cell runs again on the new tip; the run of that pull request counts for
this when it has the label `full-matrix` and no other pull request is
merged after it. For a release that ships a security fix, this run is on
the tip before the fix is merged, and "Security fixes" below says what
runs locally on the tree with the fix.

Three more checks look for defects in what changed since the previous release.
The pull requests of a release are reviewed one by one and tested in the
default build, so a defect at the edge of a change, or in another build, can
pass each of them:

1. A reviewer who wrote none of the changes reads those of `src/`, `mrbgems/`
   and `mruby/` from the side of an attacker: which value of a request or of an
   upstream reaches the changed code, and what the sender gets from it.
2. What the changed documentation says is run on a build of the release: the
   configurations and commands, the defaults and limits, and "What to do" of
   the entries of the release notes.
3. The whole suite runs in the builds that the pull requests do not run: with
   mruby-encoding in `build_config.rb` (on the v2 line, with
   `MRB_UTF8_STRING`), and on `next` with `TEST_SH_OTEL=1`.

A defect that the release would bring in is fixed before the tag, by a pull
request of its own or, for a security fix, as "Security fixes" below says. One
that the previous release has as well does not hold the release: it goes into
the queue of `docs/HANDOFF.md` on `next`. A possible vulnerability never does:
it is reported as [SECURITY.md](../../SECURITY.md) says, and no public file
mentions it before its advisory is published. For a release that ships a
security fix, the three checks run on the tree with the fix.

On `next`, the range starts at the previous pre-release tag, and for the first
pre-release at the latest v2 release tag. A merge of `master` into `next`
brings the pull requests merged into `master` with it
(`git log --first-parent --merges <merge>^1..<merge>^2` lists them). For such a
merge, the check confirms that each of those pull requests has its entries in
the v2 file (see "File names"), and before the v3.0.0 tag it copies into
`v3.0.0.md` the entries whose v2 release is not tagged yet.

The session publishes the release at the commit where the check ends,
the merge commit of the check pull request or, without one, the tip of the
base that the run of every cell built, after the owner has given the go-ahead for that release (the
session asks for it with the release notes ready;
`gh release create <tag> --target <commit> --title <title> --notes-file <body>`
creates the release and its tag; a v3 release is created as a draft first
and gets its source tarball before it is published, as [The tarball and the
images of a v3 release](#the-tarball-and-the-images-of-a-3x-release) says).
Pull requests
merged after it ship in the following release, and the check for that release
moves their entries to that release's file. If the release is published at a
later commit instead, the check is repeated for the pull requests merged
after that commit. A release that ships a security fix follows the order in
"Security fixes" below.

## The GitHub release

When the session publishes a release, its body carries both texts, English
first: the "Behavior changes: read before upgrading" section copied from the
English file ("None." when there are none), then the same section copied from
the Japanese file, then links to the two files. Before the links, one line in
each language says that the upgrade needs a restart:

```markdown
Restart nginx after the upgrade: `nginx -s reload` keeps running the old module ([Upgrading](https://github.com/matsumotory/ngx_mruby/blob/vX.Y.Z/docs/install/README.md#upgrading)).

更新した後は、nginxを再起動してください。`nginx -s reload`では、前のモジュールが動き続けます。手順は[Upgrading](https://github.com/matsumotory/ngx_mruby/blob/vX.Y.Z/docs/install/README.md#upgrading)にあります。
```

For a pre-release of v3.0.0 and
for v3.0.0, each text of the body starts with two sections before the behavior
changes, as "Presenting v3" in AGENTS.md describes: "What <version> brings"
("<version>で得られるもの" in the Japanese text) and "What comes next" ("これから入るもの").
The first gives the changes of the instructions per request that the check
before the tag measured, with a link to its pull request, the capabilities and
fixes that a configuration or script can use, and how to try them. Each new
capability gets a paragraph of its own there: what goes wrong on v2 without
it and what it does on v3, followed by a link to its example or explanation
(the guide or section of a guide that "Presenting v3" in AGENTS.md asks for).
The capabilities are not listed in one sentence. The second
lists the planned capabilities that the release does not have, each written as
planned, with links to the plan and to the list of uses. The body of
`v3.0.0-alpha.1` has this form. The body does not copy the
list of pull requests that GitHub generates; the release notes name the pull
requests. A pre-release on `next` copies, from both files, the
entries added or changed since the previous pre-release;
`git diff <previous pre-release tag> <new tag> -- docs/releases/v3.0.0.md docs/releases/v3.0.0.ja.md`
shows them. The first pre-release copies the whole section, unless the
two copies together are longer than GitHub accepts for a release body
(125,000 characters): then the body lists the headings of the section in
each language, each linked to its entry in the file at the tag
(`https://github.com/matsumotory/ngx_mruby/blob/<tag>/docs/releases/v3.0.0.md#<anchor>`,
and `v3.0.0.ja.md` for the Japanese headings), as the body of
`v3.0.0-alpha.1` does for its 78 entries. Agents prepare the files and,
after the owner's go-ahead, publish the release (see
[AGENTS.md](../../AGENTS.md#branches-and-pull-requests)). The advisory of
a security fix is published after the release, with a go-ahead of its own
(["Security fixes"](#security-fixes)).

Right after it publishes the release, the same session builds the site
again, by starting `site.yml` on `next`, and waits for that run to pass.
For a v3 release that changes what the documentation index says of a
capability, the merge of the pull request that updates the index builds the
site instead (step 8 of [The tarball and the images of a v3
release](#the-tarball-and-the-images-of-a-3x-release)).
The home page of ngx.mruby.org names the newest stable release and the
newest pre-release of a later version, which the build reads from the git
tags (`site/src/home-page/Versions.astro`), and no push starts a build
when the release creates its tag: the run that the push of the last
merge started through `site-dispatch.yml` (on `master`) or the push
itself (on `next`) built the
site before the tag existed, so without this run the home page keeps
naming the previous release as the latest. That earlier run is also a
`workflow_dispatch` run of `site.yml` on `next`, and the new run may not
be listed yet right after the dispatch, so the newest run in `gh run list`
is not taken. The id comes, as in `site-dispatch.yml`, from the URL that
`gh workflow run` prints, or else from the first run created since the
dispatch:

```sh
since=$(date -u -v-30S +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -d '-30 seconds' +%Y-%m-%dT%H:%M:%SZ)
out=$(gh workflow run site.yml --ref next) && echo "$out"
run=$(echo "$out" | grep -Eo '/actions/runs/[0-9]+' | head -n 1 | cut -d / -f 4)
for _ in 1 2 3 4 5 6 7 8 9 10 11 12; do
  [ -n "$run" ] && break
  sleep 5
  run=$(gh run list --workflow site.yml --branch next --event workflow_dispatch --limit 5 \
    --json databaseId,createdAt --jq "[.[] | select(.createdAt >= \"$since\")][0].databaseId // empty")
done
gh run watch "${run:?no run of site.yml on next since $since}" --exit-status
```

The 30 seconds before the dispatch allow for a difference between the
clocks of the machine and GitHub. The session then checks the published page:
`curl -s https://ngx.mruby.org/ | grep -oE 'data-(pre)?release="[^"]*"'`
prints the pre-release that the home page names (`data-prerelease`) and
the stable release (`data-release`); the Japanese home page,
`https://ngx.mruby.org/ja/`, has the same attributes. After a
pre-release, `data-prerelease` names the new version and `data-release`
the same stable version as before. After a stable release,
`data-release` names the new version, and `data-prerelease` is missing
when no tag is a pre-release of a later version. The run also
builds the page of the release's notes without the banner that the version
is not released yet, and after a pre-release it makes the banner of its
version name the new pre-release.

<a id="the-tarball-and-the-images-of-a-3x-release"></a>

## The tarball and the images of a v3 release

From the first v3 pre-release after `v3.0.0-alpha.5`, each v3 release
carries the source tarball `ngx_mruby-<version>.tar.gz` and publishes
images on GHCR ([Images and the source tarball](../test/README.md#images-and-the-source-tarball)
in the testing guide). v2 releases have neither. The owner's go-ahead for
a release covers its tarball and its first images, since publishing the
release pushes the tag that starts `images.yml`. After the go-ahead, the
session:

1. creates the release as a draft at the commit where the check ends:
   `gh release create <tag> --draft --target <commit> --title <title>
   --notes-file <body>`, with `--prerelease` when the tag has a pre-release
   part (`-rc.1`), because GitHub takes the newest release without that mark
   as the latest (a draft creates no tag yet);
2. starts `tarball.yml` on the base branch while its head is that commit,
   and waits for it:

   ```sh
   git fetch origin <branch> && test "$(git rev-parse origin/<branch>)" = <commit>
   gh workflow run tarball.yml --ref <branch> -f release=<tag>
   ```

   The job `attach` stops unless the draft targets the commit of the run,
   and is marked as a pre-release exactly when its tag is one.
   When another pull request was merged in between, the check of "Before
   the tag" decides the commit again;
3. downloads the asset and checks it: `gh attestation verify
   ngx_mruby-<version>.tar.gz -R matsumotory/ngx_mruby --source-ref
   refs/heads/<branch> --source-digest <commit> --signer-workflow
   matsumotory/ngx_mruby/.github/workflows/tarball.yml`, and that its files
   are those of `git archive <commit>` and the sources that its
   `bundled_sources.json` names (`mruby/build/repos/` and the hiredis
   directory of mruby-redis, and nothing else);
4. publishes the draft (`gh release edit <tag> --draft=false`), which
   creates the tag and starts `test.yml` on the tag, as for every release,
   and `images.yml`. A published release takes no asset any more, and
   `images.yml` fails on a release without the tarball: do not publish
   before step 3 passed;
5. waits for `images.yml`, and checks one image per libc with
   `gh attestation verify oci://ghcr.io/matsumotory/ngx_mruby:<tag of the
   image> -R matsumotory/ngx_mruby --source-ref refs/tags/<tag>` and
   `sh dist/check_image.sh`;
6. checks that the images can be pulled without logging in. A package that
   a workflow creates with `GITHUB_TOKEN`, as `images.yml` does, inherits
   the visibility of the repository where the workflow runs ([Publishing
   and installing a package with GitHub
   Actions](https://docs.github.com/en/packages/managing-github-packages-using-github-actions-workflows/publishing-and-installing-a-package-with-github-actions)),
   so the package `ghcr.io/matsumotory/ngx_mruby` was public from the first
   images of `v3.0.0-beta.1`. For each image tag, an anonymous token
   fetches the manifest with status 200:

   ```sh
   token=$(curl -s 'https://ghcr.io/token?scope=repository:matsumotory/ngx_mruby:pull' | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')
   curl -s -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer $token" \
     -H 'Accept: application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json' \
     https://ghcr.io/v2/matsumotory/ngx_mruby/manifests/<tag of the image>
   ```

   Only when a manifest cannot be fetched does the session ask the owner
   to make the package public ("Package settings", "Danger Zone", "Change
   visibility"); until then nobody else can pull the images, so the release
   body names them only after that;
7. adds the image tags and the commands of step 3 and step 5 to both texts
   of the release body (the notes of a published release stay editable,
   also under Immutable Releases);
8. rebuilds the site. When the release contains a capability that the
   documentation index (`docs/README.md` and `docs/ja/README.md`) and its
   guide mark as "in development" (開発中), the session opens, right after
   the release, the pull request to `next` that names the release instead
   ("since v3.0.0-rc.N", v3.0.0-rc.N以降), and its merge pushes to
   `next`, which runs `site.yml`. `site.yml` is not started before that
   pull request is merged: a build started before the merge names the new
   pre-release, read from the new tag, on the home page, while the index
   still says that the capabilities in the release are in development.
   Otherwise the session starts `site.yml`, as "The GitHub release"
   above says.

The owner turns on Immutable Releases for the repository before the first
release that carries the tarball: a published release then keeps its
assets and its tag. Before that release, the session also starts
`tarball.yml` once on `next` without the input `release`, to see that
the dispatch is accepted before a draft waits for it.

For a release with a security fix, steps 2 to 4 come right after the fix is
merged from the private fork ("Security fixes" below), so the time between
the public fix and the release grows by the run of `tarball.yml`.

Later, when nginx publishes a new patch or the official image is rebuilt,
the daily run of `image-rebuilds.yml` builds the images of the newest v3
releases again on the new base image and pushes the same tags with new
digests. These rebuilds publish no new module, so they need no go-ahead,
and a release asks nothing more of the session for them: [Image
rebuilds](#image-rebuilds) below says what the workflow compares, and what
to do when a run fails.

## Security fixes

A security fix is prepared in the advisory's private fork and released as a
new version (see [SECURITY.md](../../SECURITY.md)). Its entries, in both
files, are written in the same private pull request as the fix, so that the
tagged files and the release body have them:

- The entries are neutral: they name the affected component and say what is
  observable now. Nothing in them tells how to exploit or reproduce the
  problem, or says that it is a vulnerability.
- If the fix changes behavior, its "Behavior changes" entry says before, now,
  why it changed, what is affected and what to do, in the same neutral terms.
  "Why it changed" names the defect only as the difference that "Before"
  describes; the advisory id, added when the advisory is published (below),
  points to the details.
- The commit messages of the private pull request, and the names and
  comments of its tests, are neutral in the same way: they say what the
  code does now, not how to trigger the defect or what it allows, and they
  name no advisory id while the advisory is not published. They become
  public with the merge, before the users have upgraded and possibly
  before the advisory is published, so they disclose no more than the
  entries do ([AGENTS.md "Security"](../../AGENTS.md#security)). The id
  reaches the repository only through the pull request below, after the
  advisory is published.
- The advisory draft is written in English, followed by the same content
  in Japanese.
- When the advisory is published, a pull request adds the advisory id
  (`GHSA-xxxx-xxxx-xxxx`) to the entries in both files, and the session adds it
  to both texts of the release body. That pull request may also list the
  fixes that the advisory covers apart from the other fixes in "Fixes", and
  may give the cause of the defect in "Why it changed", within what the
  published advisory and the public fix in `src/` disclose.

Prepare a release containing a security fix in the following order. This
keeps the interval between publishing the fix and the release as short as possible:

1. The check of "Before the tag", with its pull request when it needs one,
   and the run of every cell of the build matrix on the tip of the base,
   are done before the fix is merged. The check covers the pull requests
   merged until then; the fix's private pull request carries its own
   entries.
2. With the owner's go-ahead for both, the session merges the fix from the
   advisory's private fork, on the page of the advisory, and publishes the
   release at the fix's merge commit right after. This is the exception to
   publishing at the commit where the check ends. If another pull request
   is merged between the two, its entries are checked before the fix is
   merged.

Three operations here need the owner's go-ahead: the merge, which makes the
fix public, the release, and the publication of the advisory. The first two
are asked for together, before the merge, so that the release does not wait
for an answer while the fix is public. That request names the change of the
ruleset `protected-lines` that the merge needs (below) and its restoration.
The go-ahead for the advisory is asked for after the release. With a
go-ahead, the session carries out the operation, on the page of the advisory
in a browser that is signed in to GitHub with the rights of an admin of the
repository. It hands the steps to the owner only when no such browser is at
hand, as a list of the pages to open and what to press on each, the advisory
page and nothing else.

With the repository's everyday settings, GitHub refuses the merge of step 2.
The session prepares it, and asks for the go-ahead only when nothing but the
ruleset stands in the way of the merge:

- The merge is made on the page of the advisory
  (`https://github.com/matsumotory/ngx_mruby/security/advisories/<id>`),
  below the list of the fork's pull requests: the checkbox "Merge and bypass
  branch protections", which the page shows while the bypass mode is
  `always` (below), and then the button "Merge pull request"
  ([GitHub's documentation](https://docs.github.com/en/code-security/tutorials/fix-reported-vulnerabilities/collaborate-in-a-fork#merging-changes-in-a-security-advisory)).
  The page of the pull request in the private fork cannot merge it, and the
  required check stays pending there for good, because GitHub runs no CI in
  a temporary private fork. GitHub refuses comments on a pull request of the
  fork as well, so the review goes into its body.
- The fix's pull request is the only open pull request of the fork. GitHub
  merges all open pull requests of a fork at once, and blocks the merge when
  more than one of them targets the fork's default branch. The session also
  checks that the pull request is not a draft and has no conflicts.
- The head of the pull request contains the tip of its base branch. The tree
  after the merge is then the tree of that head, which the local runs
  tested. When the fixes of two advisories are merged one after the other,
  the head of the second pull request contains the head of the first.
- The ruleset `protected-lines` requires `ci-ok` on `master` and `next`, and
  lets repository admins bypass it for pull requests only. GitHub's page
  says that the protection rules of the branch are not enforced for a merge
  from an advisory. The rule suites of this repository show that this
  ruleset is enforced all the same: for every such merge, the rule
  `required_status_checks` failed (`ci-ok` is expected), the result is
  `bypass`, and the merge was made while the bypass mode was `always` (`gh
  api "repos/matsumotory/ngx_mruby/rulesets/rule-suites?ref=refs/heads/master&time_period=month&per_page=100"`
  lists the results of the last month, and the history of the ruleset the
  modes). So the session, with the go-ahead that named this change, sets
  the bypass mode to `always` right before it merges. `T`
  is a new directory for this release, outside the repository or under
  `.claude/tmp/`, and both blocks below need it:

  ```sh
  mkdir -p "${T:?}"
  R=repos/matsumotory/ngx_mruby/rulesets
  ID=$(gh api $R --jq '.[] | select(.name == "protected-lines") | .id')
  [ -s "$T/restore.json" ] ||
    gh api $R/$ID | jq -S '{name,target,enforcement,conditions,rules,bypass_actors}' > "$T/restore.json"
  jq -e '.bypass_actors | all(.bypass_mode == "pull_request")' "$T/restore.json" > /dev/null &&
    jq '.bypass_actors |= map(.bypass_mode = "always")' "$T/restore.json" > "$T/open.json" &&
    gh api -X PUT $R/$ID --input "$T/open.json" > /dev/null
  ```

  The copy to restore from is written once, and the ruleset is changed only
  from a copy whose bypass mode is `pull_request`, so that a second run
  cannot replace the copy with the changed ruleset. As soon as the last
  merge is on the branch, the session restores the ruleset and compares it
  with the copy:

  ```sh
  R=repos/matsumotory/ngx_mruby/rulesets
  ID=$(gh api $R --jq '.[] | select(.name == "protected-lines") | .id')
  gh api -X PUT $R/$ID --input "${T:?}/restore.json" > /dev/null
  gh api $R/$ID | jq -S '{name,target,enforcement,conditions,rules,bypass_actors}' | diff "$T/restore.json" -
  ```

  The last line prints nothing when the ruleset is as it was; a difference
  there means that the ruleset is not restored, and the block is run again.
  The second block sets `R` and `ID` itself, so that it also works in
  another shell than the first. While the
  bypass mode is `always`, an admin can also push to `master` and `next`
  directly, so the session does not leave it that way: when the merge is not
  made within the hour, the session restores the ruleset, and changes it
  again then.
- After a merge into `master`, the session also updates `v2.x`, until v3 is
  promoted (["Branches and pull requests"](../../AGENTS.md#branches-and-pull-requests)
  in `AGENTS.md` has the command).
- No CI run stands behind this merge. What stands for it is the local runs
  that the private pull request quotes: the suite with the static and with
  the dynamic module, the sanitizer build and valgrind
  ([AGENTS.md "Build and test"](../../AGENTS.md#build-and-test)), the
  performance comparison
  (["Performance comparison with callgrind"](../test/README.md#performance-comparison-with-callgrind)),
  and the checks of the release notes that the pull request changes. The
  last are the checks of
  ["The v2 pages of the site"](../test/README.md#the-2x-pages-of-the-site),
  run with the pull request's `vX.Y.Z.md` and `vX.Y.Z.ja.md` copied into
  `docs/releases/` of a local checkout of `next` and committed there in a
  local commit that is never pushed, as the last paragraph of that list
  says; the copies stay local.
  The files become v3 pages of the site when `master` is merged into
  `next`, and the site's checks of the Japanese pages would otherwise
  first fail on them after they are public, in that merge or in the
  deploy of the site. On the tree that the release will be published from
  (the head of the last fix's pull request), the suite also runs locally
  with the static module on the oldest nginx of the build matrix and with
  the dynamic module on the nginx of the standard dynamic cell, both taken
  from the matrix of `.github/workflows/test.yml` (now nginx 1.26.3 static
  and nginx 1.30.9 dynamic on `master`, and nginx 1.30.9 static and
  dynamic on `next`; both run in a Linux container,
  and "Which jobs a run starts" in
  [docs/test/README.md](../test/README.md#which-jobs-a-run-starts) says
  how to switch the version). The run of every cell under "Before the
  tag" did not have the fix, and the run that the push of the tag starts
  comes after the release, so these runs are the only check of the fix
  on those versions.
  After the last merge and before the release, the session fetches the base
  branch and checks that its tree is the tree that those runs tested: `git
  rev-parse origin/<base>^{tree}` and `git rev-parse <tested commit>^{tree}`
  print the same id. When they differ, the session publishes no release
  from that tree, and tells the owner what differs.
- Before the session asks for the go-ahead to publish the advisory, it checks the
  draft against the release: the patched versions name the version just
  released (`gh api repos/matsumotory/ngx_mruby/security-advisories/<id>
  --jq '.vulnerabilities[].patched_versions'` prints them), and the text
  says nothing that the release notes contradict (the versions, the
  affected directives and methods, what is observable now). The draft is
  written before the version is settled, and a published advisory that
  names another version than the release sends users to the wrong
  upgrade. When something differs, the session corrects the draft first.
- The publication of the advisory deletes the private fork, and with it the
  pull request whose body holds the local runs and the review. The session
  saves that body first, in a file that is not committed, and quotes the
  runs and the review in the pull request that adds the advisory id, within
  what the published advisory and the public fix disclose.
- After the release, the session asks for the go-ahead to publish the
  advisory, and whether to request a CVE ID, and publishes it on the same
  page with "Publish advisory" at the bottom
  ([GitHub's documentation](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/fix-reported-vulnerabilities/publish-repository-advisory)).
  The button reads "Request CVE" when "Request CVE ID later" is selected in
  the form, which it is for a draft made with the API without a CVE ID; the
  menu beside the button switches it to "Publish advisory". Only GitHub's
  support can undo the publication. It needs no change of the ruleset.

Until the advisory is published, nothing in the public repository mentions
the vulnerability (see [AGENTS.md "Security"](../../AGENTS.md#security)).

## Image rebuilds

The images of a v3 release (`ghcr.io/matsumotory/ngx_mruby`) are first
built on the official nginx images by `images.yml`, which the tag of the
release starts ([The tarball and the images of a v3
release](#the-tarball-and-the-images-of-a-3x-release) above has the steps).
v2 releases have no images, and nothing below runs for them.

`.github/workflows/image-rebuilds.yml` keeps the images of the v3
releases on the current official images. It is on `master` because GitHub
runs a schedule only from the default branch, and runs every day at 03:47
UTC (12:47 JST). Among the v3 tags that have `images.yml`, it takes two:
the newest, and the newest without a pre-release part, whose images also
carry the tags that move (`mainline`, `latest`, `stable` and their
`-alpine` forms). Before v3.0.0 both are the newest pre-release. Decision 3
of `docs/proposals/archive/distribution.md` on `next` (2026-12-03) names
only the newest v3 tag; the second tag is added so that a pre-release
after a release does not leave the images behind `latest` and `stable` on
an old base, which is what the decision is for. It reads the nginx
versions of `nginx:mainline` and `nginx:stable` and the digests of
`nginx:<version>` and `nginx:<version>-alpine`, and compares them with the
label `org.opencontainers.image.base.digest` of the images of each of the
two tags. For a tag with cells whose base changed (the official image was
rebuilt) or whose image does not exist yet (a new nginx patch), it starts
`images.yml` on that tag with the inputs `lines` and `libcs` of those
cells, waits for the run and fails when the run fails. For the newest tag
without a pre-release part, it does the same when a tag that moves is
missing or names another image than the one of its cell. The run pushes the
same tags with new digests and their own attestations. It needs no
go-ahead: the module in the images is the one of the release that was
already published (decision 3). It starts nothing when no v3 tag has
`images.yml`, for a tag while a run of `images.yml` on it has not finished
(the run of the tag's push among them), and when every image is built on
the current base and every tag that moves names the image of its cell. It
fails and starts nothing when the newest run of `images.yml` on one of the
two tags failed, was cancelled or timed out, and when a read of Docker Hub,
GHCR or the GitHub API fails or does not give a digest.

What this asks of the session that publishes a release, and of the sessions
after it:

- Nothing at the release: the tag starts `images.yml`, and the next daily
  run compares the images that it pushed.
- When a daily run fails, its error names either the read that failed or a
  run of `images.yml` that did not pass. A run of `images.yml` that failed
  after its job `manifest` has moved the tags to the new images without the
  provenance of the lists, and their labels already show the new base, so
  a comparison alone would find nothing to do. The daily run therefore
  fails while the newest run of `images.yml` on one of the tags is such a
  run: run its failed jobs again (`gh run rerun <id> --failed`), or start
  `images.yml` on the tag again with the same inputs; the next daily run
  compares again. A fix of `images.yml` or of `dist/` goes to `next` and
  reaches the images of the next release, not the rebuilds of the current
  one, which run the files of its tag.
- The same comparison runs on a machine, and starts nothing:
  `bash .github/scripts/image_rebuilds.sh` prints what it would start.
  "Run workflow" of `image-rebuilds.yml` does the same, and with the input
  `dispatch` on it starts the rebuilds at once.
- The job reads the package with its `GITHUB_TOKEN` (`packages: read`);
  the run on a machine reads GHCR without a token, which works since the
  package is public (step 6 of [The tarball and the images of a v3
  release](#the-tarball-and-the-images-of-a-3x-release)).
- To stop the rebuilds, disable the workflow (`gh workflow disable
  image-rebuilds.yml`); the images already pushed stay.
