# Contributing

ngx_mruby takes changes as pull requests on GitHub, from people and from
coding agents alike. This page says where a change goes and what a pull
request needs. [AGENTS.md](AGENTS.md) holds the full rules; agents read it
first, and it is the reference for people as well.

## Where a change goes

| Change | Base branch |
|---|---|
| A fix of a crash, a hang, a leak or a build failure of 2.x | `master`, until v3 is promoted to it at v3.0.0 |
| New behavior, a new directive or method, an API cleanup, any work for v3 | `next` |

The 2.x line puts compatibility first: it changes behavior a
configuration, script or build can observe only as far as the fix of a
defect requires. A fix that also applies to v3 goes to `master`, which is
merged into `next`. [Branch strategy](README.md#branch-strategy) describes
the branches.

A security vulnerability does not go into an issue or a pull request:
[SECURITY.md](SECURITY.md) says how to report it privately, and its fix is
prepared privately too.

## What a pull request needs

- One purpose, which the description states in one sentence: for whom
  something changes, and how. A change that is useful without the rest is
  easier to review, and to take back, in a pull request of its own. A pull
  request that has several is not sent back for that.
- Every section of the
  [pull request template](.github/PULL_REQUEST_TEMPLATE.md), with "n/a"
  where one does not apply.
- For a change of the code, tests in `test/` that assert on the actual
  response, preferably a server fragment in `test/conf/conf.d/`, its
  scripts in `test/html/` and a case in `test/t/cases/`
  ([Testing](docs/test/README.md)). Run the suite with `sh test.sh`. A
  change of the documentation alone needs no test.
- For a bug fix, two commits: the first adds the regression test, which
  fails, and the second adds the fix, which makes it pass. The pull
  request quotes the result of the suite at each commit.
- For a change that a configuration, script or build can observe, an
  entry under "Behavior changes: read before upgrading" in
  `docs/releases/<version>.md` and the same entry in Japanese in
  `docs/releases/<version>.ja.md` ([Release notes](docs/releases/README.md)).
- The docs of `docs/` updated when a directive, a Ruby method, a build
  option or the test harness changes.
- For a change of `src/`, `mrbgems/` or the build, the performance
  comparison that "Design principles" in AGENTS.md describes.

## Review and merge

Someone who did not write the pull request reviews it with the checklist
of "Review and merge" in AGENTS.md and posts the findings as a comment.
The pull request merges, with a merge commit, when CI passes on its head,
no "must fix" item of the review is open, and the other conditions listed
there hold. For a change of the home page of the site alone, the review may
follow the merge ("The site" in AGENTS.md). A release with its tag, the merge of a security fix from an
advisory's private fork and the publication of an advisory need the owner's
go-ahead.

A contributor's pull request is merged with the commits that it has. There
is no need to split, squash, reorder or rebase them, and the rules of
AGENTS.md on what one pull request and one commit hold and on keeping every
commit are not asked
of a contributor: they are for the maintainers of this repository and their
agents. What the commits and the description leave out is added to the body
of the merge commit. The two commits of a bug fix, above, are the one thing
asked of the commits. When a fix is already committed in another form, leave
it so and say it in the description: what evidence to use instead is then
decided on the pull request.

## Where to ask

Open an issue on GitHub for a question, a bug that is not a security
vulnerability, or a proposal. Larger plans for v3 are in
[docs/proposals/](docs/proposals/), and the state of the work is in
[docs/HANDOFF.md](docs/HANDOFF.md).

When the pictures of the home page jerk, are blurred or do not come, open
`https://ngx.mruby.org/#gauge`, do again what you did, and add a screenshot to
the issue. A corner of the page says then how your browser shows it: the
browser and the size of the screen, how evenly the frames come, which pictures
were late, and how much was loaded. The page sends these numbers nowhere.
