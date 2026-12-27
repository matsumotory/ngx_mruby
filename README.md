<p align="center">
  <img alt="ngx_mruby v3, in development. An AI gateway inside nginx, scripted in Ruby. An X-shaped engine, painted all over, with one ruby at its center." src="site/public/brand/ngx-mruby-share-v3-5.png" width="600">
</p>

<p align="center">
  <strong>ngx_mruby</strong>: A Fast and Memory-Efficient Nginx Extension Mechanism Scripting with mruby.
</p>

<p align="center">
  <a href="https://github.com/matsumotory/ngx_mruby/actions/workflows/test.yml?query=branch%3Anext"><img alt="test workflow status on next" src="https://github.com/matsumotory/ngx_mruby/actions/workflows/test.yml/badge.svg?branch=next"></a>
  <a href="https://github.com/matsumotory/ngx_mruby/actions/workflows/nginx-tests.yml?query=branch%3Anext"><img alt="nginx-tests workflow status on next" src="https://github.com/matsumotory/ngx_mruby/actions/workflows/nginx-tests.yml/badge.svg?branch=next"></a>
  <a href="https://github.com/matsumotory/ngx_mruby/actions/workflows/valgrind-nightly.yml?query=branch%3Amaster"><img alt="valgrind-nightly workflow status: the nightly valgrind runs of master and next" src="https://github.com/matsumotory/ngx_mruby/actions/workflows/valgrind-nightly.yml/badge.svg?branch=master"></a>
  <a href="https://github.com/matsumotory/ngx_mruby/actions/workflows/codeql.yml?query=branch%3Anext"><img alt="CodeQL workflow status on next" src="https://github.com/matsumotory/ngx_mruby/actions/workflows/codeql.yml/badge.svg?branch=next"></a>
  <a href="https://github.com/matsumotory/ngx_mruby/actions/workflows/zizmor.yml?query=branch%3Anext"><img alt="zizmor workflow status on next" src="https://github.com/matsumotory/ngx_mruby/actions/workflows/zizmor.yml/badge.svg?branch=next"></a>
  <a href="https://www.bestpractices.dev/projects/16057"><img alt="OpenSSF Best Practices" src="https://www.bestpractices.dev/projects/16057/badge"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/matsumotory/ngx_mruby"><img alt="OpenSSF Scorecard" src="https://api.scorecard.dev/projects/github.com/matsumotory/ngx_mruby/badge"></a>
  <a href="LICENSE"><img alt="License: MIT" src="site/public/brand/license-mit.svg"></a>
</p>

<p align="center">
  <a href="#backers" title="Backers on Open Collective"><img src="https://opencollective.com/ngx_mruby/backers/badge.svg"></a>
  <a href="#sponsors" title="Sponsors on Open Collective"><img src="https://opencollective.com/ngx_mruby/sponsors/badge.svg"></a>
</p>

## What it is

ngx_mruby lets you write the decisions of an nginx server in Ruby. You reference a Ruby script from nginx.conf, and nginx runs it with an embedded mruby VM at the point you choose: when a request arrives, to compute a variable, before access is granted, to produce the response, to change headers and body, during the TLS handshake, or for a TCP or UDP session. nginx keeps doing the network I/O, and no application server runs beside it. ngx_mruby builds as a static or dynamic module of unmodified nginx.

### What v3 adds

v3 is developed on `next` and published as pre-releases of v3.0.0; for production, build v2 as "For existing users" below says. v3 adds what v2 does not have, and each of these has a guide with an example that the tests run:

- [A shared dictionary](docs/guides/rate-limit.md#count-a-daily-limit-across-workers): one counter for all workers, such as a daily limit per API key, where a Ruby global variable counts the requests of one worker.
- [A deadline for the start of an upstream response](docs/guides/first-byte-deadline.md), apart from the pauses of a stream.
- [What Ruby decided, in the access log](docs/guides/access-log.md): the log handlers run before `access_log`.
- [A response built from a subrequest](docs/guides/subrequest.md) in a content handler.
- [Pattern matching and the other syntax of mruby 4.1](docs/guides/pattern-matching.md).
- [One value of a JSON request body](docs/guides/body-json.md), read without turning the whole body into Ruby values; since v3.0.0-beta.1.
- [The usage of a streamed answer](docs/guides/event-filter.md), read from its server-sent events; since v3.0.0-beta.1.
- [Checks and limits in front of an MCP service](docs/guides/mcp-gateway.md), and [the authorization of MCP tools per tenant](docs/guides/mcp-tool-authorization.md); since v3.0.0-rc.4.
- [A list of MCP tools for each client](docs/guides/mcp-tool-profiles.md) of one MCP service, chosen by the route or by the access token; since v3.0.0-rc.5.
- [A guardrail on a streamed answer](docs/guides/event-guardrail.md): Ruby masks or removes an event, or ends the stream, before the client gets the event; since v3.0.0-rc.5.

v3 also changes behavior that scripts see. For example, [a request header that a script sets](docs/guides/upstream-headers.md) and that `proxy_set_header` sets as well reaches the upstream in one line, where v2 sent two. The release notes list each change under "Behavior changes: read before upgrading".

## Documents

- [Get started](examples/start/README.md): run nginx with a Ruby handler in Docker, then change the script
- [Install](docs/install/README.md), [guides](docs/README.md#documents) and [use cases](docs/use_case/README.md)
- [Directives](docs/directives/README.md), [Ruby classes and methods](docs/class_and_method/README.md) and [Build](docs/reference/build.md)
- [Concepts](docs/concepts/README.md): request phases, filters, waiting without blocking, and what a worker keeps between requests
- [Release notes](docs/releases/README.md): read "Behavior changes: read before upgrading" before you upgrade
- [Security policy](SECURITY.md) and [trust boundary](docs/security/trust-boundary.md)
- [Contributing](CONTRIBUTING.md)

[docs/README.md](docs/README.md) lists the pages by their kind.

## Branch strategy

ngx_mruby has three long-lived code branches: `master`, `next` and `v2.x`. Their names and roles stay as they are. `master` is the v2 line until v3 is promoted to it, so that everyone who builds from the default branch keeps receiving the v2 security fixes. v3 is developed on `next` and becomes `master` at v3.0.0 (the promotion). From then on, `v2.x` carries v2. The site, [ngx.mruby.org](https://ngx.mruby.org/), is built from `docs/` by `.github/workflows/site.yml` on `next` and deployed by GitHub Actions: v3 from `next` at the unprefixed paths, v2 from `master` under `/v2/`. The `gh-pages` branch keeps the old site as history.

```text
              until the promotion                 |  after the promotion
                                                  |
next    ---*alpha.1---*beta.1---*rc.1---*rc.N---+ |  - - ?
                                                 \
master  -*v2.7.0--*v2.7.x-- ... -----------o------M------*------*--- ... --> v3
         :        :                        :
v2.x    -*v2.7.0--*v2.7.x-- ... -----------o----------*------*------ ... --] v2

*  a release tag (v2.*, v3.*) or a pre-release tag (v3.0.0-*); v2.7.x stands
   for the v2 releases after v2.7.0
o  the last v2 commit on master
:  the same commit on both branches
M  the merge of next into master, tagged v3.0.0
?  what next becomes after the promotion is open (see the table below)
]  the end of v2 support, twelve months after v3.0.0
The merges of master into next before the promotion are not drawn.
```

| Branch | Until the promotion | After the promotion (v3.0.0) |
|---|---|---|
| `master` (default branch) | The v2 line: v2 fixes, `v2.*` releases | The v3 line: `v3.*` releases |
| `v2.x` | The same commits as `master`: updated right after each merge into `master` | The v2 line: stability and security fixes, `v2.*` releases |
| `next` | Development of v3 and its pre-releases | Open; the recommendation is to keep it for the development of v3.1 (see [Promoting v3 to master](docs/DEVELOPMENT.md#promoting-v3-to-master)) |

Until the promotion, `master` is merged into `next` after v2 fixes, so v3 has them too.

v3 is developed on `next`. Its pre-releases are tagged `v3.0.0-alpha.N`, `v3.0.0-beta.N` and `v3.0.0-rc.N` and are marked as pre-releases on GitHub. Section 6 of the v3 plan ([docs/proposals/v3-plan.md](https://github.com/matsumotory/ngx_mruby/blob/next/docs/proposals/v3-plan.md) on `next`) sets when the first pre-release of each kind is tagged:

- `v3.0.0-alpha.1`: when the v2 test suite passes on the new core of v3 and the sanitizers report nothing.
- `v3.0.0-beta.1`: when the migration guide and the examples exist.
- `v3.0.0-rc.1`: when the site and the examples are complete.

`v3.0.0` is tagged when `next` is promoted to `master`, under the conditions in [Promoting v3 to master](docs/DEVELOPMENT.md#promoting-v3-to-master). No date is set. At least one `v3.0.0-rc.N` comes first, and the last one stays out for at least two weeks without a report that blocks the release. The pre-releases and releases appear on the [releases page](https://github.com/matsumotory/ngx_mruby/releases); to be notified of them, watch the repository with "Custom" and "Releases" selected.

### For existing users

If you do not want anything to change, build from `v2.x` or from the latest `v2.*` release tag instead of `master`, and switch now:

```sh
git clone -b v2.x https://github.com/matsumotory/ngx_mruby.git     # the v2 branch
git clone -b vX.Y.Z https://github.com/matsumotory/ngx_mruby.git   # or the latest v2.* release tag
```

A release tag does not receive fixes. If you pin one, move to each new v2 release, because only the latest v2 release is supported (see [SECURITY.md](SECURITY.md#supported-versions)), or pin `v2.x`, which receives the v2 fixes as they are merged.

If you start using ngx_mruby now, the same applies: for production, build from `v2.x` or the latest `v2.*` release tag, and to try v3, track `next`.

Until the promotion, `v2.x` has the same commits as `master`, so pinning it does not change the code you build until then. At the promotion, `master` becomes v3.0.0, a new major version. Section 7 of the [v3 plan](https://github.com/matsumotory/ngx_mruby/blob/next/docs/proposals/v3-plan.md) already decides changes to its build requirements and behavior: mruby 4.1 instead of 3.3; nginx 1.30 (stable) and 1.31 (mainline) as the oldest supported versions, raised every April, so that users of older nginx stay on v2 (v2 builds with nginx 1.28 and 1.26, and with nginx 1.24, which Linux distributions package, only without stream, that is, without `--with-stream`; nginx.org releases [security fixes](https://nginx.org/en/security_advisories.html) only for its current stable and mainline lines, so take an older nginx from a distribution that backports them); OpenSSL 3.0 or later, with 3.5 tested and recommended and 1.1.1 dropped; the bundled `auto-ssl` mrbgem removed; and the behavior changes of item 8: a Ruby API called outside the phase it is designed for raises an exception, an exception after `rputs` returns 500, `Headers#delete` matches the full header name, `Nginx.return 200` with an empty body is allowed, and a body is sent with any status. The [v3 migration guide](https://github.com/matsumotory/ngx_mruby/blob/next/docs/migration/README.md) on `next` lists each of these changes once it is merged there.

The v2 line (`master` until the promotion, then `v2.x`) puts compatibility first. It receives only stability fixes (crashes, hangs, leaks, and build fixes such as those for new nginx, OS, compiler or OpenSSL releases) and security fixes, and it changes behavior only as far as the fix of a defect requires. Since v2.7.1, the release notes in [docs/releases/](docs/releases/) list each such change. v2 stays supported for twelve months after v3.0.0 (see [SECURITY.md](SECURITY.md#supported-versions)).

v3 (`next` until the promotion) supports nginx 1.30 (stable) and 1.31 (mainline), the lines that its CI builds and tests. The oldest supported versions move up every April, when nginx starts a new stable line. With nginx 1.28 or 1.26, stay on v2, whose CI builds and tests them. With nginx 1.24, such as the package of Ubuntu 24.04, v2 builds only without the stream module. [Install](docs/install/README.md#prerequisites) says what happens when you build v3 or v2 with an older nginx.

Releases are tagged `vX.Y.Z`. If you contribute a fix, send v2 fixes to `master` until the promotion and v3 work to `next` (see [AGENTS.md](AGENTS.md#branches-and-pull-requests)).

Before upgrading, read the "Behavior changes: read before upgrading" section of every newer release in [docs/releases/](docs/releases/).

Please report security vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

The project has earned the passing level of the [OpenSSF Best Practices badge](https://www.bestpractices.dev/projects/16057).

# Contributions

This project exists thanks to all the people who contribute. We also welcome financial contributions in full transparency on our [open collective](https://opencollective.com/ngx_mruby).

## Backers

Thank you to all our backers! [[Become a backer](https://opencollective.com/ngx_mruby#backer)]

<a href="https://opencollective.com/ngx_mruby#backers" target="_blank"><img src="https://opencollective.com/ngx_mruby/backers.svg?width=890"></a>


## Sponsors

Support this project by becoming a sponsor. Your logo will show up here with a link to your website. [[Become a sponsor](https://opencollective.com/ngx_mruby#sponsor)]

# License

This project is under the MIT License:

* http://www.opensource.org/licenses/mit-license.php

The license text and the copyright notice are in [LICENSE](LICENSE) (the
same text as [MITL](MITL), which [LEGAL](LEGAL) and the sources refer to).
