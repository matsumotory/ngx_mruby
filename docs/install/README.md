# Installing ngx_mruby v3 development

This guide builds a standalone nginx with ngx_mruby, then serves an inline
Ruby handler and a cached script on loopback without root privileges.
It uses the `next` development branch with nginx 1.31.11. This is not a
stable release. For a released v2 build, use the
[maintenance installation guide](https://ngx.mruby.org/v2/guides/install/).
Record the source revision and build configuration before comparing results.
To try the development source in Docker first, see
[the start example](../../examples/start/README.md).
Read the [release notes](../releases/README.md) and [Upgrading](#upgrading) before upgrading an existing installation.
To run a v3 release on the official nginx image without building it, see
[Installing the image](#installing-the-image).

## Installing the image

The v3 releases after `v3.0.0-alpha.5` publish images on GitHub Container
Registry, `ghcr.io/matsumotory/ngx_mruby`. v2 has no image: build it from
source with the [v2 guide](https://ngx.mruby.org/v2/guides/install/).

Each image is an official nginx image with two dynamic modules in
`/usr/lib/nginx/modules/`: `ndk_http_module.so`, the Nginx Development Kit,
and `ngx_http_mruby_module.so`. The first two lines of
`/etc/nginx/nginx.conf` load them, NDK first. A release has images for the
newest patch of nginx's stable and mainline lines on the day they are
built, on the Debian and the Alpine image of nginx, for `linux/amd64` and
`linux/arm64`:

| Tag | Base image |
|---|---|
| `<version>-nginx<nginx>`, for example `3.0.0-rc.6-nginx1.31.11` | `nginx:<nginx>` (Debian) |
| `<version>-nginx<nginx>-alpine` | `nginx:<nginx>-alpine` |
| `mainline`, `latest` | the newest release on `nginx:mainline` |
| `stable` | the newest release on `nginx:stable` |
| `mainline-alpine`, `alpine` | the newest release on `nginx:mainline-alpine` |
| `stable-alpine` | the newest release on `nginx:stable-alpine` |

The six tags from `mainline` to `stable-alpine` start with v3.0.0, and
pre-releases have only the tags with a version. A tag can be pushed again
for the same release and nginx version with a newer build of the base
image, as the tags of the official image are. To keep one image, pull it by
its digest (`ghcr.io/matsumotory/ngx_mruby@sha256:...`).

Run it with a server of your own in `conf.d/`:

```sh
cat > hello.conf <<'EOF'
server {
    listen 80;
    location /hello {
        mruby_content_handler_code 'Nginx.rputs "hello from ngx_mruby #{Nginx.module_version}\n"';
    }
}
EOF
docker run --rm -d --name ngx-mruby -p 127.0.0.1:8080:80 \
  -v "$PWD/hello.conf:/etc/nginx/conf.d/default.conf:ro" \
  ghcr.io/matsumotory/ngx_mruby:3.0.0-rc.6-nginx1.31.11
curl --retry 5 --retry-all-errors http://127.0.0.1:8080/hello
docker rm -f ngx-mruby
```

To upgrade, start a new container from the tag of the new release.

To add ngx_mruby to an image of your own that is built on the official
image, copy the modules from the ngx_mruby image of the same nginx version
and libc, and load them in the main context of the configuration:

```dockerfile
FROM nginx:1.31.11
COPY --from=ghcr.io/matsumotory/ngx_mruby:3.0.0-rc.6-nginx1.31.11 \
  /usr/lib/nginx/modules/ndk_http_module.so \
  /usr/lib/nginx/modules/ngx_http_mruby_module.so \
  /usr/lib/nginx/modules/
RUN sed -i '1i load_module modules/ngx_http_mruby_module.so;' /etc/nginx/nginx.conf && \
    sed -i '1i load_module modules/ndk_http_module.so;' /etc/nginx/nginx.conf
```

A dynamic module loads only into the nginx version that it was built for,
so the version in `FROM` and in the tag must be the same, and an Alpine
image takes the modules of the `-alpine` tag. For another nginx (a
distribution's package, a custom build, another version), build from
source as below.

`/usr/share/doc/ngx_mruby/` of the image lists what the modules have
compiled in (the entries of `bundled_sources.json` with `"linked": true`:
mruby, Prism, NDK, the third-party mrbgems, Onigmo, hiredis and others, with
their repositories, and their commits or versions where they are known) and
holds their license files. Each image has a provenance attestation, which
names the workflow run, the commit of the release and this repository, and
an SPDX SBOM. To check the provenance with the GitHub CLI, signed in with
`gh auth login`:

```sh
gh attestation verify oci://ghcr.io/matsumotory/ngx_mruby:3.0.0-rc.6-nginx1.31.11 \
  -R matsumotory/ngx_mruby --source-ref refs/tags/v3.0.0-rc.6
```

The SBOM belongs to the image of one architecture, so take the digest of that
image from the tag, here for `arm64`:

```sh
digest=$(docker buildx imagetools inspect ghcr.io/matsumotory/ngx_mruby:3.0.0-rc.6-nginx1.31.11 \
  --format '{{range .Manifest.Manifests}}{{if eq .Platform.Architecture "arm64"}}{{.Digest}}{{end}}{{end}}')
gh attestation verify "oci://ghcr.io/matsumotory/ngx_mruby@$digest" \
  -R matsumotory/ngx_mruby --source-ref refs/tags/v3.0.0-rc.6 \
  --predicate-type https://spdx.dev/Document/v2.3
```

`dist/Dockerfile` builds the images, and
[Images and the source tarball](../test/README.md#images-and-the-source-tarball)
in the testing guide says how they are built and checked.

## Installing from source

### Prerequisites

A C/C++ compiler, GNU make, Ruby 3.0 or later with rake, bison, git, wget,
curl, OpenSSL 3.0 or later development headers/libraries, PCRE development
headers/libraries, and zlib development headers/libraries are required. The
build of the bundled mruby stops on Ruby 2.x, and on an OpenSSL older than
3.0: `Digest` and `SecureRandom` of the default build use its `EVP_MAC` and
`RAND_bytes` APIs. OpenSSL 3.5, the LTS release, is the version that CI
tests and that is recommended; CI also tests the newest release of 4.x.
The build downloads
third-party mrbgems from GitHub. A Docker Hub account is not required.

v3 supports nginx 1.30 (stable) and 1.31 (mainline), the lines that CI
builds and tests. The oldest supported versions move up every April, when
nginx starts a new stable line. Neither `./configure` nor `build.sh` checks
the version of nginx. On 2026-11-11, `build.sh` of this development source,
with and without `--with-stream`, completed with nginx 1.28.3 and 1.26.3,
which CI does not test, and stopped with nginx 1.24.0 while it compiled
`src/http/ngx_http_mruby_server.c`, with `'ngx_http_listen_opt_t' has no
member named 'type'`: the code uses the nginx API of 1.25.5 and later. To
build with nginx 1.28 or 1.26, use v2, whose CI builds and tests them,
and its
[maintenance installation guide](https://ngx.mruby.org/v2/guides/install/).
With nginx 1.24, such as the package of Ubuntu 24.04, v2 builds only
without the stream module: on 2026-11-11, `build.sh` of v2 (`master` at
`10c4cd927`) with nginx 1.24.0 stopped with the default options
(`--with-stream`) while it compiled `src/stream/ngx_stream_mruby_core.c`,
with `unknown type name 'ngx_stream_listen_opt_t'`, and completed without
`--with-stream`.

For example, on Ubuntu 22.04, install the packages with administrator
privileges, then build as an ordinary user:

```sh
sudo apt-get update
sudo apt-get install build-essential ruby rake bison git wget curl ca-certificates libssl-dev libpcre3-dev zlib1g-dev
```

The walkthrough is tested on Linux; package names differ on other systems.
For a version-managed Ruby, ensure its `ruby` and `rake` are on `PATH`.
Do not copy a dynamic module into an unrelated distribution nginx binary:
its nginx version, configuration and ABI need to match.

## 1. Downloading source from github.com

```sh
git clone --depth 1 --branch next https://github.com/matsumotory/ngx_mruby.git
cd ngx_mruby
git rev-parse HEAD
```

`--depth 1` leaves out the history, which is much larger than the source and
not needed for a build. `next` moves as development PRs merge; `git rev-parse
HEAD` records the checkout used. To reproduce a recorded build, fetch that exact
commit with `git fetch --depth 1 origin <commit>` and check it out before
building. The repository includes its mruby source and the
third-party gem lock described below; the lock does not pin every external
fetch and does not promise byte-for-byte reproducibility.

### Building from the source tarball

The v3 releases after `v3.0.0-alpha.5` also carry a source tarball,
`ngx_mruby-<version>.tar.gz`, among the assets of the GitHub release. It
holds the tree of the release with the third-party mrbgems at the commits
of `build_config.rb.lock` and the hiredis that mruby-redis builds, so the
build of the tarball downloads nothing from GitHub. `bundled_sources.json`
at its top lists them, and the sources of other projects inside the tree,
with their repositories and licenses, and their commits or versions where
they are known. Check before you build it that the workflow `tarball.yml`
made it on `next` from the commit of the tag:

```sh
gh release download v3.0.0-rc.6 -R matsumotory/ngx_mruby -p 'ngx_mruby-*.tar.gz'
commit=$(git ls-remote https://github.com/matsumotory/ngx_mruby refs/tags/v3.0.0-rc.6 | cut -f 1)
gh attestation verify ngx_mruby-3.0.0-rc.6.tar.gz -R matsumotory/ngx_mruby \
  --signer-workflow matsumotory/ngx_mruby/.github/workflows/tarball.yml \
  --source-ref refs/heads/next --source-digest "$commit"
tar -xzf ngx_mruby-3.0.0-rc.6.tar.gz && cd ngx_mruby-3.0.0-rc.6
```

Then build as in the steps below, from step 3. The tree has no `.git`, so
record the version of the tarball instead of `git rev-parse HEAD`.

## 2. Configuring mrbgems

`build_config.rb` lists the mrbgems that the build puts into mruby: the
mruby core gems of `NGX_MRUBY_CORE_GEMS` ([Core gems](#core-gems)) and
third-party gems. [Default mrbgems](../reference/build.md#default-mrbgems)
in the build reference lists the third-party gems of the default build,
with the classes that each one adds. To add a gem, add a `conf.gem` line
to the host build of `build_config.rb`; the
[list of mrbgems](https://github.com/mruby/mruby/wiki/Related-Projects)
of mruby names more. The lines that are comments in `build_config.rb` name
gems that the default build leaves out, such as mruby-memcached: uncomment
one to build with it. mruby-discount, one of them, does not build at present
([Output filter converting Markdown to HTML](../use_case/README.md#output-filter-converting-markdown-to-html)
says why).

The mruby build stops when a gem that `NGX_MRUBY_CORE_GEMS` lists is not in
the `mrbgems` directory of the mruby it builds, for example an mruby of
another version given with `./configure --with-mruby-root`. Edit the list, or
set `NGX_MRUBY_ALLOW_MISSING_CORE_GEMS=1` in the environment of the mruby
build to skip those gems with a notice.

The default build already includes mruby-io. File, socket, sleep and Redis
operations in a handler can block its worker; inclusion does not make them
nginx event-driven operations. See the [API reference](../class_and_method/README.md).

ngx_mruby v3.0.0 has no auto-ssl mrbgem; see
[The auto-ssl mrbgem and the classes that came with it](#the-auto-ssl-mrbgem-and-the-classes-that-came-with-it).

### Core gems

The bundled mruby is 4.1.1. ngx_mruby builds the core gems that
`NGX_MRUBY_CORE_GEMS` names, not mruby's `full-core.gembox`, so that the
classes and methods of ngx_mruby scripts change only when that list
changes. The list is the set that `full-core.gembox` of mruby 3.3.0
selected, with these differences:

- mruby-print is gone (mruby 3.4 removed it). `Kernel#print`, `#puts` and
  `#p` come from mruby-io.
- mruby-env, mruby-process and mruby-signal, new in mruby 4.1, are in.
  `ENV` and `Process` come from them instead of iij/mruby-env and
  iij/mruby-process of v2, and scripts get `Signal` (`Signal.list` and
  `Signal.signame`), which mruby-process depends on. iij/mruby-process
  also defined `Kernel#sleep`, `#exit`, `#exit!`, `#fork` and `#system`;
  `sleep` now comes from mruby-sleep and `exit` from mruby-exit, and
  `fork` and `system` are gone. The `test` build, which the tests no
  longer run (they run with CRuby, see `docs/test/README.md`), takes
  mruby-env but not mruby-process or mruby-signal.

mruby 4.1 has no hal-* gems: mruby-io, mruby-dir and mruby-socket carry
their POSIX back ends (`ports/posix/`), so the list names no back end. A
list written for mruby 4.0.0 that names hal-posix-io, hal-posix-dir and
hal-posix-socket stops the build, because `ngx_mruby_core_gems` in
`build_config.rb` stops on a name that the bundled mruby does not have.

Core gems of mruby 4.1.1 that the list leaves out, although
`full-core.gembox` of 4.1.1 takes them:

| Gem | What it would change | Why it is left out |
|---|---|---|
| mruby-task | `Task`; redefines `Kernel#sleep`; every process that opens an mrb_state gets a SIGALRM interval timer (`setitimer`); at most 8 mrb_states (`MRB_TASK_MAX_VMS`) | the timer and the `sleep` of nginx workers; ngx_mruby has its own `Nginx::Async` |
| mruby-encoding | defines `MRB_UTF8_STRING` for the whole build: `String#size`, `#[]`, `#index` and others count characters instead of bytes; adds `String#valid_encoding?`, `#encoding` and `#force_encoding` | request and response data are bytes, and a script that computes a `Content-Length` from `String#size` would get another number, so the default build leaves it out and keeps it opt-in. Cost of leaving it out: `String#valid_encoding?`, which mruby 3.3 defined in mruby-string-ext, raises `NoMethodError` (since mruby 3.4 only mruby-encoding defines it) |
| mruby-regexp | defines `Regexp` (new in mruby 4.1) | the default build takes `Regexp` from mattn/mruby-onig-regexp, as v2 does, and both gems would define it. v3 keeps mruby-onig-regexp (`docs/proposals/v3-plan.md`, section 7, item 1), with `mrbgems/onig-regexp-compat` for `$1`, `$&` and the like. A build that takes mruby-regexp leaves both out |
| mruby-string-bitops | adds bit operations on `String` (new in mruby 4.1) | new API; a decision of its own |
| mruby-strftime | adds `Time#strftime` | new API; a decision of its own |
| mruby-benchmark | adds `Benchmark` | new API, a development tool |
| mruby-bin-mrb | the `mrb` command, which runs compiled bytecode without a compiler (new in mruby 4.1) | a new command; the default build has the commands that it had with mruby 3.3.0 (`mrbc`, `mruby`, `mirb`, `mruby-strip`, `mruby-config`) |

`full-core.gembox` of 4.1.1 leaves out mruby-sleep, mruby-bin-debugger
and mruby-test. ngx_mruby keeps mruby-sleep, which defines `Kernel#sleep`
and `#usleep`. The hardware gems hw-* of mruby 4.1 are not in
`full-core.gembox` and not in the list.

mruby 4.1 compiles Ruby code with [Prism](https://github.com/ruby/prism).
Its sources are in `mruby/mrbgems/mruby-compiler/lib/prism`, so a checkout
or a source archive of ngx_mruby builds without fetching a git submodule;
the build of mruby runs Ruby, as before, to render Prism's templates.

To build with one of the gems that the list leaves out, add its name to
`NGX_MRUBY_CORE_GEMS` in `build_config.rb`, remove `mruby/build` and build
again. With mruby-encoding, check every script that uses `String#size`,
`#length`, `#[]`, `#slice`, `#index` or `#reverse` on request or response
data, and use `#bytesize` and `#byteslice` where bytes are meant;
`Nginx::Utils.escape` already works on bytes. The test suite of ngx_mruby
does not run with mruby-encoding or mruby-task.

A script that calls `String#valid_encoding?` needs mruby-encoding (with the
checks above), or has to drop the call. With the default `build_config.rb`
of ngx_mruby v2, which builds mruby 3.3.0 without `MRB_UTF8_STRING`, the
method returned `true` for every string, even `"\xfe"`, so dropping the call
does not change what such a script accepts. A v2 build whose
`build_config.rb` defines `MRB_UTF8_STRING` got `false` for a string that is
not valid UTF-8; to keep that check, build with mruby-encoding, which
defines both `MRB_UTF8_STRING` and the method.

### Gem commits: build_config.rb.lock

`build_config.rb` names the third-party mrbgems, and `build_config.rb.lock`,
committed next to it, records the commit of each of them, so that a checkout
of the same ngx_mruby commit builds the same gems on every machine and at any
later time. mruby's rake writes the file at the end of every build and reads
it at the start of the next one.

The lock has a section for each mruby build of `build_config.rb`: `host`, the
mruby that ngx_mruby links, and `test`, the `mruby` binary that runs the
tests of `test.sh`. In each section, an entry is keyed by the URL of a gem's
repository and records the branch, the commit and the version of the gem.
The entries cover the gems that `build_config.rb` declares with `github:` and
the gems that those depend on, which rake clones as well (for example
matsumotory/mruby-pointer, which mruby-redis needs, in `host`). The
gems of mruby itself (`mruby/mrbgems/`) and the bundled ones under
`mrbgems/` are part of the source tree and have no entry. The `mruby` section
records the version of the bundled mruby.

For a gem that has an entry, rake clones the repository with its whole
history (without `--depth 1`, which it uses for a gem without an entry) into
`mruby/build/repos/host/` or `mruby/build/repos/test/`, and checks the
recorded commit out (a detached HEAD). At the end of the build it writes the
lock again from the clones it used. On the default gem list the content does
not change, so a build leaves `git status` clean.

rake clones a gem only when its directory under `mruby/build/repos/` does not
exist. A clone that exists is checked out at the commit of the lock without a
fetch, so that commit must already be in the clone. After a change of the
lock, remove `mruby/build` before you build. A clone left by a build without
the lock (from before the lock was committed) has only the commit that was
at the head of its branch at that time.

To move a gem to another commit:

1. In `build_config.rb.lock`, change the `commit:` of the gem's entry, in
   each section that has one, or delete the entry to take the current head
   of its branch.
2. Remove the clones: `rm -rf mruby/build`. It leaves
   `build_config.rb.lock` in place. `make clean_mruby` does not work here:
   it runs rake before it removes anything, and rake checks each existing
   clone out at the commit of the lock when it loads `build_config.rb`, so
   it stops with `fatal: reference is not a tree` when a clone does not
   have that commit.
3. Build (`sh test.sh` or `sh build.sh`).
4. Commit the `build_config.rb.lock` that rake wrote.

When you add a gem to `build_config.rb`, the next build clones the head of
its branch and adds its entry, and those of the gems it depends on, to the
lock; commit the lock with the change. When you remove a gem, rake keeps its
entry (it writes back every entry that it read), so delete the entry from the
lock yourself. After an update of the bundled mruby, remove `mruby/build`,
build, and commit the lock with the update: rake records the new version, and
a dependency that the new mruby provides as one of its own gems is no longer
cloned, so delete its entry.

The lock does not pin everything that a build can fetch:

- mruby/mgem-list. mruby clones the head of this list of gems to find the
  repository of a gem declared with `mgem:`, or of a dependency declared
  without a source that is not one of mruby's own gems. The default gem list
  does not need it. Until the update to mruby 4.0.0, the `test` build did:
  matsumotory/mruby-simplehttp depends on mruby-polarssl without a source
  unless `NO_SSL` is set, and the list gave the repository
  luisbebop/mruby-polarssl. That gem depends on mruby-print, which mruby 3.4
  removed, so `build_config.rb` now sets `NO_SSL` for the `test` build,
  whose `SimpleHttp` has no HTTPS. The tests no longer run that build; the
  suite sends its HTTPS requests with curl and `openssl s_client`. If a gem that you add needs
  the list, the lock pins the commit of the gem but the list supplies its
  URL; if the list ever gives another URL, the lock has no entry for it, and
  rake clones the head of that repository. `build_config.rb` therefore
  declares its gems with `github:`.

Because a clone made at a commit has the whole history of the repository,
the first build fetches more than a build without the lock. The default
build makes 9 clones, which take about 2.6 MiB: 5 in
`mruby/build/repos/host` (1.6 MiB) and 4 in `mruby/build/repos/test`
(1.0 MiB; measured with `du -sk` on 2026-12-26). It does not clone
mruby-onig-regexp, mruby-json, mruby-stringio and the mruby-http of the
`test` build, which are in the repository, under `mrbgems/`. Before
the update to mruby 4.0.0, the `test` build also cloned
luisbebop/mruby-polarssl with its submodule ARMmbed/mbedtls, which made up
most of the about 178 MiB that the clones of the default build took then.

## 3. Building a binary

### 3-A. Using build.sh

From the repository root, fetch the nginx version used for this walkthrough
and build it explicitly:

```sh
NGINX_SOURCE_DIR="$(mktemp -d)/nginx"
git clone --depth 1 --branch release-1.31.11 https://github.com/nginx/nginx "$NGINX_SOURCE_DIR"
NGINX_SRC_ENV="$NGINX_SOURCE_DIR" sh ./build.sh
make install
./build/nginx/sbin/nginx -V
```

`build.sh` configures and compiles nginx and mruby. It **does not install
the binary**; `make install` installs into the configured prefix. The
default prefix is `$PWD/build/nginx`, writable by the build user, so no
`sudo` is needed. The upstream git checkout avoids depending on the
nginx.org tarball download used when `NGINX_SRC_ENV` is absent.

Without that variable, the script selects `nginx_version` from the checkout.
This development snapshot selects 1.31.11. Use the explicit source above for
this walkthrough; inspect `nginx -V` and upstream changes when choosing
another version. The script downloads the tarball over https and stops when its
SHA-256 is not the one that `fetch_source.sh` has for the version. A version
that `fetch_source.sh` does not have is built without that check, and the
script prints a line that says so.

`NGINX_SRC_ENV` selects an existing nginx source tree. Keep that tree until
the build and installation are finished. `NUM_THREADS_ENV=4` can bound
parallel compilation. For a different installation prefix, use an absolute
path; setting `NGINX_CONFIG_OPT_ENV` replaces the default nginx options,
so list every option you need:

```sh
NGINX_SRC_ENV="$NGINX_SOURCE_DIR" NGINX_CONFIG_OPT_ENV="--prefix=$PWD/build/custom-nginx --with-stream --with-http_stub_status_module --with-cc-opt=-fno-common" sh ./build.sh
make install
```

### 3-B. Using Makefile

With an existing nginx source tree, `configure` and `make` provide the same
control. `NGINX_SOURCE_DIR` below is an absolute directory containing nginx
source, not the installed nginx prefix:

```sh
./configure --with-ngx-src-root="$NGINX_SOURCE_DIR" --with-ngx-config-opt="--prefix=$PWD/build/nginx --with-stream --with-cc-opt=-fno-common"
make
make install
```

Run `./configure --help` for the current options, including
`--with-build-dir`, `--with-mruby-root`, `--with-ndk-root`,
`--with-openssl-src`, `--with-openssl-rpath` and `--with-openssl-opt`.

If you pass `--with-mruby-incdir`, its list of directories must include the `build/host/include` directory of the mruby build (the default list is `<mruby_root>/src <mruby_root>/include <mruby_root>/build/host/include`), because ngx_mruby includes `<mruby/presym.h>`, which includes the headers that the mruby build generates there.

### 3-C. Using nginx build system

For an existing nginx build, first build mruby and generate its linker
configuration. Then add both ngx_mruby and its bundled NDK to nginx's
configure command, preserving your other nginx options:

```sh
NGX_MRUBY_SOURCE_DIR="$PWD"
./configure --with-ngx-src-root="$NGINX_SOURCE_DIR"
make build_mruby
make generate_gems_config
cd "$NGINX_SOURCE_DIR"
# A git checkout uses auto/configure; a release tarball uses ./configure.
if [ -f auto/configure ]; then NGX_CONFIGURE=./auto/configure; else NGX_CONFIGURE=./configure; fi
"$NGX_CONFIGURE" --prefix="$NGX_MRUBY_SOURCE_DIR/build/nginx" --add-module="$NGX_MRUBY_SOURCE_DIR" --add-module="$NGX_MRUBY_SOURCE_DIR/dependence/ngx_devel_kit" --with-stream
make
make install
```

### Build options

#### Building with ngx_mruby stream module

The default `build.sh` options enable stream. When supplying your own nginx
options, include `--with-stream`. See the [stream directives](../directives/README.md)
and the [test instructions](../test/README.md) for TCP/UDP verification.

#### Building with non-system openssl

The ordinary build uses the system OpenSSL development package. If you
need a particular OpenSSL source tree, unpack that version yourself, record
its source/version, and pass its absolute directory:

```sh
NGINX_SRC_ENV="$NGINX_SOURCE_DIR" sh ./build.sh --with-openssl-src=/absolute/path/to/openssl-source
make install
```

The source tree is OpenSSL 3.0 or later, for the same reason as above. CI
builds 3.5.10 this way, and in one cell of its full build matrix 4.1.1, the
newest release of 4.x ("Which jobs a run starts" in
[docs/test/README.md](../test/README.md#which-jobs-a-run-starts)). Do not reuse the historical OpenSSL 1.0.2g download
example as a current installation recommendation. A custom OpenSSL build
needs its own validation.

A checkout keeps the OpenSSL that it has built. When the options for it have
changed since, `build.sh` builds this OpenSSL again and configures nginx again
(since v3.0.0-rc.5), also in a checkout that an earlier version has built. Use
a fresh checkout for another version of OpenSSL: the gems of mruby are not
built again.

`configure` adds two options to those of this OpenSSL, so that it takes nothing
from the source tree by itself: with `no-autoload-config`, it does not read its
configuration file, `openssl.cnf`, and with `--openssldir=/etc/ssl`, it looks for
the default CA certificates in `/etc/ssl`. The options of `--with-openssl-opt`
come after these two: `--with-openssl-opt=--openssldir=/etc/pki/tls` names another
directory. An nginx with SSL modules builds the source tree once more for itself.
A `--with-openssl-opt` among the options of nginx (`NGINX_CONFIG_OPT_ENV`,
`--with-ngx-config-opt`) applies to that build only.
`--with-openssl-opt` of `build.sh` and `./configure` applies to both builds, in
place of the one among the options of nginx.

In a static build, nginx has the libraries of this OpenSSL in its binary and
takes nothing from the source tree by itself when it runs (since
v3.0.0-rc.5). A dynamic module can need the shared libraries `libssl` and
`libcrypto` of this OpenSSL; `readelf -d` then lists them as `NEEDED`. nginx
looks for them where the system does. When they are in another directory, name
it:

```sh
NGINX_SRC_ENV="$NGINX_SOURCE_DIR" BUILD_DYNAMIC_MODULE=TRUE sh ./build.sh --with-openssl-src=/absolute/path/to/openssl-source --with-openssl-rpath=/opt/openssl/lib
```

nginx and the module look in that directory before those of the system, for
every library that they need, and the master process of nginx usually runs as
root. So only root may write to the directory and to those above it. The build
leaves the shared libraries in `.openssl/lib/` of the source tree: copy them
from there, and do not name a directory under a home directory or `/tmp`.
`readelf -d` shows the directory as `RUNPATH`.

OpenSSL looks for an engine that `ssl_engine` names, and for a provider that the
file of `OPENSSL_CONF` names without a path, in `.openssl/lib/` of the source
tree, in both kinds of build. When you use one, let only root write to the tree
and to the directories above it, or name other directories in the environment of
nginx (`OPENSSL_ENGINES`, `OPENSSL_MODULES`).

#### Building ngx_mruby as a dynamic module

Use a fresh checkout for a different build mode. This avoids reusing an
nginx configuration from a static build. In that shell, set
`NGINX_SOURCE_DIR` to a fresh checkout of `release-1.31.11` as in 3-A; do not
reuse the configured nginx source tree of a static build:

```sh
NGINX_SRC_ENV="$NGINX_SOURCE_DIR" BUILD_DYNAMIC_MODULE=TRUE sh ./build.sh
make install
./build_dynamic/nginx/sbin/nginx -V
```

The default dynamic prefix is `$PWD/build_dynamic/nginx`. In the **main**
context, before `events` and `http`, load the module from that installation:

```nginx
load_module /absolute/path/to/ngx_mruby/build_dynamic/nginx/modules/ngx_http_mruby_module.so;
```

Use the nginx binary built with this module, and check with `nginx -t`
before starting it. To adapt the trial below, set `NGX_BIN` to that binary
and add the absolute `load_module` line to its configuration. With a custom
nginx build, the corresponding steps are `--enable-dynamic-module` for
ngx_mruby's configure, `make generate_gems_config_dynamic`, and
`--add-dynamic-module` for nginx instead of `--add-module` for ngx_mruby;
the bundled NDK still uses `--add-module`. To build NDK as a dynamic module
too, as the images do, give make
`NDK_CONFIG_ADD_MODULE_OPT_NAME=--add-dynamic-module` before nginx is
configured, and load `ndk_http_module.so` before
`ngx_http_mruby_module.so`.

#### The auto-ssl mrbgem and the classes that came with it

ngx_mruby v3.0.0 does not have the auto-ssl mrbgem (`mrbgems/auto-ssl`, the
`Nginx::SSL::ACME` classes), and the mruby build no longer reads
`NGX_MRUBY_AUTO_SSL` ([The auto-ssl mrbgem and `NGX_MRUBY_AUTO_SSL` are removed](../releases/v3.0.0.md#the-auto-ssl-mrbgem-and-ngx_mruby_auto_ssl-are-removed-640)).
Its `Nginx::SSL::ACME::Client` speaks ACMEv1 (`new-reg`, `new-authz`,
`new-cert`), which Let's Encrypt no longer serves, and the gem that it needs
for TLS, pyama86/mruby-polarssl, has had no commit since 2017-03-03 and does
not build with mruby 4: it includes `mruby/ext/io.h`, which mruby 4.0 renamed
to `mruby/io.h`. To get certificates from an ACME server, use nginx's own
module [ngx_http_acme_module](https://nginx.org/en/docs/http/ngx_http_acme_module.html) (nginx-acme). A server that needs
`Nginx::SSL::ACME` keeps a v2 build; the
[documentation of v2](https://github.com/matsumotory/ngx_mruby/blob/v2.7.2/docs/class_and_method/README.md#auto-ssl-mrbgem) describes the gem.

ngx_mruby v2 also built the gems that auto-ssl depends on:
pyama86/mruby-acme-client, pyama86/mruby-polarssl, which is licensed under
the GPL, matsumotory/mruby-httprequest, matsumotory/mruby-simplehttp,
mattn/mruby-http, mattn/mruby-base64, takahashim/mruby-forwardable and
iij/mruby-tempfile. No other gem of the default build needs them, so a
default build of v3.0.0 does not have what they define either:

- the classes and modules `Acme`, `CustomHttpRequest`, `OpenSSL`,
  `PolarSSL`, `HttpRequest`, `SimpleHttp`, `HTTP`, `Base64`, `Forwardable`,
  `FORWARDABLE`, `Tempfile` and `TempfilePath`;
- `Dir.tmpdir` and `Dir.mktmpdir` (and their helper `Dir._tmpname`), which
  iij/mruby-tempfile adds to `Dir`. The `Dir` class itself stays in the
  default build.

In place of `Dir.tmpdir`, use `ENV['TMPDIR'] || '/tmp'` (the `Dir.tmpdir` of
mruby-tempfile also read `TMP`, `TEMP` and `USERPROFILE` before it fell back
to `/tmp`). In place of `Dir.mktmpdir`, create the directory with
`Dir.mkdir(path, 0700)` under a name that no other process uses;
`Dir.mkdir` raises `Errno::EEXIST` when the name is taken. Where
`Dir.mktmpdir` with a block removed the directory and everything under it
when the block returned, remove them yourself: list each directory with
`Dir.entries`, tell files from directories with `File.directory?` (both
are in the default build), delete the files with `File.delete` and the
directories with `Dir.rmdir`, deepest first. `Dir.rmdir` on a directory
that still has entries raises `Errno::ENOTEMPTY`. In place of `Base64`, the
core `pack('m0')` and `unpack1('m')` work in the default build.

```ruby
tmpdir = ENV['TMPDIR'] || '/tmp'                              # Dir.tmpdir
path = "#{tmpdir}/myapp-#{Process.pid}-#{SecureRandom.hex(8)}"
Dir.mkdir(path, 0700)                                         # Dir.mktmpdir('myapp-')
```

For the other constants, add the gem that defines them with a `conf.gem` line
in a `build_config.rb` of your own. The gems that depend on
pyama86/mruby-polarssl do not build with mruby 4.

## 4. Installing ngx_mruby

Run `make install` after compilation. It installs into the prefix selected
when nginx was configured, not necessarily `/usr/local/nginx`. The quick
start uses `build/nginx`. An existing production prefix may need elevated
permissions and a planned upgrade; the loopback trial below uses neither.

## 5. Running a Ruby script

This complete trial uses a separate temporary runtime directory. It binds
only `127.0.0.1:18088`, logs only there and stops only its own nginx.
Choose another unused port consistently if 18088 is already in use.
Run the commands in one shell from the repository root, after `make install`.

```sh
(
set -eu
NGX_BIN="$PWD/build/nginx/sbin/nginx"
RUN_DIR="$(mktemp -d)"
mkdir -p "$RUN_DIR/logs"
printf 'Trial runtime: %s\n' "$RUN_DIR"
started=0
cleanup() {
    if [ "$started" = 1 ]; then "$NGX_BIN" -p "$RUN_DIR/" -c nginx.conf -s quit; fi
}
trap cleanup EXIT
cat > "$RUN_DIR/hello.rb" <<'RUBY'
Nginx::Headers_out.new["Content-Type"] = "text/plain"
Nginx.rputs "hello ngx_mruby\n"
RUBY
cat > "$RUN_DIR/nginx.conf" <<CONF
worker_processes 1;
pid logs/nginx.pid;
error_log logs/error.log notice;
events { worker_connections 64; }
http {
    access_log off;
    default_type text/plain;
    server {
        listen 127.0.0.1:18088;
        location = /inline {
            mruby_content_handler_code 'Nginx::Headers_out.new["Content-Type"] = "text/plain"; Nginx.rputs "hello ngx_mruby\\n"';
        }
        location = /script {
            mruby_content_handler "$RUN_DIR/hello.rb" cache;
        }
    }
}
CONF
"$NGX_BIN" -p "$RUN_DIR/" -c nginx.conf -t
"$NGX_BIN" -p "$RUN_DIR/" -c nginx.conf
started=1
curl --fail --show-error --silent --include http://127.0.0.1:18088/inline
curl --fail --show-error --silent --include http://127.0.0.1:18088/script
"$NGX_BIN" -p "$RUN_DIR/" -c nginx.conf -t && "$NGX_BIN" -p "$RUN_DIR/" -c nginx.conf -s reload
"$NGX_BIN" -p "$RUN_DIR/" -c nginx.conf -s quit
started=0
)
```

Both URLs must return status `200`, `Content-Type: text/plain`, and the
body `hello ngx_mruby` followed by a newline. `Date` and `Server` headers
vary with the environment. The example uses the content phase and no
request-persistent Ruby state. Reload keeps the master process and
replaces its workers; graceful quit uses this runtime's PID file.

### 5-A. Script file

`mruby_content_handler` takes a script path. The trial supplies an absolute
path so its meaning does not depend on nginx's working directory.

### 5-B. inline code

`mruby_content_handler_code` takes Ruby in the nginx configuration. Quote
for both nginx and the shell when using a shell heredoc, as in the trial.

### 5-C. Script file as a handler

`mruby_add_handler on` is another interface, described in the
[directive reference](../directives/README.md). The trial uses explicit
locations so it does not enable execution of every matching `.rb` file.
For script handlers, `cache` caches compiled code; without it the script
is read/compiled per request unless `mruby_cache on` applies. See that
reference before choosing caching behavior for deployment.

## 6. Running nginx

Use the installed binary and the same `-p` and `-c` for validation, start,
reload and quit, as above. Do not substitute a different system `nginx`
command, which may not contain ngx_mruby.

## 7. Trying it out

If the trial fails, check these before changing configuration:

| Symptom | Check |
|---|---|
| Binary missing | `build.sh` compiles; run `make install`, then inspect the configured prefix. |
| `unknown directive` | Use the built nginx; for a dynamic build, check the main-context `load_module` path and matching binary. |
| Build cannot find a header or library | Install the development packages, not only the runtime command; read the first compiler/configure error. |
| nginx source download fails, or its SHA-256 is not the one that `fetch_source.sh` has | Use the exact matching nginx git tag with `NGINX_SRC_ENV` as above. |
| `bind()` fails | Another process owns the port; choose a free loopback port. Do not stop a process you do not own. |
| Script cannot be opened or a Ruby exception occurs | Read `$RUN_DIR/logs/error.log`; check the absolute file path, permissions and Ruby code. |
| curl does not return the expected body | Check `nginx -t`, the exact URL/port and the error log; a connection success alone is not verification. |

Validated on 2026-12-07 with ngx_mruby development commit
`34ef700f907f488402a188386e74dac3212e4ddd` and nginx 1.31.10
(`release-1.31.10`, selected with `NGINX_SRC_ENV`), in Ubuntu 22.04 aarch64,
GCC 11.4.0 and Ruby 3.0.2/rake 13.0.6, as an ordinary user. The static build
with four compiler jobs and `make install` passed, and `nginx -V` printed
`nginx/1.31.10`. Section 5 was extracted and executed
unchanged: both responses returned 200, text/plain and the 16-byte body;
configuration validation, reload and quit passed. The gem lock stayed
unchanged. These are results for that source revision, not every future
`next` commit. Custom-prefix, direct-nginx, dynamic and custom OpenSSL
alternatives above are configuration guidance, not additional executed
results from this run.

For the full module integration suite, sanitizers and supported test nginx
versions, see [Testing](../test/README.md). This walkthrough verifies a
small HTTP example; it does not certify custom modules, TLS, stream,
performance or a production rollout.

## Upgrading

From v2, read [Migrating from ngx_mruby v2 to v3.0.0](../migration/README.md)
first: scripts, configurations and a `build_config.rb` of your own can need
changes.

`nginx -s reload` does not start a new ngx_mruby: the master process keeps the
nginx binary and the dynamic module that it started with, and its new workers
run the same code. Stop nginx and start it again:

1. Build the new release and put its files in place. `make install` renames
   the old binary and module to `*.old` first. When you copy a module
   yourself, give it another name and rename it with `mv`. Do not copy it over
   the old file: that changes the code of the running workers, and they crash.

   ```sh
   cp ngx_http_mruby_module.so /path/to/modules/ngx_http_mruby_module.so.new
   mv /path/to/modules/ngx_http_mruby_module.so.new /path/to/modules/ngx_http_mruby_module.so
   nginx -t
   ```

2. Stop nginx and start it. To replace the running process without closing
   the listening sockets, follow nginx's
   [Upgrading Executable on the Fly](https://nginx.org/en/docs/control.html#upgrade)
   instead. It needs an nginx that was started with its absolute path; check
   that the new master process runs before you stop the old one.
3. Read the version that runs from a location such as this one. `nginx -t`
   does not show it, because it loads the new files in a process of its own.

   ```nginx
   location = /ngx_mruby_version {
       allow 127.0.0.1;
       deny all;
       mruby_content_handler_code 'Nginx.rputs Nginx.module_version';
   }
   ```

   v3.0.0 and every pre-release of it answer `3.0.0`. After an upgrade from
   one of them to another, check instead that the master process started
   after you put the files in place
   (`ps -o lstart= -p <pid of the master process>`).

## Playing with an example Docker image

For the images of the v3 releases, see
[Installing the image](#installing-the-image). The
[Dockerfile](https://github.com/matsumotory/ngx_mruby/blob/next/Dockerfile)
at the top of the repository builds the checkout that it is in, with the
example configuration of `docker/conf/`:

```sh
docker build -t ngx_mruby .
docker run --rm -d -p 127.0.0.1:10080:80 --name ngx_mruby ngx_mruby
curl --retry 5 --retry-all-errors http://127.0.0.1:10080/mruby-hello
docker stop ngx_mruby
```

The separate
[docker-ngx_mruby repository](https://github.com/matsumotory/docker-ngx_mruby)
is a historical example, not the version-pinned installation verified here.
Its image, configuration and dependencies need independent review before
use. The source walkthrough above requires no registry account.
