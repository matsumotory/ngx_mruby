# Installing ngx_mruby 2.x

This guide builds a standalone nginx with ngx_mruby, then serves an inline
Ruby handler and a cached script on loopback without root privileges.
It uses the released `v2.8.4` tag with nginx 1.31.11, the nginx version
that the tag selects. Earlier 2.x releases are affected by published
[security advisories](https://github.com/matsumotory/ngx_mruby/security/advisories).
`master` is the 2.x maintenance development
branch until v3 is promoted; it is not a released version. `next` is v3
and has its own [development documentation](https://ngx.mruby.org/).
Read the [release notes](../releases/README.md) and [Upgrading](#upgrading) before upgrading an existing installation.

## Installing from source

### Prerequisites

A C/C++ compiler, GNU make, Ruby with rake, bison, git, wget, curl,
OpenSSL development headers/libraries, PCRE development headers/libraries,
and zlib development headers/libraries are required. Ruby is 2.6 or later since
2.8.0, whose bundled mruby 4.1.1 needs it for its build files; nginx itself
does not use this Ruby. The build downloads
third-party mrbgems from GitHub. A Docker Hub account is not required.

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

The build examples below configure nginx with `--with-stream`, and the
stream module of ngx_mruby needs nginx 1.25.5 or later. With an older nginx, such as nginx 1.24, read
[Building with ngx_mruby stream module](#building-with-ngx_mruby-stream-module)
first.

## 1. Downloading source from github.com

```sh
git clone --depth 1 --branch v2.8.4 https://github.com/matsumotory/ngx_mruby.git
cd ngx_mruby
git rev-parse HEAD
```

With the [GitHub CLI](https://cli.github.com/), signed in with `gh auth login`,
check the signature that GitHub made for the release. The command prints the
commit of the tag, which must be the commit that `git rev-parse HEAD` printed:

```sh
gh release verify v2.8.4 -R matsumotory/ngx_mruby
```

The tag selects ngx_mruby's source, its vendored mruby and, since 2.8.4, the
mrbgems of the default build: some are in the repository, and the build clones
the others at the commits that
[mrbgems/v2-build.rb](https://github.com/matsumotory/ngx_mruby/blob/master/mrbgems/v2-build.rb)
names. So a version has the same mrbgems whenever you build it, and a change of
one of them comes with a release. A build of 2.8.3 or earlier takes the newest
commits of the day. An mrbgem that you add to `build_config.rb` yourself is
cloned at the head of its branch, unless you give it a commit
([below](#the-version-of-an-mrbgem)). Keep the build log, and the
`build_config.rb.lock` that the build writes, with your own build record. This
is not a promise of byte-for-byte reproducibility.

## 2. Configuring mrbgems

ngx_mruby's default mrbgem configuration contains basic features. But if you want to have __more features__, 
you will find additional mrbgems at [the list of mrbgems](https://github.com/mruby/mruby/wiki/Related-Projects) 
and add them to [build_config.rb](https://github.com/matsumotory/ngx_mruby/blob/master/build_config.rb).

The default build already includes mruby-io. File, socket, sleep and Redis
operations in a handler can block its worker; inclusion does not make them
nginx event-driven operations. See the [API reference](../class_and_method/README.md).

Here is the list of the mrbgems that the default build_config.rb builds.

- [ngx-mruby-core.gembox](https://github.com/matsumotory/ngx_mruby/blob/master/mrbgems/ngx-mruby-core.gembox): the core mrbgems of the bundled mruby that full-core named in mruby 3.3, for example mruby-io, mruby-pack (pack, unpack...), mruby-sleep (sleep, usleep...), mruby-random, mruby-socket, mruby-time and mruby-print
- [mruby3-compat](https://github.com/matsumotory/ngx_mruby/blob/master/mrbgems/mruby3-compat/README.md): the behavior of mruby 3.3, which ngx_mruby 2.x bundled up to 2.7.22, for scripts and for gems written in C. Its README says how a build_config.rb of your own takes it
- mruby-env: use environment value (core mrbgem)
- mruby-dir: Dir class (core mrbgem)
- mruby-digest: MD5, RMD160, SHA1, SHA256, SHA384, SHA512 and HMAC Digests
- mruby-process (core mrbgem) and [v2-compat](https://github.com/matsumotory/ngx_mruby/blob/master/mrbgems/v2-compat): Process ::fork, ::kill, ::pid, ::ppid, ::waitpid...
- mruby-json: JSON::parse, JSON::stringify
- mruby-onig-regexp: regexp engine, with [onig-regexp-compat](https://github.com/matsumotory/ngx_mruby/tree/master/mrbgems/onig-regexp-compat) for `$1`, `$&` and the like. On a machine that has an Onigmo or an Oniguruma for development, such as the package `libonig-dev` of Ubuntu, the build takes that library in place of the onigmo of [mrbgems/mruby-onig-regexp](https://github.com/matsumotory/ngx_mruby/tree/master/mrbgems/mruby-onig-regexp), and prints a line that starts with `ngx_mruby: mruby-onig-regexp is built with the` (since 2.8.3). What this documentation says of regular expressions, [the limit of the steps of a search](../class_and_method/README.md#the-limit-of-the-steps-of-a-regular-expression) included, is for the onigmo of ngx_mruby. To build the onigmo of ngx_mruby there, call `bundle_onigmo` in the block of the gem, and remove `mruby/build` before the next build: `conf.gem(github: 'mattn/mruby-onig-regexp') { |g| g.bundle_onigmo }`
- mruby-redis: Redis#set, get, [], []=... The build of the gem clones the hiredis library at the tag v1.5.0, checks its commit, and links it statically ([matsumotory/mruby-redis#108](https://github.com/matsumotory/mruby-redis/pull/108)); the build also clones matsumotory/mruby-pointer, which the gem depends on. The default build left the gem out in 2.7.1, because the build of the gem cloned hiredis from an unpinned branch, which broke the build of ngx_mruby, and includes it again since 2.7.2 (see "Redis is in the default build again" in [the 2.7.2 release notes](../releases/v2.7.2.md)). A script that calls Redis needs a running Redis server, and the gem waits for each answer of the server in the worker (it uses the blocking API of hiredis), so the worker serves no other request meanwhile. The examples that use Redis (in the README and in [Use Case](../use_case)) and the client of the auto-ssl mrbgem need the gem.
- mruby-vedis: Vedis#set, get, [], []=...
- mruby-userdata: https://github.com/matsumotory/mruby-userdata
- mruby-uname: https://github.com/matsumotory/mruby-uname
- mruby-mutex: https://github.com/matsumotory/mruby-mutex
- mruby-localmemcache: https://github.com/matsumotory/mruby-localmemcache
- mruby-secure-random: https://github.com/monochromegane/mruby-secure-random, from its copy in [mrbgems/mruby-secure-random](https://github.com/matsumotory/ngx_mruby/tree/master/mrbgems/mruby-secure-random)
- the mrbgems of ngx_mruby itself: mrbgems/ngx_mruby_mrblib, mrbgems/rack-based-api and mrbgems/auto-ssl (its `Nginx::SSL::ACME::Client` speaks ACMEv1, which Let's Encrypt fully turned off on 1 June 2021, see [the class and method reference](../class_and_method/README.md#auto-ssl-mrbgem))

build_config.rb also has lines for mrbgems that are not built by default.
To build one of them, uncomment its line.

- mruby-memcached: Memcached#set, get, [], []=...
- mruby-file-stat, mruby-mysql, mruby-geoip, mruby-capability and mruby-cgroup
- mruby-discount, which does not build at present ([Markdown Web Page](../use_case/README.md#markdown-web-page) says why)

A build_config.rb that was written for 2.7.22 or earlier builds without a
change. The Makefile loads
[mrbgems/v2-build.rb](https://github.com/matsumotory/ngx_mruby/blob/master/mrbgems/v2-build.rb)
into rake, which reads `full-core` as the core mrbgems that it had in mruby
3.3, builds the core mrbgems instead of `iij/mruby-env`, `iij/mruby-dir` and
`iij/mruby-process`, and adds mruby3-compat. It prints a line that starts with
`ngx_mruby: build_config.rb` for each of these. In a new build_config.rb, name
the gems as the default one does:

```ruby
conf.gembox '../../mrbgems/ngx-mruby-core'
conf.gem './mrbgems/mruby3-compat'
conf.gem './mrbgems/v2-compat'
```

Without the mruby3-compat line, scripts get the behavior of mruby 4.1.1. After
a change of the gems, remove `mruby/build` before the next build.

### The version of an mrbgem

Since 2.8.4, the build takes the mrbgems of matsumotory in the list above, and
mruby-pointer and mruby-simpletest, at the commits of `mrbgems/v2-build.rb`, also
when a `build_config.rb` of your own names them. To build another version, write
its commit or its branch after the name:

```ruby
conf.gem github: 'matsumotory/mruby-redis', checksum_hash: '<commit>'
conf.gem github: 'matsumotory/mruby-vedis', branch: 'master'
```

Both also work for ksss/mruby-stringio, mattn/mruby-base64,
monochromegane/mruby-secure-random and takahashim/mruby-forwardable, whose copies
in `mrbgems/` the build takes otherwise. A fork under another owner is built as
the `build_config.rb` names it.

The build writes the commits of the mrbgems that it cloned to
`build_config.rb.lock`, and the next build takes an mrbgem without a commit at
the one in this file. For the mrbgems above, the commit of `mrbgems/v2-build.rb`
comes first. When the file has another one, the build prints a line that starts
with `ngx_mruby: build_config.rb`, with both commits and the line of
`build_config.rb` that builds the other. Write it in place of the line that
names the mrbgem now.

An mrbgem with `branch:` has the head of the branch at the first build, and
stays at that commit as long as `branch:` names the same branch. When you name
another branch for one of the mrbgems above, the next build fetches it and takes
its head. For every other mrbgem, the build keeps the commit of
`build_config.rb.lock` also after a change of `branch:`. An mrbgem also stays at
its commit when you add `branch: 'master'` after a build that took the commit of
`mrbgems/v2-build.rb`; for the mrbgems above, the build then prints a line that
says so.

To take the head of the branch, remove both the clones (`rm -rf mruby/build`)
and the entry of the mrbgem in `build_config.rb.lock` (or the whole file), and
build again. With only one of them removed, the mrbgem stays at its commit.

Name each mrbgem in one line of `build_config.rb`. When two lines name the same
one:

- With `canonical: true` in the first line, the build takes the first line and
  ignores the second, also when the second line names a fork, and also for the
  four mrbgems with a copy in `mrbgems/`.
- Without it, for these four, the line with `checksum_hash:` or `branch:` counts
  when the other line has neither. When the first line names a fork and the second
  has neither, the build takes the fork.
- Otherwise, the build stops with `Conflicting gem definitions` when the second
  line names another version or a fork. Two lines with the same `branch:` pass in
  the first build and stop in the next one. So do `branch: 'master'` and then a
  line without a version, for an mrbgem without a copy.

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

Without that variable, the script selects `nginx_version` from the checkout,
which is 1.31.11 for the v2.8.4 tag. A tag does not update itself, so a later
nginx release does not change that choice. Use the explicit 1.31.11 source
above for this guide; inspect `nginx -V` and the upstream changes when
choosing another version. Since 2.8.3, the script downloads the tarball over
https and stops when its SHA-256 is not the one that `fetch_source.sh` has
for the version. A version that `fetch_source.sh` does not have is built
without that check, and the script prints a line that says so.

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
options, include `--with-stream` if your nginx is 1.25.5 or later. See the [stream directives](../directives/README.md)
and the [test instructions](../test/README.md) for TCP/UDP verification.

ngx_mruby builds its stream module whenever nginx is configured with
`--with-stream`. Since v2.7.0, that module needs nginx 1.25.5 or later: it
uses the type `ngx_stream_listen_opt_t`, which nginx added in 1.25.5. The
CI of this branch builds nginx 1.26.3 and later.

With an older nginx, such as nginx 1.24 (the version that Ubuntu 24.04
packages), configure nginx without `--with-stream`. ngx_mruby then builds
its HTTP module without its stream module, so the `mruby_stream*`
directives and `Nginx::Stream` are not available. The CI of this branch
does not build or test nginx 1.24, so only the build of that combination
has been checked, not its behavior. `build.sh` passes
`--with-stream` by default, so give it the full list of nginx options
without it:

```sh
NGINX_SRC_ENV="$NGINX_SOURCE_DIR" NGINX_CONFIG_OPT_ENV="--prefix=$PWD/build/nginx --with-http_stub_status_module --with-cc-opt=-fno-common" sh ./build.sh
make install
```

Neither `build.sh` nor `./configure` checks the version of nginx. With
nginx 1.24 and `--with-stream`, the build stops while compiling
`src/stream/ngx_stream_mruby_core.c`:

```text
src/stream/ngx_stream_mruby_core.c:68:3: error: unknown type name 'ngx_stream_listen_opt_t'; did you mean 'ngx_stream_listen_t'?
```

#### Building with non-system openssl

The ordinary build uses the system OpenSSL development package. If you
need a particular OpenSSL source tree, unpack that version yourself, record
its source/version, and pass its absolute directory:

```sh
NGINX_SRC_ENV="$NGINX_SOURCE_DIR" sh ./build.sh --with-openssl-src=/absolute/path/to/openssl-source
make install
```

Use a version that the OpenSSL project still maintains, for example the
newest 3.5.x: `configure` takes a source tree of OpenSSL 3.x since 2.8.3,
and up to 2.8.2 it stopped there with `Can't find openssl version
information.` It still takes a tree of 1.1.1, whose public support ended in
September 2023. A custom OpenSSL build needs its own validation.

A checkout keeps the OpenSSL that it has built. `configure` writes the options
of this build to `.openssl_options`, and `make` builds the OpenSSL and
configures nginx again when they change (since 2.8.3). After a change of the
files in the source tree, use a fresh checkout of ngx_mruby.

When nginx runs, OpenSSL looks for two things in a directory that is fixed when
it is built, by default one in the source tree. `configure` changes both for
OpenSSL 3.x. With `no-autoload-config`, OpenSSL does not read its configuration
file, `openssl.cnf`, by itself. With `--openssldir=/etc/ssl`, it has the default CA
certificates, which the
[https client](../class_and_method/README.md#simplehttp-and-httprequest-the-https-client)
of scripts trusts, in `/etc/ssl`. `configure` does the same for 1.1.1 when a user
other than root can write to the tree. The options of `--with-openssl-opt` come
after these two: `--with-openssl-opt=--openssldir=/etc/pki/tls` names another
directory.

An nginx with SSL modules builds the tree once more for itself. A
`--with-openssl-opt` among the options of nginx (`NGINX_CONFIG_OPT_ENV`,
`--with-ngx-config-opt`) applies to that build only, and also comes after these
two. `--with-openssl-opt` of `build.sh` and `./configure` applies to both builds,
in place of the one among the options of nginx.

In a static build, nginx has the libraries of this OpenSSL in its binary. A
dynamic module can need the shared libraries, `libssl` and `libcrypto`, which the
build leaves in `.openssl/lib/` of the source tree (`readelf -d` lists what a
file needs as `NEEDED`). nginx and the module look for every library that they
need in one directory first. The master process of nginx usually runs as root, so
only root may write to this directory and to those above it. There are two ways:

- Build as root, from a source tree of root. `configure` looks at the tree and
  at every directory above it. When only root can write to all of them, the
  directory is `.openssl/lib/` of the tree, so keep the tree where it is:

  ```sh
  # as root
  tar -C /usr/local/src -xzf openssl-3.5.10.tar.gz
  NGINX_SRC_ENV="$NGINX_SOURCE_DIR" BUILD_DYNAMIC_MODULE=TRUE sh ./build.sh --with-openssl-src=/usr/local/src/openssl-3.5.10
  ```

  A tree that root has unpacked from a source tarball can have the group of root
  write to it. `configure` accepts that only when nobody else is in this group:
  `/etc/group` names no other user in it, and it is not the group of another user
  with a login shell in `/etc/passwd`.

- Name another directory with `--with-openssl-rpath` (since 2.8.3), and copy the
  shared libraries to it as root before nginx starts. The source tree can then be
  anywhere, because nginx looks for no library in it:

  ```sh
  NGINX_SRC_ENV="$NGINX_SOURCE_DIR" BUILD_DYNAMIC_MODULE=TRUE sh ./build.sh --with-openssl-src="$HOME/openssl-3.5.10" --with-openssl-rpath=/opt/openssl/lib
  # as root, with the path of the source tree
  mkdir -p /opt/openssl/lib
  cp -P /path/to/openssl-3.5.10/.openssl/lib/lib*.so* /opt/openssl/lib/
  ```

Since 2.8.3, `configure` stops with `a user other than root can write to` and the
name of the directory when a dynamic build has neither, for example with a tree
in a home directory or in `/tmp`, or with `OPENSSL_SRC_VERSION`, for which
`build.sh` unpacks the source in `build_dynamic/` of the checkout. The path is in
the files of nginx: `readelf -d` shows it as `RUNPATH`. An nginx that an earlier
version has built keeps its path until you build and install it again.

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
before starting it.

When you add the `load_module` line to the configuration of a running nginx for
the first time, check the configuration with `nginx -t` before the reload. If
that reload fails all the same, correct the configuration and restart nginx
instead of reloading it again, because nginx unloads the module when the reload
fails.

To adapt the trial below, set `NGX_BIN` to that binary
and add the absolute `load_module` line to its configuration. With a custom
nginx build, the corresponding steps are `--enable-dynamic-module` for
ngx_mruby's configure, `make generate_gems_config_dynamic`, and
`--add-dynamic-module` for nginx instead of `--add-module` for ngx_mruby;
the bundled NDK still uses `--add-module`.

## 4. Installing ngx_mruby

Run `make install` after compilation. It installs into the prefix selected
when nginx was configured, not necessarily `/usr/local/nginx`. The quick
start uses `build/nginx`. An existing production prefix may need elevated
permissions and a planned upgrade; the loopback trial below uses neither.

## 5. Writing ruby code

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

## 6. Running ngxinx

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

Validation of this walkthrough on 2026-12-23: ngx_mruby `v2.8.2`, nginx
1.31.11 (the upstream `release-1.31.11` git tag, selected through
`NGINX_SRC_ENV`), in an ubuntu:22.04 container on linux/arm64, with GCC 11.4.0
and Ruby 3.0.2/rake 13.0.6. The commands of the prerequisites, the first
blocks of section 1 and 3-A, and section 5 were taken from this page and run as written,
as an ordinary user. The static build and `make install`, both HTTP responses
(status, explicit content type and 16-byte body), configuration validation,
reload and quit passed. The custom-prefix, direct-nginx, dynamic and custom
OpenSSL alternatives above are configuration guidance, not additional
executed results from that run.

For the full module integration suite, sanitizers and supported test nginx
versions, see [Testing](../test/README.md). This walkthrough verifies a
small HTTP example; it does not certify custom modules, TLS, stream,
performance or a production rollout.

## Upgrading

`nginx -s reload` does not start a new ngx_mruby: the master process keeps the
nginx binary and the dynamic module that it started with, and its new workers
run the same code. Stop nginx and start it again:

1. Build the new release and put its files in place. In a source tree that
   holds an earlier build, run `rm -rf mruby/build` first. The
   `build_config.rb.lock` of the earlier build can stay when the new release is
   2.8.4 or later: the mrbgems of the default build have the versions of the
   release, and the file keeps the commits of the mrbgems that you added
   yourself. For 2.8.3 or earlier, remove it as well, because a build with it
   takes every mrbgem at the commit of the earlier build. `make install` renames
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

## Playing with an example Docker image

The [Dockerfile](https://github.com/matsumotory/ngx_mruby/blob/master/Dockerfile)
at the top of the repository builds the checkout that it is in, since 2.8.3,
with the example configuration of `docker/conf/`:

```sh
docker build -t ngx_mruby .
docker run --rm -d -p 127.0.0.1:10080:80 --name ngx_mruby ngx_mruby
curl http://127.0.0.1:10080/mruby-hello
docker stop ngx_mruby
```

The separate [docker-ngx_mruby repository](https://github.com/matsumotory/docker-ngx_mruby)
is a historical example, not the version-pinned installation verified here.
Its image, configuration and dependencies need independent review before
use. The source walkthrough above requires no registry account.
