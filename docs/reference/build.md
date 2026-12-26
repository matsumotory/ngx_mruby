# Build

This page describes how the build of ngx_mruby fits together, the options
of `./configure` and `build.sh`, the mrbgems of the default build, and the
versions that CI builds and tests. [Install](../install/README.md) has the
steps.

## How the build fits together

```diagram
build-layout
caption: The steps of the build of ngx_mruby, in the order in which `./configure` and `make` run them.
source: configure.in 53-62 190-194
source: Makefile.in 27-28 87 98-119
source: config.in 48-81
source: build_config.rb 81-153
source: build.sh 103 107
at: c35606b0e 2026-10-19
configure: `./configure` writes `config` and `Makefile` from `config.in` and `Makefile.in`
rake: `make` runs mruby's `rake` with `build_config.rb` and its lock: `libmruby.a` with the mrbgems
mrbgems-config: `make` writes `mrbgems_config` (`mrbgems_config_dynamic`) from the flags of that mruby build
nginx-configure: nginx's `configure` with ngx_mruby by `--add-module` (`--add-dynamic-module` after `--enable-dynamic-module`) and `ngx_devel_kit`; `config` reads `mrbgems_config`
nginx-make: nginx's `make`: nginx with ngx_mruby built in, or a module file that nginx loads
modules: in it: `ngx_http_mruby_module`, `ngx_stream_mruby_module` with nginx's stream module, and the upstream keepalive module of ngx_mruby
```

- `./configure` writes `config` and `Makefile` from `config.in` and
  `Makefile.in`. `--enable-dynamic-module` makes the `Makefile` pass
  ngx_mruby to nginx's `configure` with `--add-dynamic-module` instead of
  `--add-module`. It always passes `dependence/ngx_devel_kit` with
  `--add-module`; `mruby_set` uses its `set_var` part.
- `make` first builds mruby: in `mruby/`, `rake` reads `build_config.rb`,
  which names the core gems and the third-party mrbgems, and
  `build_config.rb.lock`, which pins the commit of each third-party
  mrbgem. The result is the library `libmruby.a` with the gems in it, and
  `libmruby.flags.mak` with the compiler and linker flags that the gems
  need, from which `make` writes `mrbgems_config`
  (`mrbgems_config_dynamic` for a dynamic build).
- `make` then runs nginx's `configure` and `make` in the nginx source
  tree. `config` reads `mrbgems_config` and links `libmruby.a` into nginx,
  or into the module file of a dynamic build. The module holds
  `ngx_http_mruby_module`, the upstream keepalive module of ngx_mruby
  (`mruby_upstream_keepalive`) and, in a build with nginx's stream module,
  `ngx_stream_mruby_module`.
- `build.sh` runs `./configure` with the nginx source that it downloads,
  and then `make`.

## Options of configure

| Option | What it sets | Default |
|---|---|---|
| `--with-ngx-src-root=DIR` | the nginx source tree | none: `configure` stops without it |
| `--with-ngx-config-opt=OPT` | the options that `make` passes to nginx's `configure` | none |
| `--enable-dynamic-module` | builds ngx_mruby as a dynamic module | a static module |
| `--with-build-dir=DIR` | the directory that `make clobber` removes; `build.sh` passes `build` or `build_dynamic`, where it puts the nginx source | `build` |
| `--with-openssl-src=DIR` | OpenSSL sources that nginx builds with (`--with-openssl` of nginx) | the system's OpenSSL |
| `--with-openssl-rpath=DIR` | the directory in which a dynamic build with `--with-openssl-src` looks for shared libraries first, as one absolute path; only root may write to it ([Building with non-system openssl](../install/README.md#building-with-non-system-openssl)) | none: nginx and the module look where the system does |
| `--with-openssl-opt=OPTIONS` | more options for the build of OpenSSL (`--with-openssl-opt` of nginx), after the two that `configure` adds with `--with-openssl-src`, `no-autoload-config` and `--openssldir=/etc/ssl` | none |
| `--with-mruby-root=DIR` | the mruby tree to build | `mruby/` of this repository |
| `--with-mruby-incdir=DIR` | the include directories of mruby | `src`, `include` and `build/host/include` of the mruby tree |
| `--with-mruby-libdir=DIR` | the directory of `libmruby.a` | `build/host/lib` of the mruby tree |
| `--with-ndk-root=DIR` | the `ngx_devel_kit` tree | `dependence/ngx_devel_kit` |

## Environment of the build

| Variable | Read by | What it does |
|---|---|---|
| `NGINX_CONFIG_OPT_ENV` | `build.sh` | all the options of nginx's `configure`, in place of the default set: the prefix `build/nginx` (`build_dynamic/nginx` for a dynamic build), `--with-http_stub_status_module`, `--with-stream`, `--without-stream_access_module` and `--with-cc-opt=-fno-common` |
| `NGINX_SRC_ENV` | `build.sh` | an nginx source tree to use instead of the download of the version in `nginx_version` |
| `BUILD_DYNAMIC_MODULE` | `build.sh` | any value builds a dynamic module in `build_dynamic/` |
| `NUM_THREADS_ENV` | `build.sh` | the number of jobs of `make`; by default half the processors |
| `OPENSSL_SRC_VERSION` | `build.sh` | downloads that version of OpenSSL and builds nginx with it |
| `NGX_MRUBY_ALLOW_MISSING_CORE_GEMS=1` | `build_config.rb` | skips, with a notice, the names of `NGX_MRUBY_CORE_GEMS` that the mruby being built does not have |
| `NGX_MRUBY_CFLAGS`, `NGX_MRUBY_LDFLAGS`, `NGX_MRUBY_LIBS` | `build_config.rb` | more compiler flags, linker flags and libraries for the mruby build |
| `NGX_MRUBY_SYMBOL_MAX` | `build_config.rb` | the limit of the symbols that scripts make while a worker runs (`MRB_SYMBOL_MAX` of mruby), a decimal number; by default 65536. At the limit, mruby frees the symbols that no object refers to, and raises `RuntimeError` (`symbol table overflow`) when all of them are in use. With 0 or a negative number there is no limit, and a worker keeps every symbol until it ends. A value that is not a number stops the build. After a change of this value, remove `mruby/build` before the build: an mruby that is built already keeps its limit |

## Default mrbgems

The default `build_config.rb` builds these mrbgems into `libmruby.a`,
besides the mruby core gems that `NGX_MRUBY_CORE_GEMS` lists
([Core gems](../install/README.md#core-gems)). `build_config.rb.lock` pins
the commit of each third-party gem
([Gem commits](../install/README.md#gem-commits-build_configrblock)).

- `mrbgems/mruby-json` ([source](../../mrbgems/mruby-json)): `JSON`. It is mattn/mruby-json at a fixed commit with changes of this repository. In a `build_config.rb` of your own, write `conf.gem './mrbgems/mruby-json'`
- `mrbgems/mruby-onig-regexp` ([source](../../mrbgems/mruby-onig-regexp)): `OnigRegexp`. It is mattn/mruby-onig-regexp at a fixed commit, bundled with an onigmo that carries the security fixes of the Ruby regexp engine; its `README.md` says where each part comes from. The build always uses this onigmo, also on a machine that has an Onigmo or an Oniguruma for development (since v3.0.0)
- `mrbgems/onig-regexp-compat` ([source](../../mrbgems/onig-regexp-compat)): the methods of the `MatchData` of mruby-onig-regexp that the compiler of mruby 4.1 calls for `$1`, `$&` and the other match variables. A `build_config.rb` of your own that takes mruby-onig-regexp takes this gem as well
- `matsumotory/mruby-redis` ([repository](https://github.com/matsumotory/mruby-redis)): `Redis`, a client that waits for each answer of the Redis server in the worker. Its build clones the hiredis library at the tag v1.5.0, checks its commit and links it statically, and clones matsumotory/mruby-pointer, which the gem depends on. A script that calls it needs a running Redis server
- `matsumotory/mruby-userdata` ([repository](https://github.com/matsumotory/mruby-userdata)): `Userdata`
- `matsumotory/mruby-uname` ([repository](https://github.com/matsumotory/mruby-uname)): `Uname`
- `matsumotory/mruby-mutex` ([repository](https://github.com/matsumotory/mruby-mutex)): `Mutex`
- `mrbgems/ngx_mruby_mrblib` ([source](../../mrbgems/ngx_mruby_mrblib)): the Ruby part of the classes of ngx_mruby
- `mrbgems/core-ext` ([source](../../mrbgems/core-ext)): methods of the core classes of mruby 4.1 that ngx_mruby changes so that they give what Ruby gives: `Exception#message` returns what `to_s` returns, the blocks of `Array.new`, `Array#index` and `Array#delete` can wait in `Nginx::Async`, `Array.new` with a negative size raises `ArgumentError`, `Array#concat`, `String#concat`, `Hash#merge` and `#update` take any number of arguments, `nil` stands for an argument that is left out in `Array#flatten`, `File.expand_path` and `Set#join`, `Array#fill` with a start behind the end changes nothing, `Proc#parameters` names the keywords, and the methods of Array, Hash and String do not call a `[]` that a script defines in a subclass (`obj[key]` does). In a `build_config.rb` of your own, name this gem right after the core gems: it knows the `[]` of the subclasses that the gems after it define
- `mrbgems/rack-based-api` ([source](../../mrbgems/rack-based-api)): the Rack compatible API (`run`), with the `StringIO` of `mrbgems/mruby-stringio` ([source](../../mrbgems/mruby-stringio)) for `env["rack.input"]`. That directory is ksss/mruby-stringio at a fixed commit, with changes of ngx_mruby. The build takes it with this gem, also in a `build_config.rb` of your own, unless that file names a mruby-stringio itself
- `mrbgems/digest` ([source](../../mrbgems/digest)): `Digest`, the hashes MD5, RMD160, SHA1, SHA256, SHA384 and SHA512 and `Digest::HMAC`, on the EVP and `EVP_MAC` APIs of OpenSSL 3. The classes and methods are those of iij/mruby-digest, which the default build of v2 has ([Digest](../class_and_method/README.md#digest))
- `mrbgems/secure-random` ([source](../../mrbgems/secure-random)): `SecureRandom`, whose bytes come from `RAND_bytes` of OpenSSL. The methods are those of monochromegane/mruby-secure-random, which the default build of v2 has ([SecureRandom](../class_and_method/README.md#securerandom))
- `mrbgems/mcp` ([source](../../mrbgems/mcp)): `Nginx::MCP`, the parts of an MCP gateway in Ruby: the check of the MCP headers against the JSON-RPC body, a limit per principal and tool, the detection of repeated calls, a cache of the answers of `tools/list`, a record for `access_log` and the answers when the service is slow or down ([Nginx::MCP](../class_and_method/README.md#nginxmcp-module))
- `mrbgems/signature` ([source](../../mrbgems/signature)): `Nginx::Signature`, the verification of JWTs, of signed HTTP requests (RFC 9421) and of RSA, ECDSA and Ed25519 signatures with public keys from a file or the URL of the issuer, on the EVP API of OpenSSL 3 ([Nginx::Signature](../class_and_method/README.md#nginxsignature-module)). It calls `JSON.parse` of `mrbgems/mruby-json`: a `build_config.rb` of your own that takes this gem takes that one as well

`ENV`, `Process` and `Signal` come from the core gems mruby-env,
mruby-process and mruby-signal, not from iij/mruby-env and
iij/mruby-process as in v2. `Digest` and `SecureRandom` come from the two gems of this repository above, not from iij/mruby-digest and monochromegane/mruby-secure-random as in v2; both gems, and `mrbgems/signature`, need OpenSSL 3.0 or later. matsumotory/mruby-vedis (`Vedis`) and
matsumotory/mruby-localmemcache (`Cache`), which the default build of v2
has, are comments in `build_config.rb` since v3.0.0
([the release notes](../releases/v3.0.0.md#behavior-changes-read-before-upgrading)).

The check `site/scripts/check-reference.mjs` compares this list with the
lines `conf.gem` of the host build in `build_config.rb` that are not
comments and have no condition. The lines that are comments name gems that the default build
leaves out, such as mruby-memcached: to build with one,
uncomment its line and remove `mruby/build`. mruby-discount, one of them,
[does not build at present](../use_case/README.md#output-filter-converting-markdown-to-html).

## Supported nginx versions

v3 supports nginx 1.30 (stable) and 1.31 (mainline), which CI builds and
tests (the table below). The oldest supported versions move up every
April, when nginx starts a new stable line. The build does not check the
version of nginx: [Install](../install/README.md#prerequisites) says what
happens with an older nginx. With nginx 1.28 or 1.26, use v2. With nginx
1.24, v2 builds only without the stream module (the same page has the
measurement).

## Versions that CI builds and tests

The workflow `.github/workflows/test.yml` builds ngx_mruby and runs
`test.sh` in each of these combinations in its full matrix: the nightly
run, the push of a tag, a pull request with the label `full-matrix` and
"Run workflow" without the input `base`. A ready pull request that changes
the code or the tests runs four of them ([Which jobs a run
starts](../test/README.md#which-jobs-a-run-starts)).

| nginx | Module | OpenSSL | nginx runs |
|---|---|---|---|
| 1.31.11, 1.30.9 | static and dynamic | 3.5.10, installed, or built into nginx with `--with-openssl-src` | directly or under valgrind |
| 1.31.11 | static | 3.5.10, installed | directly |

- The nightly run runs nginx under valgrind in every cell except the
  sanitizer cell. The other runs
  run it under valgrind only in the cell of 1.31.11 with the static module
  and the installed OpenSSL.
- The sanitizer cell builds ngx_mruby, mruby and nginx with
  AddressSanitizer and UndefinedBehaviorSanitizer.
- The runner is Ubuntu 22.04 with GCC 11 and Ruby 3.0. The bundled mruby is
  4.1.1 (`build_config.rb.lock` records its version as 4.1.1).
- `nginx_version` names the version that `build.sh` and `test.sh`
  download, 1.31.11.
