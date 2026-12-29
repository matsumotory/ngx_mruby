# Migrating from ngx_mruby v2 to v3.0.0

This guide is for moving scripts, configurations and builds from ngx_mruby
v2 to ngx_mruby v3.0.0. Each change that it covers is described once, under
[Behavior changes: read before upgrading](../releases/v3.0.0.md#behavior-changes-read-before-upgrading)
in the release notes of v3.0.0: what v2 did, what v3.0.0 does, what is
affected and what to do. This guide links to each of those entries and adds
the steps and examples: how to find the scripts and builds that an entry
affects, what a change looks like in a script, and how to check the
result. Read the release notes of the v2 releases newer than the version
you run first ([docs/releases](../releases/)).

ngx_mruby v2 up to v2.7.22 bundles mruby 3.3.0; v2.8 and v3 bundle mruby
4.1.1, a security release of mruby 4.1. v2.8 also has the gem
`mrbgems/mruby3-compat`, which gives scripts and C extensions most of the
behavior of mruby 3.3
([What it restores](https://github.com/matsumotory/ngx_mruby/blob/v2.8.3/mrbgems/mruby3-compat/README.md#what-it-restores)).
v3 does not have this gem, so the changes of mruby reach the scripts at the
move to v3.0.0, from v2.7 and from v2.8 alike. In the examples, `v2` is both,
and an item says so where v2.8.3 already does the same as v3.0.0. The entries
of the bundled mruby are the changes that were found and measured for
ngx_mruby, not a complete list. mruby's own lists of user-visible changes are
`doc/mruby3.4.md`, `doc/mruby4.0.md` and, for 4.1, `NEWS.md` in `mruby/`.

## Steps

1. Check how you build the module: [Builds](#builds).
2. Find the directives that v3.0.0 refuses or runs in more locations, and change them: [Configurations](#configurations).
3. Find the scripts that an entry affects, and change them: [Scripts](#scripts).
4. Update log parsers and alerts: [Log monitoring](#log-monitoring).
5. If you maintain an mrbgem or other C code that uses the mruby C API,
   check it: [C extensions and mrbgems](#c-extensions-and-mrbgems).
6. Check the result: [Checking the result](#checking-the-result).

## Builds

- Build with nginx 1.30 (stable) or 1.31 (mainline)
  ([nginx 1.30 (stable) and 1.31 (mainline) are the oldest supported versions](../releases/v3.0.0.md#nginx-130-stable-and-131-mainline-are-the-oldest-supported-versions-789)).
  CI builds and tests 1.30.9 and 1.31.11, and the oldest supported
  versions move up every April, when nginx starts a new stable line.
  Neither `./configure` nor `build.sh` checks the version of nginx: on
  2026-11-11, `build.sh`, with and without `--with-stream`, completed
  with nginx 1.28.3 and 1.26.3, which CI does not test, and stopped with
  nginx 1.24.0, for example the package of
  Ubuntu 24.04, while it compiled `src/http/ngx_http_mruby_server.c`:

  ```
  'ngx_http_listen_opt_t' has no member named 'type'
  ```

  To keep nginx 1.28 or 1.26, stay on v2 (the branch `v2.x` or the
  latest `v2.*` tag), which is supported for twelve months after v3.0.0
  ([Supported versions](../../SECURITY.md#supported-versions)). With
  nginx 1.24, v2 builds only without `--with-stream`.
- Build with Ruby 3.0 or later: the build of the bundled mruby stops on
  Ruby 2.x
  ([Building the bundled mruby needs Ruby 3.0 or later](../releases/v3.0.0.md#building-the-bundled-mruby-needs-ruby-30-or-later-678)).
  `ruby --version` prints the version of the Ruby on `PATH`.
- Build with OpenSSL 3.0 or later, also for `--with-openssl-src`: `Digest`
  and `SecureRandom` of the default build come from gems of ngx_mruby that
  use its `EVP_MAC` and `RAND_bytes` APIs, and the build stops on OpenSSL
  1.1.1, LibreSSL and BoringSSL
  ([`Digest` and `SecureRandom` come from gems of ngx_mruby that need OpenSSL 3.0 or later](../releases/v3.0.0.md#digest-and-securerandom-come-from-gems-of-ngx_mruby-that-need-openssl-30-or-later-771)).
  `openssl version` prints the version of the `openssl` command on `PATH`.
  The headers that the build uses can be of another version; a build with
  `--with-openssl-src` uses the headers of that source tree. On macOS,
  `configure` finds an OpenSSL of Homebrew under `/opt/homebrew/opt/openssl`
  or `/usr/local/opt/openssl`. For an OpenSSL 3 in another place, give its
  directories to the build, for example:

  ```sh
  export NGX_MRUBY_CFLAGS="-I$(brew --prefix openssl@3)/include"
  export NGX_MRUBY_LDFLAGS="-L$(brew --prefix openssl@3)/lib"
  ```

  A `build_config.rb` of your own takes these two gems in place of
  iij/mruby-digest and monochromegane/mruby-secure-random (the table below).
- With the `build_config.rb` of this release, rebuild the module; the
  bundled mruby is built with it
  ([The bundled mruby is 4.1.1 instead of 3.3.0](../releases/v3.0.0.md#the-bundled-mruby-is-411-instead-of-330-561-678-917-988)).
- With a `build_config.rb` of your own
  ([A `build_config.rb` of your own needs the core gem changes of mruby 4.1](../releases/v3.0.0.md#a-build_configrb-of-your-own-needs-the-core-gem-changes-of-mruby-41-561-678)),
  the surest way is to take the `build_config.rb` of this release and add the
  lines of your own gems. To keep your file, find the lines to change:

  ```sh
  grep -nE 'gembox|mruby-print|hal-posix|mruby-task|mruby-encoding|mruby-sleep|mruby-env|mruby-process|regexp|ngx_mruby_core_gems|compat|auto-ssl|digest|secure-random|json|SYMBOL_MAX' build_config.rb
  ```

  | Line in v2 | Line in v3.0.0 |
  |---|---|
  | `conf.gembox '../../mrbgems/ngx-mruby-core'` or `conf.gembox 'full-core'` | `ngx_mruby_core_gems(conf)`, as described below |
  | `conf.gem './mrbgems/mruby3-compat'` | none |
  | `conf.gem './mrbgems/v2-compat'` | none |
  | `conf.gem './mrbgems/auto-ssl'` | none |
  | `conf.gem github: 'iij/mruby-digest'` | `conf.gem './mrbgems/digest'` |
  | `conf.gem github: 'monochromegane/mruby-secure-random'` | `conf.gem './mrbgems/secure-random'` |
  | `conf.gem github: 'mattn/mruby-json'` | `conf.gem './mrbgems/mruby-json'` |
  | `conf.gem github: 'mattn/mruby-onig-regexp'` | `conf.gem './mrbgems/mruby-onig-regexp'` and `conf.gem './mrbgems/onig-regexp-compat'` |
  | none | `conf.gem './mrbgems/core-ext'` and `conf.defines << 'MRB_SYMBOL_MAX=65536'` |

  A build without the two lines of the last row completes, but a script then
  gets other results than with the default build, for example `FiberError` for
  a wait in the block of `Array.new`. Name `core-ext` right after the core
  gems: it knows the `[]` of the subclasses that the gems after it define. The
  paths are relative to `build_config.rb`.

  To keep the core gems that the default build of ngx_mruby takes, copy
  `NGX_MRUBY_CORE_GEMS` and `ngx_mruby_core_gems` from the
  `build_config.rb` of this release, and call `ngx_mruby_core_gems(conf)`
  in place of the gembox, as that file does. A build that
  needs fewer gems passes `NGX_MRUBY_CORE_GEMS - %w[...]`. To add a gem that
  the list leaves out, follow [Core gems](../install/README.md#core-gems).
  The gem `mrbgems/onig-regexp-compat` gives `$1`, `$&` and the like their
  values after a match
  ([The match variables `$1`, `$&` and the like are read from `$~`](../releases/v3.0.0.md#the-match-variables-1--and-the-like-are-read-from--678-1001)).
- A build from a new checkout or a source archive gets the third-party
  mrbgems at the commits that `build_config.rb.lock` records
  ([The third-party mrbgems are built at the commits that `build_config.rb.lock` records](../releases/v3.0.0.md#the-third-party-mrbgems-are-built-at-the-commits-that-build_configrblock-records-558)).
  In a tree that keeps `mruby/build`, remove it after a change of the
  lock, before the next build; otherwise rake stops with
  `fatal: reference is not a tree` when a clone does not have the new
  commit:

  ```sh
  rm -rf mruby/build
  ```

  To build a gem at another commit, follow
  [Gem commits](../install/README.md#gem-commits-build_configrblock).
- `build.sh` and `test.sh` download the sources of nginx and OpenSSL over
  https, and compare them with the SHA-256 that `fetch_source.sh` has
  ([`build.sh` and `test.sh` check the nginx and OpenSSL sources that they download](../releases/v3.0.0.md#buildsh-and-testsh-check-the-nginx-and-openssl-sources-that-they-download-1072)).
  If you copy `build.sh` out of the repository, copy `fetch_source.sh` as
  well. v2.8.3 does the same.
- The Dockerfile at the top of the repository builds the checkout that it is
  in, and installs neither sudo nor openssh-server
  ([The Dockerfile at the top of the repository builds the checkout that it is in](../releases/v3.0.0.md#the-dockerfile-at-the-top-of-the-repository-builds-the-checkout-that-it-is-in-1072)).
  Build the image in a checkout of the version that you want. v2.8.3 does the
  same.
- The default build no longer has the auto-ssl mrbgem and the classes that
  came with it
  ([The default build leaves out the auto-ssl mrbgem and the classes that came with it](../releases/v3.0.0.md#the-default-build-leaves-out-the-auto-ssl-mrbgem-and-the-classes-that-came-with-it-556)).
  [Scripts](#scripts) says how to find the scripts that use them.
- No build of this release has the auto-ssl mrbgem, and the mruby build no
  longer reads `NGX_MRUBY_AUTO_SSL`
  ([The auto-ssl mrbgem and `NGX_MRUBY_AUTO_SSL` are removed](../releases/v3.0.0.md#the-auto-ssl-mrbgem-and-ngx_mruby_auto_ssl-are-removed-640)).
  Remove the variable from the environment of your builds; it has no
  effect. A server that gets its certificates with `Nginx::SSL::ACME`
  moves to nginx's
  [ngx_http_acme_module](https://nginx.org/en/docs/http/ngx_http_acme_module.html)
  (nginx-acme) before the upgrade, or stays on v2. A server that only sends
  certificates that are already in files or in a store such as Redis sets them
  with `Nginx::SSL`
  ([Choose the certificate by server name](../guides/certificate-lookup.md)).
  This finds the builds and the configurations that use them:

  ```sh
  grep -rnE 'NGX_MRUBY_AUTO_SSL|auto-ssl|Nginx::SSL::ACME' /path/to/build/scripts /path/to/nginx/conf
  ```
- When you change the line of mruby-json in a `build_config.rb` of your own,
  remove its entry from your `build_config.rb.lock` as well, and remove
  `mruby/build` before the next build
  ([The default build takes mruby-json from `mrbgems/mruby-json`](../releases/v3.0.0.md#the-default-build-takes-mruby-json-from-mrbgemsmruby-json)).
- The build takes the onigmo of `mrbgems/mruby-onig-regexp` for the regular
  expressions, also on a machine that has an Onigmo or an Oniguruma for
  development
  ([The build always takes the onigmo of `mrbgems/mruby-onig-regexp`](../releases/v3.0.0.md#the-build-always-takes-the-onigmo-of-mrbgemsmruby-onig-regexp)).
  This onigmo has the regexp security fixes
  ([The bundled onigmo of mruby-onig-regexp is updated for the regexp security fixes (CVE-2026-110264, CVE-2026-89078)](../releases/v3.0.0.md#the-bundled-onigmo-of-mruby-onig-regexp-is-updated-for-the-regexp-security-fixes-cve-2026-110264-cve-2026-89078-1014)).
  The line of v2 gets the gem from GitHub, where v2.8.3 builds the copy in
  `mrbgems/`. Keep it only in a build that has to use the library of the
  machine:

  ```ruby
  # only for the library of the machine; the limit of the steps of a search is in ./mrbgems/mruby-onig-regexp
  conf.gem github: 'mattn/mruby-onig-regexp'
  conf.gem './mrbgems/onig-regexp-compat'
  ```
- With `--with-openssl-src` or `OPENSSL_SRC_VERSION`, nginx and a dynamic
  module no longer look for shared libraries in the source tree of this
  OpenSSL
  ([nginx looks for no library in the source tree of `--with-openssl-src`](../releases/v3.0.0.md#nginx-looks-for-no-library-in-the-source-tree-of---with-openssl-src)).
  A static build needs no change: it has the libraries inside. When a
  dynamic module does not find them, `nginx -t` says
  `libcrypto.so.3: cannot open shared object file`, or names a version that
  the library of the system does not have. Copy `libssl.so.3` and
  `libcrypto.so.3` from `.openssl/lib/` of the tree into a directory that
  only root can write to, and name it. v2.8.3 has the same option, and uses the
  source tree in a dynamic build only when root alone can write to it:

  ```sh
  BUILD_DYNAMIC_MODULE=TRUE sh ./build.sh --with-openssl-src=/usr/local/src/openssl-3.5.10 --with-openssl-rpath=/opt/openssl/lib
  ```
- With `./configure --with-mruby-incdir`, add
  `<mruby_root>/build/host/include` to the list of directories
  ([Sources that include `mruby.h` need the generated headers](../releases/v3.0.0.md#c-extensions-sources-that-include-mrubyh-need-the-generated-headers-561)).
- With mrbgems of your own or of third parties, see
  [C extensions and mrbgems](#c-extensions-and-mrbgems).

The next two entries are about the test and measurement builds of this
repository. Builds with `build.sh` do not change.

- [The integration test build enables `Nginx::Debug`](../releases/v3.0.0.md#the-integration-test-build-enables-nginxdebug-751):
  `test.sh` defines `NGX_MRUBY_DEBUG_STATS` for nginx and ngx_mruby, so
  handler scripts of the test build can call `Nginx::Debug.stats` and
  `Nginx::Debug.gc`. The performance comparison keeps its flags. In an
  existing test build, remove nginx's `objs/Makefile` and run `test.sh`
  without `ONLY_BUILD_NGX_MRUBY`, so that nginx is configured again and
  compiled with the counters:

  ```sh
  . ./nginx_version
  rm build/${NGINX_SRC_VER}/objs/Makefile    # build_dynamic/${NGINX_SRC_VER}/objs/Makefile for a dynamic module
  sh test.sh                                 # BUILD_DYNAMIC_MODULE=1 sh test.sh for a dynamic module
  ```

  A new test build needs no extra step.
- [The measurement builds include stream sessions](../releases/v3.0.0.md#the-measurement-builds-include-stream-sessions-758):
  `test/build_release.sh` builds both measured checkouts with
  `--with-stream`, and the default sets of the soak and of the performance
  comparison add `stream_sleep`, one TCP session that waits 1 ms and
  returns exact bytes through EOF. After updating, run
  `test/soak/run.sh` and `test/perf/compare.sh` without `ONLY_RUN`; the
  build stamp of `test/build_release.sh` changes, so the soak build and
  both checkouts of the performance comparison are configured and built
  again. The soak samples
  check and print `stream_timers` and `stream_fibers` and add a `sessions`
  column, and the new row of the performance report counts instructions
  per completed TCP session. Keep the existing HTTP rows and thresholds
  when you compare results.

## Configurations

- [`client_max_body_size` applies before nginx reads the body for a post-read or a server rewrite handler](../releases/v3.0.0.md#client_max_body_size-applies-before-nginx-reads-the-body-for-a-post-read-or-a-server-rewrite-handler):
  look for `server` blocks with `mruby_enable_read_request_body on` and a
  post-read or a server rewrite handler. When something there answers a request
  before nginx selects a location, set `client_max_body_size` in the `server`
  block to the largest body that it takes: a request with a larger
  `Content-Length` gets 413, and the handler does not run. The answer can come
  from the handler itself, from a `return` or a `rewrite` that redirects in the
  `server` block, or from the named location of an `error_page`. Write
  `error_page 413`, `add_header` with `always`, `access_log` and a log handler
  that are for these 413 into the `server` block as well: those that only a
  location has do not apply to them. v2.8.3 does the same:

  ```sh
  grep -rnE 'mruby_(enable_read_request_body|post_read_handler|server_rewrite_handler)' /etc/nginx
  ```

  ```nginx
  server {
      # the largest body that the handler takes; without this line, the limit is 1m
      client_max_body_size 20m;
      mruby_enable_read_request_body on;
      mruby_server_rewrite_handler /etc/nginx/mruby/receive.rb cache;

      # v2: a larger body reaches the handler   v3.0.0: 413, before nginx reads it
      error_page 413 /too_large.html;
      root /srv/www;
  }
  ```

- [`nginx -t` refuses a stream hook given twice in one context](../releases/v3.0.0.md#nginx--t-refuses-a-stream-hook-given-twice-in-one-context-834):
  look in each `stream {}` block and each of its `server {}` blocks for
  more than one of `mruby_stream` and `mruby_stream_code`, and in each
  `stream {}` block for more than one of `mruby_stream_init` and
  `mruby_stream_init_code`, of `mruby_stream_init_worker` and
  `mruby_stream_init_worker_code`, or of `mruby_stream_exit_worker` and
  `mruby_stream_exit_worker_code`. Keep the later directive of each, whose
  code ran on v2, and remove the others. `nginx -t` with the module of
  v3.0.0 names the second directive and its line:

  ```
  nginx: [emerg] "mruby_stream_code" directive is duplicated in /etc/nginx/nginx.conf:42
  ```

  One directive in the `stream {}` block and one in a `server {}` stay
  valid, and the server runs its own code. An alert that matches the
  `mrb_string(...) load failed` line of a stream directive whose file
  cannot be read matches `mrb_file(` as well: such a line is now
  `mrb_file(PATH) open failed`, as for the HTTP directives.

- [An exception in the code of `mruby_stream_init` refuses the configuration, and the code runs before nginx opens its ports](../releases/v3.0.0.md#an-exception-in-the-code-of-mruby_stream_init-refuses-the-configuration-and-the-code-runs-before-nginx-opens-its-ports):
  look for code in `mruby_stream_init` and `mruby_stream_init_code` that
  connects to a port of the same nginx, and move it to
  `mruby_stream_init_worker`. v2.8.4 has this change as well.

- [`Nginx::Server#add_listener` listens on the IPv6 address or the `unix:` path that it gets](../releases/v3.0.0.md#nginxserveradd_listener-listens-on-the-ipv6-address-or-the-unix-path-that-it-gets):
  look for `add_listener` in `mruby_server_context_handler_code`. An IPv6
  address and a `unix:` path work there, as with the `listen` directive. If a
  client connects to a UNIX-domain socket under the name that nginx made from
  the path, change it so that it connects to the path in the configuration.
  v2.8.3 does the same.

- [Output filters given at `http` or `server` level, or in a location, run in the locations below them](../releases/v3.0.0.md#output-filters-given-at-http-or-server-level-or-in-a-location-run-in-the-locations-below-them-835):
  find the filter directives,

  ```sh
  grep -rnE 'mruby_output_(header|body)_filter' /etc/nginx
  ```

  and, for each, the block that holds it. A filter in the `http {}` block
  now runs in every location of every server, one in a `server {}` block
  in every location of the server, and one in a `location` in its nested
  locations and its `if` blocks, unless such a level gives a filter of the
  same kind of its own. Check that the filter can run for every response
  there, such as those of static files and upstreams, and move a filter
  that should run in some locations only into those locations. On v2,
  such a filter ran in none of these locations, except that one in a
  `server {}` block ran for the requests that matched no location. To keep a
  filter out of one location below, move that location out of the block, or
  give it a filter that does nothing. The response still goes through that
  filter, so a request with a `Range` gets the whole body there:

  ```nginx
  location /doc/ {
      alias /srv/doc/;
      mruby_output_body_filter /etc/nginx/mruby/filter.rb cache;

      location /doc/raw/ {
          alias /srv/doc/raw/;
          mruby_output_body_filter_code 'nil';   # v2: no filter runs here without this line   v3.0.0: the one of /doc/ does
      }
  }
  ```

- [A location with an mruby header filter and no body filter does not read files into memory](../releases/v3.0.0.md#a-location-with-an-mruby-header-filter-and-no-body-filter-does-not-read-files-into-memory-847):
  nothing to change; the responses are the same. In a location with
  `mruby_output_header_filter` or `mruby_output_header_filter_code` and no
  mruby body filter, its own or one that it inherits, nginx no longer
  reads a file of the response, such as a static file, into the buffers of
  `output_buffers`: with `sendfile on`, it sends the file with `sendfile`
  without reading it first, as in a location without an mruby filter.
  Nothing changes with `sendfile off`, on an HTTPS connection without
  kernel TLS, or when a filter such as gzip, SSI or sub handles the
  response.
- [A HEAD response through an mruby header filter alone, or through a body filter without `Content-Length`, keeps its connection available](../releases/v3.0.0.md#a-head-response-through-an-mruby-header-filter-alone-or-through-a-body-filter-without-content-length-keeps-its-connection-available-848):
  nothing to change. After the header of a HEAD request to a location
  with an mruby header filter and no mruby body filter, and of one to a
  location with an mruby body filter whose response has no
  `Content-Length`, such as a listing of `autoindex` or a response of an
  upstream without a length, nginx no longer closes the connection: it
  keeps an otherwise reusable connection for the next request. The header that the client receives is
  the same. v2.7.12 does the same. To close a connection deliberately, configure nginx's
  keep-alive policy (`keepalive_timeout`, `keepalive_requests`).
- [A 204 or 304 response through an mruby output filter keeps its connection available](../releases/v3.0.0.md#a-204-or-304-response-through-an-mruby-output-filter-keeps-its-connection-available-849):
  nothing to change. After the header of a 204 or 304 response that
  passes an mruby header filter or body filter, such as the 304 that nginx
  answers to a GET with `If-Modified-Since` or `If-None-Match` for a
  static file, or the 204 of `return 204;`, nginx no longer closes the
  connection. The
  status and the header that the client receives are the same, and no body
  follows the header. v2.7.12 does the same. To close a connection deliberately, configure
  nginx's keep-alive policy (`keepalive_timeout`, `keepalive_requests`).
- [A location with an output body filter answers a `Range` request with the whole body that the filter makes](../releases/v3.0.0.md#a-location-with-an-output-body-filter-answers-a-range-request-with-the-whole-body-that-the-filter-makes):
  look for locations with `mruby_output_body_filter` or
  `mruby_output_body_filter_code`, their own or an inherited one, that serve
  files, cached responses or responses of an upstream of which clients ask
  for a part, such as downloads that continue, or videos. The client gets
  the whole body with 200 there, and nginx takes the whole response from the
  upstream for each such request
  ([A location with an output body filter takes the whole response from the upstream, also for a request with `Range`](../releases/v3.0.0.md#a-location-with-an-output-body-filter-takes-the-whole-response-from-the-upstream-also-for-a-request-with-range)).
  To answer with the range, serve such files
  from a location without a body filter. A Range that the configuration
  itself sends still goes to the upstream, and the filter then gets only that
  part: remove such a line where the filter hides or checks something in the
  body. v2.8.4 does the same, and v2.8.3 for files and cached responses:

  ```nginx
  location /download/ {              # no body filter, here or in a block above: 206 with the range
      alias /srv/download/;
  }

  location /pages/ {
      # not here: proxy_set_header Range $http_range;
      proxy_pass http://backend;     # the upstream sends the whole body
      mruby_output_body_filter /etc/nginx/mruby/filter.rb cache;
  }
  ```
- [A range past the end of a file gets 416 through an output header filter](../releases/v3.0.0.md#a-range-past-the-end-of-a-file-gets-416-through-an-output-header-filter):
  nothing to change, unless the code of `mruby_output_header_filter` or
  `mruby_output_header_filter_code` counts its runs, or adds a header with
  each run: it runs a second time for the 416, as it does for every error
  page of nginx. v2.8.3 does the same.
- [An output body filter runs once, on the whole body, in a location with nginx's `slice`](../releases/v3.0.0.md#an-output-body-filter-runs-once-on-the-whole-body-in-a-location-with-nginxs-slice):
  look for `slice` in locations in which an `mruby_output_body_filter*` runs,
  their own or one of a block above. A client that asks for a range after the
  first part gets 416. To answer it with the whole new body, remove the header in
  an access handler, and serve large files from a location without a body
  filter. v2.8.3 does the same:

  ```nginx
  location /files/ {
      slice 1m;
      proxy_set_header Range $slice_range;
      proxy_pass http://backend;
      mruby_output_body_filter /etc/nginx/mruby/filter.rb cache;
      # a range after the first part: 416 on v3.0.0; with this line, 200 with the whole new body
      mruby_access_handler_code 'Nginx::Request.new.headers_in.delete("Range"); Nginx.return Nginx::DECLINED';
  }
  ```
- [A range of a sliced response gets 416 when a header filter sets another status](../releases/v3.0.0.md#a-range-of-a-sliced-response-gets-416-when-a-header-filter-sets-another-status):
  nothing to change. To refuse a request in a location with `slice`, answer it in
  an access handler rather than with the status of a header filter. v2.8.4 does
  the same.
- [A status that an output header filter sets for a 101 or for `CONNECT` ends the connection to the upstream](../releases/v3.0.0.md#a-status-that-an-output-header-filter-sets-for-a-101-or-for-connect-ends-the-connection-to-the-upstream):
  read the output header filters that run in locations whose upstream can answer
  101 (`proxy_set_header Upgrade`, WebSocket), or with `tunnel_pass`, also those
  that are given in the `http` block or in a `server` block. A status from 200
  up, or an exception, ends the connection there. Check the client in an access
  handler, which runs before the upstream gets the request. v2.8.3 does the
  same:

  ```nginx
  location /ws/ {
      proxy_http_version 1.1;
      proxy_set_header Upgrade $http_upgrade;
      proxy_set_header Connection upgrade;
      proxy_pass http://backend;
      # v2: the two are connected all the same   v3.0.0: 403, and the connection closes
      mruby_output_header_filter_code 'Nginx.return Nginx::HTTP_FORBIDDEN unless Nginx::Var.new.cookie_session';
  }
  ```
- [A response through an output body filter keeps the connection when a later filter of nginx makes it chunked](../releases/v3.0.0.md#a-response-through-an-output-body-filter-keeps-the-connection-when-a-later-filter-of-nginx-makes-it-chunked):
  nothing to change. v2.8.3 does the same.
- [An image larger than `image_filter_buffer` gets 415 through an output body filter](../releases/v3.0.0.md#an-image-larger-than-image_filter_buffer-gets-415-through-an-output-body-filter):
  look for `image_filter` in locations with `mruby_output_body_filter` or
  `mruby_output_body_filter_code`. The code also runs on the HTML of the 415,
  so test the type of the response before you read the body as an image.
  v2.8.4 does the same.
- [A worker that starts after a failed reload runs the output filters of the configuration that nginx kept](../releases/v3.0.0.md#a-worker-that-starts-after-a-failed-reload-runs-the-output-filters-of-the-configuration-that-nginx-kept):
  nothing to change. v2.8.3 does the same. Up to v2.8.2, after a reload that
  failed, correct the configuration and reload again, or restart nginx.
- [`least_time header inflight` counts the time of the header in an upstream block with `mruby_upstream_keepalive`](../releases/v3.0.0.md#least_time-header-inflight-counts-the-time-of-the-header-in-an-upstream-block-with-mruby_upstream_keepalive):
  look for the `upstream {}` blocks that have both `least_time header
  inflight` and `mruby_upstream_keepalive`,

  ```sh
  grep -rnE 'least_time|mruby_upstream_keepalive' /etc/nginx
  ```

  With nginx 1.31 built with `--with-http_ssl_module`, such a block now
  counts the time to the header of each response and prefers the server
  that sends it sooner, as with nginx's own `keepalive`; v2 before v2.7.17
  sent as many requests to a server that answers after a second as to one that
  answers at once. A block that should not weigh the time of the header
  needs another method, such as `least_conn`.
- [`mruby_upstream_keepalive` does not keep an upstream connection whose request body was not fully sent](../releases/v3.0.0.md#mruby_upstream_keepalive-does-not-keep-an-upstream-connection-whose-request-body-was-not-fully-sent):
  nothing to change. When the upstream answers before nginx has sent the
  whole request body, the connection is closed instead of kept for a later
  request, as nginx's own `keepalive` does, and the next request opens a
  new connection. v2.7.17 does the same.
- [`mruby_upstream_keepalive` does not keep an upstream connection it cannot shut down in a module built without SSL](../releases/v3.0.0.md#mruby_upstream_keepalive-does-not-keep-an-upstream-connection-it-cannot-shut-down-in-a-module-built-without-ssl):
  nothing to change in a configuration. A module built with `--with-compat`
  and without `--with-http_ssl_module`, loaded into an nginx that has SSL,
  no longer keeps the connections to an `https` upstream of a block with
  `mruby_upstream_keepalive`: nginx opens one for each request and closes
  it. To reuse them, build the module with `--with-http_ssl_module`.
  v2.7.17 does the same.
- [`mruby_upstream_keepalive` keeps a connection for the location that opened it](../releases/v3.0.0.md#mruby_upstream_keepalive-keeps-a-connection-for-the-location-that-opened-it):
  look for `mruby_upstream_keepalive` in an `upstream {}` block that
  several locations use. On v2, every location uses every connection of the
  block. On v3.0.0, each uses its own, and the nginx versions that v3
  supports keep connections before this directive does, unless the block has
  `keepalive 0;`:

  ```nginx
  upstream backend {
      server 127.0.0.1:8081;
      keepalive 0;                         # nginx keeps none itself
      mruby_upstream_keepalive 16 shared;  # as on v2: for all locations of the block
  }
  ```

  Leave out `shared` when the locations differ in `proxy_ssl_certificate`,
  `proxy_ssl_verify`, `proxy_ssl_name` or `proxy_http_version`.
- [`mruby_upstream_keepalive` keeps no connection in a worker that is ending](../releases/v3.0.0.md#mruby_upstream_keepalive-keeps-no-connection-in-a-worker-that-is-ending):
  nothing to change. v2.8.4 does the same.
- [An `mruby_set` or `mruby_set_code` argument that interpolates a variable no longer ends the worker or leaves the request without a response](../releases/v3.0.0.md#an-mruby_set-or-mruby_set_code-argument-that-interpolates-a-variable-no-longer-ends-the-worker-or-leaves-the-request-without-a-response-921-923):
  nothing to change in a configuration. If you build the module on nginx
  1.31.3, 1.30.4 or 1.30.5, find the directives,

  ```sh
  grep -rnE 'mruby_set(_code)?[[:space:]]' /etc/nginx
  ```

  and look for those with arguments after `mruby_set $VARNAME
  /PATH/TO/SCRIPT.rb [cache];` or `mruby_set_code $VARNAME 'CODE';`, one
  or more of which interpolate a variable (two or more such extra
  arguments for `mruby_set`). On v2 before v2.7.19, on those versions of
  nginx, a request to such a location ended the worker or got no response,
  depending on the memory layout; with v3.0.0 it is answered. On the other
  versions of nginx the response is the same.
- [`nginx -t` refuses a configuration that defines a variable of the SSE event filter itself, such as `$mruby_event_count`](../releases/v3.0.0.md#nginx--t-refuses-a-configuration-that-defines-a-variable-of-the-sse-event-filter-itself-such-as-mruby_event_count-931):
  look for a configuration that defines `$mruby_event_count`,
  `$mruby_event_last`, `$mruby_event_first_time`, `$mruby_event_oversize`
  or `$mruby_event_end` (since v3.0.0-rc.5),

  ```sh
  grep -rnE '\$mruby_event_(count|last|first_time|oversize|end)' /etc/nginx
  ```

  with `set`, `map`, `mruby_set`, `mruby_variable` or the directive of
  another module, and rename that variable there and in the scripts that read it
  with `Nginx::Var`. `nginx -t` with the module of v3.0.0 refuses such a
  definition:

  ```
  nginx: [emerg] the duplicate "mruby_event_count" variable in /etc/nginx/nginx.conf:42
  ```

  A configuration that only reads these variables in `log_format` gets
  the values of the event filter.
- [The local start example binds to loopback and adds mock model routing](../releases/v3.0.0.md#the-local-start-example-binds-to-loopback-and-adds-mock-model-routing-672):
  nothing to change in a configuration of your own; the entry is about
  the development example in `examples/start/`. Its `compose.yaml`
  publishes port 8080 on `127.0.0.1` only (`127.0.0.1:8080:8080`), where it
  published it on all interfaces, and next to `/hello` the trial adds
  `/v1/responses`, which checks a public demonstration key and sends the
  request to one of two loopback mocks by model. Run the updated
  walkthrough of `examples/start/README.md` locally. The bundled keys are
  demonstration values, and the mock response is not LLM inference, a
  provider compatibility test or API-format conversion. Do not publish
  this trial as a service.

## Scripts

Most entries name a method that you can search for. This finds them in the
script files of a configuration (replace `/path/to/scripts` with the
directories of the files that the `*_handler` directives name):

```sh
grep -rnE 'valid_encoding\?|allbits\?|anybits\?|nobits\?|remove_const|const_missing|IPSocket|module_function|append_features|prepend_features|extend_object|singleton_method_added|\.(included|extended|prepended|inherited|method_added)\(|initialize_copy|respond_to_missing|respond_to\?|method_defined\?|method_missing|instance_methods|\.methods|iv_var|default_proc *=|FileTest|srand|Random\.new|Set\.new|Set\[|flatten_merge|\.hash([^a-z_]|$)|RuntimeError|\.server *=|upstream_server *=|SystemStackError|uri_args|post_args|remote_ip|remote_addr|request_body|\.all([^a-z?]|$)|rack\.input|HTTP::Parser' /path/to/scripts
```

A second search finds the calls whose effect on the request to an upstream or
on the response changes without an exception or a line in `error.log`:

```sh
grep -rnE '\.(uri|args|unparsed_uri|content_type) *=[^=~]|[Hh]eaders_(in|out)|Nginx\.(return|redirect|send_header|status_code|rputs|echo)|(^|[^a-z_.])run[ (]' /path/to/scripts
```

Search the inline code of the `*_code` directives in the `nginx.conf`
files the same way. The items below say what to look for where a name is
not enough, and show the change.

- [`Hash#inspect` and `Hash#to_s` use a new format](../releases/v3.0.0.md#hashinspect-and-hashto_s-use-a-new-format-561):
  look for `inspect`, `to_s`, `"#{...}"` and `sprintf` or `format` with
  `%s` where the value can be a Hash or an Array of Hashes, and for `=>` in
  the strings that a script or a test compares with.

  ```ruby
  h = {"q" => "x"}
  Nginx.rputs h.to_s               # v2: {"q"=>"x"}   v3.0.0: {"q" => "x"}
  Nginx.rputs JSON.generate(h)     # {"q":"x"} on both
  ```

- [`Float#to_s` gives up to 17 digits instead of 15](../releases/v3.0.0.md#floatto_s-gives-up-to-17-digits-instead-of-15):
  look for Floats that a script calculates and then writes into a body, a
  header, JSON, a log line or a key, and round them first:

  ```sh
  grep -rnE '\.to_f([^a-z_]|$)|Float\(|[0-9]\.[0-9]' /path/to/scripts
  ```

  ```ruby
  Nginx.rputs 0.1 + 0.2                        # v2: 0.3   v3.0.0: 0.30000000000000004
  Nginx.rputs JSON.generate("a" => 0.1 + 0.2)  # v2: {"a":0.3}   v3.0.0: {"a":0.30000000000000004}
  Nginx.rputs((0.1 + 0.2).round(2))            # 0.3 on both
  Nginx.rputs sprintf("%.2f", 0.1 + 0.2)       # 0.30 on both
  ```
- [`Set#inspect` and `Set#to_s` use a new format, and `Set#flatten_merge` is removed](../releases/v3.0.0.md#setinspect-and-setto_s-use-a-new-format-and-setflatten_merge-is-removed-561):
  the same search for a Set; `set.to_a.sort.join(",")` gives the same string
  on both versions for elements that `sort` can compare. Without `sort`, the
  order can differ (the next item). The search above also finds
  `flatten_merge`:
  `s.flatten_merge(t)` becomes `s.merge(Set.new(t).flatten)`, which gives
  on both versions the Set that `s.flatten_merge(t)` gave on v2, when `t`
  is a Set or an Array. `s.merge(t.flatten)` gives that Set only when `t`
  is a Set: for an Array `t`, `Array#flatten` flattens the Arrays inside it
  and keeps the Sets, where `flatten_merge` did the opposite:

  ```ruby
  t = [2, Set.new([3])]
  Set.new([1]).flatten_merge(t)            # v2: the Set of 1, 2 and 3   v3.0.0: NoMethodError
  Set.new([1]).merge(Set.new(t).flatten)   # the Set of 1, 2 and 3 on both
  Set.new([1]).merge(t.flatten)            # the Set of 1, 2 and a Set that holds 3, on both
  ```

- [`Set` is the one of mruby 4.1, which does not keep the order in which the elements were added](../releases/v3.0.0.md#set-is-the-one-of-mruby-41-which-does-not-keep-the-order-in-which-the-elements-were-added):
  look at what the scripts that the search finds do with `first`, `to_a`,
  `each` and `join`. Sort the elements where the order matters, or use an
  Array or the keys of a Hash. A class derived from `Set` cannot have
  instance variables on v3.0.0: write a class that holds a Set in one of its
  own.

  ```ruby
  s = Set.new(%w[web1 web2 web3 web4 web5])
  s.first          # v2: "web1"   v3.0.0: another element
  s.to_a.sort[0]   # "web1" on both
  ```

- [A Set with more than 224 Strings gives them in another order each time nginx starts or reloads](../releases/v3.0.0.md#a-set-with-more-than-224-strings-gives-them-in-another-order-each-time-nginx-starts-or-reloads):
  this holds for numbers, Symbols, Arrays, Structs and Hashes as well. Sort the
  elements where their order matters, as in `set.to_a.sort.join(",")`. For the
  order in which they were added, use an Array or the keys of a Hash.

- [A key with a String is no longer found by a key with an object that stands for that String](../releases/v3.0.0.md#a-key-with-a-string-is-no-longer-found-by-a-key-with-an-object-that-stands-for-that-string):
  nothing to change for keys that hold only Strings, numbers and other
  built-in values. Where a class of yours defines `hash` and `eql?` so that
  its objects are equal to Strings, put the same kind of value in all the
  keys, for example `table[[name.downcase]]`. v2.8.3 does the same.

- [The message of `NoMethodError` names the class of the receiver](../releases/v3.0.0.md#the-message-of-nomethoderror-names-the-class-of-the-receiver-561):
  look for `message` next to `rescue NoMethodError`, and for
  `undefined method` in scripts.

  ```ruby
  e.message == "undefined method 'foo'"   # v2: true   v3.0.0: false (the message goes on with " for NilClass")
  ```

  Rescue `NoMethodError` itself instead of comparing the message.
- [`private` and `protected` are enforced](../releases/v3.0.0.md#private-and-protected-are-enforced-561-678):
  look for calls, with a receiver other than `self`, of `initialize`,
  `initialize_copy`, `respond_to_missing?` and `method_missing`, of methods
  defined with `def` at the top level, of `Kernel` methods such as `raise`,
  `sprintf` and `puts`, and of methods below `private` or `protected`. In
  handler code, a method defined with `def` at the top level stays public,
  and calls of it with a receiver need no change
  ([the proposal for #502](../proposals/archive/handler-code-frame.md#14-what-handler-code-shares-today),
  section 1.4). Calls on `Kernel` itself, such as `Kernel.Integer(x)`,
  work on both versions; a `Kernel` method called on another object, such
  as `1.Integer("3")`, raises. A `protected` method can be called with a
  receiver of the same class from a method of that class, as in CRuby. The
  search above finds `instance_methods` and `methods`,
  which leave private methods out. Checking `respond_to?` before such a call
  does not help: it returns `true` for a private method.

  ```ruby
  class Router
    def call(r)
      pick(r)                  # no receiver: works on both
    end

    private

    def pick(r)
      r.uri
    end
  end

  Router.new.pick(r)           # v2: works   v3.0.0: NoMethodError
  Router.new.send(:pick, r)    # works on both

  1.Integer("3")               # v2: 3   v3.0.0: NoMethodError (private method 'Integer' called for Integer)
  Kernel.Integer("3")          # 3 on both
  Integer("3")                 # 3 on both
  ```

- [`Module#remove_const`, `#private`, `#public`, `#protected`, `#module_function` and the hooks are private](../releases/v3.0.0.md#moduleremove_const-private-public-protected-module_function-and-the-hooks-are-private-561):
  the search above finds most of them; look also for `.private(`,
  `.public(` and `.protected(` called on a class or module. For example,
  `Foo.remove_const(:X)` becomes `Foo.send(:remove_const, :X)`.
- [Overrides of `append_features`, `prepend_features` and `extend_object` are not called](../releases/v3.0.0.md#overrides-of-append_features-prepend_features-and-extend_object-are-not-called-561):
  the search above finds them.

  ```ruby
  module Plugin
    def self.append_features(base)   # v3.0.0: never called, and no error
      base.extend(ClassMethods)
      super
    end
  end

  module Plugin
    def self.included(base)          # called on both
      base.extend(ClassMethods)
    end
  end
  ```

- [`allbits?`, `anybits?` and `nobits?` are methods of `Integer` only](../releases/v3.0.0.md#allbits-anybits-and-nobits-are-methods-of-integer-only-561):
  the search above finds them; `x.allbits?(1)` on a Float becomes
  `x.to_i.allbits?(1)`.
- [`FileTest` is a module](../releases/v3.0.0.md#filetest-is-a-module-561):
  the search above finds `FileTest`; only uses other than calls of its
  methods (`FileTest.exist?` and so on) need a change.
- [Assigning a constant in a method body is a `SyntaxError`](../releases/v3.0.0.md#assigning-a-constant-in-a-method-body-is-a-syntaxerror-561):
  compiling the scripts finds it (see [Checking the result](#checking-the-result)).

  ```ruby syntax-error
  def setup
    Table = {}                       # v3.0.0: SyntaxError when the script is compiled
    Object.const_set(:Table, {})     # works on both
  end
  ```

- [Some Ruby code that v2 accepts is a syntax error, and nginx does not start with it](../releases/v3.0.0.md#some-ruby-code-that-v2-accepts-is-a-syntax-error-and-nginx-does-not-start-with-it):
  compiling the scripts finds it as well. The entry has a table of the code
  with its messages, and what to write in its place. The one to look for
  first is `next` to end a handler:

  ```ruby
  begin
    user = JSON.parse(Nginx::Request.new.body.to_s)
  rescue JSON::ParserError
    Nginx.return Nginx::HTTP_BAD_REQUEST
    return              # ends the handler on both; with "next" here, v3.0.0: syntax error, Invalid next
  end
  ```

- [Methods of String, Array and other classes give the results of mruby 4.1](../releases/v3.0.0.md#methods-of-string-array-and-other-classes-give-the-results-of-mruby-41):
  the entry has the table of the results. This finds most of the calls:

  ```sh
  grep -rnE '\(\?<[a-z_]|%["'\'']|\.(chars|l?strip!?|dump|inspect|step)([^a-z_]|$)|\.sort!? *(\{|do)|Kernel\.(puts|print|p)([^a-z_]|$)|Complex|(^|[^a-z_.])it([^a-z_]|$)' /path/to/scripts
  ```

  ```ruby
  sprintf("%d%", 50)                           # v2: 50%   v3.0.0: ArgumentError
  sprintf("%d%%", 50)                          # 50% on both
  "\u3042b".chars.size                         # v2: 2, the characters   v3.0.0: 4, the bytes
  "\u3042b".split("").size                     # 2 on both
  list.sort { |a, b| a[0] <=> b[0] }           # equal elements: v2: in their order   v3.0.0: in any order
  m = /(?<year>\d+)-(?<month>\d+)/.match(day)  # m[:year] on both; after /(?<year>\d+)/ =~ day, year is nil on v3.0.0
  ```
- [A constant is looked up for the class of the method that reads it, also after `remove_const` and with `const_missing`](../releases/v3.0.0.md#a-constant-is-looked-up-for-the-class-of-the-method-that-reads-it-also-after-remove_const-and-with-const_missing):
  the search above finds `const_missing`. It is called for each read of a
  constant that is not defined, as on v2 up to v2.7.22. When it takes long,
  set the constant in it, and the later reads find it:

  ```ruby
  def self.const_missing(name)
    const_set(name, load_table(name))   # called once for each name on both
  end
  ```

  Nothing else to change: a method reads the constants of its own class. v2.8.3
  does the same.

- [`"#@ivar"`, `"#@@cvar"` and `"#$global"` in a string interpolate the variable](../releases/v3.0.0.md#ivar-cvar-and-global-in-a-string-interpolate-the-variable-678):
  look for `#@` and `#$` in double-quoted strings, heredocs, backquoted
  commands and regular expressions. The search also finds comments; read each
  line that it finds:

  ```sh
  grep -rnE '#[@$]' /path/to/scripts
  ```

  ```ruby
  @id = 7
  Nginx.rputs "Ticket #@id"     # v2: Ticket #@id   v3.0.0: Ticket 7
  Nginx.rputs "Ticket \#@id"    # Ticket #@id on both
  Nginx.rputs 'Ticket #@id'     # Ticket #@id on both
  line =~ /^\#$/                # a line with only a "#" on both; with /^#$/, v3.0.0: syntax error
  ```

- [The match variables `$1`, `$&` and the like are read from `$~`](../releases/v3.0.0.md#the-match-variables-1--and-the-like-are-read-from--678-1001):
  look for assignments to `$~`, for `$10` and above, and for the blocks of
  `String#gsub`, `#gsub!` and `#scan` that read `$1`, `$&` or `$+`. A script
  that only reads the variables after a match needs no change. v2.8.3 does the
  same as v3.0.0; `v2` in this example is v2.7:

  ```sh
  grep -rnE '\$~ *=[^=~]|\$[1-9][0-9]|\.(gsub!?|scan)\b' /path/to/scripts
  ```

  ```ruby
  "ab" =~ /(b)/
  $~ = nil
  Nginx.rputs $1.inspect     # v2: "b"   v3.0.0: nil

  # v2: "1a1a", the groups of the first match   v3.0.0: "1a2b"
  Nginx.rputs "a1b2".gsub(/([a-z])(\d)/) { $2 + $1 }
  ```

  In such a block, read the groups into variables before you call a method
  that matches something itself: its match replaces `$1` and the others, as
  with v2.
  [The entry](../releases/v3.0.0.md#the-match-variables-1--and-the-like-are-read-from--678-1001)
  has the details, and what `$~.begin` and `$~.end` give for a group that
  took no part in the match.

- [`$~` in the block of `String#gsub` and `#scan` has the groups of its own match](../releases/v3.0.0.md#-in-the-block-of-stringgsub-and-scan-has-the-groups-of-its-own-match):
  look for `$~` and `Regexp.last_match` in the blocks of `String#gsub`,
  `#gsub!` and `#scan`. They are those of the match that the block is called
  for, and a `$~` that the block keeps goes on to have its groups. A block that
  needs the groups of the first match keeps them in a variable. v2.8.3 does
  the same:

  ```ruby
  # up to v2.8.2: "1a1a"   v2.8.3 and v3.0.0: "1a2b"
  Nginx.rputs "a1b2".gsub(/([a-z])(\d)/) { $~[2] + $~[1] }
  ```

- [`String#scan` finds the matches of the empty text that it missed after a multibyte character](../releases/v3.0.0.md#stringscan-finds-the-matches-of-the-empty-text-that-it-missed-after-a-multibyte-character):
  nothing to change for most scripts. A script that counts matches of the
  empty text, or compares them with a stored value, gets the right number.
  v2.8.3 does the same.

- [`MatchData#post_match` and `#pre_match` are `nil` after a match that did not happen](../releases/v3.0.0.md#matchdatapost_match-and-pre_match-are-nil-after-a-match-that-did-not-happen):
  nothing to change, unless a script reads one of them after a
  `String#split` whose regular expression did not match: it gets `nil` there.
  v2.8.3 does the same.
- [A backref in the replacement of `String#sub` and `#gsub` is the group that matched](../releases/v3.0.0.md#a-backref-in-the-replacement-of-stringsub-and-gsub-is-the-group-that-matched):
  nothing to change. `\1` and `\k<name>` in the replacement of `String#sub`
  and `#gsub` give the group that matched. v2.8.3 does the same.

- [In a build with mruby-encoding or `MRB_UTF8_STRING`, `String#sub` and `#gsub` with a Hash replace the text that matched by its own value](../releases/v3.0.0.md#in-a-build-with-mruby-encoding-or-mrb_utf8_string-stringsub-and-gsub-with-a-hash-replace-the-text-that-matched-by-its-own-value):
  nothing to change. The default build is not affected. v2.8.4 does the same.
- [In a build with mruby-encoding or `MRB_UTF8_STRING`, more methods of String count characters](../releases/v3.0.0.md#in-a-build-with-mruby-encoding-or-mrb_utf8_string-more-methods-of-string-count-characters):
  nothing to change for most scripts, and the default build is not affected. In such
  a build, the width and the precision of `%s` in `sprintf` are numbers of
  characters. Where a script means bytes, pad or cut the text with `bytesize` and
  `byteslice`.
- [`String#gsub` raises `TypeError` for every pattern that is neither a String nor a regular expression](../releases/v3.0.0.md#stringgsub-raises-typeerror-for-every-pattern-that-is-neither-a-string-nor-a-regular-expression):
  look for a `#gsub` whose pattern can be `nil` or a number, in code that rescues
  `NoMethodError`. Rescue `TypeError`, or check the pattern before the call.

- [The last match and `$?` belong to the run of a handler](../releases/v3.0.0.md#the-last-match-and--belong-to-the-run-of-a-handler):
  look for handlers that read `$~`, `$1`, `$&`, `Regexp.last_match` or `$?`
  without a match or a child process of their own, such as a content handler
  that reads the `$1` of an `mruby_set` handler. Pass the text with
  [`Nginx::Request#store`](../class_and_method/README.md#nginxrequeststore---hash)
  or an nginx variable. Since v2.8.0, a handler of v2 does not get the values of
  another request either, but it still gets those of the earlier handlers of its
  own request.
- [An `Array`, a `Hash` or a `Struct` that holds itself can be compared](../releases/v3.0.0.md#an-array-a-hash-or-a-struct-that-holds-itself-can-be-compared-678):
  the search above finds `SystemStackError`. Only a script that rescues it
  around such a comparison needs a change. v2.8.3 does the same.
- [Float values have no bit operations](../releases/v3.0.0.md#float-values-have-no-bit-operations-561):
  look for `<<`, `>>`, `&`, `|`, `^` and `~` applied to a value that can be
  a Float: the result of `to_f`, of `Float()` or of arithmetic with a
  Float. The entry says how to get the number that v2 gave.

  ```ruby
  x = 1.5
  x << 1                # v2: 3   v3.0.0: NoMethodError
  (x * 2).to_i          # 3, the number of v2 for x << 1
  x.to_i << 1           # 2, another number
  ```

- [`String#valid_encoding?` is not in the default build](../releases/v3.0.0.md#stringvalid_encoding-is-not-in-the-default-build-561):
  the search above finds it. With the default `build_config.rb` of v2 the
  method returned `true` for every string, so a check like this one never
  rejected a request and can be removed:

  ```ruby
  Nginx.return Nginx::HTTP_BAD_REQUEST unless s.valid_encoding?
  ```

- [A seeded `Random` gives other numbers](../releases/v3.0.0.md#a-seeded-random-gives-other-numbers-561):
  the search above finds `srand` and `Random.new`; look also for tests that
  expect the numbers of a seeded generator.
- [`hash` of a String, a number or an Array is another number than in v2.7.22](../releases/v3.0.0.md#hash-of-a-string-a-number-or-an-array-is-another-number-than-in-v2722-561):
  the search above finds `.hash`. When you upgrade from v2.7.22 or earlier,
  look at a script that picks a server with `key.hash % n` or stores the
  number: a key can go to another server, once. v2.8.0 and the later versions
  of v2 have the numbers of v3.0.0. For a number that stays the same in every
  version, use `Digest::MD5.hexdigest(key)[0, 8].hex % n`.
- [`Hash#default_proc=` raises `TypeError` for an object that is not a Proc](../releases/v3.0.0.md#hashdefault_proc-raises-typeerror-for-an-object-that-is-not-a-proc-561):
  the search above finds it; pass a Proc, for example
  `h.default_proc = proc { |hash, key| hash[key] = [] }`.
- [`yield` with keyword arguments to a block with keyword parameters works](../releases/v3.0.0.md#yield-with-keyword-arguments-to-a-block-with-keyword-parameters-works-561):
  nothing to change; a `rescue ArgumentError` that was there for this case
  is no longer reached. v2.8.3 does the same.
- [A `return` inside a block or a `for` body of handler code ends the code](../releases/v3.0.0.md#a-return-inside-a-block-or-a-for-body-of-handler-code-ends-the-code-561):
  nothing to change in the scripts. A `return` inside a block or the body
  of `for` at the top level of handler code no longer raises
  `LocalJumpError`: the handler answers with the response that its code set
  before the `return`, where v2 answered 500 (v2.7.0 answered 200 with the
  output that a content handler had written before it). Log alerts on
  `unexpected return (LocalJumpError)` no longer fire for it. v2.8.3 does the
  same.
- [A handler goes on after `instance_eval` or `instance_exec` on an Integer, a Float or a Symbol](../releases/v3.0.0.md#a-handler-goes-on-after-instance_eval-or-instance_exec-on-an-integer-a-float-or-a-symbol):
  nothing to change: the code after the block runs. v2.8.3 does the same.
- [A content handler that ends without output answers 200 with an empty body instead of 500](../releases/v3.0.0.md#a-content-handler-that-ends-without-output-answers-200-with-an-empty-body-instead-of-500-574):
  look at the `mruby_content_handler` and `mruby_content_handler_code`
  handlers that can end without writing a body: a handler that writes only
  when a condition holds, one that passes a value that can be `""` or
  `nil` to `Nginx.rputs`, one that only sets response headers, and one
  that ends with `Nginx.return Nginx::HTTP_OK` or another status from 200
  to 299 other than 201 and 204. On v3.0.0 they answer that status (200
  when none is set) with `Content-Length: 0`; on v2.7.1 they answered 500.
  A handler that relied on the 500 sets the status that it means:

  ```ruby
  body = Nginx::Request.new.headers_in["X-Answer"].to_s
  Nginx.rputs body                       # body "": v2.7.1 answers 500   v3.0.0 answers 200 with Content-Length: 0

  if body.empty?
    Nginx.return Nginx::HTTP_NOT_FOUND   # 404 on both
  else
    Nginx.rputs body
  end
  ```

- [An output body filter that ends with an empty body sends the response instead of closing the connection](../releases/v3.0.0.md#an-output-body-filter-that-ends-with-an-empty-body-sends-the-response-instead-of-closing-the-connection-574):
  nothing to change. A body filter that sets `""` with
  `Nginx::Filter#body=` or `#output`, or leaves the body of a response
  without a body empty, sends the status with `Content-Length: 0`, where
  v2.7.2 and earlier closed the connection without a byte; v2.7.3 sends it
  as well.
- [An mruby body filter no longer runs a second time on the empty buffer at the end of a proxied response](../releases/v3.0.0.md#an-mruby-body-filter-no-longer-runs-a-second-time-on-the-empty-buffer-at-the-end-of-a-proxied-response):
  nothing to change. In a location with an mruby body filter that writes
  something for an empty body, served from an upstream whose
  `Content-Length` is known, after an earlier handler wrote output with
  `Nginx.rputs` or `Nginx.echo` and declined, the filter no longer runs a
  second time on the empty buffer at the end of the response, so no bytes
  follow the response. A guard such as `unless f.body.empty?` can stay or
  go. v2.7.15 does the same.
- [The status that an output filter sets goes out for a proxied response too](../releases/v3.0.0.md#the-status-that-an-output-filter-sets-goes-out-for-a-proxied-response-too):
  look for `Nginx.return`, `Nginx.send_header`, `Nginx.status_code=` and
  `Nginx.redirect` in the output header and body filters of locations with
  `proxy_pass`, `fastcgi_pass` and the like. Up to v2.8.2, an HTTP/1.1 client
  got the status of the upstream whatever the filter set; on v3.0.0, it gets
  the one of the filter. v2.8.3 does the same, except that
  `Nginx.return Nginx::DECLINED` after the status takes it back there: a filter
  that calls `Nginx.return 403` for some responses and `Nginx::DECLINED` at its
  end sends 200 on v2.8.3 and 403 on v3.0.0.
- [The response does not go out when the code of an output filter raises](../releases/v3.0.0.md#the-response-does-not-go-out-when-the-code-of-an-output-filter-raises):
  look in `error.log` of v2 for the lines `mrb_run failed` of output header
  and body filters, and in their code for what can raise. After an exception
  that the code does not rescue, v2 sends the response as it was, with its
  headers and its body, and v3.0.0 sends 500 without them. That includes the
  methods that raise in a filter on v3.0.0 only, such as `Nginx.rputs` in a
  header filter (the table below), and `Nginx::Filter#body` for a body of
  10 MB or more, so a large download through a body filter gets 500. The body is
  empty in the filter for the response to HEAD of an upstream, so a filter
  that calls `JSON.parse` on it answers a health check with HEAD with 500:
  test `f.body.empty?` first. A filter of the `server` block also runs on
  nginx's own pages, such as a 404 or a 502, whose body is HTML. A filter that
  only adds something rescues the exception to let the response go on:

  ```ruby
  # mruby_output_body_filter_code
  f = Nginx::Filter.new
  begin
    f.body = f.body.gsub("http://", "https://")
  rescue ArgumentError   # a body of 10 MB or more goes on as it came; without the rescue: v2: the body as it was   v3.0.0: 500 without it
  end
  ```

  Files that can have 10 MB or more can also go to a location without a
  body filter. An `error_page` for 500 gives the page that the client gets.
- [An output body filter sees an empty body for HEAD, 204 and 304 responses of an upstream](../releases/v3.0.0.md#an-output-body-filter-sees-an-empty-body-for-head-204-and-304-responses-of-an-upstream):
  look for output body filters in front of an upstream. For the response to
  HEAD, a 204 and a 304, `Nginx::Filter#body` is an empty String there, where
  v2 gave NUL bytes, so a filter that needs a body tests for one. When the
  filter sets the body, the response to HEAD has no `Content-Length`: a
  client or a check that reads it from there sends a GET, or asks a location
  without the filter. v2.8.3 does the same:

  ```ruby
  # mruby_output_body_filter_code
  f = Nginx::Filter.new
  f.body = "[" + f.body + "]" unless f.body.empty?   # nothing to change in the response to HEAD, a 204 or a 304
  ```
- [An output body filter does not run on a FastCGI response that ends before its `Content-Length`](../releases/v3.0.0.md#an-output-body-filter-does-not-run-on-a-fastcgi-response-that-ends-before-its-content-length):
  look for `upstream prematurely closed FastCGI` and `the response of the
  upstream ended after` in `error.log`, and correct an application that sets a
  wrong `Content-Length`. In a location with `fastcgi_cache`, put
  `$request_method` into `fastcgi_cache_key`. v2.8.3 does the same.
- [The accessors of `Nginx::Var` become methods of `Nginx::Var` at their first use in a worker](../releases/v3.0.0.md#the-accessors-of-nginxvar-become-methods-of-nginxvar-at-their-first-use-in-a-worker-610):
  the search above finds `respond_to?`, `method_defined?`, `instance_methods`
  and `methods`; look at the ones on an `Nginx::Var` or on `Nginx::Var`
  itself. Their answer for a variable now depends on whether the worker has
  served an access of the name before. Use `exist?` instead:

  ```ruby
  v = Nginx::Var.new
  v.respond_to?(:request_method)   # v2: false   v3.0.0: true after the first v.request_method in the worker
  v.exist?("request_method")       # true on both
  ```

  Also look for methods that the scripts define on `Object` or `Kernel`,
  for example with a `def` at the top level of handler code, whose name is
  also the name of a variable that a script reads with `v.NAME`. Once the
  accessor exists in a worker, `v.NAME` reads the variable instead of
  calling such a method. Rename the method. The search also finds
  `method_missing`: a script that wraps `Nginx::Var#method_missing`, for
  example with a module prepended to `Nginx::Var` whose `method_missing`
  calls `super`, sees only the first access of a name that gets an
  accessor. Move what the wrapper does to the code that reads the variable.
- [`Nginx::Connection`, `Nginx::Server` and `Nginx::Request` read their variables without calling `Nginx::Var`](../releases/v3.0.0.md#nginxconnection-nginxserver-and-nginxrequest-read-their-variables-without-calling-nginxvar-610):
  look for methods that a script defines on `Nginx::Var` (`class Nginx::Var`,
  `Nginx::Var.class_eval`, `define_method`) and for `iv_var`, which the search
  above finds. A method of `Nginx::Var` no longer changes what
  `Nginx::Connection#remote_ip` and the other methods of the entry return;
  define the method on their class instead, in `mruby_init_code`, which
  runs once when nginx reads the configuration. Handler code runs on every
  request in the same `mrb_state`, so there the second `alias_method` would
  make `nginx_remote_ip` a copy of the new `remote_ip`, which then calls
  itself:

  ```nginx
  mruby_init_code '
      class Nginx::Connection
        alias_method :nginx_remote_ip, :remote_ip
        def remote_ip
          nginx_remote_ip.delete_prefix("::ffff:")   # works on both; an IPv4 address without the IPv6 prefix
        end
      end
  ';
  ```

  Do not return the value of a request header such as `X-Real-IP` from
  `remote_ip`: any client can send it. To get the address that a proxy in
  front reports, name that proxy in `set_real_ip_from` and the header in
  `real_ip_header` of nginx's realip module.

- [`Dir` comes from mruby's core gem, and a closed `Dir` raises `IOError` instead of `RuntimeError`](../releases/v3.0.0.md#dir-comes-from-mrubys-core-gem-and-a-closed-dir-raises-ioerror-instead-of-runtimeerror-559):
  the search above finds `RuntimeError`; look at the ones that rescue an
  exception of a `Dir` that can be closed, or of `Dir.open` with a block
  that closes the `Dir`. v2.8.3 raises `IOError` as well.

  ```ruby
  d = Dir.open(path)
  d.close
  begin
    d.read
  rescue RuntimeError            # v2.7: rescued   v2.8.3 and v3.0.0: not rescued (IOError)
  end
  begin
    d.read
  rescue IOError, RuntimeError   # rescued on both
  end
  ```

- [`ENV` comes from mruby's core gem: `ENV.to_hash` is gone, and `ENV` is `Enumerable`](../releases/v3.0.0.md#env-comes-from-mrubys-core-gem-envto_hash-is-gone-and-env-is-enumerable-766),
  [`Process` comes from mruby's core gem: `Process.fork`, `Kernel#fork` and `Kernel#system` are gone](../releases/v3.0.0.md#process-comes-from-mrubys-core-gem-processfork-kernelfork-and-kernelsystem-are-gone-766),
  [`exit` in a handler raises `SystemExit` instead of ending the worker process](../releases/v3.0.0.md#exit-in-a-handler-raises-systemexit-instead-of-ending-the-worker-process-766),
  [`sleep` without an argument raises `ArgumentError`](../releases/v3.0.0.md#sleep-without-an-argument-raises-argumenterror-766)
  and
  [The default build leaves out `Vedis` and `Cache` (mruby-vedis and mruby-localmemcache)](../releases/v3.0.0.md#the-default-build-leaves-out-vedis-and-cache-mruby-vedis-and-mruby-localmemcache-766):
  this finds the calls that change:

  ```sh
  grep -rnE 'to_hash|fork|system|to_int|Status\.new|exit!|(^|[^_.])exit|sleep *($|[;)}])|Vedis|Cache([^a-z]|$)' /path/to/scripts
  ```

  ```ruby
  ENV.to_hash               # v3.0.0: NoMethodError
  ENV.to_h                  # v2.8.3 and v3.0.0: the Hash   v2.7: NoMethodError
  ENV.keys.each_with_object({}) { |k, h| h[k] = ENV[k] }   # the Hash on both
  exit                      # v2: ends the worker process   v3.0.0: SystemExit, the handler answers 500
  Nginx.return Nginx::HTTP_SERVICE_UNAVAILABLE              # 503 on both; the code then runs to its end
  sleep                     # v2: waits until a signal comes   v3.0.0: ArgumentError
  ```

  Start other processes outside nginx instead of `fork` and `system`. Keep the
  counters and other small values that all workers shared in a `Cache` in a
  zone of [`mruby_shared_dict`](../directives/README.md#mruby_shared_dict),
  whose entries are lost when nginx stops:

  ```nginx
  mruby_shared_dict stats 1m;    # in the http block

  # v2: c = Cache.new(:namespace => "stats"); s = Nginx::Var.new.status; c[s] = (c[s].to_i + 1).to_s
  mruby_log_handler_code 'Nginx::SharedDict["stats"].incr Nginx::Var.new.status.to_s';
  ```

  Keep other data of `Vedis` and `Cache` in Redis or in a store of your own,
  or uncomment the gem's line in `build_config.rb`. The gem of `Vedis` now
  reads a key as it is written
  ([the release notes of v2.8.3](https://github.com/matsumotory/ngx_mruby/blob/v2.x/docs/releases/v2.8.3.md)):
  write `v["10.0.0.1"]` in place of `v["'10.0.0.1'"]`. With the quotes it
  finds nothing and raises no error.

- [`Digest` and `SecureRandom` come from gems of ngx_mruby that need OpenSSL 3.0 or later](../releases/v3.0.0.md#digest-and-securerandom-come-from-gems-of-ngx_mruby-that-need-openssl-30-or-later-771):
  this finds the calls whose result changes; look at the `dup` and `clone`
  of digest objects, the HMAC objects whose `digest` or `hexdigest` is
  called more than once, and the `urlsafe_base64` calls with an argument.

  ```sh
  grep -rnE 'Digest::|\.dup|\.clone|urlsafe_base64|random_bytes' /path/to/scripts
  ```

  ```ruby
  d = Digest::SHA256.new.update("ab")
  d.dup.update("c").hexdigest   # v2: the SHA-256 of "c"   v3.0.0: the SHA-256 of "abc"
  Digest::SHA256.new.update("c").hexdigest   # the SHA-256 of "c" on both
  SecureRandom.urlsafe_base64(32).size       # v2: 22   v3.0.0: 43
  SecureRandom.urlsafe_base64.size           # 22 on both
  ```

- [`StringIO` reads characters, `StringIO.open` returns an open object, and the methods check their arguments](../releases/v3.0.0.md#stringio-reads-characters-stringioopen-returns-an-open-object-and-the-methods-check-their-arguments-1075):
  this finds the scripts to check. A v2 build made since 2026-12-16 already
  has the new behavior.

  ```sh
  grep -rnE 'StringIO|rack\.input' /path/to/scripts
  ```

  ```ruby
  io = StringIO.new("\u3042b")
  io.getc        # before: the first byte of the character   v3.0.0: the character
  io.read(1)     # one byte on both
  StringIO.open("ab") { |s| s.read }   # before: a closed StringIO   v3.0.0: "ab"
  StringIO.new(text, "w")    # before: keeps the content of text   v3.0.0: empties it
  StringIO.new(text, "r+")   # keeps the content on both
  ```

- [`StringIO` raises for the limit 0 of `each` and `readlines`, for a limit that is not a number or too large, and for `eof?` of an object that is not open for reading](../releases/v3.0.0.md#stringio-raises-for-the-limit-0-of-each-and-readlines-for-a-limit-that-is-not-a-number-or-too-large-and-for-eof-of-an-object-that-is-not-open-for-reading):
  look for `each`, `each_line`, `readlines` and `gets` with a limit in the
  scripts of the search above. Check a limit that comes from a request before
  the call: 0 raises `ArgumentError`, and a number that is too large raises
  `RangeError`. v2.8.4 does the same:

  ```ruby
  n = params["n"].to_i
  return [400, {}, []] unless (1..4096).include?(n)     # in the method call of the application
  env["rack.input"].each(n) { |part| digest << part }   # 0: no end up to v2.8.3   v3.0.0: ArgumentError
  ```

- [`IPSocket.pton` raises `ArgumentError` for an address that contains a NUL](../releases/v3.0.0.md#ipsocketpton-raises-argumenterror-for-an-address-that-contains-a-nul):
  the search above finds `IPSocket.pton`. Where the value can contain a NUL,
  rescue the `ArgumentError` that the method already raises for other text
  that is not an address. v2.8.3 does the same.

- [`String#to_f` and `Float` read all the characters of a long number](../releases/v3.0.0.md#stringto_f-and-float-read-all-the-characters-of-a-long-number):
  look for `to_f` and `Float(`. Strings of fewer than 80 characters give the
  numbers that they gave. After the check of a number of a request, pass on
  the number, for example as `amount.to_s`, and not the String. v2.8.3 does
  the same.

- [`Float("0")` gives 0.0](../releases/v3.0.0.md#float0-gives-00):
  nothing to change. v2.8.3 does the same. A script that refuses a zero
  because of the exception compares the number with 0 instead.

- [`Time.gm` of some years before the year -99 gives the right day](../releases/v3.0.0.md#timegm-of-some-years-before-the-year--99-gives-the-right-day):
  nothing to change. v2.8.3 does the same.

- [`Nginx::Upstream#server=` and `Nginx::Stream::Connection#upstream_server=` raise `ArgumentError` for a string that cannot be a server](../releases/v3.0.0.md#nginxupstreamserver-and-nginxstreamconnectionupstream_server-raise-argumenterror-for-a-string-that-cannot-be-a-server-680):
  the search above finds both setters and `RuntimeError`; look at the ones
  that rescue an exception of a setter.

  ```ruby
  u = Nginx::Upstream.new "backend"
  begin
    u.server = "192.0.2.1:notaport"
  rescue RuntimeError                # v2: rescued   v3.0.0: not rescued (ArgumentError)
  end
  begin
    u.server = "192.0.2.1:notaport"
  rescue ArgumentError, RuntimeError # rescued on both
  end
  ```

- [`Nginx::Upstream#server=` raises `ArgumentError` for a host name instead of resolving it](../releases/v3.0.0.md#nginxupstreamserver-raises-argumenterror-for-a-host-name-instead-of-resolving-it-680):
  the search above finds the setter; look at what the script gives it, also
  when the script reads the value from a request or a file.

  ```ruby
  u.server = "localhost:8080"        # v2: resolved while the worker waits   v3.0.0: ArgumentError
  u.server = "127.0.0.1:8080"        # works on both
  ```

  Write an IPv4 address as four decimal numbers: `127.1` raises as well. For
  a name that does not change while nginx runs, write it in the `server` line
  of the `upstream {}` block and do not call the setter. nginx uses all the
  addresses of such a name: when it has more than one, `Nginx::Upstream.new`
  raises `RuntimeError` for that upstream, so remove that call too, or write an
  IP address in the `server` line. A name that does not resolve stops nginx at
  start.

  For a name that depends on the request, set a variable in place of calling
  the setter. nginx resolves it with `resolver` and does not hold up the
  worker. Check the value before you set it, because nginx connects to the
  server that it names:

  ```nginx
  server {
      resolver 192.0.2.53;    # the address of your DNS server
      set $app_server "";     # in the server block, so that it runs before the handler

      location / {
          mruby_rewrite_handler_code '
              server = Userdata.new("redis_data_key").redis.get("backend:" + Nginx::Request.new.hostname).to_s
              if server =~ /\A[0-9A-Za-z.-]+:\d+\z/
                Nginx::Var.new.app_server = server    # v2: u.server = server
                Nginx.return Nginx::DECLINED
              else
                Nginx.return Nginx::HTTP_BAD_GATEWAY
              end
          ';
          proxy_set_header Host $host;                # without this line, the upstream gets the name in $app_server
          proxy_pass http://$app_server;
      }
  }
  ```

- [`Nginx::Upstream#server=` and `Nginx::Stream::Connection#upstream_server=` set the server of the request or session that calls them](../releases/v3.0.0.md#nginxupstreamserver-and-nginxstreamconnectionupstream_server-set-the-server-of-the-request-or-session-that-calls-them):
  the search above finds both setters; look at the handlers that choose the
  server by the request or the session, and call the setter only for some of
  them. The others go to the server that the worker set last, on both v2 and
  v3.0.0, so set the server for them as well. A handler that sets the server
  for every request needs no change. v2.8.3 does the same:

  ```ruby
  servers = { "a.example.com" => "192.0.2.1:80", "b.example.com" => "192.0.2.2:80" }
  u = Nginx::Upstream.new "backend"
  u.server = servers[Nginx::Request.new.hostname] || "192.0.2.3:80"   # a server for every request
  ```
- [In an upstream with a `zone`, `Nginx::Upstream#server` and `Nginx::Stream::Connection#upstream_server` return the server that the upstream has when they are called](../releases/v3.0.0.md#in-an-upstream-with-a-zone-nginxupstreamserver-and-nginxstreamconnectionupstream_server-return-the-server-that-the-upstream-has-when-they-are-called):
  look for handlers that create an `Nginx::Upstream` or
  `Nginx::Stream::Connection` object for an upstream with `zone` and
  `resolve`, wait, and then read `server` or `upstream_server`. On v3.0.0,
  they get the server that the upstream has at that time, or `nil` while the
  name does not resolve. v2.8.3 does the same:

  ```ruby
  u = Nginx::Upstream.new "backend"
  Nginx::Async.sleep 100
  server = u.server          # nil while the upstream has no server
  Nginx.return Nginx::HTTP_SERVICE_UNAVAILABLE if server.nil?
  ```

- [The default build leaves out the auto-ssl mrbgem and the classes that came with it](../releases/v3.0.0.md#the-default-build-leaves-out-the-auto-ssl-mrbgem-and-the-classes-that-came-with-it-556):
  this finds the constants and the two `Dir` methods that the default
  build no longer has:

  ```sh
  grep -rnE 'Nginx::SSL::ACME|Acme|HttpRequest|OpenSSL|PolarSSL|SimpleHttp|(^|[^:])HTTP::|Base64|Forwardable|FORWARDABLE|Tempfile|tmpdir' /path/to/scripts
  ```

  `Base64`, `Dir.tmpdir` and `Dir.mktmpdir` have replacements in the
  default build:

  ```ruby
  Base64.encode(s)          # v3.0.0: NameError (uninitialized constant Base64)
  [s].pack('m0')            # the same string on both
  Base64.decode(b)          # v3.0.0: NameError
  b.unpack1('m')            # the same string on both
  Dir.tmpdir                # v3.0.0: NoMethodError
  ENV['TMPDIR'] || '/tmp'   # works on both
  ```

  For `Dir.mktmpdir`, see
  [The auto-ssl mrbgem and the classes that came with it](../install/README.md#the-auto-ssl-mrbgem-and-the-classes-that-came-with-it).
  In place of `HttpRequest` and `SimpleHttp`, call the API with
  `Nginx::Async::HTTP.sub_request` and its options `method:`, `body:` and
  `headers:`, through an `internal` location with `proxy_pass`. The worker
  serves other requests while the handler waits
  ([Call an HTTP API from a handler](../guides/http-api.md)). The other
  constants need a `conf.gem` line of your own.

- [An access or post_read handler that waits in `Nginx::Async.sleep` ends as without the wait](../releases/v3.0.0.md#an-access-or-post_read-handler-that-waits-in-nginxasyncsleep-ends-as-without-the-wait-715):
  look for `Nginx::Async.sleep` in `mruby_access_handler*` and
  `mruby_post_read_handler*` code. Under `satisfy any`, an access handler
  that sleeps and then ends without a result now allows the request; one
  that should deny it returns the status after the sleep:

  ```ruby
  Nginx::Async.sleep 100
  # v2: without a result, the request reached its content and the connection closed
  # v3.0.0: without a result, nginx allows the request under satisfy any
  Nginx.return Nginx::HTTP_FORBIDDEN unless allowed?   # on both: denies under satisfy all; under satisfy any nginx tries the other access handlers
  ```

- [An access or post_read handler that writes output ends the request after the response](../releases/v3.0.0.md#an-access-or-post_read-handler-that-writes-output-ends-the-request-after-the-response-715):
  nothing to change. Such a handler answers once and nginx keeps the
  connection, where v2 up to v2.8.2 went on with the phases and closed it; log
  alerts on its `header already sent` lines no longer fire.
- [A handler that sets no result does not take the result of an earlier handler](../releases/v3.0.0.md#a-handler-that-sets-no-result-does-not-take-the-result-of-an-earlier-handler-715):
  look for a server rewrite, rewrite, post_read or access handler that calls
  `Nginx.return` for every request, for example
  `mruby_server_rewrite_handler_code 'Nginx.return Nginx::DECLINED'`. The
  later content handlers that can end without output and without a status,
  and the access handlers under `satisfy any` that can end without a
  result, no longer take that value; one that should go on returns it
  itself:

  ```ruby
  # mruby_content_handler_code, on a server whose server rewrite handler returns Nginx::DECLINED
  Nginx.rputs body if body    # no body: v2 went on to the static module   v3.0.0 answers 200 with Content-Length: 0
  Nginx.return Nginx::DECLINED unless body   # goes on to the static module on both
  ```

  Look also for `mruby_set` code that can raise in a location with an mruby
  access handler that sets no result: v2.8.3 answers 500, and on v3.0.0 the
  request goes on with an empty variable. Write a check that must refuse the
  request when it fails in the access handler.

- [A return code below 0, such as `Nginx::DECLINED`, drops the text that the handler wrote before it](../releases/v3.0.0.md#a-return-code-below-0-such-as-nginxdeclined-drops-the-text-that-the-handler-wrote-before-it):
  look for handlers that call `Nginx.rputs` or `Nginx.echo` and then return
  `Nginx::DECLINED` or another value below 0. On v2, the next mruby handler
  of the request that writes text sends the earlier text in front of its own;
  on v3.0.0, the text is dropped. When the response of the later handler
  needs the text, keep it in the store of the request:

  ```ruby
  # in an access handler
  Nginx.rputs "first line\n"                          # v2: in front of the text of the content handler   v3.0.0: not sent
  Nginx::Request.new.store[:first] = "first line\n"   # v3.0.0
  Nginx.return Nginx::DECLINED
  ```

  ```ruby
  # in the content handler, on v3.0.0
  Nginx.rputs Nginx::Request.new.store[:first].to_s + "second line\n"
  ```

- [An `mruby_set` handler that waits in `Nginx::Async.sleep` sets its variable, and the request goes on](../releases/v3.0.0.md#an-mruby_set-handler-that-waits-in-nginxasyncsleep-sets-its-variable-and-the-request-goes-on-715):
  look for `Nginx::Async.sleep` in `mruby_set` and `mruby_set_code`. Code
  that called `Nginx.return` after the sleep to end the request returns
  that status from a later handler, for example a rewrite handler that
  reads the variable.

- [Each `mruby_set` handler runs and sets its own variable when one of them waits in `Nginx::Async.sleep`](../releases/v3.0.0.md#each-mruby_set-handler-runs-and-sets-its-own-variable-when-one-of-them-waits-in-nginxasyncsleep):
  look for a location with more than one `mruby_set` or `mruby_set_code`, of
  which one calls `Nginx::Async.sleep`. On v2 up to v2.8.2, the value of that
  one went into the variable of the last directive; on v3.0.0, read it from
  its own variable. The later phases run when all of them have ended:

  ```nginx
  mruby_set_code $a 'Nginx::Async.sleep 10; Nginx.return Nginx::DECLINED; "A"';   # v2.8.2: $a is empty   v3.0.0: "A"
  mruby_set_code $b '"B"';                                                        # v2.8.2: $b is "A"     v3.0.0: "B"
  ```

- [The variable of `mruby_set` keeps its earlier value while the code waits, and is empty when the code returns `nil` with a status](../releases/v3.0.0.md#the-variable-of-mruby_set-keeps-its-earlier-value-while-the-code-waits-and-is-empty-when-the-code-returns-nil-with-a-status):
  look for an `if` that refuses requests by the variable of an `mruby_set` or
  `mruby_set_code`. Code that returned `nil` after a status refused the
  request up to v2.8.3 when a `set` before it had given the variable a value.
  Return a String, or refuse the request in an access handler. v2.8.4 does
  the same as v3.0.0:

  ```nginx
  set $deny 1;
  mruby_set_code $deny 'Nginx.return 403; nil';   # v2.8.3: $deny is "1"   v3.0.0: empty
  mruby_set_code $deny '"1"';                     # "1" on both
  if ($deny) { return 403; }
  ```

- [A rewrite or server rewrite handler that ends without a result goes on to the next phase handler](../releases/v3.0.0.md#a-rewrite-or-server-rewrite-handler-that-ends-without-a-result-goes-on-to-the-next-phase-handler-720):
  look at the `mruby_rewrite_handler*` and `mruby_server_rewrite_handler*`
  handlers that can end without `Nginx.return` or with
  `Nginx.return Nginx::OK`. On v2 nginx ended such a request without a
  response; on v3.0.0 it goes on to the content of the location. A handler
  that should end the request returns the status it means:

  ```ruby
  # mruby_rewrite_handler_code
  Nginx::Var.new.set "backend", "a"          # no result: v2 sends no response   v3.0.0 goes on
  Nginx.return Nginx::HTTP_FORBIDDEN if deny # 403 on both
  ```

- [nginx closes the connection when a handler ends the request without a response](../releases/v3.0.0.md#nginx-closes-the-connection-when-a-handler-ends-the-request-without-a-response):
  look for `Nginx.return` with a status below 300 other than 200, 201 and 204
  in `mruby_post_read_handler*`, `mruby_server_rewrite_handler*`,
  `mruby_rewrite_handler*` and `mruby_access_handler*`. Such a handler without
  output ends the request without a response, and the connection of the client
  closes. Return `Nginx::DECLINED` to let the request go on, or write a text
  to answer it. The last `Nginx.return` counts: a handler that also refuses
  requests needs `if` and `else`, as in the example of
  [Nginx.return](../class_and_method/README.md#nginxreturnnginx_status_code).
  v2.8.4 closes the connection as well:

  ```ruby
  # mruby_access_handler_code
  Nginx.return 202                           # v2.8.3: no response, and the connection stays open   v3.0.0: the connection closes

  Nginx.rputs "accepted"                     # v3.0.0: 202 with the text
  Nginx.return 202
  ```

- [A request that a handler ends with `Nginx::DONE` ends with its subrequests](../releases/v3.0.0.md#a-request-that-a-handler-ends-with-nginxdone-ends-with-its-subrequests):
  look for `Nginx::DONE`, and for `Fiber.yield` in code of your own, in the
  handlers. Neither gives a response. Return `Nginx::DECLINED` to let the
  request go on (with `if` and `else`, as in the item above, when the handler
  also refuses requests), or `Nginx::HTTP_NO_CONTENT` to answer without a body.
  On the v2 line, v2.8.4 ends a subrequest whose content handler ends so.

- [`Nginx::Async::HTTP.sub_request` works in a content handler, also after `Nginx::Async.sleep`](../releases/v3.0.0.md#nginxasynchttpsub_request-works-in-a-content-handler-also-after-nginxasyncsleep-722):
  look for a `rescue` of `RuntimeError` around `sub_request` in
  `mruby_content_handler*` code, and remove it; the call returns the
  response:

  ```ruby
  Nginx::Async.sleep 100
  res = Nginx::Async::HTTP.sub_request "/backend"   # v2.7.3: RuntimeError, 500   v3.0.0: the response
  Nginx.rputs res.body
  ```

- [A handler that waits for `Nginx::Async::HTTP.sub_request` runs its code once and ends as without the wait](../releases/v3.0.0.md#a-handler-that-waits-for-nginxasynchttpsub_request-runs-its-code-once-and-ends-as-without-the-wait-722):
  nothing to change for most scripts. An access or post_read handler that
  calls `sub_request` runs once for the request on v3.0.0; work that
  counted on the code running again after the subrequest goes after the
  call, where its response is available. v2.8.3 runs the code once as well.

- [A UDP stream session runs its code once: datagrams that arrive while the code waits do not start it again](../releases/v3.0.0.md#a-udp-stream-session-runs-its-code-once-datagrams-that-arrive-while-the-code-waits-do-not-start-it-again-727):
  look for `Nginx::Stream::Async.sleep` in the code of `listen ... udp`
  servers. On v3.0.0 the code runs once for the session; datagrams that
  arrive during the sleep do not start it again. v2.7.5 does the same.
- [A stream session that waits when `worker_shutdown_timeout` expires ends then](../releases/v3.0.0.md#a-stream-session-that-waits-when-worker_shutdown_timeout-expires-ends-then-727):
  nothing to change; with `worker_shutdown_timeout`, a stream session whose
  code still sleeps when the timeout expires ends without the code after
  the sleep.
- [A UDP stream session that waits while nginx reloads drops its reply](../releases/v3.0.0.md#a-udp-stream-session-that-waits-while-nginx-reloads-drops-its-reply):
  nothing to change. A UDP client whose session sleeps while nginx reloads gets
  no reply, as before, and `error.log` has a line at the `info` level in place of
  `sendmsg() failed`. v2.8.4 does the same.
- [The port methods return 0 on a `listen unix:`](../releases/v3.0.0.md#the-port-methods-return-0-on-a-listen-unix):
  look for `local_port` and `remote_port` in the code of `mruby_stream*` and
  `mruby_ssl_handshake_handler*` of servers with `listen unix:`. They return 0
  there. To tell such a connection apart on both v2 and v3.0.0, check whether
  `Nginx::Stream::Connection.remote_ip` starts with `"unix:"`. v2.8.3 does the
  same.
- [`Nginx.redirect` with a local URI takes effect when the handler ends](../releases/v3.0.0.md#nginxredirect-with-a-local-uri-takes-effect-when-the-handler-ends-728):
  look for `Nginx.redirect` with a path in the handlers. On v3.0.0 the code
  after the call runs before the target; its output and its status are not
  sent, while the response headers that it sets and the arguments of the
  request that it changes reach the target. When a handler calls it twice, the
  last call decides, and on v2.8.3 the first one, so return after each call:

  ```ruby
  Nginx.redirect "/backend"
  Nginx.rputs "fallback"       # v2: sent with the answer of /backend   v3.0.0: not sent, warn line
  return                        # leave the handler when the code after the call should not run
  ```
- [`Nginx.rputs`, `Nginx.echo`, `Nginx.redirect` and `Nginx::Filter#body=` raise `TypeError` when `to_s` of the argument does not return a String](../releases/v3.0.0.md#nginxrputs-nginxecho-nginxredirect-and-nginxfilterbody-raise-typeerror-when-to_s-of-the-argument-does-not-return-a-string-776):
  look for calls of these methods and of `Nginx::Filter#output` with an
  argument that is not a String, and pass a String, `nil` or a value whose
  `to_s` returns a String instead. v2.7.6 does the same.
- [`Nginx::Async::HTTP.sub_request` raises a `RuntimeError` in an `mruby_set` handler](../releases/v3.0.0.md#nginxasynchttpsub_request-raises-a-runtimeerror-in-an-mruby_set-handler-735):
  look for `Nginx::Async::HTTP.sub_request` in `mruby_set` and
  `mruby_set_code`. When a call that could answer or end the request on v2
  raises in the code of an `mruby_set` handler on v3 and an exception ends
  the code, that of the call or another one, the request gets 500. These
  calls are `Nginx::Async::HTTP.sub_request`, `Nginx.redirect` with a path,
  `Nginx.rputs`, `Nginx.echo`, and `exit` when its `SystemExit` ends the
  code. The same holds after some calls that worked or did nothing on v2,
  such as `Nginx::Upstream#server=` with a host name
  ([mruby_set](../directives/README.md#mruby_set-and-mruby_set_code) lists
  them all). Look for a `rescue` around these calls
  too: code that rescues the exception and ends without one, such as
  `Nginx.redirect("/denied") rescue nil`, refuses the request on v2.8.3, and
  on v3.0.0 the request goes on to its upstream. Any other exception, except
  the `RegexpError` of a search that takes too many steps, leaves the
  variable empty, and the request goes on without the code after it.
  Where the exception is new on v3, v2.8.3 runs that code, which can refuse
  the request: look in `mruby_set` code for the calls that this guide says
  raise on v3.0.0, such as `Cache`, `Vedis`, `ENV.to_hash`, `system`,
  `String#valid_encoding?`, a private method called from outside, `&` on a
  Float, and `Nginx::Async.sleep` in the block of `sort`. Call
  `sub_request` in a
  rewrite or access handler, which waits for the subrequest, and set the
  variable there with `Nginx::Var#set`. Code that refuses requests belongs
  in an access handler:

  ```nginx
  # v2: the code of mruby_set refuses the request   v3.0.0: 500 for every request
  mruby_set_code $plan '
    Nginx::Async::HTTP.sub_request "/auth"
    auth = Nginx::Async::HTTP.last_response
    Nginx.return Nginx::HTTP_FORBIDDEN if auth.status != 200
    auth.headers["X-Plan"]
  ';
  proxy_set_header X-Plan $plan;

  # v3.0.0: the access handler refuses it and sets the variable
  set $plan "";
  mruby_access_handler_code '
    auth = Nginx::Async::HTTP.sub_request "/auth"
    if auth.status == 200
      Nginx::Var.new.plan = auth.headers["X-Plan"]
    else
      Nginx.return Nginx::HTTP_FORBIDDEN
    end
  ';
  proxy_set_header X-Plan $plan;
  ```

- [`Nginx::Async::HTTP.last_response` reports the status and an empty body of a subrequest that ended before a response header](../releases/v3.0.0.md#nginxasynchttplast_response-reports-the-status-and-an-empty-body-of-a-subrequest-that-ended-before-a-response-header-915):
  look for code that reads `Nginx::Async::HTTP.last_response`, or the
  response that `Nginx::Async::HTTP.sub_request` returns, and tests for
  status 0, or uses the status, headers or body of an earlier subrequest
  after one that failed. For a subrequest that ends before a response
  header, such as one whose upstream cannot be reached or does not answer
  within `proxy_read_timeout`, or one that nginx answers with `return
  404;`, v3.0.0 gives the status that nginx finished the subrequest with
  (500 when it has none from 100 up), an empty body and the subrequest's
  own headers. v2.7.18 does the same, except for 444: a location of a
  subrequest that ends with `return 444;` or `Nginx.return Nginx::HTTP_CLOSE`
  gives the handler the status 444 on v2.8.3, and on v3.0.0 nginx closes the
  connection of the client. Return another status there, such as 403.
- [`Nginx::Async::HTTP.sub_request` sends a GET without a body and without `Content-Length`](../releases/v3.0.0.md#nginxasynchttpsub_request-sends-a-get-without-a-body-and-without-content-length):
  nothing to do, unless the service behind the location of a subrequest
  reads the client's body or its `Content-Length` from the subrequest. It no
  longer gets them; pass what it needs in the query of `sub_request`. v2.8.2
  does the same.
- [The upstream of a subrequest gets no `Content-Length` and no `Transfer-Encoding` of the client](../releases/v3.0.0.md#the-upstream-of-a-subrequest-gets-no-content-length-and-no-transfer-encoding-of-the-client):
  look for `$content_length`, `$http_content_length` and
  `$http_transfer_encoding`, and for Ruby code that gives a variable the
  length of the client's body, in the locations that
  `Nginx::Async::HTTP.sub_request` names, in the locations of the requests
  that call it, and in the `server` block. Nothing to do when there is none.
  Remove a `proxy_set_header` or a `grpc_set_header` that passes one of the
  three on as `Content-Length` or `Transfer-Encoding`: nginx writes the right
  lines itself. In the location of a subrequest, the directives after the
  rewrite phase read the three as empty. In the location of the client's
  request, `$http_content_length` and `$http_transfer_encoding` do not match
  the body that nginx sends when the client sent it in chunks.
  In the location of a subrequest, also remove the one that sends a copy of
  the length, such as `proxy_set_header Content-Length $length;` with
  `set $length $content_length;`: its upstream gets the length of a body that
  does not follow, on v3.0.0 also when nothing had used `$content_length`
  before the call. A service that needs the length gets it under another name,
  or in the query. v2.8.3 does the same for a call without `method:`, `body:`
  and `headers:`. On v3.0.0, a call can also send the body itself:

  ```ruby
  # v2 and v3.0.0: the service reads the length in the query
  Nginx::Async::HTTP.sub_request "/check", "length=#{Nginx::Var.new.content_length}"
  # v3.0.0: the location gets a request with this body and its length
  Nginx::Async::HTTP.sub_request "/check", nil, method: "POST", body: body
  ```

- [`Nginx::Async::HTTP.sub_request` and `Nginx::Async::HTTP.last_response` have the whole body of a subrequest to an upstream](../releases/v3.0.0.md#nginxasynchttpsub_request-and-nginxasynchttplast_response-have-the-whole-body-of-a-subrequest-to-an-upstream-1040):
  look for code that reads the body of the response of
  `Nginx::Async::HTTP.sub_request`, or of `Nginx::Async::HTTP.last_response`,
  for a location with `proxy_pass` or another upstream, and joins, retries
  or checks the length of that body because it came cut or empty. v3.0.0
  gives the whole body, after the output body filters of that location, so
  such code can go. A handler that needs the bytes that the upstream sent,
  from a location with an output body filter, sends its subrequest to a
  location without the filter. For responses larger than one memory page,
  raise `subrequest_output_buffer_size` in the location of the subrequest.
  v2.8.2 does the same.
- [A query Hash with the key `:method`, `:body` or `:headers` is the options of `Nginx::Async::HTTP.sub_request`](../releases/v3.0.0.md#a-query-hash-with-the-key-method-body-or-headers-is-the-options-of-nginxasynchttpsub_request-1047):
  look for calls of `Nginx::Async::HTTP.sub_request` whose second argument
  is a Hash with the Symbol key `:method`, `:body` or `:headers`, also
  without braces. Write the key as a String, or give the query as a String;
  v2 sends the same query for both:

  ```ruby
  Nginx::Async::HTTP.sub_request "/x", { "method" => "a" }   # /x?method=a on v2 and v3.0.0
  ```
- [A second `Nginx::Async` operation after a subrequest, and the response written after a subrequest that follows a sleep, run instead of raising the `RuntimeError` of v2.7.18](../releases/v3.0.0.md#a-second-nginxasync-operation-after-a-subrequest-and-the-response-written-after-a-subrequest-that-follows-a-sleep-run-instead-of-raising-the-runtimeerror-of-v2718-722-915):
  look for a `rescue` of `RuntimeError` around a second
  `Nginx::Async::HTTP.sub_request` or `Nginx::Async.sleep` after a
  `sub_request`, and around `Nginx.rputs` or `Nginx.echo` after a
  `sub_request` that follows `Nginx::Async.sleep` in a rewrite or access
  handler. v2.7.18 and v2.7.19 raise there; v3.0.0 runs the second operation
  and writes the response, so the `rescue` is not reached and the request
  gets the handler's answer instead of 500. Remove such a `rescue`, or keep
  it in a script that runs on both lines. A handler that declined after
  the subrequest only to avoid the raise can write the response itself.
- [A wait after a wait whose `Fiber.yield` raised lasts until it is over](../releases/v3.0.0.md#a-wait-after-a-wait-whose-fiberyield-raised-lasts-until-it-is-over):
  nothing to change in most scripts. Call `Nginx::Async.sleep` and
  `Nginx::Async::HTTP.sub_request` outside of a block that a method written in
  C calls, such as that of `Array#rindex`: the wait raises `FiberError` there.
  v2.8.3 does the same, but on v2 the blocks of `sort` and `sort!` can wait,
  and on v3.0.0 they cannot. Wait in the block of `sort_by` instead:

  ```ruby
  # load(name) calls Nginx::Async.sleep and returns a number
  names.sort { |a, b| load(a) <=> load(b) }   # v2: the sorted names   v3.0.0: FiberError, the client gets 500
  names.sort_by { |name| load(name) }         # the sorted names on both
  ```
- [An `mruby_set` value that cannot be converted to a String answers 500](../releases/v3.0.0.md#an-mruby_set-value-that-cannot-be-converted-to-a-string-answers-500-735):
  look for `mruby_set` and `mruby_set_code` whose code can return a value
  that is not a String, and return a String instead.
- [An `if` with a regular expression reads the empty variable of `mruby_set` as an empty value](../releases/v3.0.0.md#an-if-with-a-regular-expression-reads-the-empty-variable-of-mruby_set-as-an-empty-value):
  look for `if` with `~`, `~*`, `!~` or `!~*` and a variable of `mruby_set` or
  `mruby_set_code`. Up to v2.8.3, such an `if` answered 500 when the code
  returned `nil` or raised, with PCRE1 and with a PCRE2 before 10.40; on
  v3.0.0 it compares an empty value. v2.8.4 does the same. Where a request
  must not go on without a value, put a test for it before the `if`, such as
  `if ($user = "") { return 403; }`:

  ```nginx
  mruby_set_code $user 'Nginx::Request.new.headers_in["X-User"]';
  if ($user ~ "^guest") { return 403; }   # without X-User   v2.8.3: 500   v3.0.0: the request goes on
  ```

- [`Nginx.redirect` with a local URI raises a `RuntimeError` in a log handler](../releases/v3.0.0.md#nginxredirect-with-a-local-uri-raises-a-runtimeerror-in-a-log-handler-770):
  look for `Nginx.redirect` with a path in the code of `mruby_log_handler`
  and `mruby_log_handler_code`, and move the call to a rewrite, access or
  content handler. v2.8.3 does the same.
- [Output is sent with the status that the handler set, and `error_page` does not apply to it](../releases/v3.0.0.md#output-is-sent-with-the-status-that-the-handler-set-and-error_page-does-not-apply-to-it-779-783):
  look for `Nginx.return`, `Nginx.send_header` and `Nginx.status_code=`
  before and after `Nginx.rputs` or `Nginx.echo` in the handlers, and for
  `error_page` in the locations of those handlers. On v3.0.0 the output goes
  out with the status, and an `error_page` for that status does not apply:

  ```ruby
  # v2: nginx's 401 page, or the page of an error_page for 401   v3.0.0: 401 with the JSON
  Nginx.rputs '{"error":"no key"}'
  Nginx.return Nginx::HTTP_UNAUTHORIZED
  ```

  Without the `Nginx.rputs`, both versions answer nginx's 401 page or the
  page of the `error_page`, so a handler that relied on them sets the
  status without output. After output, 301, 302, 303, 307 and 308 get no
  `Location` unless the script sets it with `Nginx::Headers_out`, and a
  status below 200 answers 500. A status set before the first output
  follows the same rule on v3.0.0, where v2 sent the output with 200: a
  handler that means 200 calls `Nginx.return Nginx::HTTP_OK` after the
  output. The same holds for the Rack applications that `run` calls: with
  201, 405 or 422, the client gets the body of the application, where v2 sent
  an empty body or nginx's page. `Nginx::HTTP_CLOSE` (444) with output,
  before or after it, sends nothing and closes the connection, as v2 does for 444 after the output;
  v2 sent output written after 444 with 200.
- [The body of a content handler goes out only with the header of its own response](../releases/v3.0.0.md#the-body-of-a-content-handler-goes-out-only-with-the-header-of-its-own-response):
  nothing to change for a handler whose response no header filter answers or
  refuses. When nginx answers a request in its header filters, or when one of
  them refuses the response, the client gets that answer alone, and
  `error_page` can give the page for its status.
  v2.8.3 does the same.
- [Methods that have no effect in a handler raise a `RuntimeError` there](../releases/v3.0.0.md#methods-that-have-no-effect-in-a-handler-raise-a-runtimeerror-there-826):
  look in the code of `mruby_log_handler*`, `mruby_output_header_filter*`,
  `mruby_output_body_filter*`, `mruby_set` and `mruby_set_code` for the
  methods of the rows below whose handler is in the third column, and for
  `Nginx::Filter#body` outside a body filter. On v3.0.0 each such call
  raises a `RuntimeError` that names the method and the handler, where v2
  returned, in most cases without an effect on the response. In an output
  filter, the client then gets 500 without the response, as after every
  exception of a filter, and in `mruby_set` the request gets 500, as after
  `sub_request` above.
  Remove the call, or move it to a handler of the second column.

  | Methods | Where they work | New raise |
  |---|---|---|
  | Reading the request: the getters of `Nginx::Request`, `Nginx::Headers_in#[]`, the reads of `Nginx::Var`, `Nginx::Connection`, the getters of `Nginx::Server` | every handler and filter of a request | none |
  | Changing the request: `uri=`, `args=`, `method=`, `request_line=`, `Nginx::Headers_in#[]=` and `#delete` | `mruby_set` handlers, the post_read, server rewrite, rewrite, access and content handlers | log handlers, header and body filters |
  | Assigning variables: `Nginx::Var#NAME=`, `#set` | every handler and filter of a request | none |
  | The response head: `Nginx::Headers_out#[]=` and `#delete`, `Nginx.status_code=`, `Nginx.return` and `Nginx.send_header` with a status, `content_type=` | every handler and filter of a request but a log handler, while nginx has not sent the response header | log handlers, and the other handlers after the response header is sent |
  | Output: `Nginx.rputs`, `Nginx.echo` | the post_read, server rewrite, rewrite, access and content handlers, and body filters | `mruby_set` handlers, log handlers, header filters |
  | The body of a body filter: `Nginx::Filter#body`, `#body=`, `#output` | body filters | `#body` elsewhere (`#body=` and `#output` raised there before) |

  A log handler that passes a value to `access_log` assigns a variable
  with `Nginx::Var`, which works there:

  ```ruby
  # in mruby_log_handler_code
  Nginx::Request.new.headers_out["X-Cost"] = cost   # v2: no effect   v3.0.0: RuntimeError
  Nginx::Var.new.cost = cost.to_s                   # both: access_log writes $cost
  ```
- [`Nginx.redirect` with a local URI raises a `RuntimeError` in `mruby_set` handlers and output filters](../releases/v3.0.0.md#nginxredirect-with-a-local-uri-raises-a-runtimeerror-in-mruby_set-handlers-and-output-filters-833):
  look for `Nginx.redirect` with a path in the code of `mruby_set`,
  `mruby_set_code`, `mruby_output_header_filter*` and
  `mruby_output_body_filter*`. On v3.0.0 the call raises a `RuntimeError`
  and makes no internal redirect, where v2 ran the handlers of the other
  location inside the call, and the request gets 500: in `mruby_set` when an
  exception then ends the code, as after `sub_request` above, and in a filter
  when the code does not rescue it. Move the call to a rewrite or access
  handler, where the redirect takes effect when the handler ends:

  ```ruby
  # in mruby_set_code: v2: the redirect runs inside the call   v3.0.0: RuntimeError, and the request gets 500
  Nginx.redirect "/denied" unless Nginx::Var.new.http_x_key
  # in mruby_access_handler_code: the redirect takes effect when the handler ends, on v3.0.0
  Nginx.redirect "/denied" unless Nginx::Var.new.http_x_key
  ```

- [Assigning a variable that nginx does not know, or does not let scripts change, raises](../releases/v3.0.0.md#assigning-a-variable-that-nginx-does-not-know-or-does-not-let-scripts-change-raises-854):
  look for assignments with `Nginx::Var` (`v.<name> =` and `set`), and
  for the `error` lines `is not found`, `not changeable` and
  `is not assinged` of `ngx_mrb_var_set_vector` and `ngx_mrb_var_set_func`
  in the `error.log` of a v2 server, which name the variables that such
  an assignment missed. On v3.0.0 the assignment raises `NameError` for a
  name that nginx does not know and `RuntimeError` for a variable that
  nginx does not let scripts change, or keeps no value of, where v2
  logged the line, returned `nil` and went on. In `mruby_set`, the request
  gets 500 when an exception then ends the code. Declare the variable with
  `set` or `mruby_variable`, or change the request with the setters of
  `Nginx::Request` and `Nginx::Headers_in`:

  ```ruby
  v = Nginx::Var.new
  v.backend_url = "http://10.0.0.2/"   # no set or mruby_variable declares $backend_url: v2: nil and an error line   v3.0.0: NameError
  v.uri = "/other"                      # v2: nil and an error line   v3.0.0: RuntimeError
  Nginx::Request.new.uri = "/other"     # changes the URI on both
  ```

- [`Nginx::Headers_in#delete` and `Nginx::Headers_out#delete` remove every header of the name](../releases/v3.0.0.md#nginxheaders_indelete-and-nginxheaders_outdelete-remove-every-header-of-the-name-855),
  [`Content-Type`, `Location`, `Date` and `Server` set through `Nginx::Headers_out` are nginx's own](../releases/v3.0.0.md#content-type-location-date-and-server-set-through-nginxheaders_out-are-nginxs-own-855),
  [a header name can be a Symbol, and a value that is not a String is converted with `to_s`](../releases/v3.0.0.md#a-header-name-can-be-a-symbol-and-a-value-that-is-not-a-string-is-converted-with-to_s-855)
  and [a request header that `Nginx::Headers_in#[]=` adds is one that `proxy_pass` recognizes](../releases/v3.0.0.md#a-request-header-that-nginxheaders_in-adds-is-one-that-proxy_pass-recognizes-855):
  look for `headers_in` and `headers_out` with `delete`, with
  `Content-Type`, `Location`, `Date` or `Server` in any case, and with
  `[]=` before `proxy_pass` or `grpc_pass` in the same location. On
  v3.0.0, `delete` removes every header of the name, where v2 removed the
  first; the four headers of the response are nginx's own, so the
  response has one line of each, `[]` reads nginx's `Content-Type`, a
  `Content-Type` with a `charset=` parameter matches `gzip_types` and the
  other type lists by the type before it, a `Location`
  that starts with `/`, also that of a Rack application (`run`), is made
  absolute when `absolute_redirect` is on,
  and deleting `Server` or `Date` gives nginx's own back; and
  `proxy_pass` sends its own value of a header that `proxy_set_header`
  or the proxy module sets, instead of the line that the script added.
  A value that is not a String is converted with `to_s` where v2 raised
  `TypeError`:

  ```ruby
  h = Nginx::Request.new.headers_out
  h["Location"] = "/next"   # v2: Location: /next   v3.0.0: Location: http://<host>:<port>/next (absolute_redirect off keeps /next)
  h["Server"] = "edge"
  h.delete "Server"         # v2: no Server line    v3.0.0: nginx's own Server line
  h["X-Count"] = 3          # v2: TypeError         v3.0.0: X-Count: 3
  ```

  ```nginx
  # v3.0.0: the value of a request header that proxy_pass sets itself comes from proxy_set_header
  mruby_set_code $backend_host 'Nginx::Request.new.uri.start_with?("/api/") ? "api.internal" : "www.internal"';
  proxy_set_header Host $backend_host;
  ```

- [Headers and request values set from Ruby raise `ArgumentError` for a CR, an LF or a NUL](../releases/v3.0.0.md#headers-and-request-values-set-from-ruby-raise-argumenterror-for-a-cr-an-lf-or-a-nul):
  look for handlers that build a header, a redirect URL, the path, the query,
  the method or the unparsed URI of a request from a value of the client, and
  for `mruby_set $args`. A path raises for a NUL only (since v2.8.3 on the v2
  line). Where such a value can contain a CR, an LF or a NUL,
  remove these bytes first, or rescue the `ArgumentError` and answer with a
  status of your own. The code of `mruby_set $args` cannot rescue it, so
  remove the bytes there. v2.8.2 does the same, except for `mruby_set $args`:
  there the request goes on without arguments, or gets 500 when the code
  waited in `Nginx::Async.sleep`; on v3.0.0 it always gets 500:

  ```ruby
  r = Nginx::Request.new
  tenant = tenant_of(r)   # your own code; the value comes from the client
  begin
    r.headers_in["X-Tenant"] = tenant   # v2.8.1: accepted   v2.8.2 and v3.0.0: ArgumentError for a CR, an LF or a NUL
  rescue ArgumentError
    Nginx.return Nginx::HTTP_BAD_REQUEST
  end
  ```

- [`alias` and `proxy_pass` do not cut a URI that `Nginx::Request#uri=` takes out of the location](../releases/v3.0.0.md#alias-and-proxy_pass-do-not-cut-a-uri-that-nginxrequesturi-takes-out-of-the-location),
  [an empty value of `Nginx::Request#uri=` is the path `/`](../releases/v3.0.0.md#an-empty-value-of-nginxrequesturi-is-the-path-)
  and [the type of a file follows the extension of the URI that `Nginx::Request#uri=` set](../releases/v3.0.0.md#the-type-of-a-file-follows-the-extension-of-the-uri-that-nginxrequesturi-set):
  look for `uri=` in the handlers of locations with `alias`, or with a
  `proxy_pass` that has a URI, that take the name of the location off the
  path. The upstream gets the path that the script wrote, without the URI of
  `proxy_pass`, and `alias` answers 500, so a location that serves files that
  way uses `root`. An empty path is `/`, and the type of a file follows the
  extension of the new path. v2.8.3 does the same:

  ```nginx
  location /api/ {
      # a request for /api/users/1; v2.8.2: the upstream gets /v1/s/1   v3.0.0: /users/1
      mruby_rewrite_handler_code 'r = Nginx::Request.new; r.uri = r.uri.sub("/api", ""); Nginx.return Nginx::DECLINED';
      proxy_pass http://backend/v1/;   # without the handler, the upstream gets /v1/users/1 on both
  }
  ```
- [`proxy_pass` without a URI and `grpc_pass` send the path that `Nginx::Request#uri=` set](../releases/v3.0.0.md#proxy_pass-without-a-uri-and-grpc_pass-send-the-path-that-nginxrequesturi-set)
  and [the path that `Nginx::Request#uri=` sets is encoded for an upstream](../releases/v3.0.0.md#the-path-that-nginxrequesturi-sets-is-encoded-for-an-upstream):
  look for `uri=` in the handlers of requests that go to a `proxy_pass` that
  has nothing after the name of the upstream (`proxy_pass http://backend;`), or
  to `grpc_pass`, also through `try_files` or `error_page` and a named location.
  On v2, the upstream gets the request target of the client; on v3.0.0, it gets
  the new path with the query of the request. Where a script changes the path
  for nginx alone, such as the name of a file, write
  `proxy_pass http://backend$request_uri;`. `$request_uri` is the request target
  of the client on both lines, so a `proxy_cache_key` that names it needs `$uri`
  as well when the new path depends on more than that. Give `uri=` a decoded
  path without a query, with every `proxy_pass`: nginx encodes it on v3.0.0:

  ```nginx
  location /app/ {
      # a request for /app/a%2Fb?q=1; v2: the upstream gets /app/a%2Fb?q=1   v3.0.0: /new/a/b?q=1
      mruby_rewrite_handler_code 'r = Nginx::Request.new; r.uri = r.uri.sub("/app/", "/new/"); Nginx.return Nginx::DECLINED';
      proxy_pass http://backend;   # with "http://backend$request_uri;", /app/a%2Fb?q=1 on both
  }
  ```

  ```ruby
  # with proxy_pass http://backend/; and a request for /old
  r.uri = "/new/a%20b?q=2"     # v2: the upstream gets /new/a%20b?q=2   v3.0.0: /new/a%2520b%3Fq=2
  r.uri = "/new/a b"           # v3.0.0: with the line below, /new/a%20b?q=2
  r.args = "q=2"
  ```
- [`mruby_add_handler` answers 500 when nginx does not map the URI to a file](../releases/v3.0.0.md#mruby_add_handler-answers-500-when-nginx-does-not-map-the-uri-to-a-file):
  look for `mruby_add_handler on` in locations with `alias`. Where a
  `rewrite ... break` changes the URI, or a script takes it out of the location
  with `Nginx::Request#uri=`, write `root` instead of `alias`. v2.8.3 does the
  same:

  ```nginx
  location /scripts/ {
      # a request for /scripts/old/x.rb; with "alias /srv/scripts/;", v2.8.2: no response   v3.0.0: 500
      root /srv;                                          # runs /srv/scripts/new/x.rb on both
      rewrite ^/scripts/old/(.*)$ /scripts/new/$1 break;
      mruby_add_handler on;
  }
  ```
- [A script file that cannot be read or compiled at a request gives 500 to that request only](../releases/v3.0.0.md#a-script-file-that-cannot-be-read-or-compiled-at-a-request-gives-500-to-that-request-only):
  nothing to change. On v2, nginx closes the connection of such a request
  without a response; on v3.0.0, the client gets 500 or the `error_page` for
  it, and the access log has the status 500. A monitor of `error.log` finds
  the exception of the file after the line `failed to recompile`, at the
  request whose script it is.
- [`proxy_pass` without a URI sends the arguments that `Nginx::Request#args=` and `#uri_args=` set](../releases/v3.0.0.md#proxy_pass-without-a-uri-sends-the-arguments-that-nginxrequestargs-and-uri_args-set):
  look for `args=` and `uri_args=` in locations with a `proxy_pass` that has
  nothing after the name of the upstream (`proxy_pass http://backend;`), or
  with `grpc_pass`. On v2, the upstream gets the query of the client; on
  v3.0.0, it gets the new query, after the path as nginx has normalized it.
  A `proxy_cache` without a `proxy_cache_key` uses the same target as its key,
  so requests that differ only in an argument that the script removes share
  one stored response: write a `proxy_cache_key` when the responses differ by
  it. When the upstream needs another target byte by byte, set it with
  `unparsed_uri=` after `args=`:

  ```ruby
  # with proxy_pass http://backend; and a request for /a%2Fb?old=1
  r = Nginx::Request.new
  r.args = "new=1"   # v2: the upstream gets /a%2Fb?old=1   v3.0.0: /a/b?new=1
  ```
- [`Nginx::Request#content_type=` sets the type that nginx's filters test](../releases/v3.0.0.md#nginxrequestcontent_type-sets-the-type-that-nginxs-filters-test):
  look for `content_type=` where `gzip on`, `charset`, `ssi on` or
  `sub_filter` is set, at `http` or `server` level too. On v2, these filters
  leave the output of a handler as it is, and v2.8.3 changes this for output
  filters only. On v3.0.0, they apply to it. Write `ssi off;` in the locations
  whose handlers write `text/html` without SSI commands:

  ```nginx
  location /hello {
      # v2: the body is sent as it is   v3.0.0 with "ssi on;" in the server: nginx runs SSI commands in it
      ssi off;
      mruby_content_handler_code '
        Nginx::Request.new.content_type = "text/html"
        Nginx.rputs "<p>hello</p>"
      ';
  }
  ```

- [nginx reads the request headers as `Nginx::Headers_in#delete` and `#[]=` left them](../releases/v3.0.0.md#nginx-reads-the-request-headers-as-nginxheaders_indelete-and--left-them):
  look for `headers_in` with `delete` and `[]=` on a header that nginx uses
  itself, such as `Accept-Encoding`, `Range`, the `If-` headers,
  `Authorization`, `Cookie`, `User-Agent`, `X-Forwarded-For`, `Expect` and
  `Upgrade`, or on one that the configuration reads as `$http_NAME`. On
  v3.0.0, nginx goes on with the header as the script left it, also with one
  that the client did not send. `Content-Length` and `Transfer-Encoding` are
  the exceptions:
  [`[]=` with a value has no effect on them](../releases/v3.0.0.md#nginxheaders_in-does-not-change-content-length-and-transfer-encoding),
  in any spelling of the name, because nginx writes both for the body that it
  sends. v2.8.3 does
  the same; up to v2.8.2, the line of the script reached the upstream next to
  that of nginx. To change only what an upstream receives, leave the request
  header as it is and set the one of the upstream:

  ```nginx
  # v2.8.2: nginx still compresses the response for the client   v3.0.0: it does not
  mruby_access_handler_code 'Nginx::Request.new.headers_in.delete "Accept-Encoding"';

  # on both, only the upstream gets no Accept-Encoding
  proxy_set_header Accept-Encoding "";
  ```

  v2.8.3 does the same for the headers that the client sent; there, nginx
  itself goes on without a header that the script adds.
- [A header that is added after `Nginx::Headers_out#delete` keeps its name and its value](../releases/v3.0.0.md#a-header-that-is-added-after-nginxheaders_outdelete-keeps-its-name-and-its-value):
  nothing to change. A header that is added after `delete` has the name and
  the value that it was given, also when the deleted one was the last one of
  the response. v2.8.3 does the same.

- [`Content-Length` set through `Nginx::Headers_out` is nginx's own length](../releases/v3.0.0.md#content-length-set-through-nginxheaders_out-is-nginxs-own-length-874):
  look for `headers_out` with `Content-Length` in any case. Up to
  v2.7.13, the script's value was a second line next to nginx's, and
  [v2.7.14](../releases/v2.7.14.md#a-content-length-set-through-nginxheaders_out-is-no-longer-sent-as-a-response-header-line)
  does not send it. On v3.0.0, `[]=` sets the length that nginx frames
  the body by, so the response has one `Content-Length` line. Before the
  headers go out, v3.0.0 replaces a value that differs from the length of
  the body that nginx sends by that length, with a line in `error.log` at
  the `warn` level, and sends a response whose length is not known
  chunked. `[]` returns the value that the script set, or else the length
  that nginx has for the response; `delete` removes the length, so the
  response is sent chunked; and `[]=` with a value that is not a
  non-negative decimal raises `ArgumentError`:

  ```ruby
  # each line on its own, in a content handler that then writes "hello world" with Nginx.rputs
  h = Nginx::Request.new.headers_out
  h["Content-Length"] = "3"    # v2.7.13: Content-Length: 11 and Content-Length: 3   v2.7.14: Content-Length: 11   v3.0.0: Content-Length: 11, and a warn line
  h["Content-Length"] = "11"   # v2.7.13: two Content-Length: 11 lines              v2.7.14 and v3.0.0: Content-Length: 11
  h["Content-Length"] = "-1"   # v2.7.13: Content-Length: 11 and Content-Length: -1  v2.7.14: Content-Length: 11   v3.0.0: ArgumentError
  ```

  ```ruby
  # in mruby_output_header_filter_code of a location whose proxy_pass upstream sends a Content-Length
  Nginx::Request.new.headers_out.delete "Content-Length"   # v3.0.0: no Content-Length, Transfer-Encoding: chunked (HTTP/1.1)
  ```

- [`Nginx::Headers_out#[]=` does not send a `Transfer-Encoding`](../releases/v3.0.0.md#nginxheaders_out-does-not-send-a-transfer-encoding):
  nothing to change. v2.8.3 does the same.

- [The later handlers and the access log get the request body also when `$request_body` was read before](../releases/v3.0.0.md#the-later-handlers-and-the-access-log-get-the-request-body-also-when-request_body-was-read-before):
  look for `$request_body` and `$request_body_file` in the configuration, in a
  `log_format`, a `map` or a `proxy_set_header`, and for the handlers there that
  read the body. They get a body in more requests than on v2. A script that has
  to see the whole body refuses `nil`, as on v2, and an access log with
  `$request_body` has bodies that were missing. v2.8.3 does the same:

  ```ruby
  body = Nginx::Request.new.body                      # v2: can be nil although nginx has the body   v3.0.0: the body
  Nginx.return Nginx::HTTP_BAD_REQUEST if body.nil?   # no body, or one that is larger than client_body_buffer_size, on both
  ```
- [`mruby_post_read_handler` runs after nginx's realip module](../releases/v3.0.0.md#mruby_post_read_handler-runs-after-nginxs-realip-module)
  and [`$remote_addr` is the address of the client also after a handler has read it too early](../releases/v3.0.0.md#remote_addr-is-the-address-of-the-client-also-after-a-handler-has-read-it-too-early):
  look for `set_real_ip_from`, and there for `mruby_post_read_handler*` and for
  handlers that compare `remote_ip`, `$remote_addr` or `$binary_remote_addr`
  with the address of the load balancer, which is in `$realip_remote_addr`. A
  post_read handler cannot write the header of `real_ip_header` for the module
  any more: name the header that the load balancer sends. For a
  `set_real_ip_from` in a `location`, the rewrite handlers still run before the
  module, and what they read does not stay for the later handlers and the access
  log. v2.8.3 makes only this last change:

  ```nginx
  server {
      set_real_ip_from 192.0.2.10;    # the load balancer
      real_ip_header X-Forwarded-For;
      mruby_post_read_handler_code '
          Nginx::Connection.new.remote_ip      # v2: 192.0.2.10   v3.0.0: the address of the client
          Nginx::Var.new.realip_remote_addr    # 192.0.2.10 on both
          Nginx.return Nginx::DECLINED
      ';
  }
  ```
- [`Nginx::Headers_in#all`, `Nginx::Headers_out#all` and `Nginx::Async::HTTP::Response#headers` have every value of the headers of one name](../releases/v3.0.0.md#nginxheaders_inall-nginxheaders_outall-and-nginxasynchttpresponseheaders-have-every-value-of-the-headers-of-one-name):
  look for `.all` on `headers_in`, `headers_out`, `Nginx::Headers_in` and
  `Nginx::Headers_out`, and for `.headers` on the response that
  `Nginx::Async::HTTP.sub_request` returns and on
  `Nginx::Async::HTTP.last_response`. A value can be an Array, and names that
  differ only in case are one entry:

  ```ruby
  # X-Role: a, X-Role: b, x-role: c
  hin = Nginx::Request.new.headers_in
  hin.all        # v2: {"X-Role" => "b", "x-role" => "c"}   v3.0.0: {"X-Role" => ["a", "b", "c"]}
  hin["X-Role"]  # ["a", "b", "c"] on both
  hin.all.each { |name, value| [value].flatten.each { |v| Nginx.echo "#{name}: #{v}" } }   # runs on both
  ```
- [`rack.input` of a Rack application has the request body for every method](../releases/v3.0.0.md#rackinput-of-a-rack-application-has-the-request-body-for-every-method):
  look for `rack.input` and `HTTP_` in the applications that `run` calls. The
  location needs `mruby_enable_read_request_body on` and a
  `client_body_buffer_size` as large as the bodies that the application takes,
  or reading `rack.input` raises. A value of several headers of one name is
  joined, by the change of `Nginx::Headers_in#all` above. v2.8.3 does the same,
  except for the order of the values with `underscores_in_headers on` and a
  request that has both `X-Name` and `X_Name` ([the entry](../releases/v3.0.0.md#nginxheaders_inall-nginxheaders_outall-and-nginxasynchttpresponseheaders-have-every-value-of-the-headers-of-one-name) has an example):

  ```ruby
  env["rack.input"].read        # a PATCH with a body; v2: ""   v3.0.0: the body
  env["HTTP_X_FORWARDED_FOR"]   # two such headers, a and b; v2: "b"   v3.0.0: "a, b"
  ```
- [A search with a regular expression that takes too many steps raises `RegexpError`](../releases/v3.0.0.md#a-search-with-a-regular-expression-that-takes-too-many-steps-raises-regexperror)
  and [`Regexp#match?`, `String#match?` and `String#=~` raise an error of the search](../releases/v3.0.0.md#regexpmatch-stringmatch-and-string-raise-an-error-of-the-search):
  look for regular expressions on long values, such as a request body, that have
  a loop in a loop (`(a+)+`), or a loop before something that can fail
  (`\s+$`). Write them so that they need few steps, rescue the exception where
  another answer than 500 is due, or set another limit in the init code
  (`mruby_init_code 'Regexp.step_limit = 1_000_000_000';`). v2.8.3 does the same:

  ```ruby
  begin
    body =~ /\s+$/       # v2: takes as long as it needs   v3.0.0: RegexpError after 100,000,000 steps
  rescue RegexpError
    Nginx.return Nginx::HTTP_BAD_REQUEST
  end
  body =~ /\S\s+\z/     # few steps on both
  ```
- [Regular expressions take a String that ends inside of a character, and `String#split` one with a NUL](../releases/v3.0.0.md#regular-expressions-take-a-string-that-ends-inside-of-a-character-and-stringsplit-one-with-a-nul):
  look for code that rescues `ArgumentError` of `sub`, `gsub` or `split`, or that
  tests the parts for `nil`. A handler that has to refuse a value that is not
  valid UTF-8 tests it before. v2.8.3 does the same:

  ```ruby
  "aaa\xF0".sub(/[^a]+/, "x")    # v2: ArgumentError   v3.0.0: "aaax"
  "ab\xF0".split(/[^a-b]+/, 2)   # v2: ["ab", nil]     v3.0.0: ["ab", ""]
  "a\0b,c".split(/,/)            # v2: ArgumentError   v3.0.0: ["a\0b", "c"]
  ```
- [`JSON.generate` and `to_json` write an integer of more than 63 bits as a number](../releases/v3.0.0.md#jsongenerate-and-to_json-write-an-integer-of-more-than-63-bits-as-a-number):
  look for `JSON.generate`, `JSON.dump` and `to_json` with ids, counters or
  numbers of a client that can be that large. Write `to_s` where the receiver
  expects a string, or has to get all the digits. v2.8.4 does the same:

  ```ruby
  JSON.generate({ "id" => 2**64 })        # up to v2.8.3: {"id":"18446744073709551616"}   v3.0.0: {"id":18446744073709551616}
  JSON.generate({ "id" => (2**64).to_s }) # {"id":"18446744073709551616"} on both
  ```
- [`String#match` and `String#match?` take a String as a regular expression](../releases/v3.0.0.md#stringmatch-and-stringmatch-take-a-string-as-a-regular-expression):
  look for `.match(` and `.match?(` with a value of the client as the argument,
  and escape it. v2.8.4 does the same:

  ```ruby
  "order-42".match?('\d+')            # up to v2.8.3: TypeError   v3.0.0: true
  path.match?(Regexp.escape(value))   # the text of the value, on v3.0.0
  path.include?(value)                # the same on both
  ```
- [`Regexp#to_s` has the whole source of an expression, also when the source was cut out of a longer String](../releases/v3.0.0.md#regexpto_s-has-the-whole-source-of-an-expression-also-when-the-source-was-cut-out-of-a-longer-string)
  and [An expression inside another one matches what its source says, also with `\/`, and with white space under the option `x`](../releases/v3.0.0.md#an-expression-inside-another-one-matches-what-its-source-says-also-with--and-with-white-space-under-the-option-x):
  look for `#{}` in regular expressions, and for the `to_s` of one. Check the
  texts that such an expression is for when a part of it is cut out of another
  String or has a `\/`: a part that matched everything, or nothing, now matches
  what it says. v2.8.4 does the same:

  ```ruby
  admin = %r{\/admin}
  "/admin" =~ %r{\A#{admin}}     # up to v2.8.3: nil   v3.0.0: 0
  ```
- [`MatchData#[]`, `#begin`, `#end` and `#offset` and `Regexp.new` take the whole String that names a group or has the options](../releases/v3.0.0.md#matchdata-begin-end-and-offset-and-regexpnew-take-the-whole-string-that-names-a-group-or-has-the-options):
  nothing to change, unless a script looks up the name of a group with a NUL in
  it: it raises `IndexError` now. v2.8.4 does the same.
- [In a build with mruby-encoding or `MRB_UTF8_STRING`, a part of a text around a match keeps the memory of the whole text](../releases/v3.0.0.md#in-a-build-with-mruby-encoding-or-mrb_utf8_string-a-part-of-a-text-around-a-match-keeps-the-memory-of-the-whole-text):
  in such a build, look for a `$1`, or another part of a text that a match gives,
  that a script keeps after the request, and keep a copy, `$1 + ''`. The default
  build is not affected. v2.8.4 does the same.
- [`Nginx::Request#uri_args` and `#post_args` give an argument without `=` the value `""`](../releases/v3.0.0.md#nginxrequesturi_args-and-post_args-give-an-argument-without--the-value-):
  the search above finds `uri_args` and `post_args`. Test whether an argument
  without `=` is there with `key?`, or for the value `""`. v2.8.3 does the same:

  ```ruby
  # a request for /x?a&b=1&c
  args = Nginx::Request.new.uri_args   # v2: {"a" => "b", "1" => "c"}   v3.0.0: {"a" => "", "b" => "1", "c" => ""}
  args.key?("a")                       # whether the argument is there, on v3.0.0
  ```
- [`HTTP::Parser` of `mrbgems/mruby-http` reads the first message of a String](../releases/v3.0.0.md#httpparser-of-mrbgemsmruby-http-reads-the-first-message-of-a-string):
  look for `HTTP::Parser` in the scripts of a build with `mrbgems/mruby-http`,
  which the default build does not have. Pass the data after the first message to
  a new parser, and compare the lengths where such data are to be refused. v2.8.3
  does the same:

  ```ruby
  # two requests, for /a and for /b, in one String
  HTTP::Parser.new.parse_request(two).path   # v2: "/b"   v3.0.0: "/a"
  ```
- [`Kernel#rand` gives each worker numbers of its own](../releases/v3.0.0.md#kernelrand-gives-each-worker-numbers-of-its-own):
  nothing to change, unless the workers have to have the same numbers: call
  `srand(n)` in `mruby_init_code` then. v2.8.3 does the same.
- [`rand(n)` with a limit of `2**32` or more gives other numbers, from the whole range below the limit](../releases/v3.0.0.md#randn-with-a-limit-of-232-or-more-gives-other-numbers-from-the-whole-range-below-the-limit):
  nothing to change for most scripts. With a seed and a limit of `2**32` or
  more, the numbers are others than before. For a value that nobody may
  guess, such as a token, use `SecureRandom.hex(16)`.
- [`Redis#sadd`, `#srem`, `#pfadd`, `#pfcount`, `#pfmerge` and `#watch` raise `TypeError` for a value that is not a String](../releases/v3.0.0.md#redissadd-srem-pfadd-pfcount-pfmerge-and-watch-raise-typeerror-for-a-value-that-is-not-a-string),
  and [`Redis.new` and `Redis.connect_set_udptr` raise `TypeError` for a host that is not a String and a port that is not a number](../releases/v3.0.0.md#redisnew-and-redisconnect_set_udptr-raise-typeerror-for-a-host-that-is-not-a-string-and-a-port-that-is-not-a-number):
  find the calls with `grep -rnE '\.(sadd|srem|pfadd|pfcount|pfmerge|watch)|Redis\.(new|connect_set_udptr)' /path/to/your/scripts`.
  A key, a host or a port that comes from a header, an argument or `ENV` can be
  missing: decide what that means before the call, or rescue the `TypeError`.
  nginx removes the environment variables of its workers unless `nginx.conf` has
  `env REDIS_HOST;`. A build of v2 has the same change, because it clones the gem:

  ```ruby
  # v2: no exception for a host that is nil   v3.0.0: TypeError
  redis = Redis.new(ENV["REDIS_HOST"] || "127.0.0.1", 6379)

  role = Nginx::Headers_in.new["X-Role"]   # nil without the header, an Array for several of them
  redis.sadd "roles", role if role.is_a?(String)
  ```
- [`Redis#set` leaves its Hash of options as it is](../releases/v3.0.0.md#redisset-leaves-its-hash-of-options-as-it-is):
  look for a Hash of options that several calls of `Redis#set` share, for example a
  constant. Every key has its time to live now, and `"NX"` protects every key. Give
  the keys that v2 wrote without a time to live one with `Redis#expire`, or delete
  them.

`Dir.children`, `Dir#each_child`, `Dir.empty?` and the methods of
`Enumerable` on a `Dir` are new to scripts of v2.7, and v2.8.3 has them; the
first two leave out `.` and `..` (see [New features](../releases/v3.0.0.md#new-features)).

## Log monitoring

- [`Exception#inspect`, and so the `mrb_run failed` lines of `error.log`, use a new format](../releases/v3.0.0.md#exceptioninspect-and-so-the-mrb_run-failed-lines-of-errorlog-use-a-new-format-561):
  look in log parsers and alert rules for patterns on `mrb_run failed`
  lines, and for an exception class in parentheses at the end of a line.

  ```
  v2:     mrb_run failed: return 500 HTTP status code to client: error: boom (RuntimeError)
  v3.0.0: mrb_run failed: return 500 HTTP status code to client: error: #<RuntimeError: boom>
  ```

  A pattern such as `\(RuntimeError\)$` becomes `#<RuntimeError: `.
- [A stream session or stream hook that raises logs the backtrace of the exception in a build with `--with-debug`](../releases/v3.0.0.md#a-stream-session-or-stream-hook-that-raises-logs-the-backtrace-of-the-exception-in-a-build-with---with-debug-796):
  nothing to change for most builds. In an nginx built with
  `--with-debug`, an exception of `mruby_stream`, `mruby_stream_init`,
  `mruby_stream_init_worker`, `mruby_stream_exit_worker`, their `_code`
  forms and `mruby_stream_server_context_code` is now followed by its
  backtrace, as in HTTP: one line at the `error` level per frame (for
  example `/path/to/handler.rb:10:in bar`), with the client and the server
  of the session for the code of a session. The `mrb_run failed` lines
  keep their text and their level, and a build without `--with-debug`,
  which `build.sh` makes by default, writes no backtrace. An alert or a
  log parser that counts exceptions by the lines at the `error` level
  counts the `mrb_run failed` lines instead.
- [nginx warns about the `mruby_stream` code of a server that does not run because nginx chooses the server by `server_name`](../releases/v3.0.0.md#nginx-warns-about-the-mruby_stream-code-of-a-server-that-does-not-run-because-nginx-chooses-the-server-by-server_name):
  run `nginx -t` and look for `does not run for connections to`. Move the
  code to the default server of the address, or give the name a `listen`
  address of its own.
- [An exception whose `inspect` raises or does not return a String is logged with the name of its class](../releases/v3.0.0.md#an-exception-whose-inspect-raises-or-does-not-return-a-string-is-logged-with-the-name-of-its-class-799):
  nothing to change. For a script that redefines `inspect` of an exception
  class so that it raises or returns an object that is not a String,
  `error.log` now gets a line for each such exception, where v2 wrote
  none. The line has the level and the text before the exception of the
  other `mrb_run failed` lines (`error`, or `emerg` for
  `mruby_stream_server_context_code`), and names the class in place of
  the `inspect`:

  ```
  error: #<MyError> (inspect raised ArgumentError)
  error: #<MyError> (inspect did not return a String)
  ```

  To see the message of such an exception in `error.log`, make its
  `inspect` return a String. v2.7.7 does the same.
- [The message of `NoMethodError` names the class of the receiver](../releases/v3.0.0.md#the-message-of-nomethoderror-names-the-class-of-the-receiver-561):
  a pattern that ends at `undefined method 'foo'` no longer matches, because
  the message goes on with ` for <class>`.
- [The messages logged while nginx reads the configuration are at the `info` level instead of `notice`](../releases/v3.0.0.md#the-messages-logged-while-nginx-reads-the-configuration-are-at-the-info-level-instead-of-notice-565):
  look in log parsers, alert rules and start scripts for `mechanism enabled`,
  `compile info`, `target variable` and `ngx_mruby NOTICE`. A start of
  nginx no longer writes these lines. `nginx -t` writes them at `[info]` to
  the startup log, which is the file given with `-e`, or else the error log
  path compiled into nginx (`logs/error.log` under the prefix by default).
  nginx copies a line of the startup log to the terminal only at `warn` and
  above, so the output of `nginx -t` does not show them.

  ```
  v2, start:                  [notice] ... ngx_mruby/<version> (mruby/<version>) mechanism enabled in ...
  v3.0.0, start:              no such line
  v3.0.0, nginx -t:           [info] ... ngx_mruby/<version> (mruby/4.1.1) mechanism enabled in ...   (startup log only)
  v3.0.0, nginx -t -e stderr: [info] ... ngx_mruby/<version> (mruby/4.1.1) mechanism enabled in ...   (terminal)
  ```

  A check that looks for one of these lines to see that the module is
  loaded runs `nginx -t -e stderr` and reads its output, or reads the
  startup log after `nginx -t`:

  ```sh
  nginx -t -e stderr 2>&1 | grep 'mechanism enabled'
  ```

- [At the level `info`, the error log has the length of a value, not the value](../releases/v3.0.0.md#at-the-level-info-the-error-log-has-the-length-of-a-value-not-the-value):
  look for patterns on `set variable key:`, `return value=(` and
  `hooked mruby inline`. The lines have lengths in place of the values and the
  code. v2.8.3 does the same:

  ```
  v2:     ... set variable key:token val:abc
  v3.0.0: ... set variable key:token len:3
  ```

- [Some lines of `error.log` name another C function](../releases/v3.0.0.md#some-lines-of-errorlog-name-another-c-function):
  look for patterns on `ngx_http_mruby_content_handler`,
  `ngx_mrb_var_set_vector`, `ngx_mrb_var_set_func` and other names of C
  functions, and on the number after them. Match the text that follows instead:

  ```
  v2:     ... ngx_http_mruby_content_handler:2434 request_file(/srv/www/x.rb) not found
  v3.0.0: ... ngx_http_mruby_run_add_handler:2067 request_file(/srv/www/x.rb) not found
  ```
- [`Nginx.module_version` and the `mechanism enabled` line give 3.0.0](../releases/v3.0.0.md#nginxmodule_version-and-the-mechanism-enabled-line-give-300-823):
  look in scripts for `Nginx.module_version`, and in log parsers and alert
  rules for patterns on the version after `ngx_mruby/`. A comparison with a
  v2 version, such as `2.7.1`, or a pattern such as `ngx_mruby/2\.` no
  longer matches: v3.0.0 and its pre-releases give `3.0.0`.

- [Syntax errors have the messages of Prism](../releases/v3.0.0.md#syntax-errors-have-the-messages-of-prism-678):
  a pattern on the text after `syntax error`, such as
  `unexpected end of file`, no longer matches. Match on `SyntaxError` and on
  the file and line instead.

  ```
  v2.7:              file (eval) line 1: syntax error, unexpected end of file
  v2.8.3 and v3.0.0: file (eval) line 1: syntax error, unexpected end-of-input; expected an expression after the operator
  ```

- [A content handler that ends without output answers 200 with an empty body instead of 500](../releases/v3.0.0.md#a-content-handler-that-ends-without-output-answers-200-with-an-empty-body-instead-of-500-574):
  a pattern on `response body is empty. return NGX_HTTP_INTERNAL_SERVER_ERROR`
  no longer matches for the content handlers of the main request that end
  without output and with no status or a status from 200 to 299 that nginx
  does not answer by itself; it still matches for a status below 200, and
  for `Nginx::HTTP_OK` without output in the other handlers and in
  subrequests.
- [An output body filter that ends with an empty body sends the response instead of closing the connection](../releases/v3.0.0.md#an-output-body-filter-that-ends-with-an-empty-body-sends-the-response-instead-of-closing-the-connection-574):
  an alert on `zero size buf in writer` no longer fires for these
  responses, because nginx sends them.
- [`access_log` writes the variables that mruby log handlers set, and the status that was sent](../releases/v3.0.0.md#access_log-writes-the-variables-that-mruby-log-handlers-set-and-the-status-that-was-sent-770):
  find the `mruby_log_handler` and `mruby_log_handler_code` directives, the
  variables that their code assigns with `Nginx::Var` (`v.NAME = ...` and
  `v.set "NAME", ...`), and the `log_format` lines that name those
  variables. These lines now have the value that the log handler assigned,
  not the value from before it. A line that should keep the value from
  before the log handler names a copy that `set` makes in the location,
  which runs before the log phase:

  ```nginx
  set $tokens "-";
  set $tokens_before_log $tokens;
  ```

  The status in the access log line is the status that was sent, also
  after a log handler raised; its `mrb_run failed` line still goes to
  `error.log`.

## C extensions and mrbgems

This finds the places in the C sources of a gem, or of a program that
embeds mruby, that the entries below are about:

```sh
grep -rnE 'Data_Wrap_Struct|mrb_data_object_alloc|MRB_SET_INSTANCE_TT|MRB_ARGS_|mruby/ext/io\.h|mrb_alloca|mrb_open|allocf|MRB_NO_PRESYM|FROZEN' src/
```

- [An object of a class not declared `MRB_TT_DATA` cannot wrap C data](../releases/v3.0.0.md#c-extensions-an-object-of-a-class-not-declared-mrb_tt_data-cannot-wrap-c-data-561):
  every class whose objects `Data_Wrap_Struct` or `mrb_data_object_alloc`
  creates needs the declaration after `mrb_define_class`:

  ```c
  struct RClass *c = mrb_define_class(mrb, "Uname", mrb->object_class);
  MRB_SET_INSTANCE_TT(c, MRB_TT_DATA);
  ```

- [mruby checks the argument count of a C method against its spec](../releases/v3.0.0.md#c-extensions-mruby-checks-the-argument-count-of-a-c-method-against-its-spec-561):
  compare the spec of each `mrb_define_method` with what its `mrb_get_args`
  reads, in both directions. A method defined with `MRB_ARGS_REQ(2)` that
  reads one string (`mrb_get_args(mrb, "S", &s)`) and is called with one
  argument raises `ArgumentError`; define it with `MRB_ARGS_REQ(1)`. A
  method defined with `MRB_ARGS_REQ(1)` that reads `"o|o"` and is called
  with two arguments raises too; define it with `MRB_ARGS_ARG(1, 1)`.
- [Renamed headers and functions, and `mrb_open()` on failure](../releases/v3.0.0.md#c-extensions-renamed-headers-and-functions-and-mrb_open-on-failure-561):

  ```c
  #include <mruby/io.h>                    /* was <mruby/ext/io.h> */
  void *buf = mrb_temp_alloc(mrb, size);   /* was mrb_alloca(mrb, size) */
  mrb_state *mrb = mrb_open();             /* also in place of mrb_open_allocf(my_allocf, ud) */
  if (MRB_OPEN_FAILURE(mrb)) { /* ... */ } /* was: if (mrb == NULL) */

  /* a custom allocator, in place of mrb_default_allocf() or my_allocf */
  void *mrb_basic_alloc_func(void *ptr, size_t size) { /* ... */ }

  if ((o)->frozen) { /* ... */ }           /* was: if (MRB_FROZEN_P(o)) */
  (o)->frozen = 1;                         /* was MRB_SET_FROZEN_FLAG(o); with 0, MRB_UNSET_FROZEN_FLAG(o) */
  ```

- [Sources that include `mruby.h` need the generated headers](../releases/v3.0.0.md#c-extensions-sources-that-include-mrubyh-need-the-generated-headers-561):
  add `-I<mruby>/build/host/include` next to `-I<mruby>/include` where you
  compile such a source outside the mruby build.

## Checking the result

1. Compile every script with the `mrbc` of mruby 4.1.1. After a build of
   this release (`sh build.sh` or `sh test.sh`), `mruby/bin/mrbc -c` checks
   the syntax of a script: it prints `Syntax OK`, or the line of the error
   (for a constant assigned in a method body,
   `<file>:2:3: syntax error, dynamic constant assignment`) and exits with 1.

   ```sh
   for f in /path/to/scripts/*.rb; do mruby/bin/mrbc -c "$f" || echo "check: $f"; done
   ```

2. Run the parts of a script that do not call the `Nginx` classes with both
   versions, and compare the output. `sh build.sh` leaves an `mruby` command
   with the gems of the build in `mruby/bin/`. Build each version in a
   checkout of its own:

   ```sh
   for v in /path/to/ngx_mruby-v2 /path/to/ngx_mruby-v3; do
     "$v/mruby/bin/mruby" script.rb > "$(basename "$v").txt" 2>&1
   done
   diff ngx_mruby-v2.txt ngx_mruby-v3.txt
   ```

   The `mruby/` directories of v2.8 and v3.0.0 are almost the same: most
   differences come from the gems and the settings of the two builds, so a
   build of `mruby/` alone does not show them.
3. Run the configuration with the module of this release on a test server,
   send the requests that reach each handler, and look in `error.log` for
   `mrb_run failed` lines with `NoMethodError`, `TypeError`,
   `ArgumentError` or `SyntaxError`.

These were checked the same way and did not change, so they need no check:
`String#size` and `#length` count bytes (the mruby-encoding gem is not in
the default build; see [Core gems](../install/README.md#core-gems)); the
`ArgumentError` for a wrong number of arguments; `Exception#message`;
`Struct#inspect`; Integer division and modulo; `Kernel#sleep` with a
number from 0 up, and `#usleep`.
