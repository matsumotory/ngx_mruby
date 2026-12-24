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

ngx_mruby v2 bundles mruby 3.3.0. ngx_mruby v3, in development,
bundles mruby 4.1.1, a security release of mruby 4.1. The v3 plan
(`docs/proposals/v3-plan.md`, section 7, decision 1) sets mruby 4.1.0 as
the mruby of v3, and records that `next` moved to 4.1.1 in #988. The
pre-releases up to `v3.0.0-alpha.5` bundle 4.1.0-rc2, which
differs from 4.1.0 only in its version string, release date and
documentation. `v3.0.0-beta.1` and `v3.0.0-rc.1` bundle 4.1.0; mruby's
release notes of 4.1.1 say that it changes nothing in 4.1.0 but fixes
for memory-safety bugs. The entries of the bundled mruby are the changes
that were found and measured for ngx_mruby, not a complete list. mruby's
own lists of user-visible changes are `doc/mruby3.4.md`, `doc/mruby4.0.md`
and, for 4.1, `NEWS.md` in `mruby/`.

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

  A `build_config.rb` of your own that adds iij/mruby-digest or
  monochromegane/mruby-secure-random drops that line: the default gems have
  the same gem names.
- With the `build_config.rb` of this release, rebuild the module; the
  bundled mruby is built with it
  ([The bundled mruby is 4.1.1 instead of 3.3.0](../releases/v3.0.0.md#the-bundled-mruby-is-411-instead-of-330-561-678-917-988)).
- With a `build_config.rb` of your own
  ([A `build_config.rb` of your own needs the core gem changes of mruby 4.1](../releases/v3.0.0.md#a-build_configrb-of-your-own-needs-the-core-gem-changes-of-mruby-41-561-678)),
  find the lines that select core gems:

  ```sh
  grep -nE 'gembox|mruby-print|hal-posix|mruby-task|mruby-encoding|mruby-sleep|mruby-env|mruby-process|regexp|ngx_mruby_core_gems' build_config.rb
  ```

  To keep the core gems that the default build of ngx_mruby takes, copy
  `NGX_MRUBY_CORE_GEMS` and `ngx_mruby_core_gems` from the
  `build_config.rb` of this release, and call `ngx_mruby_core_gems(conf)`
  in place of `conf.gembox 'full-core'`, as that file does. A build that
  needs fewer gems passes `NGX_MRUBY_CORE_GEMS - %w[...]`. To add a gem that
  the list leaves out, follow [Core gems](../install/README.md#core-gems).
  Where the file takes mattn/mruby-onig-regexp, add the gem that gives `$1`,
  `$&` and the like their values after a match; the path is relative to
  `build_config.rb`
  ([The match variables `$1`, `$&` and the like are read from `$~`](../releases/v3.0.0.md#the-match-variables-1--and-the-like-are-read-from--678-1001)):

  ```ruby
  conf.gem github: 'mattn/mruby-onig-regexp'
  conf.gem './mrbgems/onig-regexp-compat'
  ```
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
  (nginx-acme) before the upgrade, or stays on v2. This finds the
  builds and the configurations that use them:

  ```sh
  grep -rnE 'NGX_MRUBY_AUTO_SSL|auto-ssl|Nginx::SSL::ACME' /path/to/build/scripts /path/to/nginx/conf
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
  `server {}` block ran for the requests that matched no location.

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
  the same. To close a connection deliberately, configure nginx's
  keep-alive policy (`keepalive_timeout`, `keepalive_requests`).
- [A 204 or 304 response through an mruby output filter keeps its connection available](../releases/v3.0.0.md#a-204-or-304-response-through-an-mruby-output-filter-keeps-its-connection-available-849):
  nothing to change. After the header of a 204 or 304 response that
  passes an mruby header filter or body filter, such as the 304 that nginx
  answers to a GET with `If-Modified-Since` or `If-None-Match` for a
  static file, or the 204 of `return 204;`, nginx no longer closes the
  connection. The
  status and the header that the client receives are the same, and no body
  follows the header. To close a connection deliberately, configure
  nginx's keep-alive policy (`keepalive_timeout`, `keepalive_requests`).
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
grep -rnE 'valid_encoding\?|allbits\?|anybits\?|nobits\?|remove_const|module_function|append_features|prepend_features|extend_object|singleton_method_added|\.(included|extended|prepended|inherited|method_added)\(|initialize_copy|respond_to_missing|respond_to\?|method_defined\?|method_missing|instance_methods|\.methods|iv_var|default_proc *=|FileTest|srand|Random\.new|Set\.new|Set\[|flatten_merge|RuntimeError|\.server *=|upstream_server *=|SystemStackError' /path/to/scripts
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

- [`Set#inspect` and `Set#to_s` use a new format, and `Set#flatten_merge` is removed](../releases/v3.0.0.md#setinspect-and-setto_s-use-a-new-format-and-setflatten_merge-is-removed-561):
  the same search for a Set; `set.to_a.join(",")` gives the same string on
  both versions. The search above also finds `flatten_merge`:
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

- [`"#@ivar"`, `"#@@cvar"` and `"#$global"` in a string interpolate the variable](../releases/v3.0.0.md#ivar-cvar-and-global-in-a-string-interpolate-the-variable-678):
  look for `#@` and `#$` in double-quoted strings, heredocs and backquoted
  commands. The search also finds comments; read each line that it finds:

  ```sh
  grep -rnE '#[@$]' /path/to/scripts
  ```

  ```ruby
  @id = 7
  Nginx.rputs "Ticket #@id"     # v2: Ticket #@id   v3.0.0: Ticket 7
  Nginx.rputs "Ticket \#@id"    # Ticket #@id on both
  Nginx.rputs 'Ticket #@id'     # Ticket #@id on both
  ```

- [The match variables `$1`, `$&` and the like are read from `$~`](../releases/v3.0.0.md#the-match-variables-1--and-the-like-are-read-from--678-1001):
  look for assignments to `$~`, for `$10` and above, and for the blocks of
  `String#gsub`, `#gsub!` and `#scan` that read `$1`, `$&` or `$+`. A script
  that only reads the variables after a match needs no change:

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
  with v2. For the code after the block, keep these values and not `$~`.
  [The entry](../releases/v3.0.0.md#the-match-variables-1--and-the-like-are-read-from--678-1001)
  has the details, and what `$~.begin` and `$~.end` give for a group that
  took no part in the match.

- [The last match and `$?` belong to the run of a handler](../releases/v3.0.0.md#the-last-match-and--belong-to-the-run-of-a-handler):
  look for handlers that read `$~`, `$1`, `$&`, `Regexp.last_match` or `$?`
  without a match or a child process of their own, such as a content handler
  that reads the `$1` of an `mruby_set` handler. Pass the text with
  [`Nginx::Request#store`](../class_and_method/README.md#nginxrequeststore---hash)
  or an nginx variable.
- [An `Array`, a `Hash` or a `Struct` that holds itself can be compared](../releases/v3.0.0.md#an-array-a-hash-or-a-struct-that-holds-itself-can-be-compared-678):
  the search above finds `SystemStackError`. Only a script that rescues it
  around such a comparison needs a change.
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
- [`Hash#default_proc=` raises `TypeError` for an object that is not a Proc](../releases/v3.0.0.md#hashdefault_proc-raises-typeerror-for-an-object-that-is-not-a-proc-561):
  the search above finds it; pass a Proc, for example
  `h.default_proc = proc { |hash, key| hash[key] = [] }`.
- [`yield` with keyword arguments to a block with keyword parameters works](../releases/v3.0.0.md#yield-with-keyword-arguments-to-a-block-with-keyword-parameters-works-561):
  nothing to change; a `rescue ArgumentError` that was there for this case
  is no longer reached.
- [A `return` inside a block or a `for` body of handler code ends the code](../releases/v3.0.0.md#a-return-inside-a-block-or-a-for-body-of-handler-code-ends-the-code-561):
  nothing to change in the scripts. A `return` inside a block or the body
  of `for` at the top level of handler code no longer raises
  `LocalJumpError`: the handler answers with the response that its code set
  before the `return`, where v2 answered 500 (v2.7.0 answered 200 with the
  output that a content handler had written before it). Log alerts on
  `unexpected return (LocalJumpError)` no longer fire for it.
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
  that closes the `Dir`.

  ```ruby
  d = Dir.open(path)
  d.close
  begin
    d.read
  rescue RuntimeError            # v2: rescued   v3.0.0: not rescued (IOError)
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
  grep -rnE 'to_hash|fork|system|to_int|Status\.new|exit!|(^|[^_.])exit|sleep *($|[;)}])|Vedis|Cache\.new' /path/to/scripts
  ```

  ```ruby
  ENV.to_hash               # v3.0.0: NoMethodError
  ENV.to_h                  # v3.0.0: the Hash   v2: NoMethodError
  ENV.keys.each_with_object({}) { |k, h| h[k] = ENV[k] }   # the Hash on both
  exit                      # v2: ends the worker process   v3.0.0: SystemExit, the handler answers 500
  Nginx.return Nginx::HTTP_SERVICE_UNAVAILABLE              # 503 on both; the code then runs to its end
  sleep                     # v2: waits until a signal comes   v3.0.0: ArgumentError
  ```

  Start other processes outside nginx instead of `fork` and `system`, and
  keep the data of `Vedis` and `Cache` in Redis or in a store of your own,
  or uncomment the gem's line in `build_config.rb`.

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
  The other constants need a `conf.gem` line of your own.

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
  connection, where v2 went on with the phases and closed it; log alerts
  on its `header already sent` lines no longer fire.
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

- [An `mruby_set` handler that waits in `Nginx::Async.sleep` sets its variable, and the request goes on](../releases/v3.0.0.md#an-mruby_set-handler-that-waits-in-nginxasyncsleep-sets-its-variable-and-the-request-goes-on-715):
  look for `Nginx::Async.sleep` in `mruby_set` and `mruby_set_code`. Code
  that called `Nginx.return` after the sleep to end the request returns
  that status from a later handler, for example a rewrite handler that
  reads the variable.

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
  call, where its response is available.

- [A UDP stream session runs its code once: datagrams that arrive while the code waits do not start it again](../releases/v3.0.0.md#a-udp-stream-session-runs-its-code-once-datagrams-that-arrive-while-the-code-waits-do-not-start-it-again-727):
  look for `Nginx::Stream::Async.sleep` in the code of `listen ... udp`
  servers. On v3.0.0 the code runs once for the session; datagrams that
  arrive during the sleep do not start it again.
- [A stream session that waits when `worker_shutdown_timeout` expires ends then](../releases/v3.0.0.md#a-stream-session-that-waits-when-worker_shutdown_timeout-expires-ends-then-727):
  nothing to change; with `worker_shutdown_timeout`, a stream session whose
  code still sleeps when the timeout expires ends without the code after
  the sleep.
- [`Nginx.redirect` with a local URI takes effect when the handler ends](../releases/v3.0.0.md#nginxredirect-with-a-local-uri-takes-effect-when-the-handler-ends-728):
  look for `Nginx.redirect` with a path in the handlers. On v3.0.0 the code
  after the call runs before the target; its output and its status are not
  sent, while the response headers that it sets and the arguments of the
  request that it changes reach the target:

  ```ruby
  Nginx.redirect "/backend"
  Nginx.rputs "fallback"       # v2: sent with the answer of /backend   v3.0.0: not sent, warn line
  return                        # leave the handler when the code after the call should not run
  ```
- [`Nginx.rputs`, `Nginx.echo`, `Nginx.redirect` and `Nginx::Filter#body=` raise `TypeError` when `to_s` of the argument does not return a String](../releases/v3.0.0.md#nginxrputs-nginxecho-nginxredirect-and-nginxfilterbody-raise-typeerror-when-to_s-of-the-argument-does-not-return-a-string-776):
  look for calls of these methods and of `Nginx::Filter#output` with an
  argument that is not a String, and pass a String, `nil` or a value whose
  `to_s` returns a String instead.
- [`Nginx::Async::HTTP.sub_request` raises a `RuntimeError` in an `mruby_set` handler](../releases/v3.0.0.md#nginxasynchttpsub_request-raises-a-runtimeerror-in-an-mruby_set-handler-735):
  look for `Nginx::Async::HTTP.sub_request` in `mruby_set` and
  `mruby_set_code`. Call it in a rewrite or access handler, which waits for
  the subrequest, and set the variable there with `Nginx::Var#set`.
- [`Nginx::Async::HTTP.last_response` reports the status and an empty body of a subrequest that ended before a response header](../releases/v3.0.0.md#nginxasynchttplast_response-reports-the-status-and-an-empty-body-of-a-subrequest-that-ended-before-a-response-header-915):
  look for code that reads `Nginx::Async::HTTP.last_response`, or the
  response that `Nginx::Async::HTTP.sub_request` returns, and tests for
  status 0, or uses the status, headers or body of an earlier subrequest
  after one that failed. For a subrequest that ends before a response
  header, such as one whose upstream cannot be reached or does not answer
  within `proxy_read_timeout`, or one that nginx answers with `return
  404;`, v3.0.0 gives the status that nginx finished the subrequest with
  (500 when it has none from 100 up), an empty body and the subrequest's
  own headers. v2.7.18 does the same.
- [`Nginx::Async::HTTP.sub_request` sends a GET without a body and without `Content-Length`](../releases/v3.0.0.md#nginxasynchttpsub_request-sends-a-get-without-a-body-and-without-content-length):
  nothing to do, unless the service behind the location of a subrequest
  reads the client's body or its `Content-Length` from the subrequest. It no
  longer gets them; pass what it needs in the query of `sub_request`. v2.8.2
  does the same.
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
- [An `mruby_set` value that cannot be converted to a String answers 500](../releases/v3.0.0.md#an-mruby_set-value-that-cannot-be-converted-to-a-string-answers-500-735):
  look for `mruby_set` and `mruby_set_code` whose code can return a value
  that is not a String, and return a String instead.
- [`Nginx.redirect` with a local URI raises a `RuntimeError` in a log handler](../releases/v3.0.0.md#nginxredirect-with-a-local-uri-raises-a-runtimeerror-in-a-log-handler-770):
  look for `Nginx.redirect` with a path in the code of `mruby_log_handler`
  and `mruby_log_handler_code`, and move the call to a rewrite, access or
  content handler.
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
  output. `Nginx::HTTP_CLOSE` (444) with output, before or after it, sends
  nothing and closes the connection, as v2 does for 444 after the output;
  v2 sent output written after 444 with 200.
- [Methods that have no effect in a handler raise a `RuntimeError` there](../releases/v3.0.0.md#methods-that-have-no-effect-in-a-handler-raise-a-runtimeerror-there-826):
  look in the code of `mruby_log_handler*`, `mruby_output_header_filter*`,
  `mruby_output_body_filter*`, `mruby_set` and `mruby_set_code` for the
  methods of the rows below whose handler is in the third column, and for
  `Nginx::Filter#body` outside a body filter. On v3.0.0 each such call
  raises a `RuntimeError` that names the method and the handler, where v2
  returned without an effect on the response. Remove the call, or move it
  to a handler of the second column.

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
  location inside the call. Move the call to a rewrite or access handler,
  where the redirect takes effect when the handler ends:

  ```ruby
  # in mruby_set_code: v2: the redirect runs inside the call   v3.0.0: RuntimeError, the variable is empty
  Nginx.redirect "/backend"
  # in mruby_rewrite_handler_code: the redirect takes effect when the handler ends, on v3.0.0
  Nginx.redirect "/backend"
  ```

- [Assigning a variable that nginx does not know, or does not let scripts change, raises](../releases/v3.0.0.md#assigning-a-variable-that-nginx-does-not-know-or-does-not-let-scripts-change-raises-854):
  look for assignments with `Nginx::Var` (`v.<name> =` and `set`), and
  for the `error` lines `is not found`, `not changeable` and
  `is not assinged` of `ngx_mrb_var_set_vector` and `ngx_mrb_var_set_func`
  in the `error.log` of a v2 server, which name the variables that such
  an assignment missed. On v3.0.0 the assignment raises `NameError` for a
  name that nginx does not know and `RuntimeError` for a variable that
  nginx does not let scripts change, or keeps no value of, where v2
  logged the line, returned `nil` and went on. Declare the variable with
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
  that starts with `/` is made absolute when `absolute_redirect` is on,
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
  look for handlers that build a header, a redirect URL, the query, the
  method or the unparsed URI of a request from a value of the client, and for
  `mruby_set $args`. Where such a value can contain a CR, an LF or a NUL,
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

`Dir.children`, `Dir#each_child`, `Dir.empty?` and the methods of
`Enumerable` on a `Dir` are new to scripts of v2; the first two leave out
`.` and `..` (see [New features](../releases/v3.0.0.md#new-features)).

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
  `inspect` return a String.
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
  v2, start:                  [notice] ... ngx_mruby/<version> (mruby/3.3.0) mechanism enabled in ...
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
  v2:     file (eval) line 1: syntax error, unexpected end of file
  v3.0.0: file (eval) line 1: syntax error, unexpected end-of-input; expected an expression after the operator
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
grep -rnE 'Data_Wrap_Struct|mrb_data_object_alloc|MRB_SET_INSTANCE_TT|MRB_ARGS_|mruby/ext/io\.h|mrb_alloca|mrb_open|allocf|MRB_NO_PRESYM' src/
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
   versions of mruby. The entries of mruby 4.0.0 were measured this way
   between 2026-10-04 and 2026-10-14: the same Ruby script ran with two
   `mruby` binaries, one built from the mruby tree of ngx_mruby v2 (mruby
   3.3.0) and one from mruby 4.0.0, in Docker (Ubuntu 22.04, gcc 11), with
   mruby's `default` gembox or with the core gems of each version's
   ngx_mruby build (`full-core` and iij/mruby-dir for 3.3.0,
   `NGX_MRUBY_CORE_GEMS` for 4.0.0). The entries of mruby 4.1 were
   measured on 2026-10-29 and 2026-10-31 with the `mruby` command of the
   host build of ngx_mruby, for 4.0.0 and for 4.1.0-rc2 (4.1.0 differs
   from it only in its version string, release date and documentation), and with the
   `mruby` command of mruby 3.3.0 built with its `default` gembox. The
   entries that say "the test suite of ngx_mruby saw the change" also
   changed a response or a log line of ngx_mruby itself. To do the same,
   copy the `mruby/` directory of each version to a directory of its own,
   run `rake MRUBY_CONFIG=default` in each copy, and run your script with
   the `bin/mruby` of both copies. Do
   not run that rake in the `mruby/` of an ngx_mruby checkout: it builds
   into `mruby/build`, where the build of the module keeps its mruby.
3. Run the configuration with the module of this release on a test server,
   send the requests that reach each handler, and look in `error.log` for
   `mrb_run failed` lines with `NoMethodError`, `TypeError`,
   `ArgumentError` or `SyntaxError`.

These were checked the same way and did not change, so they need no check:
`String#size` and `#length` count bytes (the mruby-encoding gem is not in
the default build; see [Core gems](../install/README.md#core-gems)); the
`ArgumentError` for a wrong number of arguments; `Exception#message`;
`Struct#inspect`; `Float#to_s`; Integer division and modulo; `Kernel#sleep`
and `#usleep` (from mruby-sleep).
