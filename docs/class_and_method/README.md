# Mruby API documentation for ngx_mruby

This is the mruby API documentation for ngx_mruby.

ngx_mruby provides mruby APIs to access and manipulate nginx internal data structure. 
You can use these classes and methods in handlers like `mruby_content_handler_code`.

Available APIs depend on your build configuration.
See [Configuring mrbgems](../install/README.md#2-configuring-mrbgems) and [Build options](../install/README.md#build-options) for the build configuration.

TODO: Sort. I don't think alphabetical order is easy to read.

## ngx_mruby HTTP module

The ngx_mruby HTTP module is a nginx module to extend the HTTP server by mruby and the core of ngx_mruby.

__Notice__: `ngx_mruby_mrblib` is a required mrbgem and a part of The HTTP module. The classes and methods provided by `ngx_mruby_mrblib` are documented here.

- [Kernel Module](#kernel-module)
- [Nginx Class](#nginx-class)
- [Nginx::SSL Class](#nginxssl-class)
- [Nginx::Request Class](#nginxrequest-class)
- [Nginx::Server Class](#nginxserver-class)
- [Nginx::Connection Class](#nginxconnection-class)
- [Nginx::Var Class](#nginxvar-class)
- [Nginx::Headers_in Class](#nginxheaders_in-class)
- [Nginx::Headers_out Class](#nginxheaders_out-class)
- [Nginx::Filter Class](#nginxfilter-class)
- [Nginx::Upstream Class](#nginxupstream-class)
- [Nginx::Async Class](#nginxasync-class)
- [Nginx::Async::HTTP Class](#nginxasync-class)

## ngx_mruby stream module

The ngx_mruby stream module is an optional nginx module to handle TCP and UDP stream.

- [Nginx::Stream Class](#nginxstream-class)
- [Nginx::Stream::Connection Class](#nginxstreamconnection-class)
- [Nginx::Stream::Async Class](#nginxstreamasync-class)

## rack-based-api mrbgem 

The rack-based-api mrbgem is an optional bundled mrbgem.
It provides [RACK](https://rack.github.io/) (Ruby Webserver Interface) compatible APIs to make development and testing easier.

- [RACK Compatible API](#rack-compatible-api)

## auto-ssl mrbgem

The auto-ssl mrbgem is an optional bundled mrbgem to support 
[Automatic Certificate Management Environment](https://ietf-wg-acme.github.io/acme/draft-ietf-acme-acme.html) (ACME) 
protocol client. You can easily get SSL certificates from [Let’s Encrypt](https://letsencrypt.org/).

`Nginx::SSL::ACME::Client` speaks ACMEv1, which Let’s Encrypt fully turned off on 1 June 2021 ([End of Life Plan for ACMEv1](https://community.letsencrypt.org/t/end-of-life-plan-for-acmev1/88430)), so it gets no certificate from Let’s Encrypt. The helpers for the dehydrated ACME client (`Nginx::SSL::ACME::Dehydrated`) do not use it.

`Nginx::SSL::ACME::Dehydrated#auto_cert_deploy` runs dehydrated for the server name that was given to `.new`. The name has to be a DNS host name: labels of letters, digits and hyphens, separated by dots, with no hyphen at the start or the end of a label, at most 63 characters in a label and 253 in the name; one dot at the end is allowed. For any other name, and when the client sent no server name, the method raises before it runs dehydrated, and the TLS handshake fails unless the handler rescues the exception. It does not ask whether you want a certificate for the name: list your names in the third argument of `.new` and call `#allow_domain?` first, as [test/conf/auto-ssl/nginx.conf.dehydrated_example](https://github.com/matsumotory/ngx_mruby/blob/master/test/conf/auto-ssl/nginx.conf.dehydrated_example) does.

It is still in early development phase.
See script files in [mrbgems/auto-ssl/mrblib](https://github.com/matsumotory/ngx_mruby/tree/master/mrbgems/auto-ssl/mrblib)
for APIs.

# Add classes and methods reference.

## built-in mrbgems

You can use the following classes with default build configuration.

- [Cache Class](https://github.com/matsumotory/mruby-localmemcache)
- [Dir class](https://github.com/matsumotory/ngx_mruby/tree/master/mruby/mrbgems/mruby-dir)
- [Digest Class](https://github.com/matsumotory/ngx_mruby/tree/master/mrbgems/mruby-digest)
- [ENV class](https://github.com/matsumotory/ngx_mruby/tree/master/mruby/mrbgems/mruby-env)
- [JSON Class](https://github.com/mattn/mruby-json)
- [Mutex class](https://github.com/matsumotory/mruby-mutex)
- [OnigRegexp Class and Regexp Engine](https://github.com/mattn/mruby-onig-regexp)
- [Process Class](https://github.com/matsumotory/ngx_mruby/tree/master/mruby/mrbgems/mruby-process)
- [Redis Class](https://github.com/matsumotory/mruby-redis)
- [SecureRandom Class](https://github.com/monochromegane/mruby-secure-random)
- [Userdata Class](https://github.com/matsumotory/mruby-userdata)
- [Uname Class](https://github.com/matsumotory/mruby-uname)
- [Vedis Class](https://github.com/matsumotory/mruby-vedis)

### Vedis and Cache with the values of a request

`Vedis` keeps its data in the memory of each worker, or in a database file, and
`Cache` keeps it in a file that the workers share. A handler can use a value of
its request as a key:

- Any String can be a key of `Vedis#[]`, `#get`, `#[]=`, `#set`, `#append`,
  `#exists?`, `#strlen` and `#del`, and of `Cache#[]`, `#[]=` and `#delete`.
  Quotes are a part of the key: `v["'a b'"]` is another key than `v["a b"]`.
  `Vedis#[]=`, `#set`, `#append` and `#del` raise `RuntimeError` for the empty
  key, and `Vedis#del` also for a key that the store does not have. `nil`, for a
  header that the request does not have, and an Array, for a header that it has
  twice, raise.
- `Cache#[]=` raises `ArgumentError` for a key or a value with a null byte.
- `Vedis#exec` runs its argument as commands of vedis, and `;` ends a command.
  Do not put a value of a request into it. A command reads a key that starts
  with a digit as a number: `v.exec("SET 007 a")` writes the record of the key
  `7`, and `v.exec("SET 10.0.0.1 a")` the value `.0.1` to that of the key `10`.
  Write and read such a key with `v["10.0.0.1"] = value` and `v["10.0.0.1"]`.
- A key that starts with a null byte and `vt` belongs to vedis itself. `Vedis#[]=`,
  `#set`, `#append` and `#del` raise `RuntimeError` for it, and the store has no
  record for it in the other methods.
- `Cache#[]=` raises `Cache::MemoryPoolFull` when the pool has no room, and the
  key keeps the value that it has. On Linux, that is so also when the disk has
  no room for more of the pool. A handler that uses the names of its clients as
  keys can fill the pool.
- One process at a time works on a pool. When a method of `Cache` cannot get the
  pool for 2 seconds, it raises `Cache::LockTimedOut`. The kernel frees the pool
  when a worker ends in the middle of an operation, and the next worker that uses
  the pool brings it into order.
- A handler can call `Cache.new` for each request. `Cache.new` once, in
  `mruby_init_code`, with the object in a global variable, saves the time to open
  the pool.

The pool of `Cache.new namespace: "name"` is in `/var/tmp/localmemcache`, where
all users of the machine can make files. The gem opens a file there only when
the user of the process or root owns it. On a machine with other users, use
`Cache.new filename: "/path/of/the/pool"` with a directory that only root and
the user of the workers can write to. A new pool has the mode 0600. With
`filename:`, a file that exists keeps its mode: run `chmod 600` on a pool that
ngx_mruby 2.8.2 or an earlier version has made. The environment variable
`LMC_NAMESPACES_ROOT_PATH` names another directory for `namespace:`; the workers
have it only with `env LMC_NAMESPACES_ROOT_PATH;` in `nginx.conf`. A pool keeps
the size that it was made with: `Cache.new` with another `size_mb:` opens the
whole pool as it is.

The gem checks a file of `Vedis.new("/path/of/the/file")` when it reads it, and
refuses one whose pages and records do not fit into each other. Keep the file in
a directory that only the user of nginx can write to.

The two gems are on the C libraries [vedis](https://github.com/symisc/vedis) and
[localmemcache](https://github.com/sck/localmemcache). The default build of
ngx_mruby v3 leaves both out. For a new handler, `Redis` or `Userdata` is the
better choice, and a build that needs neither `Vedis` nor `Cache` can remove
their lines from `build_config.rb`.

### The last match and `$?` belong to the request

`$~`, the variables that are read from it (`$1`, `$&` and the like) and
`Regexp.last_match` belong to the request, and so does `$?`, the status of
the last child process. In the stream module, they belong to the session.

- A request starts with them `nil`.
- A handler that waits in `Nginx::Async.sleep` or
  `Nginx::Async::HTTP.sub_request` has the same ones after the wait as
  before it, while the worker runs the handlers of other requests. A stream
  handler that waits in `Nginx::Stream::Async.sleep` keeps them in the same
  way.
- A later handler or output filter of the request reads those that the one
  before it left: the access handler reads `$1` of the match of an
  `mruby_set` handler, the content handler that of the access handler, and
  the log handler that of the content handler or of the last output filter,
  also after the content handler answered with `Nginx.rputs`. In a build
  that takes `Regexp` from mruby's own mruby-regexp instead of
  mattn/mruby-onig-regexp, a later handler does not read the `$~` of the
  handler before it: only `$?` passes from one handler to the next.
- A subrequest is a request of its own: it starts with `nil`, and its
  matches do not change those of the handler that runs it.
- An internal redirect starts the handlers of the new location with `nil`.
  This applies to `Nginx.redirect` with a path and to the internal
  redirects of nginx, such as `error_page` and `try_files`. The handler that
  called `Nginx.redirect` keeps its own after the call. To pass a value to
  the handlers after an internal redirect, keep the text in a variable of
  the script before the redirect.
- The code that nginx runs outside a request leaves none of them to the
  requests: `mruby_init`, `mruby_init_worker`, `mruby_exit_worker` and the
  same hooks of the stream module, `mruby_server_context_handler_code`,
  `mruby_stream_server_context_code`, `mruby_ssl_handshake_handler`, and
  the `_code` forms of these directives. Each run of that code starts with
  them `nil`. In a build that takes `Regexp` from mruby's own mruby-regexp,
  this holds for the matches at the top level of that code and for the
  blocks and procs written there; the next item says which `$~` the other
  blocks and procs read.
- In a build that takes `Regexp` from mruby's own mruby-regexp, `$~` and the
  variables read from it belong to the scope that matched, as in Ruby: a
  method, a class body, or the top level of a script, whose blocks share it.
  A block or proc keeps the `$~` of the scope that made it, and all the
  handlers that call it share that `$~`, as they share a local variable that
  the block or proc closes over:
  - In the code outside a request, the matches at its top level and the
    blocks and procs written at its top level use one `$~`. It is `nil`
    whenever that code runs again, and whenever a handler that nginx runs,
    outside the Ruby code of another handler, starts or resumes after a wait.
  - A block or proc made in a method or a class body of that code keeps the
    `$~` of that scope, and so does a block or proc that a handler made and
    that the script keeps after the handler ended. Nothing sets that `$~` to
    `nil` between the handlers that call it.

  To use a value of such a block after a wait, keep it in a variable before
  the wait.

### `$~` in the block of `String#gsub` and `#scan`

In the default build, `$~` and `Regexp.last_match` in the block of
`String#gsub`, `#gsub!` and `#scan` are the `MatchData` of the match that the
block is called for. `$~[n]`, `$~[:name]`, `$~.captures` and `$1` onward are
its groups:

```ruby
"a1b2".gsub(/(?<letter>[a-z])(?<digit>\d)/) { $~[:digit] + $~[:letter] }   #=> "1a2b"
```

Each match has a `MatchData` of its own (since 2.8.3), so a `$~` that the
block keeps still has the groups and the positions of its match after the
method returned:

```ruby
matches = []
"a1b2".scan(/([a-z])(\d)/) { matches << $~ }
matches.map { |m| [m[1], m.begin(0)] }   #=> [["a", 0], ["b", 2]]
```

Up to 2.8.2, one `MatchData` served all the matches: `$~[n]`, `$~[:name]`,
`$~.captures` and `Regexp.last_match[n]` gave the groups of the first match
for every match, and a kept `$~` had the positions of the last search, -1
when it found nothing.

These differences from CRuby remain:

- A match in a method that the block calls replaces `$~` for the rest of the
  block, and `$~` is `nil` when that match fails or when the method calls
  `#gsub` or `#scan`. CRuby keeps the `$~` of the block. Keep `$~` in a
  variable before the call.
- After the method returned, CRuby has the last match in `$~`. In the default
  build, `$~` is `nil` after `#gsub` and `#scan`, except after a `#gsub` whose
  last match is empty and at the end of the String, which leaves that match.
  After a `#gsub!` that replaced something, `$~` is the first match. Read what
  you need in the block.
- `$+` is the last group of the regular expression, also when that group took
  no part in the match: after `"ab" =~ /(a)|(z)/`, it is `nil`, where CRuby
  gives `"a"`, the last group that took part. After a match without a group,
  `$+` is the whole match, where CRuby gives `nil`. This holds outside these
  blocks too.
- CRuby raises `RuntimeError` when the block changes the length of the String
  that the method was called on. Here, the method goes on with the changed
  String, and the groups are those of the String as it was when the current
  match was found (since 2.8.3). To search the String as it was at the start,
  call the method on a copy (`s.dup.gsub(...)`), and write
  `s.replace(s.dup.gsub(...))` in place of `s.gsub!(...)`.

The `Redis` class was left out of the default build in 2.7.1 and is in it again since 2.7.2 (see "Redis is in the default build again" in [the 2.7.2 release notes](../releases/v2.7.2.md)).

You can also use the classes of the core gems that
[ngx-mruby-core.gembox](https://github.com/matsumotory/ngx_mruby/blob/master/mrbgems/ngx-mruby-core.gembox) names. They behave as in
mruby 3.3, which 2.x bundled up to 2.7.22; [mruby3-compat](https://github.com/matsumotory/ngx_mruby/blob/master/mrbgems/mruby3-compat/README.md) lists what differs.

### Large integers in JSON

`JSON.generate`, `JSON.pretty_generate`, `JSON.dump` and `to_json` write an
Integer of any size as a number. Up to 2.8.3, they wrote one of more than 63
bits as a string. `JSON.parse` gives a Float for a number that large, and other
receivers, JavaScript for example, keep 53 bits of a number: write `id.to_s`
where all the digits have to arrive.

These methods write an Integer of any size themselves, also one in an Array or
a Hash: an `Integer#to_json` that a script defines is called for `id.to_json`
only.

### The limit of the steps of a regular expression

nginx handles no other request of the worker while a handler runs, a search
with a regular expression included. Some expressions need a number of steps
that grows with the square of the length of the String, or faster: `/\s+$/`
on a long run of spaces with another character after it, or `/(a+)+$/`. Since
2.8.3, a search raises `RegexpError` ("search step limit over") when it takes
more than 100,000,000 steps, and 100 more for each byte of the String. A step
is one way back to another alternative of the expression, one more round of a
loop, one call of a group (`\g<name>`), one character of `.*`, or one byte that
is the same in a comparison with a group (`\1`). 100,000,000 of them took 0.2 to
1 second in an optimized build on linux/arm64, and take about 2 seconds for some
unusual expressions. The searches of one call of `String#gsub`, `#scan` or
`#split` share the limit.

- `match`, `match?`, `=~`, `===`, `String#[]`, `#index`, `#sub`, `#gsub`,
  `#scan` and `#split` raise it. It is not `nil` or `false`, because a handler
  that refuses the requests that match, or that do not match, would take the
  error for an answer. A handler that does not rescue it answers 500, one of
  `mruby_set` included.
- `Regexp.step_limit = n` sets another limit in place of the 100,000,000: 0
  for no limit, and `nil` for the default. `Regexp.step_limit` returns it. It
  belongs to the mrb_state, so set it once, in `mruby_init_code` for the
  handlers of `http {}`, and in `mruby_stream_init_code` for those of
  `stream {}`:

  ```nginx
  mruby_init_code 'Regexp.step_limit = 10_000_000';
  ```

  Take a lower limit when an expression that can need many steps reads values
  of the client. `\A` at the beginning, and a class that does not overlap with
  what follows it, keep the steps low: `/\S\s+\z/` instead of `/\s+\z/`.
- The limit is a part of the onigmo of ngx_mruby. The build takes the Onigmo or
  the Oniguruma that the machine has for development, when there is one, in its
  place ([Configuring mrbgems](../install/README.md#2-configuring-mrbgems) says
  how to build that of ngx_mruby). With an Oniguruma that has
  `onig_set_retry_limit_in_search()`, the limit is one for each search, and not
  for the whole call.

### The regular expressions that a worker keeps

`Regexp.compile`, which each literal calls, keeps the expressions that it
made, so that a handler does not compile `/\Auser/` for each request. Since
2.8.3 it keeps up to 4096, whose sources have up to 1 MB together, and lets
the oldest go. A literal with a value in it, such as `/\A#{r.hostname}\z/`, is
one expression for each value. `Regexp.new` keeps nothing.

`String#match`, `String#match?` and `String#=~` also take a String, the source
of an expression, which they compile at each call (`match` and `match?` since
2.8.4): `name.match?('\d+')` is `name.match?(/\d+/)`. A value of the client in
such a String is a part of the expression, so escape it with `Regexp.escape`.

### The numbers of `Kernel#rand`

`Kernel#rand`, `Array#shuffle` and `Array#sample` take their numbers from one
generator of the mrb_state. Since 2.8.3, each worker gives it a seed of its own
when it starts, before the `mruby_init_worker` and `mruby_stream_init_worker`
hooks. A seed that `srand(n)` chose before the workers start, in
`mruby_init_code` for example, stays: all the workers then have the numbers of
that seed.

This is about the generator that these methods share. `Random.new` without a seed
begins with the same numbers each time, in every worker: give it one, for
example `Random.new(rand(2**31))`.

The numbers are good for a choice between servers or for a sample of the
requests. They are not for a secret: who sees some of them can compute the
others. For a token, a session id, a nonce or a key, use `SecureRandom`, for
example `SecureRandom.hex(16)`.

## SimpleHttp and HttpRequest (the https client)

The default build has an HTTP/1.0 client: `HttpRequest`
([mrbgems/mruby-httprequest](https://github.com/matsumotory/ngx_mruby/tree/v2.x/mrbgems/mruby-httprequest))
over `SimpleHttp`
([mrbgems/mruby-simplehttp](https://github.com/matsumotory/ngx_mruby/tree/v2.x/mrbgems/mruby-simplehttp)).
Its https goes through `PolarSSL::SSL`
([mrbgems/mruby-polarssl](https://github.com/matsumotory/ngx_mruby/tree/v2.x/mrbgems/mruby-polarssl)),
which uses the OpenSSL that nginx links. A request blocks the worker until
the response has been read. On a build that has a `UV` module and no
`TCPSocket`, the client makes http requests through `UV`, which has no TLS,
and `SimpleHttp.new` raises for an https URL instead of sending the request
(since 2.8.1).

```ruby
res = HttpRequest.new.get("https://example.com/")
res.code #=> 200
res.body
```

`res.code`, `res.status` (`"200 OK"`), `res.body` and `res.header` (the text of
all headers) are those of the response, and so are `res["code"]`,
`res["status"]`, `res["body"]` and `res["header"]`. `res["content-type"]` is the
value of a header, with its name in lower case, and an Array when the response
has it more than once. `res.headers` is a Hash of all headers. Since 2.8.3, a
header named `Code`, `Status`, `Body` or `Header` is in `res.headers` only.

The method, the path and the headers go to the server as the script gives
them. Since 2.8.3, a CR, an LF or a NUL in one of them raises `ArgumentError`,
and nothing is sent. The body can have any byte. Nothing is escaped: a script
that puts a value of its own request into the path, which nginx has decoded in
`Nginx::Request#uri`, escapes it, for example with `HttpRequest#escape`. A line
feed at the end counts as well: `["user:password"].pack("m")` and a token that
was read from a file end with one. Use `pack("m0")` and `chomp`:

```ruby
http = HttpRequest.new
http.get("http://127.0.0.1:8080/items/#{http.escape(name)}", nil, { "X-User" => user })

auth = "Basic " + ["#{user}:#{password}"].pack("m0")
http.get("http://127.0.0.1:8080/", nil, { "Authorization" => auth })
```

An https request verifies the server certificate: it checks the chain
against the trusted CAs, and that the certificate was issued for the host of
the URL. The host is matched against the subjectAltName of the certificate,
and an IP address in the URL as an IP address. With an OpenSSL older than
4.1.0, a certificate that has no subjectAltName is matched by its common
name; OpenSSL 4.1.0 and later do not match the common name by default. When
the certificate does not pass, the request raises `PolarSSL::SSL::Error`
with the reason and sends nothing.
`HttpRequest.new(options)` and `SimpleHttp.new(scheme, host, port, options)`
take these options for the requests that the object makes:

| Option | Value | Effect |
|---|---|---|
| `verify:` | `false` | Turns the check off. |
| `ca_file:` | The path of a PEM file of CA certificates | Trusts these CAs in the place of the default ones. |
| `ca_path:` | A directory of CA certificates under their hashed names (as `openssl rehash` makes them), or several separated by `:` | Trusts these CAs in the place of the default ones. |

```ruby
HttpRequest.new(ca_file: "/etc/nginx/private-ca.pem").get("https://internal.example/")
HttpRequest.new(verify: false).get("https://self-signed.example/")
```

A `ca_file:` that cannot be read, and a `ca_path:` directory that is not a
directory or cannot be read, raise, naming it. Without them, the default CAs
are chosen as OpenSSL chooses its own: the file is the one that
`SSL_CERT_FILE` names when the worker's environment has it (the `env`
directive passes it), else the file that OpenSSL was built with; the
directories are those that `SSL_CERT_DIR` names when the environment has
it, else the directory that OpenSSL was built with. The two are chosen
apart, so `SSL_CERT_FILE` alone still leaves the built-in directory in use.
A file or directory that one of the variables names and that cannot be read
raises, naming it; a built-in one is used when it holds certificates. When
neither variable is set and the built-in file and directory give no
certificate, the first CA bundle of the common distributions that exists is
used (`/etc/ssl/certs/ca-certificates.crt`,
`/etc/pki/tls/certs/ca-bundle.crt` and more). A worker reads them once.

An https response read without a block raises when it is not whole: when it
is empty, ends inside its header, has `Content-Length` values that disagree
or one that is not a number, or has a body shorter than its
`Content-Length`. A response to `HEAD`, the
1xx, 204 and 304 statuses, a response with `Transfer-Encoding` and a
response with no `Content-Length` are not checked for the length of their
body.

`PolarSSL::SSL` sets the same on one connection: `set_hostname(name)`,
`set_ca_file(path)`, `set_ca_path(path)`, and
`set_authmode(PolarSSL::SSL::SSL_VERIFY_NONE)` to turn the check off. With
the check on, `handshake` raises when no host name was set. After
`handshake` has set up the connection, these setters and `set_socket` raise.
`read(limit)` returns at most `limit` bytes and at most 16,384 bytes, the
data of one TLS record, for each call, and `nil` at the end of the data;
read until it returns `nil`. A call allocates at most 16 KiB (since 2.8.1;
before, a `limit` above 2147483647 failed).

# Kernel Module

ngx_mruby HTTP module adds two methods to `Kernel` module. These methods are called without a receiver.
Both are provided to write portable code for [mod_mruby](https://github.com/matsumotory/mod_mruby).

## Module Methods

### get_server_class -> class_object

Returns server software class `Nginx`. 

```ruby
Server = get_server_class

Server.echo "hello world"  # Nginx.echo is called
```

### server_name -> string

Returns server software name `NGINX` as a string.

```ruby
if server_name == "NGINX"
  Server = Nginx
elsif server_name == "Apache" 
  Server = Apache
end
```

Every object has this method, so `Nginx::Var.new.server_name` returns `NGINX` as well: to read the variable `$server_name`, the first name of the `server` block, call `Nginx::Var.new.method_missing(:server_name)`.

# Nginx Class

## Class Methods

### Nginx.rputs(string)

Puts response text. In an HTTP log handler, `Nginx.rputs` and `Nginx.echo` convert their argument as usual and write no response bytes. Use `Nginx.log` to write to the error log.
If a post-read, server rewrite, rewrite, access or content handler raises an exception afterwards, the request gets 500 and the text is not sent, unless the code has called `Nginx.redirect` with a path: the other location answers then.
Since 2.7.1 this also holds for a handler that raises before it waits in `Nginx::Async`; in 2.7.0 such a handler sent the text with status 200.
In an `mruby_set*` handler, a log handler or an output filter, the text is not sent after an exception either, and the request goes on as after an exception without output: `Content-Length` does not count the text (since 2.7.1).
For an `mruby_set*` handler this holds when the code raises before it waits in `Nginx::Async`. When it raises after `Nginx::Async.sleep`, the request gets 500; when it raises after `Nginx::Async::HTTP.sub_request`, nginx has already gone on with the request, which ends as described under [Nginx::Async::HTTP#sub_request](#nginxasynchttpsub_requestlocation-string_or_hashnil).
The text of an `mruby_set*` handler goes out before the text of the later handler that writes the response, and not at all when a file or an upstream is the response. When this or another `mruby_set*` handler of the location waits in `Nginx::Async`, the text is the response and ends the request, as described there, unless the code that has written it ends with `Nginx.return Nginx::DECLINED`.
To end a content handler early after writing the text, leave it with `return` instead of `raise`.
Text that is not sent does not count in the `Content-Length` of the response that the client gets instead: after a status that nginx or an `error_page` answers, `Nginx::DECLINED`, a local `Nginx.redirect` or an exception, in an `mruby_set*` handler, and in an output header filter on a response that `Nginx.rputs` did not write (since 2.8.3).
In a post-read or access handler, the text is the response and ends the request, unless the handler sets another status after it (see [Nginx.return](#nginxreturnnginx_status_code)): the later phases do not run, `proxy_pass` among them, with or without a wait in `Nginx::Async` before (since 2.8.3). Up to 2.8.2, such a handler that did not wait sent the response, and nginx went on with the request, so that it still reached the upstream of a `proxy_pass`, and then closed the connection. A handler that lets the request go on writes no text.

```ruby
Nginx.rputs "hello ngx_mruby world!"
```

An argument that is not a String is converted with `to_s`, so `Nginx.rputs nil`
writes nothing, as `print nil` does in CRuby. A content handler that writes
nothing and sets no status answers 500 (see
[Nginx.return](#nginxreturnnginx_status_code)).

When `to_s` is missing (a `BasicObject`, for example) or raises, `Nginx.rputs`
raises that exception (`NoMethodError` when `to_s` is missing), and since
2.7.6 a `to_s` that returns something other than a String makes it raise
`TypeError`; up to 2.7.5 such a `to_s` could end the worker process. In each
case nothing is written.

### Nginx.echo(string)

Puts response text with a newline.
Like `Nginx.rputs`, the text is not sent when the handler raises an exception afterwards (since 2.7.1).
An argument that is not a String is converted with `to_s` as for `Nginx.rputs`, which raises the same exceptions when it cannot be converted.

```ruby
Nginx.echo "hello ngx_mruby world!"
```

is equal to

```ruby
Nginx.rputs "hello ngx_mruby world!\n"
```

### Nginx.return(nginx_status_code)

Returns [nginx status code](#constants-for-http-status) to send back HTTP status to the client or
control nginx request processing flow. The status code consists of nginx internal status and HTTP status.

```ruby
Nginx.return Nginx::HTTP_SERVICE_UNAVAILABLE  # returns HTTP status 503
```

The code goes on after the call. When a handler calls `Nginx.return` again, the
last value counts, so a `Nginx.return Nginx::DECLINED` at its end, which lets
the request go on, takes back a 403 from before it. In a handler that refuses
some requests, write both cases with `if` and `else`:

```nginx
location /internal/ {
    mruby_access_handler_code '
         if Nginx::Connection.new.remote_ip.start_with?("192.0.2.")
           Nginx.return Nginx::DECLINED        # the request goes on
         else
           Nginx.return Nginx::HTTP_FORBIDDEN  # 403
         end
    ';
}
```

A content handler that ends without output answers 500 with nginx's error
page, unless it set a status that nginx answers by itself:
`Nginx::HTTP_CREATED`, `Nginx::HTTP_NO_CONTENT` (204 without a body) or a
status from 300 up. This covers `Nginx::HTTP_OK` and the other 2xx statuses
as well as a handler that sets no status. error.log gets a line at the error
level that ends with `response body is empty. return NGX_HTTP_INTERNAL_SERVER_ERROR`.
To answer with an empty body, use `Nginx::HTTP_NO_CONTENT`:

```nginx
location /empty {
    mruby_content_handler_code 'Nginx.return Nginx::HTTP_NO_CONTENT';  # 204 without a body
}
```

A content handler on the main request that writes output with `Nginx.rputs`
or `Nginx.echo` and then calls `Nginx.return` (or `Nginx.send_header`,
`Nginx.status_code=`) answers as follows, also after
`Nginx::Async::HTTP.sub_request` resumed it:

- `Nginx::HTTP_OK`, or another status below 300 other than
  `Nginx::HTTP_CREATED` and `Nginx::HTTP_NO_CONTENT`: the output, with that
  status and `Content-Length` of the output, like nginx's own
  `return 202 "text";` without its `Content-Type`. A status below 200
  goes out the same way, although HTTP does not allow a final response with
  it. `Nginx.return 0` sets no status, and the output gets 200. Since 2.7.2;
  in 2.7.1 these statuses, other than 200, left the client without a
  response.
- `Nginx::HTTP_CREATED`, `Nginx::HTTP_NO_CONTENT` or a status from 300 up:
  nginx's own response for that status, without the output.

A status set before the first `Nginx.rputs` or `Nginx.echo` does not apply to
the output: the response is 200.

```nginx
location /accepted {
    mruby_content_handler_code '
         Nginx.rputs "queued"
         Nginx.return Nginx::HTTP_ACCEPTED  # 202 with the body "queued"
    ';
}
```

A rewrite or server rewrite handler ends the request without a response when it
sets no status and writes no output, or when it ends with `Nginx::OK` or a
status below 300 other than `Nginx::HTTP_OK`, `Nginx::HTTP_CREATED` and
`Nginx::HTTP_NO_CONTENT`, such as `Nginx::HTTP_ACCEPTED`, also after output. An
access or post-read handler does so with such a status, and, after
`Nginx::Async.sleep`, without a result or with `Nginx::OK`. nginx then closes
the connection of the client, also when the client asked to keep it alive, and
does not handle a request that the client has already sent after this one on
the same connection. With HTTP/2 and HTTP/3, only the stream of the request
ends. Since 2.8.4; up to 2.8.3 a kept-alive connection stayed open. To let the
request go on, end the handler with `Nginx.return Nginx::DECLINED` (with `if`
and `else`, as above, when it also refuses requests); to answer it, write the
response with `Nginx.rputs`, or return a status that nginx answers, such as
`Nginx::HTTP_NO_CONTENT`.

Do not end a handler with `Nginx::DONE`: nginx reads it as "the handler goes on
with the request by itself", and nothing in a script does that. After a
post-read, server rewrite, rewrite or access handler, and after an `mruby_set*`
handler that nginx has waited for, nginx leaves the request as it is: the client
gets no response, and its connection stays open. The handler does not run again,
also when a subrequest still runs that it does not wait for, because
`Nginx::Async::HTTP.sub_request` raised in a block that a method written in C
calls and the code went on. A content handler ends the request without a
response, and the connection closes, as above, unless an `mruby_set*` handler
for which nginx does not wait still waits for a subrequest and answers after it.
In a subrequest, a content handler that ends so ends the subrequest without a
response body, and so does a handler of another phase after a subrequest of its
own; `auth_request` answers 500 then. Since 2.8.4, the value means the same with
and without a wait in `Nginx::Async` before it.

In a subrequest (`Nginx::Async::HTTP.sub_request`, an SSI include,
`auth_request`), only `Nginx::HTTP_OK` without output answers 500. A content
handler that writes nothing there and sets no status or another status below
300 ends the subrequest without a response body, and the parent request
answers. After output, a status other than `Nginx::HTTP_OK` ends the
subrequest without a response body as well.

In an output header or body filter, a status from 200 up becomes the status of
the response that the filter runs on, also when nginx relays that response
from an upstream, and the response goes on with its body, except with
`Nginx::HTTP_NO_CONTENT` and `Nginx::HTTP_NOT_MODIFIED`, which have none. A
body filter replaces the body with
[Nginx::Filter#body=](#nginxfilterbodystring). A value below 200, such as
`Nginx::OK` or `Nginx::DECLINED`, leaves the status of the response as it is,
with one exception: `Nginx::ERROR` in the body filter of a location without a
header filter closes the connection without a response. Text that a body filter
writes with `Nginx.rputs` is not in the response, and does not change its
status. An exception in a filter sets the status 500. Since 2.8.3; up
to 2.8.2 an HTTP/1.1 client got the status line of the upstream whatever the
filter set, `Nginx::HTTP_OK` in a filter set the status 500, and the text of a
body filter could set the status 200.

Neither a status nor an exception keeps the body of the response from the
client: a filter that refuses a response replaces the body as well, also in the
`rescue` for its own exceptions
([A filter that raises](../directives/README.md#a-filter-that-raises)).

When a header filter sets a status from 200 up in place of the 101 of an
upstream, or in place of the 200 to `CONNECT`, the response has an empty body,
and the connection closes after it ([the directives](../directives/README.md#mruby_output_body_filter-mruby_output_body_filter_code-mruby_output_header_filter-and-mruby_output_header_filter_code)).

In a rewrite or access handler, a value below 0, such as `Nginx::DECLINED`, lets
the request go on, but on the 2.x line it stays the status of the request until
the response has one. nginx's slice module takes a request with a status for one
that is answered, and `$slice_range` is empty: in a location with `slice`, the
upstream then sends the whole file, and a request with `Range` gets all of it
with 200. A `Nginx.return Nginx::OK` in the access handler of the location sets
no status, also after a rewrite handler that returned `Nginx::DECLINED`. With
`satisfy any`, `Nginx::OK` also allows the request, whatever `allow`, `deny` and
`auth_basic` say.

Don't confuse `Nginx.return` method with mruby's `return` statement.
ngx_mruby v2 supports `return` statement in handler code as below.
It just returns from the handler.

```nginx
location /foo {
    mruby_content_handler_code '
         Nginx.rputs "foo"            # generates HTTP body "foo"
         Nginx.return Nginx::HTTP_OK  # returns HTTP status 200 
         return if true               # returns from this handler
         Nginx.rputs "bar"            # not reached
    ';
}
```

A `return` inside a block or inside the body of `for` at the top level of
handler code ends the code as well since 2.8.0. Up to 2.7.22, which bundled
mruby 3.3.0, it raised `LocalJumpError` (`unexpected return`), and a rewrite or
content handler answered 500. Calling `Nginx.return` there does not end the
code: it sets the status, and the code after the block still runs. Code that
also has to run on 2.7.22 leaves the block with `break` and calls `return` at
the top level of the code, or puts the code in a method and calls it:

```nginx
location /foo_break {
    mruby_content_handler_code '
         done = false
         ["foo"].each do |body|
           Nginx.rputs body             # generates HTTP body "foo"
           Nginx.return Nginx::HTTP_OK  # returns HTTP status 200
           done = true
           break                        # leaves the block
         end
         return if done                 # returns from this handler
         Nginx.rputs "bar"              # not reached
    ';
}

location /foo_method {
    mruby_content_handler_code '
         def foo
           ["foo"].each do |body|
             Nginx.rputs body             # generates HTTP body "foo"
             Nginx.return Nginx::HTTP_OK  # returns HTTP status 200
             return                       # returns from the method foo
           end
           Nginx.rputs "bar"              # not reached
         end
         foo
    ';
}
```

### Nginx.send_header(nginx_status_code)

Alias for ``Nginx.return``

### Nginx.status_code=(nginx_status_code)

Alias for ``Nginx.return``

### Nginx.errlogger(log_level, string)

Sends an error to the log file via [ngx_log_error()](https://www.nginx.com/resources/wiki/extending/api/logging/#c.ngx_log_error).
The method accepts one of [log levels](#constants-for-log-levels) and a message to send as arguments.

```ruby
Nginx.errlogger Nginx::LOG_ERR, "ngx_mruby error!"
```

You will see an error message in error.log as below.

```
2014/03/03 00:07:09 [error] 37667#0: *2 ngx_mruby error!, client: 192.168.12.9, server: localhost, request: "GET /log-test HTTP/1.1", host: "192.168.12.9:8001"
```

The code of `mruby_init*`, `mruby_init_worker*`, `mruby_exit_worker*`, `mruby_ssl_handshake_handler*` and `mruby_server_context_handler_code` runs outside a request.
There the method writes the message to nginx's error log, without the client and request part (since 2.7.1; 2.7.0 raised a `RuntimeError` when the process had not handled a request yet, and otherwise wrote through the last request that the process had handled).

Code outside a request can also call `Nginx.module_name`, `Nginx.module_version`, `Nginx.nginx_version`, `Nginx.server_version`, `Nginx.configure`, `Nginx.remove_global_variable` and `server_name`, use the constants, and use classes that do not depend on a request, such as `Userdata`.
Since 2.7.1 the request-scoped methods raise a `RuntimeError` (`this method can only be used while processing a request`) there: the methods of `Nginx::Request`, `Nginx::Var`, `Nginx::Headers_in`, `Nginx::Headers_out`, `Nginx::Connection`, `Nginx::Server`, `Nginx::Filter`, `Nginx::Upstream` and `Nginx::Async`, and `Nginx.rputs`, `Nginx.echo`, `Nginx.return`, `Nginx.send_header`, `Nginx.status_code=` and `Nginx.redirect`.
In 2.7.0 they crashed the process when it had not handled a request yet, and otherwise returned or changed data of the last request that the process had handled.
`Nginx::Server#add_listener` works only in `mruby_server_context_handler_code`, and `Nginx::SSL` only in `mruby_ssl_handshake_handler*`.

### Nginx.log(log_level, string)

Alias for Nginx.errlogger.
Outside a request it writes to nginx's error log, as described under `Nginx.errlogger` (since 2.7.1).

### Nginx.module_name -> string

Returns module name `ngx_mruby`.

```ruby
Nginx.echo Nginx.module_name #=> ngx_mruby
```

### Nginx.module_version -> string

Returns ngx_mruby version as a string. 2.7.2 to 2.7.8 return `2.7.1`, not their own version; from 2.7.9 on, it is the version of the release ([v2.7.9.md](../releases/v2.7.9.md)).

```ruby
Nginx.echo Nginx.module_version #=> 2.7.10
```

### Nginx.nginx_version -> string

Returns nginx version as a string.

```ruby
Nginx.echo Nginx.nginx_version #=> 1.4.4
```

### Nginx.server_version -> string

Returns server software version as a string. Alias for ``Nginx.nginx_version``.
It's provided to write portable code for [mod_mruby](https://github.com/matsumotory/mod_mruby).

### Nginx.configure -> string

Returns nginx build configuration as a string. It's same as output of `nginx -V` configure arguments.

```ruby
Nginx.echo Nginx.configure #=>  --add-module=/path/to/ngx_mruby \
                           #    --add-module=/path/to/ngx_mruby/dependence/ngx_devel_kit \
                           #    --prefix=/usr/local/nginx-1.4.4
```

### Nginx.redirect(url_or_internal_location, http_status=Nginx::HTTP_MOVED_TEMPORARILY)

Redirects to the URL or the internal location. It is designed to be used in the rewrite handlers.

A `url_or_internal_location` that is not a String is converted with `to_s`. When `to_s` is missing or raises, `Nginx.redirect` raises that exception, and since 2.7.6 a `to_s` that returns something other than a String makes it raise `TypeError`; up to 2.7.5 such a `to_s` could end the worker process. In each case no redirect is made.

The URL redirect returns HTTP status codes 3xx like `307 Temporary Redirect` with `Location` header to the client. An external URL (one that starts with `http://`, `https://` or `$scheme`) that contains a CR, an LF or a NUL raises `ArgumentError` (since 2.8.2) and no redirect is made.

The `http_status` of a URL redirect must be an Integer. Since 2.7.8, another value, `nil` included, makes `Nginx.redirect` raise `TypeError` (`String cannot be converted to Integer`, with the class of the value) and no redirect is made; up to 2.7.7 such a value gave a status line without a valid status, or no response for `nil`. An internal redirect has no status code and ignores `http_status`.

`Nginx.redirect` takes one or two arguments. Since 2.7.8, a third argument makes it raise `ArgumentError` (`wrong number of arguments (given 3, expected 1..2)`) and no redirect is made; up to 2.7.7 a call with three arguments raised no error, and its result was not defined.

```ruby
Nginx.redirect "http://ngx.mruby.org/", Nginx::HTTP_MOVED_PERMANENTLY
```

The internal redirect never returns response to the client. The original request is internally forwarded to
other location, then the location returns to a response to the client.
A location that contains a NUL raises `ArgumentError` (since 2.8.3) and no redirect is made. A CR or an LF is accepted, and nginx escapes it when it sends the request to an upstream.
See [error_page](http://nginx.org/en/docs/http/ngx_http_core_module.html#error_page) and
[internal](http://nginx.org/en/docs/http/ngx_http_core_module.html#internal) directives, and
[Creating NGINX Rewrite Rules](https://www.nginx.com/blog/creating-nginx-rewrite-rules/) for more about the internal redirect.

Check a value of the client before it becomes a part of the location: see [Paths built from a value of the client](#paths-built-from-a-value-of-the-client).

The internal redirect takes effect when the handler ends (since 2.8.3): the code after the call runs first, and then nginx runs the phases of the other location as it does for a request to that location.
Its access control decides about the request (`auth_request`, `allow` and `deny`, an mruby access handler), its handlers can wait in `Nginx::Async`, and its response is the only one that the client gets.
What the handler does after the call does not change this: the output and the status that it writes or sets, before or after the call, are not sent, `Nginx::DECLINED` has no effect, and an exception is logged. A handler can call `Nginx::Async.sleep` or `Nginx::Async::HTTP.sub_request` before or after the call, except an `mruby_set*` handler (below). The first call with a path counts, and a later call of the same handler has no effect.
The other location gets the arguments that the request had at the call. Its response has the response headers that the handler set.
Up to 2.8.2 the internal redirect ran the handlers of the other location before the call returned, and the calling handler still had a result of its own (see [the 2.8.3 release notes](../releases/v2.8.3.md)).

When an mruby handler or filter of the other location raises an exception, the exception ends that handler as it does without the redirect: the request gets 500 unless its response was already started.
The exception does not reach the code that called `Nginx.redirect`.
This holds since 2.7.3; up to 2.7.2 the exception reached the calling code, which could rescue it, and nginx did not finish the request.

In an `mruby_set*` handler, the internal redirect takes effect after the variable has its value (since 2.8.3): the directives of the rewrite module that follow `mruby_set*` in the location, such as `return` and `rewrite`, do not run, and the other location answers the request. Prefer a rewrite handler, which runs before these directives.
nginx goes on with these directives while the code of an `mruby_set*` handler waits, so the order of the wait and the call matters:

- After the call, the code cannot wait: `Nginx::Async.sleep` and `Nginx::Async::HTTP.sub_request` raise a `RuntimeError` (`Nginx::Async.sleep is not available in an mruby_set handler after Nginx.redirect with a local URI`), as they did up to 2.8.2. The other location answers, also when the exception ends the code.
- When the code waits in `Nginx::Async.sleep` before the call, these directives run during the wait, and a `return` among them answers the request instead of the other location.
- When the code waits in `Nginx::Async::HTTP.sub_request` before the call, nginx does not wait for the handler (see [Nginx::Async::HTTP#sub_request](#nginxasynchttpsub_requestlocation-string_or_hashnil)), and the call raises a `RuntimeError` (since 2.8.3). When the code does not rescue it, the client gets 500, as for every exception after a subrequest of an `mruby_set*` handler, or no response where that section says so.

Choose the location in a rewrite or access handler, before nginx makes a response. In an output header or body filter, which runs while nginx sends one, the internal redirect waits until the code of the filter has ended and nginx has dropped that response (since 2.8.3): the client gets the response of the other location alone.
In place of the 101 of an upstream, or of the 200 to `CONNECT`, that response has the status of the other location, and the connection closes after it, as after a status that a header filter sets there ([the directives](../directives/README.md#mruby_output_body_filter-mruby_output_body_filter_code-mruby_output_header_filter-and-mruby_output_header_filter_code)).
The first call of a filter counts, also when an `mruby_set*` handler for which nginx does not wait ends the request before the internal redirect: its text is not sent, and a status with which it ends the request is that of the response (since 2.8.4). The fields that describe the body of the dropped response (`Content-Length`, `Content-Encoding`, `Content-Range`, `ETag`, `Last-Modified`, `Accept-Ranges`) are not in the new response; its other fields are, and an HTTP/1.1 client still gets the status line of an upstream (`404 Not Found`), unless that is one for no body or a part of one (204, 206, 304).
The other location gets the body of the request when nginx had read it before the filter ran, for `mruby_enable_read_request_body on` or for an upstream. nginx discards a body that nothing has read when a response starts, and the other location gets an empty one.
With `proxy_request_buffering off` (`fastcgi_request_buffering` and the like), and with `grpc_pass`, nginx passes the body on to the first upstream without keeping it. An upstream of the other location can then wait for a body that does not come, and the client gets 504 after `proxy_read_timeout`, as after an `error_page` for a status of the first upstream. When a rewrite or access handler of the first location has read the body (`mruby_enable_read_request_body on`), the other location gets it.
Up to 2.8.2 the redirect ran inside the call, while nginx was sending the first response. v3 raises a `RuntimeError` in a filter instead.

In a log handler, the response has already been sent, and `Nginx.redirect` with a path raises a `RuntimeError` (`Nginx.redirect with a local URI is not available in a log handler`) and makes no internal redirect (since 2.8.3). Up to 2.8.2 the call ran the phases of the other location for a request whose response was out. A URL works there as before. To send a request to another location, call `Nginx.redirect` in a rewrite, access or content handler.
Ruby code that ngx_mruby runs outside a handler, such as an `inspect` that an exception class redefines, raises as well (`Nginx.redirect with a local URI is not available without a running handler fiber`).

```nginx
location /secret-location {
  internal;
  mruby_content_handler_code '
    r = Nginx::Request.new
    Nginx.echo "Returns from /secret-location."
    Nginx.return Nginx::HTTP_OK
  ';
}

location /public-location {
  mruby_content_handler_code '
    Nginx.redirect "/secret-location"
  ';
}
```

#### Paths built from a value of the client

nginx resolves `.` and `..` in the URI that a client sends. It uses a path that a script gives to `Nginx.redirect`, `Nginx::Request#uri=` or `Nginx::Async::HTTP.sub_request` as it is, like a path that its own `rewrite` and `try_files` build from a variable. `/files/../private/a.txt` selects the location `/files/`, and names a file outside `/files/`. So check a value of the client before it becomes a part of a path:

```ruby
name = Nginx::Request.new.uri_args["name"].to_s
if name =~ /\A[0-9A-Za-z_-]+(\.[0-9A-Za-z_-]+)*\z/
  Nginx.redirect "/files/" + name
else
  Nginx.return Nginx::HTTP_BAD_REQUEST
end
```

### Nginx.remove_global_variable

Removes a mruby's global variable.

```ruby
$a = 1
Nginx.echo global_variables #=> [:$$, :$?, :$~, :$stdin, :$stderr, :$stdout, :$a]
Nginx.remove_global_variable :$a
Nginx.echo global_variables #=> [:$$, :$?, :$~, :$stdin, :$stderr, :$stdout]
```

`$~` and `$?` belong to the request ([The last match and `$?` belong to
the request](#the-last-match-and--belong-to-the-request)): they are always
in the list, and `Nginx.remove_global_variable` sets them to `nil` instead
of removing them. `$&`, `$1` and the like are in the list once the worker
has matched; a script reads them from `$~` of its request.

## Constants

### Constants for log levels

Log levels for `Nginx.errlogger` that mirror nginx error log levels.
See [nginx log levels](https://www.nginx.com/resources/wiki/extending/api/logging/#ngx-log-error) and 
[core/ngx_log.h](https://github.com/nginx/nginx/blob/master/src/core/ngx_log.h).

Name|Description
-----|-----------
Nginx::LOG_STDERR|Defined in core/ngx_log.h, but it's never used
Nginx::LOG_EMERG|Emergency error log level
Nginx::LOG_ALERT|Alert error log level
Nginx::LOG_CRIT|Critical error log level
Nginx::LOG_ERR|Error log level
Nginx::LOG_WARN|Warning log level
Nginx::LOG_NOTICE|Notice log level
Nginx::LOG_INFO|Information log level
Nginx::LOG_DEBUG|Debug log level

### Constants for HTTP status

HTTP status and internal nginx status for `Nginx.return`.
See nginx [HTTP Return Codes](https://www.nginx.com/resources/wiki/extending/api/http/) for the HTTP statuses.
The statuses from `Nginx::OK` (0) to `Nginx::ABORT` (-6) are internally used to control nginx processing flow.
They are defined in [core/ngx_core.h](https://github.com/nginx/nginx/blob/master/src/core/ngx_core.h).

Name|Value
-----|-----------
Nginx::OK|0
Nginx::ERROR|-1
Nginx::AGAIN|-2
Nginx::BUSY|-3
Nginx::DONE|-4
Nginx::DECLINED|-5
Nginx::ABORT|-6
Nginx::HTTP_CONTINUE|100
Nginx::HTTP_SWITCHING_PROTOCOLS|101
Nginx::HTTP_PROCESSING|102
Nginx::HTTP_OK|200
Nginx::HTTP_CREATED|201
Nginx::HTTP_ACCEPTED|202
Nginx::HTTP_NO_CONTENT|204
Nginx::HTTP_PARTIAL_CONTENT|206
Nginx::HTTP_SPECIAL_RESPONSE|300
Nginx::HTTP_MOVED_PERMANENTLY|301
Nginx::HTTP_MOVED_TEMPORARILY|302
Nginx::HTTP_SEE_OTHER|303
Nginx::HTTP_NOT_MODIFIED|304
Nginx::HTTP_TEMPORARY_REDIRECT|307
Nginx::HTTP_BAD_REQUEST|400
Nginx::HTTP_UNAUTHORIZED|401
Nginx::HTTP_FORBIDDEN|403
Nginx::HTTP_NOT_FOUND|404
Nginx::HTTP_NOT_ALLOWED|405
Nginx::HTTP_REQUEST_TIME_OUT|408
Nginx::HTTP_CONFLICT|409
Nginx::HTTP_LENGTH_REQUIRED|411
Nginx::HTTP_PRECONDITION_FAILED|412
Nginx::HTTP_REQUEST_ENTITY_TOO_LARGE|413
Nginx::HTTP_REQUEST_URI_TOO_LARGE|414
Nginx::HTTP_UNSUPPORTED_MEDIA_TYPE|415
Nginx::HTTP_RANGE_NOT_SATISFIABLE|416
Nginx::HTTP_TOO_MANY_REQUESTS|429
Nginx::HTTP_CLOSE|444
Nginx::HTTP_NGINX_CODES|494
Nginx::HTTP_REQUEST_HEADER_TOO_LARGE|494
Nginx::HTTPS_CERT_ERROR|495
Nginx::HTTPS_NO_CERT|496
Nginx::HTTP_TO_HTTPS|497
Nginx::HTTP_CLIENT_CLOSED_REQUEST|499
Nginx::HTTP_INTERNAL_SERVER_ERROR|500
Nginx::HTTP_NOT_IMPLEMENTED|501
Nginx::HTTP_BAD_GATEWAY|502
Nginx::HTTP_SERVICE_UNAVAILABLE|503
Nginx::HTTP_GATEWAY_TIME_OUT|504
Nginx::HTTP_INSUFFICIENT_STORAGE|507

# Nginx::SSL Class

Nginx::SSL class is designed to be used in the ssl handshake handlers.
Since 2.7.1 its methods raise a `RuntimeError` when they are called anywhere else, for example in `mruby_content_handler_code`; in 2.7.0 such a call could crash the worker or return meaningless values.
A handshake whose code sets no certificate, also one whose code does not call `Nginx::SSL.new`, uses the server's `ssl_certificate` and `ssl_certificate_key` (since 2.7.1; in 2.7.0 a handshake whose code did not call `Nginx::SSL.new` could get the certificate that an earlier handshake on the same worker had set, or fail).

## Instance Methods

### Nginx::SSL#servername -> string

Returns the SNI server name from the client.
The client chooses this name. Treat it as untrusted input (see [Trust boundary](../README.md#trust-boundary)): look it up in a table of known names, and do not build a path from it.

```nginx
http {
    mruby_init_code '
        CERT_DIRS = {
          "example.com"     => "/etc/nginx/certs/example.com",
          "www.example.com" => "/etc/nginx/certs/www.example.com",
        }
    ';

    server {
        listen 443 ssl;
        ssl_certificate     /etc/nginx/certs/default.crt;
        ssl_certificate_key /etc/nginx/certs/default.key;

        mruby_ssl_handshake_handler_code '
          ssl = Nginx::SSL.new
          dir = CERT_DIRS[ssl.servername]
          if dir
            ssl.certificate = "#{dir}/cert.pem"
            ssl.certificate_key = "#{dir}/key.pem"
          end
        ';
    }
}
```

The lookup is exact: the name is compared as the client sent it, including its case. A name that is not in `CERT_DIRS`, also an empty name from a client that sends none, keeps the certificate of `ssl_certificate` and `ssl_certificate_key`.

### Nginx::SSL#certificate=(string)

Sets the certificate file path used for the connection.
The worker reads the file during the handshake.
Take the path from a table, not from the server name.

```nginx
mruby_ssl_handshake_handler_code '
  ssl = Nginx::SSL.new
  dir = CERT_DIRS[ssl.servername]
  if dir
    ssl.certificate = "#{dir}/cert.pem"
    ssl.certificate_key = "#{dir}/key.pem"
  end
';
```

`CERT_DIRS` is the table of the example under [`servername`](#nginxsslservername---string).

### Nginx::SSL#certificate_key=(string)

Sets the certificate key file path used for the connection.
Set it together with `certificate=`; the handshake changes the certificate only when both are set.
Take the path from a table, not from the server name.

```nginx
mruby_ssl_handshake_handler_code '
  ssl = Nginx::SSL.new
  dir = CERT_DIRS[ssl.servername]
  if dir
    ssl.certificate = "#{dir}/cert.pem"
    ssl.certificate_key = "#{dir}/key.pem"
  end
';
```

`CERT_DIRS` is the table of the example under [`servername`](#nginxsslservername---string).

### Nginx::SSL#certificate_data=(string)

Sets the certificate data used for the connection, as a string in PEM format (the certificate, then its chain).
Read the files once in the init code, so that the handshake does not read a file, and look the data up by server name.
The init code runs once, so a certificate that changes on disk reaches the handshake after `nginx -s reload`.

```nginx
http {
    mruby_init_code '
        CERT_DATA = {}
        ["example.com", "www.example.com"].each do |name|
          CERT_DATA[name] = [
            File.read("/etc/nginx/certs/#{name}/cert.pem"),
            File.read("/etc/nginx/certs/#{name}/key.pem"),
          ]
        end
    ';

    server {
        listen 443 ssl;
        ssl_certificate     /etc/nginx/certs/default.crt;
        ssl_certificate_key /etc/nginx/certs/default.key;

        mruby_ssl_handshake_handler_code '
          ssl = Nginx::SSL.new
          data = CERT_DATA[ssl.servername]
          if data
            ssl.certificate_data = data[0]
            ssl.certificate_key_data = data[1]
          end
        ';
    }
}
```

### Nginx::SSL#certificate_key_data=(string)

Sets the certificate key data used for the connection, as a string in PEM format.
Set it together with `certificate_data=`; the handshake changes the certificate by data only when both are set, and then it does not use the paths.

```nginx
mruby_ssl_handshake_handler_code '
  ssl = Nginx::SSL.new
  data = CERT_DATA[ssl.servername]
  if data
    ssl.certificate_data = data[0]
    ssl.certificate_key_data = data[1]
  end
';
```

`CERT_DATA` is the table of the example under [`certificate_data=`](#nginxsslcertificate_datastring).

### Nginx::SSL.errlogger(log_level, string)

Sends an error to the log file via [ngx_log_error()](https://www.nginx.com/resources/wiki/extending/api/logging/#c.ngx_log_error).
The method accepts one of [log levels](#constants-for-log-levels) and a message to send as arguments.

```ruby
Nginx::SSL.errlogger Nginx::LOG_ERR, "ngx_mruby error!"
```

### Nginx::SSL.log(log_level, string)

Alias for Nginx::SSL.errlogger

### Nginx::SSL#local_port -> integer

Returns the port number used for the connection. 
On a `listen unix:`, whose connections have no port, it returns 0 (since 2.8.3; up to 2.8.2 it returned a number that was not a port).

```nginx
mruby_ssl_handshake_handler_code '
  ssl = Nginx::SSL.new
  Nginx::SSL.log Nginx::LOG_NOTICE, "port: #{ssl.local_port}"
';

location /local_port {
    mruby_content_handler_code "Nginx.rputs Nginx::Var.new.server_port";
}
```

A handler of a request reads the port from `$server_port`, as in the example. Do not pass it from the handshake in `Userdata`: the connections of the worker share it, so a request can read the value of another client's connection.

### Nginx::SSL#tls_version -> string

Returns the name of the protocol like `TLSv1.3` used for the connection. 
This is a wrapper for SSL_get_version(). See [SSL_get_version(3)](https://www.openssl.org/docs/man1.1.1/man3/SSL_get_version.html) for the return values.

```nginx
mruby_ssl_handshake_handler_code '
  ssl = Nginx::SSL.new
  Nginx::SSL.log Nginx::LOG_NOTICE, "TLS version: #{ssl.tls_version}"
';

location /tls_version {
    mruby_content_handler_code "Nginx.rputs Nginx::Var.new.ssl_protocol";
}
```

A handler of a request reads the version from `$ssl_protocol`, for the reason given under [`local_port`](#nginxssllocal_port---integer).

# Nginx::Request Class

## Instance Methods

### Nginx::Request#scheme -> string

Returns the scheme name of the requested URL.

```ruby
# curl https://127.0.0.1/

r = Nginx::Request.new
r.scheme #=> https
```

### Nginx::Request#content_type=(string)

Set the content type to the *response*. A value that contains a CR, an LF or a NUL raises `ArgumentError` (since 2.8.2).

Since 2.8.3, a value that an output filter sets replaces nginx's type of the response in every respect: the filters of nginx that test the type (`gzip_types`, `charset_types`, `sub_filter_types`, `ssi_types` and the others) test the value, without a `charset=` parameter. So `gzip` compresses the response when `gzip_types` has the type, `charset utf-8;` adds `; charset=utf-8` to a `text/plain` or `text/html` that has no charset, and `ssi on;` runs the SSI commands in a `text/html` body.

In another handler, the response has no type yet. nginx sends the output of the handler with the value, and on the 2.x line these filters leave that output as it is, also when an output filter sets its type. When the handler leaves the response to another one, a static file gets the value as its type. The response of an upstream with a `Content-Type` and an error page of nginx have their own type, and nothing of the value is left in it.

__Notice__: Unlike the name suggests, `Nginx::Request#content_type=()` and `Nginx::Request#content_type()` handle HTTP response, not request.

```nginx
location /foo {
  mruby_content_handler_code '
    r = Nginx::Request.new
    r.content_type = "text/plain"
    Nginx.rputs "This is a plain text"
  ';
}
```

```bash
% curl -v http://127.0.0.1:58080/foo

[snip]

< HTTP/1.1 200 OK
< Date: Thu, 29 Nov 2018 07:55:22 GMT
< Content-Type: text/plain
< Content-Length: 20
< Connection: keep-alive
< hoge: fuga
< Server: global_ngx_mruby
<
* Connection #0 to host 127.0.0.1 left intact
This is a plain text
```

### Nginx::Request#content_type -> string

Returns the content type of the *response*.

```ruby
r = Nginx::Request.new
r.content_type = "text/plain"

# Do some other things

Nginx.echo r.content_type #=> text/plain
```

### Nginx::Request#request_line -> string

Returns the HTTP request line.

```ruby
# curl http://127.0.0.1/hello?a=1

r = Nginx::Request.new
Nginx.echo r.request_line #=> GET /hello?a=1 HTTP/1.1
```

### Nginx::Request#request_line=(string)

Sets the string to the HTTP request line.

```ruby
r = Nginx::Request.new
Nginx.echo r.request_line = 'GET /hello?a=1&b=1 HTTP/1.1'
```

### Nginx::Request#sub_request? -> true or false

Return true if the request is a sub request.

nginx provides a mechanism to internally send a sub request when received a request.
See [Authentication Based on Subrequest Result](https://docs.nginx.com/nginx/admin-guide/security-controls/configuring-subrequest-authentication/) for how it works.

```ruby
r = Nginx::Request.new

# location / { mruby_content_handler /path/to/hook.rb; }
Nginx.echo r.sub_request?.to_s #=> "false"
```

### Nginx::Request#uri -> string

Returns an URI without the query parameters in the HTTP request line.

```ruby
# curl http://127.0.0.1/hello?a=1

r = Nginx::Request.new
Nginx.echo r.uri #=> /hello
```

### Nginx::Request#uri=(string)

Set the string to uri. An argument that is not a String raises `TypeError`, and since 2.8.3 a value that contains a NUL raises `ArgumentError` and changes nothing. The other Request setters that share the `TypeError` are `#args=`, `#content_type=`, `#method=`, `#protocol=`, `#request_line=` and `#unparsed_uri=`. Since 2.8.2, a value that contains a CR or an LF marks the request quoted, so that nginx's proxy module escapes the URI (to `%0D` or `%0A`) before it sends it to an upstream; the grpc module always escapes it. The variable `$uri` has the value as it was set, so a `proxy_pass` with `$uri` sends it without escaping. Other values are sent as before.

```ruby
r = Nginx::Request.new
Nginx.echo r.uri = "/foo"
```

The location of the request stays the same, as after nginx's `rewrite ... break`, except in a post-read or server rewrite handler, after which nginx selects the location for the new path. Start the value with `/`: nginx appends it to the path of `root` as it is. Since 2.8.3, an empty value is the path `/`. See also [Paths built from a value of the client](#paths-built-from-a-value-of-the-client).

What nginx does with the new path in the location:

| Directive | A path that begins with the name of the location | Another path |
|---|---|---|
| `root`, `index` and the type of a file | nginx uses the new path. The type follows its extension (since 2.8.3; up to 2.8.2 it followed the extension of the client's path). | the same |
| `proxy_pass` with a URI (`proxy_pass http://backend/v1/;`) | nginx replaces the name with the URI, as for a path of the client. | nginx sends the path whole, without the URI of the directive (since 2.8.3; up to 2.8.2 nginx cut the length of the name off the path). |
| `alias` | nginx replaces the name with the path of the directive, as for a path of the client. In a location inside the one with the `alias`, the name is the one of the outer location. | nginx answers 500 and logs `"alias" cannot be used in location` (since 2.8.3; up to 2.8.2 nginx cut the length of the name off the path). Use `root` in a location where a script removes the name. |
| `proxy_pass` without a URI (`proxy_pass http://backend;`), `grpc_pass` | nginx sends the request target of the client, as long as nginx itself has not changed the URI (an internal redirect, its `rewrite`): `uri=`, `args=` and `uri_args=` do not change the target. Use `proxy_pass` with a URI, or set the whole target with `unparsed_uri=`. | the same |

```nginx
# /app/users reaches the upstream as /users
location /app/ {
  mruby_rewrite_handler_code '
    r = Nginx::Request.new
    r.uri = r.uri.sub("/app", "")
    Nginx.return Nginx::DECLINED
  ';
  proxy_pass http://backend/;
}
```

### Nginx::Request#unparsed_uri -> string

Returns an URI in the original HTTP request line.

```ruby
# curl http://127.0.0.1/hello?a=1

r = Nginx::Request.new
Nginx.echo r.unparsed_uri #=> /hello?a=1
```

### Nginx::Request#unparsed_uri=(string)

Sets the string to unparsed_uri. A value that contains a CR, an LF or a NUL raises `ArgumentError` (since 2.8.2).

```ruby
r = Nginx::Request.new
Nginx.echo r.unparsed_uri = "/hello?a=1"
```

### Nginx::Request#method -> string

Returns the HTTP method of the request as a string like `GET`.

```ruby
# curl http://127.0.0.1/hello?a=1

r = Nginx::Request.new
Nginx.echo r.method #=> GET
```

### Nginx::Request#method=(string)

Sets the string to method. A value that contains a CR, an LF or a NUL raises `ArgumentError` (since 2.8.2).

```ruby
r = Nginx::Request.new
Nginx.echo r.method = "POST"
```

### Nginx::Request#protocol -> string

Returns the request protocol of the request like `HTTP/1.1`.

```ruby
# curl http://127.0.0.1/hello?a=1

r = Nginx::Request.new
Nginx.echo r.protocol #=> HTTP/1.1
```

### Nginx::Request#protocol=(string)

Sets the string to the request protocol

```ruby
# curl http://127.0.0.1/hello?a=1

r = Nginx::Request.new
Nginx.echo r.protocol = "HTTP/1.0"
```

### Nginx::Request#args -> string

Returns the URL query parameters.
See [Nginx::Request#uri_args](#nginxrequesturi_args---hash) if you need parsed query parameters.

```ruby
# curl http://127.0.0.1/hello?a=1&b=2

r = Nginx::Request.new
Nginx.echo r.args #=> a=1&b=2
```

### Nginx::Request#args=(string)

Sets the string to args. A value that contains a CR, an LF or a NUL raises `ArgumentError` (since 2.8.2).

`$args` and `$arg_NAME` have the new value, and `proxy_pass` with a URI (`proxy_pass http://backend/;`) sends it. `proxy_pass` without a URI and `grpc_pass` send the query of the client, whatever `args=` and `uri_args=` set. To change the query there, assign the variable instead: after `Nginx::Var.new.args = "a=10"`, nginx sends the path of `$uri` and the new query.

```ruby
r = Nginx::Request.new
Nginx.echo r.args "a=10&b=20"
```

### Nginx::var -> var

Returns a Var instance of the request.
See [Nginx::Var Class](#nginxvar-class) for more details.

```ruby
r = Nginx::Request.new
v = r.var
v.exist? "foo" #=> false
```

### Nginx::Request#headers_in -> headers_in

Returns a Headers_in instance of the request.
See [Nginx::Headers_in Class](#nginxheaders_in-class) for more details.

```ruby
r = Nginx::Request.new
headers = r.headers_in
headers["User-Agent"] #=> curl/7.52.1
```

### Nginx::Request#headers_out -> headers_out

Returns a Headers_out instance of the request.
See [Nginx::Headers_out Class](#nginxheaders_out-class) for more details.

```ruby
r = Nginx::Request.new
headers = r.headers_out
headers["X-Request-Id"] = r.var.request_id
```

### Nginx::Request#hostname -> string

Returns the host name. It's same as nginx variable `$host`. 
Therefore, the order of precedence is: host name in the request line, 
host name in `Host` HTTP request header, or server name defined in nginx.conf.

```ruby
# curl http://127.0.0.1:8001/hello?a=1 

r = Nginx::Request.new
Nginx.echo r.hostname #=> "127.0.0.1"
```

### Nginx::Request#authority -> string or nil

Returns the value of the `Host` header as the client sent it, like the nginx variable `$http_host`: in the case that the client wrote, with the port and with a dot at the end, if it sent them.

This is not always the host for which nginx selected the server. When the request line has a whole URI (`GET http://www.example.com/ HTTP/1.1`), nginx takes the host of that URI, whatever the `Host` header says. Over HTTP/3, the method returns `nil` when the client sends `:authority` and no `Host` header. When a decision depends on the host, compare [Nginx::Request#hostname](#nginxrequesthostname---string): it is the host that nginx uses, in lower case, without the port and without a dot at the end.

```ruby
# curl -v http://127.0.0.1:8001/hello?a=1

r = Nginx::Request.new
Nginx.echo r.authority #=> "127.0.0.1:8001"
```

### Nginx::Request#filename -> string

Returns the requested filename. It's same as nginx variable `$request_filename`.

```ruby
# curl -v http://127.0.0.1/hello?a=1

r = Nginx::Request.new
Nginx.echo r.filename #=> /usr/local/nginx-1.4.4/html/hello
```

### Nginx::Request#user -> string

Returns the user name of the Basic authentication.

```ruby
# curl http://127.0.0.1/hello?a=1 -u alice

r = Nginx::Request.new
Nginx.echo r.user #=> alice
```

### Nginx::Request#read_body -> integer 

Does nothing and always returns Nginx::OK. It is only for backward compatibility. 

### Nginx::Request#get_body -> string or nil

Returns the request body as a string, or `nil` when the script cannot see one: the request has no body, nginx has written the body to a temporary file, or the handler runs before the body is complete ([mruby_enable_read_request_body](../directives/README.md#mruby_enable_read_request_body)). nginx writes a body that is larger than `client_body_buffer_size` to a temporary file; the default is 8 KB on x86-64 and usually 16 KB on other 64-bit systems.

A script that has to see the whole body, such as one that looks for a value in it or verifies a signature over it, refuses `nil`: a check like `body.to_s.include?("x")` or `body && body.include?("x")` lets a body pass that it has not seen. In its location, set `client_body_buffer_size` to the largest body that it accepts, and `client_max_body_size` to the same value, so that nginx answers 413 to a larger one:

```nginx
location /upload {
  client_body_buffer_size 64k;
  client_max_body_size 64k;
  mruby_enable_read_request_body on;
  mruby_access_handler_code '
    body = Nginx::Request.new.body
    if body.nil? || body.include?("forbidden")
      Nginx.return Nginx::HTTP_FORBIDDEN
    end
  ';
  proxy_pass http://backend;
}
```

For a request whose method is neither POST nor PUT, `get_body` raises `RuntimeError`. `Nginx::Var#request_body` has the body of a request of any method, and is `nil` in the same cases.

__Notice__: If you want to use the the method, you must use `mruby_enable_read_request_body` directive in nginx.conf to force reading the request body as below.

```nginx
location /foo {
  mruby_enable_read_request_body on;          # Force reading the request body 
  mruby_content_handler_code '
    body = Nginx::Request.new.get_body        # Get the body of a POST or a PUT
    Nginx.rputs body ? "#{body.bytesize} bytes" : "no body in memory"
  ';
}
```

### Nginx::Request#body -> string or nil

Alias for Nginx::Request#get_body.

### Nginx::Request#document_root -> string

Returns the document root directory. It is configured by `root` directive. 
See the [ngx_http_core_module documentation](http://nginx.org/en/docs/http/ngx_http_core_module.html#root) for the directive.

```ruby
r = Nginx::Request.new
r.document_root #=> /usr/local/nginx-1.4.4
```

### Nginx::Request#uri_args -> hash

Returns the URL query parameters as a hash. The names and the values are as the client sent them, without the decoding of `%72` and `+`: `?%61=1` has the name `"%61"` and not `"a"`. When the query has several parameters of one name, the hash has the last one; `$arg_NAME` of nginx has the first one. A parameter without `=` has the value `""` (since 2.8.3): `?x&a=1` gives `{"x" => "", "a" => "1"}`.

```ruby
# curl http://127.0.0.1/hello?a=1&b=2

r = Nginx::Request.new
Nginx.echo r.uri_args #=> {"a" => "1", "b" => "2"}
```

The application behind nginx can read the same query in another way, for example with the first value or with the decoded name. A handler that refuses requests by an argument has to refuse the names that it does not know as well, or to set the query that it has checked with `Nginx::Var#args=` before the request goes on.

### Nginx::Request#uri_args=(hash)

Set the hash to uri_args. See [Nginx::Request#args=](#nginxrequestargsstring) for where nginx uses the new query.

```ruby
r = Nginx::Request.new
r.uri_args = {"a" => "10", "b" => "20"}
```

### Nginx::Request#post_args -> hash

Returns the request body as a hash. 
The method assume the content type is `application/x-www-form-urlencoded`. As in [Nginx::Request#uri_args](#nginxrequesturi_args---hash), nothing is decoded, the last of several parameters of one name counts, and a parameter without `=` has the value `""`.

It reads the body with [Nginx::Request#get_body](#nginxrequestget_body---string-or-nil), so it raises `RuntimeError` for a request whose method is neither POST nor PUT, and `NoMethodError` when the script cannot see the body (`nil` there).

```ruby
# curl http://127.0.0.1/hello -d 'a=1&b=2'

r = Nginx::Request.new
Nginx.echo r.post_args #=> {"a" => "1", "b" => "2"}
```

## Return value examples of the URL related methods

Here is the return value examples of the above URL related methods.
if you send a HTTP/1.1 GET request to https://user:pass@api.example.com:8080/foo?a=1&b=2,
you will get the following values.

Method|Return Value
------|-----------
scheme|https
request_line|GET /foo?a=1&b=2 HTTP/1.1
uri|/foo
unparsed_uri |/foo?a=1&b=2
method|GET
protocol|HTTP/1.1
args|foo?a=1&b=2
hostname|api.example.com
authority|api.example.com:8080
filename|/path/to/document/root/foo
user|user
uri_args|{"a" => "1", "b" => "2"}
document_root|/path/to/document

# Nginx::Server Class

## Instance Methods

### Nginx::Server#add_listener(hash)

Create a listener on the specified IP address and the port in the hash.
The method works only in `mruby_server_context_handler_code`, while nginx reads the configuration.
Anywhere else, for example in a request handler, it raises a `RuntimeError` (`add_listener can only be used in mruby_server_context_handler_code`, since 2.7.1).
The `:address` must be a String, such as `"127.0.0.1:58101"` or `"58102"`. Since 2.7.8, a missing `:address` or one that is not a String makes it raise `TypeError` (`nil cannot be converted to String` or `Integer cannot be converted to String`, with the class of the value), and nginx stops reading the configuration with that exception; up to 2.7.7 such a value could end nginx while it read the configuration.

```ruby
s = Nginx::Server.new
s.add_listener({address: "127.0.0.1:58101"})
s.add_listener({address: "58102"})
s.add_listener({address: "58103", ssl: true})
s.add_listener({address: "[::1]:58104"})
s.add_listener({address: "unix:/path/to/nginx.sock"})
```

The address is written as in the `listen` directive of nginx: an IPv6 address goes in brackets, and `unix:` with a path names a UNIX-domain socket. Up to 2.8.2, nginx did not start with an IPv6 address, and with a `unix:` path longer than 13 characters it used another path or did not start.

Here is an example to create multiple listeners on port 20001 to 30000.

```nginx
http {
    server {
        mruby_server_context_handler_code '
          s = Nginx::Server.new
          (20001..30000).each { |port| s.add_listener({address: port.to_s}) }
        ';

        location /mruby {
          mruby_content_handler_code '
            Nginx.rputs "Hello on port #{Nginx::Connection.new.local_port}"
          ';
        }
    }
}
```

### Nginx::Server#document_root

Returns the document root directory.

```ruby
# curl http://127.0.0.1:8001/hello?a=1

s = Nginx::Server.new
Nginx.echo s.document_root # => /usr/local/nginx-1.4.4/html
```

### Nginx::Server#realpath_root

Returns the document root directory with symlinks resolved to real paths.
It's same as nginx variable `$realpath_root`.

```ruby
# curl http://127.0.0.1:8001/hello?a=1

s = Nginx::Server.new
Nginx.echo s.realpath_root # => /usr/local/nginx-1.4.4/html
```

### Nginx::Server#path

Alias for Nginx::Server#realpath_root.

# Nginx::Connection Class

## Instance Methods

### Nginx::Connection#remote_ip

Returns the client IP address. It's same as nginx variable `$remote_addr`: the address of the TCP peer, or the one that nginx's [realip module](https://nginx.org/en/docs/http/ngx_http_realip_module.html) has taken from a header of the load balancer (`set_real_ip_from`, `real_ip_header`).

The realip module replaces the address after the post-read handlers of ngx_mruby have run, and for a `set_real_ip_from` in a `location` after the rewrite handlers. A handler that runs before that gets the address of the load balancer. So decide on the address in an access handler, where it is the address of the client in both cases:

```nginx
set_real_ip_from 10.0.0.0/8;
real_ip_header X-Forwarded-For;

location /internal/ {
  mruby_access_handler_code '
    Nginx.return Nginx::HTTP_FORBIDDEN unless Nginx::Connection.new.remote_ip.start_with?("192.0.2.")
  ';
}
```

Since 2.8.3, the address that such an early handler reads does not stay: the later handlers, an upstream (`proxy_set_header X-Real-IP $remote_addr;`) and the access log get the address of the client. This also holds when the request goes on in another location with a `set_real_ip_from` of its own, after `Nginx.redirect`, `error_page` or `try_files`. A variable that nginx computes from the address, such as one of `geo` or `map`, keeps the value of its first use in the request: do not read one in a handler that runs before the realip module.

```ruby
# curl http://192.168.0.2:8001/hello?a=1 on 192.168.0.1

c = Nginx::Connection.new
Nginx.echo c.remote_ip # => 192.168.0.1
```

### Nginx::Connection#remote_port

Return the client port number. It's same as nginx variable `$remote_port`.

```ruby
# curl http://192.168.0.2:8001/hello?a=1 on 192.168.0.1

c = Nginx::Connection.new
Nginx.echo c.remote_port # => 54430
```

### Nginx::Connection#local_ip

Returns the IP address that accepts the request. It's same as nginx variable `$server_addr`.

```ruby
# curl http://192.168.0.2:8001/hello?a=1 on 192.168.0.1

c = Nginx::Connection.new
Nginx.echo c.local_ip # => 192.168.0.2
```

### Nginx::Connection#local_port

Returns the port number that accepts the request. It's same as nginx variable `$server_port`.

```ruby
# curl http://192.168.0.2:8001/hello?a=1 on 192.168.0.1

c = Nginx::Connection.new
Nginx.echo c.local_port # => 8001
```

# Nginx::Var Class

nginx supports embedded variables such as `$http_host`. 
You can get or set the variables via Var class.
See [Embedded Variables](http://nginx.org/en/docs/http/ngx_http_core_module.html#variables) for 
variables supported by the ngx_http_core_module.

You can use Var instance as below.

```ruby
v = Nginx::Var.new
Nginx.echo "$http_host core variable is #{v.http_host}"
v.http_host = "192.168.0.1"
Nginx.echo "$http_host is overridden to #{v.http_host}"
```

Also you can use your own variable.

__Notice__: You must use `set` or `mruby_set_code` directive to define the variable within the accessible context in nginx.conf. You can *NOT* add a new variable from mruby code.

```nginx
location /foo {
  set $backend_user foo;
  mruby_set_code $auth '
    r = Nginx::Request.new
    backend_user = r.var.backend_user
    backend_pass = lookup_pass_for(backend_user)
    "Basic " + Base64.encode(backend_user + ":" + backend_pass)
  ';
  proxy_set_header Authorization $auth;
  proxy_pass  http://backend.example.com;
}
```

## Instance Methods

### Nginx::Var#method_missing(symbol [, *args]) -> result

It is designed for providing accessor to nginx variable.
The method is called when `Nginx::Var#VARNAME` or `Nginx::Var#VARNAME=` is evaluated.
Set the 2nd arg to the variable if the symbol ends with `=`. Otherwise, returns the value.

The variable is looked up by the name in lowercase. Since 2.7.2, a name that is empty or made only of `=` raises `NoMethodError`, and a setter called without a value raises `ArgumentError` and leaves the variable as it was.

The setter converts a value that is not a String with its `to_s`. When `to_s` is missing (a `BasicObject`, for example) or raises, the setter raises that exception (`NoMethodError` when `to_s` is missing), and since 2.7.6 a `to_s` that returns something other than a String makes the setter raise `TypeError`; up to 2.7.5 such a `to_s` could end the worker process. In each case the variable keeps its value.

### Nginx::Var#set(name, value)

Set the value to the nginx variable.

`name` is looked up in lowercase. Since 2.7.2, `set` does not change the String or Symbol passed as `name`.

`name` and `value` that are not Strings are converted with their `to_s`, as the setter above converts its value: a `to_s` that is missing or raises makes `set` raise that exception, and since 2.7.6 a `to_s` that returns something other than a String makes it raise `TypeError` (up to 2.7.5 such a `to_s` could end the worker process). The variable keeps its value.

Since 2.8.2, an assignment to `$args` whose value contains a CR, an LF or a NUL raises `ArgumentError` (`the request arguments must not contain CR, LF or NUL`), through `set` and through `Nginx::Var#<name>=`. Its set handler writes the request arguments that nginx sends on the request line to an upstream, as `Nginx::Request#args=` does. Another variable may hold such a byte, as nginx's own `set` directive stores one.

```ruby
v = Nginx::Request.new.var
v.set "backend", "http://192.168.0.9/"  # Set "http://192.168.0.9/" to $backend
```

## Nginx::Var#.exist? -> true or false

Returns true if the variable is defined.
If `backend` variable is not defined in nginx.conf, you will get false.

```ruby
v = Nginx::Request.new.var
v.exist? "backend" # => false
```

# Nginx::Headers_in Class

Headers_in class stores HTTP request headers.
The name comes from [ngx_http_headers_in_t](https://www.nginx.com/resources/wiki/extending/api/http/#ngx-http-headers-in-t).

## Instance Methods

<a id="nginxheaders_in---string"></a>

### Nginx::Headers_in#\[\](string) -> string, array or nil

Returns the value of the http request header, whatever the case of its name is: an Array of the values when the request has the header more than once, and `nil` when it has none. The value is as the client sent it, and can begin or end with a tab.

```ruby
hin = Nginx::Headers_in.new
Nginx.rputs hin["User-Agent"] #=> curl/7.29.0
```

### Nginx::Headers_in#[]=(string, string)

Sets the value to the http request header. The name and the value must each be a String; a non-String raises `TypeError`. A name or value that contains a CR, an LF or a NUL raises `ArgumentError` (since 2.8.2); an array value is rejected as a whole, so a control character in a later element leaves the existing header unchanged.

```ruby
hin = Nginx::Headers_in.new
Nginx.rputs hin["User-Agent"] #=> curl/7.29.0

hin["User-Agent"] = "test-agent"
Nginx.rputs hin["User-Agent"] #=> test-agent
```

A value for `Content-Length` or `Transfer-Encoding` has no effect (since 2.8.3): nginx writes these two headers for the body that it sends to an upstream. `nil` removes the header from `Nginx::Headers_in`.

See [Changed request headers in nginx](#changed-request-headers-in-nginx) for what nginx does with the new value.

### Nginx::Headers_in#all -> hash

Returns the all http request headers. The keys are the names as the client sent them, so their case is the choice of the client; over HTTP/2 and HTTP/3 they are in lower case. When the request has several headers whose names have the same case, the hash has the value of the last one only. (v3.0.0 gives an Array of the values.)

Use the hash for a list of the headers. To check a header, read it with [Nginx::Headers_in#\[\]](#nginxheaders_in---string), which finds the name in any case and returns every value.

```ruby
hin = Nginx::Headers_in.new

hin.all.keys.each do |k|
  Nginx.echo "#{k}: #{hin[k]}"
end
```

```console
$ curl http://127.0.0.1:8001/hello
#Host: 127.0.0.1:8001
#User-Agent: curl/7.29.0
#Accept: */*
```

### Nginx::Headers_in#delete(string)

Delete the field from the http request headers. When the request has several headers of the name, `delete` removes the first one; `[]=` with `nil` removes all of them.

```ruby
hin = Nginx::Headers_in.new
hin["X-Remove-Header"] = "to be deleted!"
hin.delete("X-Remove-Header")
Nginx.rputs hin["X-Remove-Header"] #=> nil
```

## Changed request headers in nginx

nginx uses some of the request headers itself. Since 2.8.3, it uses a header that the client sent as `delete` and `[]=` left it, with an nginx of 1.23.0 or later:

| Header | What nginx does with it |
|---|---|
| `Accept-Encoding` | `gzip`, `gzip_static` and `gunzip` decide whether the client gets a compressed response. After a delete, nginx sends it uncompressed. |
| `Range`, `If-Range` | nginx sends a part of the response, or the whole. |
| `If-Match`, `If-None-Match`, `If-Modified-Since`, `If-Unmodified-Since` | nginx answers 304 or 412, or sends the response. |
| `Authorization` | `auth_basic` checks the credentials that the client sent, and `$remote_user` has their user, also after `[]=`: a value that a script sets is for an upstream. After a delete, the client has no credentials. |
| `X-Forwarded-For` | `$proxy_add_x_forwarded_for` begins with it, and `geo` and `geoip` read it for the proxies that they trust. |
| `Expect` | nginx sends `100 Continue` before it reads the body. |
| `Upgrade` | nginx makes a tunnel when an upstream answers 101. |
| `Host`, `User-Agent`, `Referer`, `Cookie`, `Via`, `Content-Type` and others | The variables `$http_host`, `$http_user_agent`, `$http_referer`, `$http_cookie`, `$cookie_NAME`, `$http_via` and `$content_type` have the value, and so does the access log. |

nginx itself does not use a header that the client did not send and a script adds, and neither one that a script adds again after it deleted that of the client. `[]` returns such a header and an upstream gets it, but nginx does not compress a response, or answer 206 or 304, because of it. `$remote_user`, `$proxy_add_x_forwarded_for` and the variables of the last row do not have it. On the 3.0 line, nginx uses an added header as well.

To change only what an upstream receives, leave the request header as it is and use `proxy_set_header`:

```nginx
location /api/ {
  # nginx still compresses the response for a client that accepts it
  proxy_set_header Accept-Encoding "";

  # auth_basic checks the credentials of the client
  auth_basic "api";
  auth_basic_user_file conf/htpasswd;
  mruby_set $upstream_authorization /path/to/upstream_authorization.rb;
  proxy_set_header Authorization $upstream_authorization;

  proxy_pass http://backend;
}
```

What nginx decided when it received the request does not follow the change: the length and the framing of the request body, whether the connection stays open, the `server` block that handles the request, and `$host`. nginx reads the body as the client sent it, and an upstream gets the `Content-Length` or `Transfer-Encoding` that nginx writes for the body that it sends. So `[]=` changes neither of these two headers (since 2.8.3): it adds no line, and the header of the client stays as it is, whether the name is written in other cases or with `_` for `-`. `delete`, and `[]=` with `nil`, remove the header of the client, which changes neither the body nor what an upstream gets, and `$content_length` has the length that nginx knows then.

After a script deleted or replaced a header, nginx reads the variables above again, and `$http_NAME` of any other request header, also when it had already used them, for example in an `if` of the `server` block. The variable of a header that a script only adds keeps the value that nginx has used. A variable that the configuration computes from a header, with `set`, `map` or `geo`, keeps the value that nginx has computed. A change in a subrequest does not reach the variables of the request headers in the request that made it. The two share the other variables, so what one of them sets, with `set` or `Nginx::Var`, the other one reads.

`$http_authorization` has the credentials that a script set, also in the access log: leave it out of the log format when a script sets those of an upstream there. To keep the value of the client for the access log, store it in a variable of its own before the change:

```nginx
log_format client_agent '$remote_addr "$request" $status "$client_agent"';
server {
  set $client_agent "";
  access_log logs/access.log client_agent;

  location / {
    mruby_rewrite_handler_code '
      h = Nginx::Request.new.headers_in
      Nginx::Var.new.client_agent = h["User-Agent"]
      h.delete "User-Agent"
      Nginx.return Nginx::DECLINED
    ';
    proxy_pass http://backend;
  }
}
```

Up to 2.8.2, nginx went on to use the headers as the client sent them, except for the headers that it sends to an upstream.

## Subrequests and the request headers

nginx creates a subrequest (for `auth_request`, for
`Nginx::Async::HTTP.sub_request`, and for its own features such as `addition` or
SSI) with a copy of the request headers as they are at that moment. From then on,
each request changes only its own headers: a `delete` or `[]=` a script runs in
the main request, after it has started a subrequest, does not reach that
subrequest, and a `delete` or `[]=` in a subrequest does not reach the main
request. Each request forwards its own headers (with `proxy_pass` and the like).

| A script's change to the request headers | Seen by the request that makes it | Seen by the other request |
|---|---|---|
| `[]=` (add or replace a header) | yes | no |
| `delete` (remove a header) | yes | no |

A subrequest does see a change the main request made *before* the subrequest was
created, because the subrequest copies the headers as they are at that moment.

Before 2.7.13, a change in one request could reach the other. A subrequest's
`[]=` add (and the add half of a replace) reached the main request's forwarded
headers for any header count, because nginx copies the list's `last` pointer into
the subrequest, so the subrequest's add was written into the main request's part.
A `delete` (and the delete half of a replace), and a change in the reverse
direction, reached the other request only for a header beyond the first 20. A
list part holds 20 entries, and only the parts after the embedded first one were
shared. This changed the forwarded headers in some configurations; see the
[v2.7.13 release notes](../releases/v2.7.13.md) for what to do if a configuration
relied on it.

# Nginx::Headers_out Class

Headers_out class stores HTTP response headers.
The name comes from [ngx_http_headers_out_t](https://www.nginx.com/resources/wiki/extending/api/http/#ngx-http-headers-out-t).

## Instance Methods

### Nginx::Headers_out#\[\](string) -> string

Returns the value of the http response header.

```ruby
hout = Nginx::Headers_out.new
hout["X-NGX-MRUBY"] = "support"
Nginx.rputs hout["X-NGX-MRUBY"] #=> support
```

### Nginx::Headers_out#[]=(string, string)

Sets the value to the http response header. The name and the value must each be a String; a non-String raises `TypeError`. A name or value that contains a CR, an LF or a NUL raises `ArgumentError` (since 2.8.2); an array value is rejected as a whole, so a control character in a later element leaves the existing header unchanged.

nginx decides how it sends the body of a response, and writes `Content-Length` or `Transfer-Encoding` for it: a value that a script sets for one of these two headers is not sent (`Content-Length` since 2.7.14, `Transfer-Encoding` since 2.8.3).

```ruby
hout = Nginx::Headers_out.new
hout["X-NGX-MRUBY"] = "support"
Nginx.rputs hout["X-NGX-MRUBY"] #=> support
```

### Nginx::Headers_out#all -> hash

Returns the all http response headers.

```ruby
hout = Nginx::Headers_out.new

hout["X-NGX-MRUBY"] = "support"
hout.all.keys.each do |k|
  Nginx.echo "#{k}: #{hout[k]}"
end
```

```console
$ curl -v http://192.168.12.9:8001/hello?a=1
#X-NGX-MRUBY: support
```

### Nginx::Headers_out#delete(string)

Delete the field from the http response headers.
It does not remove a `Location` that nginx made with a value that starts with `/`, as for `return 302 /login`: nginx completes it to a URL and sends it. With `absolute_redirect off;` in the location, `delete("Location")` removes it.

```ruby
hout = Nginx::Headers_out.new
hout["X-Remove-Header"] = "to be deleted!"
hout.delete("X-Remove-Header")
Nginx.rputs hout["X-Remove-Header"] #=> nil
```

# Nginx::Filter Class

Nginx::Filter class is designed to be used in the output body handlers.
Before the body filter has read the body, `Nginx::Filter#body` returns an empty string: in a content handler, as before, and in a header filter (since 2.7.1).
Outside an output body filter, `Nginx::Filter#body=` and `#output` raise a `RuntimeError` (since 2.7.1).
A response without a known length, such as a chunked one, does not run the body filter; see [the directives](../directives/README.md#mruby_output_body_filter-mruby_output_body_filter_code-mruby_output_header_filter-and-mruby_output_header_filter_code).

__Notice__: You can *NOT* use `Nginx.rputs` and `Nginx.echo` in the output header and body handlers
(`mruby_output_header_filter`, `mruby_output_body_filter` and their `_code` forms).

When the code of an output header or body handler ends with an exception that it does not rescue, the client still gets the response, with the status 500 and with the headers and the body that it had before the filter. A filter that has to keep something from the client rescues the exception and sets a body of its own: [A filter that raises](../directives/README.md#a-filter-that-raises) has an example.

Here is an example how it works.

```nginx
location /foo {
  return 200 hello;
}

location /bar {
  mruby_output_header_filter_code '
    Nginx::Request.new.headers_out["X-Filter"] = "on"
  ';
  mruby_output_body_filter_code '
    f = Nginx::Filter.new
    f.body = f.body.upcase
  ';
  return 200 hello;
}
```

```bash
$ curl -v http://127.0.0.1:59090/foo

[snip]

< HTTP/1.1 200 OK
< Server: nginx/1.15.7
< Date: Wed, 05 Dec 2018 06:27:19 GMT
< Content-Type: text/plain
< Content-Length: 5
< Connection: keep-alive
< 
* Connection #0 to host 127.0.0.1 left intact
hello
```

```bash
$ curl -v http://127.0.0.1:59090/bar

[snip]

< HTTP/1.1 200 OK
< Server: nginx/1.15.7
< Date: Wed, 05 Dec 2018 06:27:24 GMT
< Content-Type: text/plain
< Content-Length: 5
< Connection: keep-alive
< X-Filter: on
< 
* Connection #0 to host 127.0.0.1 left intact
HELLO
```

## Instance Methods

### Nginx::Filter#body -> string

Returns the response body.
In a header filter, which runs before the body has been read, it returns an empty string (since 2.7.1; 2.7.0 returned a string as long as `Content-Length` whose bytes were not the body, or raised an `ArgumentError` when the length was unknown or 10 MB or more).
To learn the length there, read `Nginx::Var.new.sent_http_content_length`.
For a body of 10485760 bytes or more (10 MB, `MRB_STR_LENGTH_MAX` of `build_config.rb`) it raises an `ArgumentError`, and the response goes out unfiltered when the filter does not rescue it.
In a body filter it returns an empty string as well when nginx got no body to filter: for the response to HEAD, a 204 or a 304 of an upstream (since 2.8.3; earlier versions returned as many NUL bytes as the `Content-Length` of the upstream).

```ruby
f = Nginx::Filter.new
response = f.body.upcase
```

### Nginx::Filter#body=(string)

Sets the string to the response body.
The response is sent with exactly this body, and `Content-Length` is its length; a 204 or a 304, and the response to HEAD, have no body, and no `Content-Length` when the body comes from an upstream that sent none (since 2.8.3, see [the directives](../directives/README.md#mruby_output_body_filter-mruby_output_body_filter_code-mruby_output_header_filter-and-mruby_output_header_filter_code)); since 2.7.1 this also holds when the body was written with `Nginx.rputs` or `Nginx.echo`.
Since 2.7.3, an empty replacement string sends the response status with `Content-Length: 0` and no body. Earlier versions closed the connection without a response and logged `zero size buf in writer`. This also applies to the `#output` alias.
Since 2.7.5, a HEAD response with a known content length that is finalized by the output body filter sends its headers without body bytes and keeps an otherwise reusable connection available for the next request. Earlier versions sent the HEAD headers and then closed the connection even when they advertised keep-alive. This applies to both empty and nonempty replacement bodies; GET responses keep their behavior. Since 2.7.12, a 204 or 304 response through the output body filter, a response without a known length through it, and a HEAD, 204 or 304 response through an output header filter in a location without a body filter keep the connection as well.
It can only be used in an output body filter; anywhere else it raises a `RuntimeError` (since 2.7.1).
A value that is not a String is converted with `to_s`. When `to_s` is missing or raises, `body=` raises that exception, and since 2.7.6 a `to_s` that returns something other than a String makes it raise `TypeError`; up to 2.7.5 such a `to_s` could end the worker process. In each case the body stays as it was.

```ruby
f = Nginx::Filter.new
f.body = "The original body is removed"
```

### Nginx::Filter#output

Alias for `Nginx::Filter#body=`.

# Nginx::Upstream Class

You can access `upstream` configuration via Nginx::Upstream. Here is an example.

```nginx
http {
    upstream my_upstream {
      server 127.0.0.1:80;
    }
    server {
        location /foo {
          mruby_rewrite_handler_code '
            u = Nginx::Upstream.new "my_upstream"
            u.server = "127.0.0.1:58081"          # Change server to 127.0.0.1:58081 from 127.0.0.1:80
            Nginx.return Nginx::DECLINED
          ';
          proxy_pass http://my_upstream;
        }
    }
}
```

## Instance Methods

### Nginx::Upstream#new(string) -> upstream

Creates and returns an Upstream instance.

The string is the whole name of an `upstream {}` block, compared case-insensitively as nginx compares upstream names. The method raises `RuntimeError` when no upstream has that name, and `TypeError` when the argument is not a String. Up to 2.7.2 the method compared only the length of the argument, so it also found the first upstream whose name started with it, and it did not check the class of the argument.

An object has its upstream only when `initialize` found it. On an object whose `initialize` raised, which a script can keep when it calls `initialize` again with `send` or creates the object with `allocate`, `#keepalive_cache`, `#keepalive_cache=`, `#server` and `#server=` raise `ArgumentError` (`uninitialized Nginx::Upstream`) since 2.7.9. Up to 2.7.8 they returned `nil` or ended the worker process (see [the 2.7.9 release notes](../releases/v2.7.9.md)). An `initialize` that succeeds afterwards gives the object its upstream. A copy made with `dup` or `clone` has no upstream, because mruby copies the instance variables of the object and not its data: these methods raise the same `ArgumentError` on it, and the original object keeps its upstream. Up to 2.7.8 they ended the worker process on a copy. Where a script needs a second object for the same upstream, it creates one with `Nginx::Upstream.new`.

```ruby
u = Nginx::Upstream.new "YOUR_UPSTREAM_NAME"
```

### Nginx::Upstream#keepalive_cache -> integer

Returns the keepalive cache of the upstream.

The cache is that of `mruby_upstream_keepalive`, a directive of the `upstream {}` block. For an upstream without a block, which nginx makes for an address in `proxy_pass`, this method and `#keepalive_cache=` raise `RuntimeError` (`the upstream has no upstream {} block`) since 2.8.3.

```ruby
u = Nginx::Upstream.new "YOUR_UPSTREAM_NAME"
n = u.keepalive_cache
```

### Nginx::Upstream#keepalive_cache=(integer)

Sets the keepalive cache of the upstream.

```ruby
u = Nginx::Upstream.new "YOUR_UPSTREAM_NAME"
u.keepalive_cache = 0
```

### Nginx::Upstream#server -> string

Returns the server that the current request goes to when it uses the upstream: the one that the request set with [`#server=`](#nginxupstreamserverstring), or else the one that the worker set last, or else that of the `upstream {}` block. Up to 2.8.2 it returned the one that the worker set last, also after the request had set another one.

In an upstream with a `zone` whose `server` has the parameter `resolve`, nginx replaces the server when its name resolves to another address, and removes it when the name no longer exists: since 2.8.3, the method then returns the new server, or `nil` while there is none, also on an object that the code created before a wait in `Nginx::Async.sleep`.

```ruby
u = Nginx::Upstream.new "YOUR_UPSTREAM_NAME"
Nginx.echo u.server                           #=> 127.0.0.1:80
```

### Nginx::Upstream#server=(string)

Sets the string to the server of the upstream.

The servers of the upstream block that are not `backup` must have one address in all: `Nginx::Upstream.new` raises `RuntimeError` for more, for example for two `server` lines, or for one whose host name nginx resolved to two addresses. `backup` servers are not counted, and the method does not change them. An upstream with a `zone` is not supported: since 2.7.3 the method raises `RuntimeError` for one and leaves its server. Up to 2.7.2 it changed the server, and the change was not valid in the other workers (see "Not changed by this release" of the `Nginx::Upstream#server=` entry in [the 2.7.2 release notes](../releases/v2.7.2.md)).

The request that calls the method goes to this server when it uses the upstream, also when another request sets another server for the same upstream (since 2.8.3; up to 2.8.2 it went to the server that the worker had set last, not always to its own). A subrequest that sets no server goes to the one of the request that sent it, whatever the other subrequests set. When only subrequests set one, the request and its other subrequests go to the one set last among them.

The server is also that of the later requests of the worker that use the upstream and set none, until the worker exits or the configuration is reloaded; each worker keeps its own. A handler that chooses the server by the request (by its host or its user, for example) therefore sets one for every request, not only for some of them. A connection to an upstream server that nginx keeps (`keepalive`, `mruby_upstream_keepalive`) is used again only for the server that it leads to.

The servers that the requests set share the parameters and the counts of the `server` line that they replace. In an upstream with a `backup` server, once the attempts to reach the server that one request set have failed `max_fails` times (1 by default), the requests that set another server also go to the backup server, until `fail_timeout` has passed (10 seconds by default). `max_conns` limits the connections to all of them together.

The string is an address and a port, read as nginx reads the address of a `server` directive: an IPv6 address goes in brackets, and `unix:` with a path names a UNIX-domain socket. The port is 80 when the string has none. A host name is resolved when the method is called, with the system resolver, and its first address is used; the worker serves no other client while it waits (see "What the operator's code is responsible for" in [the documentation](../README.md#what-the-operators-code-is-responsible-for)), so give an IP address. The method raises `TypeError` when the argument is not a String (since 2.7.3), `ArgumentError` when the string is empty, 256 bytes or longer, or holds a NUL byte (the last since 2.7.3), and `RuntimeError` when nginx cannot read or resolve it; the server stays as it was then.

```ruby
u = Nginx::Upstream.new "YOUR_UPSTREAM_NAME"
s = u.server                                  #=> 127.0.0.1:80
u.server = "127.0.0.1:8080"                   #=> 127.0.0.1:8080
```

# Nginx::Async Class

## Instance Methods

### Nginx::Async#sleep(msec)

Sleeps in non-blocking way.
It's currently supported in the set, rewrite, access and content handlers.
nginx applies `limit_conn` and `limit_req` after the rewrite phase and before the access phase. While a handler that runs before them (`mruby_set`, post-read, server rewrite or rewrite) waits here, `limit_conn` does not count the request, and `limit_req` rejects it only after the wait. To limit how many requests of a client wait, wait in an access or content handler and set `limit_conn` for its location.
In a content handler (`mruby_content_handler*`) nginx waits for the handler since 2.7.3: the code after the sleep runs, and the request gets the response that the handler writes or the status that it returns. Up to 2.7.2 the request ended at the sleep without a response (see "Known limitations" in [the 2.7.1 release notes](../releases/v2.7.1.md#known-limitations)).
A handler of the location that `Nginx.redirect` sends the request to can sleep like any handler (since 2.8.3). Up to 2.8.2 a content handler there ended the request at the sleep, and the client got no response (see [Nginx.redirect](#nginxredirecturl_or_internal_location-http_statusnginxhttp_moved_temporarily)).
After `Nginx::Async.sleep`, a `Nginx::Async::HTTP.sub_request` in the same rewrite or access handler can be followed by `Nginx.return Nginx::DECLINED` to let a later phase answer (since 2.7.6), but writing the response with `Nginx.rputs` or `Nginx.echo` after it raises a `RuntimeError` (since 2.7.18); in a content handler the subrequest itself raises (since 2.7.3). See [Nginx::Async::HTTP#sub_request](#nginxasynchttpsub_requestlocation-string_or_hashnil).
Output that the handler wrote before the sleep and the subrequest is the response when the handler ends without a status (since 2.8.3; up to 2.8.2 the code could run more than once).
A rewrite or access handler that did not itself sleep is unaffected: when it issues a subrequest after a handler of an earlier phase of the same request slept, the subrequest starts at once (since 2.7.6). Up to 2.7.5 it started only when the next event of the client connection arrived, for example when the client closed it, and until then the client got no response.
A rewrite or access handler that returns `Nginx::DECLINED` after the sleep lets the request go on to the next phase as without the sleep, and a later mruby handler that sets no status does not answer 500 (since 2.7.5; up to 2.7.4 the request went on with the status 500, see [the 2.7.5 release notes](../releases/v2.7.5.md)).
While the handler waits, its code does not start again (since 2.8.3). Up to 2.8.2, nginx could start the code of a set, post_read, rewrite or access handler again during the sleep when it had an event for the request.
To let the request go on after the sleep, end the handler with `Nginx.return Nginx::DECLINED`. In a handler that also refuses requests, use `if` and `else` ([Nginx.return](#nginxreturnnginx_status_code)). When an access or post-read handler ends after the sleep without a result, or with `Nginx.return Nginx::OK`, the client gets no response, and nginx closes the connection (since 2.8.4 also a kept-alive one, see [Nginx.return](#nginxreturnnginx_status_code)). Without the sleep, or after `Nginx::Async::HTTP.sub_request`, the same end lets the request go on. For `mruby_set*`, see [mruby_set and mruby_set_code](../directives/README.md#mruby_set-and-mruby_set_code).
In a log handler (`mruby_log_handler`, `mruby_log_handler_code`) and in the
output filters (`mruby_output_header_filter*`, `mruby_output_body_filter*`),
nginx cannot resume a handler that waits, so it raises a `RuntimeError` (since 2.7.1; in 2.7.0 a sleep in a log handler could crash the worker, and a sleep in a filter stopped the filter there and sent the response unfiltered).
From a handler that `Nginx::Async::HTTP.sub_request` has resumed, `Nginx::Async.sleep` raises a `RuntimeError` (since 2.7.18), as a second subrequest does; see [Nginx::Async::HTTP#sub_request](#nginxasynchttpsub_requestlocation-string_or_hashnil).
If the handler raises an exception after the call returns, the request gets 500 and the output of `Nginx.rputs` is not sent, unless the code has called `Nginx.redirect` with a path: the other location answers then, and the 500 is not sent either.
This holds since 2.7.1; in 2.7.0 the client got no response, the output of `Nginx.rputs` with status 200, or the status that the handler had set before the exception.

```ruby
Nginx::Async.sleep 3000    # Sleep 3000 millisec
```

# Nginx::Async::HTTP Class

## Instance Methods

### Nginx::Async::HTTP#sub_request(location, string_or_hash=nil)

Sends a sub request in non-blocking way. The location must be a String; a non-String raises `TypeError`. The subrequest is a GET that carries no request body and no Content-Length, whatever the client sent, so an upstream that the subrequest's location proxies to receives neither (since 2.8.2).
The other headers of the client's request are those of the subrequest.
The client's request and the subrequest share the variables, as with every subrequest of nginx: a variable that the location of the subrequest, or a handler of it, sets has that value in the client's request when the subrequest has ended, whether the client sent a body or not. nginx also runs the `set`, `if` and `mruby_set` directives of the `server` block again for a subrequest.
In the subrequest, `set`, `if`, `mruby_set` and every handler and filter read the length of the client's request: `$content_length`, `$http_content_length` and `$http_transfer_encoding`, and the two headers in `Nginx::Headers_in`. A location that checks a request can refuse it for its size.
The directives that nginx runs after the rewrite phase of the location, such as `proxy_set_header`, `fastcgi_param` and `grpc_set_header`, read these three variables as empty in the subrequest, also through a `map` (since 2.8.3). So a location that passes them on to its upstream passes no length of a body that does not follow.
Do not copy the length into another variable and send that one as `Content-Length` or `Transfer-Encoding` from the location of the subrequest: with `set $length $content_length;` and `proxy_set_header Content-Length $length;`, the upstream gets the length of a body that the subrequest does not have. Remove the `proxy_set_header`: nginx writes the right lines itself.
In nginx, a variable of a `map`, or of another directive that computes a value, keeps the value of its first use for the client's request and its subrequests. A value that uses the length is the exception (since 2.8.3): the client's request keeps its own, and this subrequest keeps two. `set`, `if`, `mruby_set` and the handlers and filters have the one with the length of the client's request, and the directives after the rewrite phase have the one without a length.
A query given as a String that contains a CR, an LF or a NUL raises `ArgumentError` (since 2.8.2); a query given as a Hash is URL-encoded.
A location that contains a NUL raises `ArgumentError` (since 2.8.3), and no subrequest is made.
nginx does not run the access checks of the location in the subrequest, so do not take the location from client input (see [mruby_access_handler](../directives/README.md#mruby_access_handler-and-mruby_access_handler_code)). Check a value of the client before it becomes a part of the location: see [Paths built from a value of the client](#paths-built-from-a-value-of-the-client).
It's currently supported in the `set`, `rewrite` and `access` handlers.
nginx applies `limit_conn` and `limit_req` after the rewrite phase and before the access phase, and once for a request together with its subrequests. How they bound a wait for a subrequest depends on the handler:

- In an access handler, nginx has already applied the limit of the request, and rejects the requests over it before the handler runs.
- In a rewrite handler, a limit that only the location of the request has does not bound the wait, as with [Nginx::Async#sleep](#nginxasyncsleepmsec). A limit of the location of the subrequest, its own or that of the `server` or `http` block, applies to the subrequest, and no longer to the request itself. The request goes on after a rejected subrequest; to reject it too, call `Nginx.return` with the status of `Nginx::Async::HTTP.last_response`.
- nginx does not wait for the subrequest of an `mruby_set` handler whose code has not slept before, so a limit of the `server` or `http` block applies to the request and does not bound the subrequests. After `Nginx::Async.sleep` in the same code, the limits apply as in a rewrite handler.

In a content handler that has waited in `Nginx::Async.sleep`, it raises a `RuntimeError` (since 2.7.3), because nginx would not finish the request after the subrequest.
In a rewrite or access handler that has waited in `Nginx::Async.sleep`, the subrequest is allowed and the handler can return `Nginx::DECLINED` after it to let a later phase answer (since 2.7.6); writing the response with `Nginx.rputs` or `Nginx.echo` after it instead raises a `RuntimeError` (since 2.7.18), because nginx would otherwise run the handler again when the subrequest ends. The 3.0 line writes the response there.
An access or post-read handler that ends after the subrequest without output and without a status, or with `Nginx.return Nginx::OK`, lets the request go on, as without the subrequest (since 2.8.3). Up to 2.8.2, the client got no response; such a handler had to return `Nginx::DECLINED`.
While a handler waits for the subrequest, its code does not start again, also when a handler of an earlier phase waited for a subrequest (since 2.8.3).
After the handler, the request goes on, or ends, when nginx has finished the subrequest, and the subrequests of `mruby_set*` handlers that still run (since 2.8.3). Up to 2.8.2, it went on before nginx had finished the subrequest: see [the 2.8.3 release notes](../releases/v2.8.3.md).
In a location to which the `mirror` directive sends a copy of a request, the copy ends when its handlers have ended, and nginx then answers the next request on the connection of the client (since 2.8.3). The same holds when `limit_req` delays a subrequest that they make with `Nginx::Async::HTTP.sub_request` (since 2.8.4). nginx runs no post-read and no access handler for such a copy, as for any subrequest.
nginx does not wait for an `mruby_set*` handler that calls it, unless the code slept in `Nginx::Async.sleep` before: the request goes on, the variable does not get the value of the code and keeps the one that it had (empty when nothing had set it), and the end of the code does not move the request on to another phase (since 2.8.3). `$args` is the exception: it is empty from then on, so that neither its earlier value nor the query of the client is left, and an upstream gets no query.
The end of the code still ends the request in these cases:

- The code raises an exception: the client gets 500.
- The request has a status, of the code or from before the subrequest, whichever handler has set it: the client gets the response for `Nginx::HTTP_FORBIDDEN`, for example, or for `Nginx.redirect` with a URL, and 500 for a status without a response of its own, such as 202.
- The code or another `mruby_set*` handler of the location has written text with `Nginx.rputs`: the text is the response, unless the handler that has written it has ended with `Nginx::DECLINED` or `Nginx::OK`.

What the location waits for, such as an upstream (`proxy_pass`) or a later handler, ends with the request (since 2.8.3). When the location, or its upstream, has begun to answer before the code ends, the client still gets the result as long as nothing of that response has gone out (since 2.8.4). With HTTP/1.1 this is the usual case, because the body waits for the subrequest of the code, and the header for the body. While an output body filter has not sent the header, or a thread reads the file of the response (`aio threads`), it is so with HTTP/2 as well. The client gets the header fields that the code sets after the subrequest, and none of the location's response. Set the fields of the answer after the subrequest: one that a handler has set before it goes with the location's response, when that has begun.
Otherwise nginx closes the connection (with HTTP/2 and HTTP/3, the stream), and the client gets no response, a part of the location's, or all of it. nginx sends the header at once with HTTP/2 and HTTP/3, for a response without a body (such as that to `HEAD`), and when it has 1460 bytes or more (the default of `postpone_output`); after a sleep, the body can have gone out too. It also closes the connection when it puts the response together from subrequests: with `slice`, for a response of more than one part, with an SSI include, and with `add_after_body`. A load balancer in front can take a connection that closes without a response for a failure of the server, and stop using it for a while (nginx does so by default, `max_fails=1 fail_timeout=10s`). Up to 2.8.3, this happened for each response that had begun. An access handler refuses a request in all these cases.
When the code is in the location of a subrequest that has answered already, such as an include of an SSI page or the location of `auth_request`, the client's request ends in the same way.
To let the request go on, end the code with `Nginx.return Nginx::DECLINED`, also in the location of an `error_page`, where the status of the refused request still counts. In code that also refuses requests, use `if` and `else` ([Nginx.return](#nginxreturnnginx_status_code)). A value lets it go on only without such a status or text. Text from before the wait of code that ends with `Nginx::DECLINED` still goes out in front of the text of a later handler. To refuse a request, prefer an access handler, for which nginx waits.
In a location whose upstream switches the protocol (WebSocket), and in the location that an `error_page` for 416 (a `Range` beyond the end of the file) names, call the subrequest in a rewrite or access handler, for which nginx waits, and not in an `mruby_set*` handler.
When the location answers while the subrequest of an `mruby_set*` handler runs, a client whose condition does not hold (`If-Match`, `If-Unmodified-Since`) gets 412, and nginx closes the connection after it (since 2.8.4). Up to 2.8.3, the client got no response.
Use no handler that waits in the location that an `error_page` for 412 names: nginx can close the connection without a response there.
The time that a handler waits for the subrequest does not count for `send_timeout`, which is for the response to the client (since 2.8.3). Up to 2.8.2, the client could get no response when the subrequest of a rewrite or content handler took longer than `send_timeout` (60 seconds by default). In a location that an SSI page includes, the time counts, as for every include of nginx.
Like `Nginx::Async.sleep`, it raises a `RuntimeError` in a log handler and in
the output filters (since 2.7.1; 2.7.0 started the subrequest there).
From a handler that `Nginx::Async::HTTP.sub_request` has resumed, a second `Nginx::Async::HTTP.sub_request` or `Nginx::Async.sleep` raises a `RuntimeError` (since 2.7.18), because nginx resumes the handler from inside its finalization of the subrequest; issue one subrequest per handler on the 2.x line, or rescue the error. The 3.0 line runs a sequence of subrequests from one handler. This guard is for a handler resumed by a subrequest, not by a timer: a `Nginx::Async.sleep` after `Nginx::Async.sleep` is unaffected, and a subrequest after `Nginx::Async.sleep` is allowed (writing the response after it is covered above).
If the handler raises an exception after the call returns, the request gets 500 and the output of `Nginx.rputs` is not sent, unless the code has called `Nginx.redirect` with a path: the other location answers then, and the 500 is not sent either.
This holds since 2.7.1, as for `Nginx::Async.sleep`.

The location of the subrequest is a location like any other. In one that asks a service that others run, write these two directives:

- `proxy_set_header Host $proxy_host;`. A location without a `proxy_set_header` sends those of the `server` and `http` blocks, and `$host` there is the name in the client's request, also in a subrequest.
- `proxy_ignore_headers X-Accel-Redirect;`. nginx follows this header of a response to another location of the same `server` block, also to an `internal` one, and runs no `allow`, no `deny`, no `auth_basic` and no access handler there for a subrequest. With `fastcgi_pass`, `uwsgi_pass`, `scgi_pass` or `grpc_pass`, the directive is `fastcgi_ignore_headers`, `uwsgi_ignore_headers`, `scgi_ignore_headers` or `grpc_ignore_headers`.

The body of the response is the whole body that the location of the subrequest sends, after the output body filters of that location (`mruby_output_body_filter`, `sub_filter` or `gunzip`, for example), also when it is a `proxy_pass` with `proxy_buffering` on or off (since 2.8.2).
nginx copies the body into one buffer of `subrequest_output_buffer_size`, which the location of the subrequest sets, and which is one memory page of the system by default.
When the response is larger than that buffer, nginx logs `too big subrequest response` at level `error`, and the client gets no response: the handler resumes, with the status of the response and the part of the body that fit in the buffer (none when the response has a `Content-Length` larger than the buffer), and nginx then closes the client's connection. A handler that stores the body should not take it as complete in that case.
Raise `subrequest_output_buffer_size` in the location of the subrequest for larger responses.
Up to 2.8.1, the body of a subrequest with an upstream was only what nginx had read from the upstream last: with `proxy_buffering off`, the last part of a body that arrived in more than one read, or nothing when the upstream sent no `Content-Length`; with `proxy_buffering on`, a body larger than `proxy_buffer_size` came cut; and the body did not go through the output body filters of the location.

```ruby
Nginx::Async::HTTP.sub_request "/example", "q1=foo&q2=bar" # Send a sub request with the parameters

res = Nginx::Async::HTTP.last_response                     # Get the response of the sub request

Nginx.rputs res.body                                       #=> "hello world"
Nginx.rputs res.headers                                    #=> {"Date" => "Thu, 29 Nov 2018 07:55:22 GMT", ...}
Nginx.rputs res.status                                     #=> 200
```

You can pass a hash instead of the string.

TODO: do we really need Utils.encode_parameters? It is called in sub_request().
Also is the following comment in test/conf/nginx.conf still true?
"# BUG?: using Nginx::Utils.encode_parameters is sometimes missing call method for fiber_proc"

```ruby
Nginx::Async::HTTP.sub_request "/example", Nginx::Utils.encode_parameters({q1: "foo", q2: "bar"})
```
### Nginx::Async::last_response -> http_response

Returns the response of the last sub request. 
See [Nginx::Async::HTTP#sub_request](#nginxasynchttpsub_requestlocation-string_or_hashnil) for usage.

# Nginx::Async::HTTP::Response Class

Response class returned from Nginx::Async::last_response.
See [Nginx::Async::HTTP#sub_request](#nginxasynchttpsub_requestlocation-string_or_hashnil) for usage.

## Instance Methods

### Nginx::Async::HTTP::Response#body -> string

Returns the response body of the last sub request. 
See [Nginx::Async::HTTP#sub_request](#nginxasynchttpsub_requestlocation-string_or_hashnil) for usage.

### Nginx::Async::HTTP::Response#headers -> hash

Returns the response headers of the last sub request. The keys are the names as the upstream or nginx wrote them. When the response has several headers whose names have the same case, such as two `Set-Cookie`, the hash has the value of the last one only. (v3.0.0 gives an Array of the values, under the name of the first header.) A script that decides on a header looks for the key without regard to its case:

```ruby
headers = Nginx::Async::HTTP.last_response.headers
_, role = headers.find { |name, _| name.downcase == "x-role" }
```

See [Nginx::Async::HTTP#sub_request](#nginxasynchttpsub_requestlocation-string_or_hashnil) for usage.

### Nginx::Async::HTTP::Response#status -> integer

Returns the HTTP response status of the last sub request. 
When the sub request ended before a response header (an upstream that could not be connected to or did not answer within `proxy_read_timeout`, nginx's own `return 404`/`301`/`503`, a handler that raised or returned a status), this is the status nginx finalized it with (200, the finalization status from 100 up, or 500), and the body is empty (since 2.7.18; up to 2.7.17 the status was 0 and, for an upstream whose header nginx could not parse, the body was the unparsed part of that header).
See [Nginx::Async::HTTP#sub_request](#nginxasynchttpsub_requestlocation-string_or_hashnil) for usage.

# RACK Compatible API

rack-based-api mrbgem provides RACK compatible APIs. You can write mruby code in the RACK way as below.

```nginx
location /hello {
  mruby_content_handler_code '
    proc = Proc.new do |env|
      [200, {"Content-Type" => "text/plain"}, ["hello ngx_mruby world!"]]
    end
    run proc
  ';
}
```

## Kernel Module Methods

rack-based-api mrbgem adds `run` method to `Kernel` module. It takes care everything.

### run(obj)

Send a `call` message to the obj. 

The obj must respond to `call`. It takes one argument, the environment. 
It must return an array that contains the status, the headers and the body. 
See [The RACK specification](https://www.rubydoc.info/github/rack/rack/file/SPEC) for more details.

In the environment:

- `HTTP_<NAME>` has the value of a request header. The values of several headers of one name are joined with `, `, those of `Cookie` with `; `, as in the `$http_` variables of nginx (since 2.8.3; up to 2.8.2 it had the last one only).
- `rack.input` has the request body for every method (since 2.8.3; up to 2.8.2 it was empty except for POST and PUT). The location needs `mruby_enable_read_request_body on`. Reading `rack.input` raises `RuntimeError` when the request has a body that nginx has not read, or that nginx keeps in a temporary file because it is larger than `client_body_buffer_size` ([Nginx::Request#get_body](#nginxrequestget_body---string-or-nil)). It is empty for a request without a body, and in the subrequest that `auth_request` makes, which has none. Check a limit that comes from the request before the call: `each` raises `ArgumentError` for the limit 0, and `each` and `gets` raise `RangeError` for one that is too large for an Integer of 64 bits (since 2.8.4; up to 2.8.3, `each` did not end for the limit 0).

```ruby
class MyApp
  def call(env)
    status = 200
    headers = {"Content-Type" => "text/plain", "X-NGX-MRUBY-INTERACTION-ID" => Uuid.uuid}
    body = ["Got a request from " + env["REMOTE_ADDR"]]
    [status, headers, body]
  end
end
run MyApp.new
```

# Nginx::Stream class

TODO: cleanup and add descriptions.

## example

```nginx
stream {
  upstream dynamic_server0 {
    server 127.0.0.1:58080;
  }

  server {
      listen 12346;
      mruby_stream_code '
        c = Nginx::Stream::Connection.new "dynamic_server0"
        c.upstream_server = "192.168.0.3:54321"
        Nginx::Stream.log Nginx::Stream::LOG_NOTICE, "dynamic_server0 was changed to 192.168.0.3:54321"
      ';
      proxy_pass dynamic_server0;
  }
}
```

## Class Methods

### Nginx::Stream.add_listener

Create a listener on the specified IP address and the port in the hash.

```ruby
Nginx::Stream.add_listener({address: "127.0.0.1:12350"})
Nginx::Stream.add_listener({address: "12351"})
```

See [Nginx::Server#add_listener()](#nginxserveradd_listenerhash) for an example to create multiple listeners

The method works only in `mruby_stream_server_context_code`, while nginx reads the configuration.
Anywhere else, for example in `mruby_stream_code` or `mruby_stream_init_worker_code`, it raises a `RuntimeError` (since 2.7.1).
As for `Nginx::Server#add_listener`, the `:address` must be a String: since 2.7.8, a missing `:address` or one that is not a String raises `TypeError`, and nginx stops reading the configuration.

### Nginx::Stream.errlogger(log_level, string)

```ruby
Nginx::Stream.errlogger Nginx::Stream::LOG_NOTICE, "logging something"
```

### Nginx::Stream.log(log_level, string)

Alias for `Nginx::Stream.errlogger`.

### Nginx::Stream.module_name -> string

Returns the module name `ngx_mruby-stream-module`.

```ruby
Nginx::Stream.module_name #=> "ngx_mruby-stream-module"
```

## Constants 

### Constants for log levels

Log levels for `Nginx::Stream.errlogger` that mirror nginx error log levels.
See [Constants for log levels](#constants-for-log-levels) in the Nginx Class documentation for more details.

Name|Description
-----|-----------
Nginx::Stream::LOG_STDERR|Defined in core/ngx_log.h, but it's never used
Nginx::Stream::LOG_ALERT|Emergency error log level
Nginx::Stream::LOG_EMERG|Alert error log level
Nginx::Stream::LOG_CRIT|Critical error log level
Nginx::Stream::LOG_ERR|Error log level
Nginx::Stream::LOG_WARN|Warning log level
Nginx::Stream::LOG_NOTICE|Notice log level
Nginx::Stream::LOG_INFO|Information log level
Nginx::Stream::LOG_DEBUG|Debug log level

### Constants for status

Return status for `Nginx::Stream::Connection.stream_status`.

Name|Value
-----|-----------
Nginx::Stream::OK|0
Nginx::Stream::ERROR|-1
Nginx::Stream::AGAIN|-2
Nginx::Stream::BUSY|-3
Nginx::Stream::DONE|-4
Nginx::Stream::DECLINED|-5
Nginx::Stream::ABORT|-6

## Nginx::Stream::Connection class

- example

```nginx
stream {
  upstream dynamic_server0 {
    server 127.0.0.1:58080;
  }

  mruby_stream_init_code '
    Userdata.new.new_upstream = "127.0.0.1:58081"
  ';

  mruby_stream_init_worker_code '
    p "ngx_mruby: STREAM: mruby_stream_init_worker_code"
  ';

  mruby_stream_exit_worker_code '
    p "ngx_mruby: STREAM: mruby_stream_exit_worker_code"
  ';

  server {
      listen 12346;
      mruby_stream_code '
        c = Nginx::Stream::Connection.new "dynamic_server0"
        c.upstream_server = Userdata.new.new_upstream
      ';
      proxy_pass dynamic_server0;
  }
}
```

### Nginx::Stream::Connection#new

get the upstream configuration via upstream name

As for `Nginx::Upstream.new`, the string is the whole name of an `upstream {}` block of the `stream {}` block, compared case-insensitively; the method raises `RuntimeError` when no upstream has that name, and `TypeError` when the argument is not a String (since 2.7.3; up to 2.7.2 it also found an upstream whose name started with the argument).

On an object whose `initialize` raised, one created with `allocate`, or a copy made with `dup` or `clone` (mruby copies the instance variables of the object and not its data), `#upstream_server` and `#upstream_server=` raise `ArgumentError` (`uninitialized Nginx::Stream::Connection`) since 2.7.9; up to 2.7.8 they returned `nil` or ended the worker process (see [the 2.7.9 release notes](../releases/v2.7.9.md)). The original of a copy keeps its upstream; where a script needs a second object for the same upstream, it creates one with `Nginx::Stream::Connection.new`. The other methods do not use the upstream and work on such an object.

```ruby
# == nginx.conf ==
#   upstream dynamic_server0 {
#    server 127.0.0.1:58080;
#  }
c = Nginx::Stream::Connection.new "dynamic_server0"
```

### Nginx::Stream::Connection#upstream_server

Returns the server that the current session goes to when it uses the upstream: the one that the session set with [`#upstream_server=`](#nginxstreamconnectionupstream_server-1), or else the one that the worker set last, or else that of the `upstream {}` block. Up to 2.8.2 it returned the one that the worker set last, also after the session had set another one. In an upstream with a `zone` whose `server` has the parameter `resolve`, it is the one that the upstream has when the method is called, or `nil` while there is none (since 2.8.3), as for [`Nginx::Upstream#server`](#nginxupstreamserver---string).

```ruby
# == nginx.conf ==
#   upstream dynamic_server0 {
#    server 127.0.0.1:58080;
#  }
c = Nginx::Stream::Connection.new "dynamic_server0"
c.upstream_server #=> "127.0.0.1:58080"
```

### Nginx::Stream::Connection#upstream_server=

Sets the server of the upstream that `Nginx::Stream::Connection.new` named. As for `Nginx::Upstream#server=`, the servers of the upstream block that are not `backup` must have one address in all, and `backup` servers are not changed. An upstream with a `zone` is not supported: since 2.7.3 the method raises `RuntimeError` for one and leaves its server.

The session that calls the method goes to this server when it uses the upstream, also when another session sets another server for the same upstream (since 2.8.3; up to 2.8.2 it went to the server that the worker had set last, not always to its own). The server is also that of the later sessions of the worker that use the upstream and set none, until the worker exits or the configuration is reloaded; each worker keeps its own. Code that chooses the server by the session (by the address of the client, for example) therefore sets one for every session, not only for some of them. The servers that the sessions set share the parameters and the counts of the `server` line in the same way as those of [`Nginx::Upstream#server=`](#nginxupstreamserverstring).

The string is an IP address and a port, such as `127.0.0.1:12345` or `[::1]:12345`, or `unix:` with a path; host names are not resolved and raise. A string without a port is accepted, and the port is then 0. The method raises `TypeError` when the argument is not a String (since 2.7.3), and `RuntimeError` when the string is empty, 256 bytes or longer, or holds a NUL byte (the last since 2.7.3), or when nginx cannot read it as an address; the server stays as it was then.

```ruby
# == nginx.conf ==
#   upstream dynamic_server0 {
#    server 127.0.0.1:58080;
#  }
c = Nginx::Stream::Connection.new "dynamic_server0"
c.upstream_server #=> "127.0.0.1:58080"
c.upstream_server = "192.168.0.3:54321"
```

### Nginx::Stream::Connection.stream_status

get the current stream status
```ruby
if Nginx::Stream::Connection.remote_ip == "127.0.0.1"
  current_status = Nginx::Stream::Connection.stream_status #=> Nginx::Stream::DECLINED
end
```

### Nginx::Stream::Connection.stream_status=

```ruby
if Nginx::Stream::Connection.remote_ip == "127.0.0.1"
  current_status = Nginx::Stream::Connection.stream_status #=> Nginx::Stream::DECLINED
  Nginx::Stream::Connection.stream_status = Nginx::Stream::ABORT
  Nginx::Stream.log Nginx::Stream::LOG_NOTICE, \
    "current status=#{(current_status == Nginx::Stream::DECLINED) ? "NGX_DECLINED" : current_status} but deny from #{Nginx::Stream::Connection.remote_ip} return NGX_ABORT"
end
```

### Nginx::Stream::Connection.remote_ip

```ruby
if Nginx::Stream::Connection.remote_ip == "127.0.0.1"
  # something access control
end
```

- access control example

```nginx
stream {
  server {
      listen 12347;
      mruby_stream_code '
        if Nginx::Stream::Connection.remote_ip == "127.0.0.1"
          current_status = Nginx::Stream::Connection.stream_status
          Nginx::Stream::Connection.stream_status = Nginx::Stream::ABORT
          Nginx::Stream.log Nginx::Stream::LOG_NOTICE, "current status=#{(current_status == Nginx::Stream::DECLINED) ? "NGX_DECLINED" : current_status} but deny from #{Nginx::Stream::Connection.remote_ip} return NGX_ABORT"
        end
      ';
      proxy_pass dynamic_server1;
  }
}
```

### Nginx::Stream::Connection.{remote_port,local_ip,local_addr,local_port,local_ip_port}

On a `listen unix:`, whose connections have no ports, `remote_port` and `local_port` return 0 (since 2.8.3; up to 2.8.2 they returned a number that was not a port).

```nginx
server {
    listen 127.0.0.1:12348;
    mruby_stream_code '
      Nginx::Stream.log Nginx::Stream::LOG_NOTICE, "local is #{Nginx::Stream::Connection.local_ip}:#{Nginx::Stream::Connection.local_port} remote_port is #{Nginx::Stream::Connection.remote_ip}:#{Nginx::Stream::Connection.remote_port}"
      if Nginx::Stream::Connection.local_port != 12348 && Nginx::Stream::Connection.local_ip != "127.0.0.1"
        Nginx::Stream::Connection.stream_status = Nginx::Stream::ABORT
      end
    ';
    proxy_pass static_server0;
}

server {
    listen 127.0.0.1:12349;
    mruby_stream_code '
      Nginx::Stream.log Nginx::Stream::LOG_NOTICE, "local_ip_port is #{Nginx::Stream::Connection.local_ip_port}"
      if Nginx::Stream::Connection.local_ip_port != "127.0.0.1:12349"
        Nginx::Stream::Connection.stream_status = Nginx::Stream::ABORT
      end
    ';
    proxy_pass static_server0;
}
```

### Nginx::Stream::Connection.{proxy_protocol_addr,proxy_protocol_ip}

On a `listen ... proxy_protocol`, returns the source address of the PROXY protocol header that nginx read when the connection was accepted, as a String. `proxy_protocol_ip` is another name of the same method, and both are also instance methods. The method returns `nil` when the connection has no such address: on a listen without `proxy_protocol`, and for the headers `PROXY UNKNOWN` (version 1) and `LOCAL` (version 2). This holds since 2.7.4.

```nginx
server {
    listen 127.0.0.1:12350 proxy_protocol;
    mruby_stream_code '
      if Nginx::Stream::Connection.proxy_protocol_addr != "192.0.2.10"
        Nginx::Stream::Connection.stream_status = Nginx::Stream::ABORT
      end
    ';
    proxy_pass static_server0;
}
```

## Nginx::Stream::Async Class
### Method
#### Nginx::Stream::Async#sleep
Do non-blocking sleep. It works in the code of `mruby_stream` and `mruby_stream_code`, which runs in the access phase of the stream session.

After the sleep, the session goes on as it does when the code does not sleep, by the result of the code: the next handler for `Nginx::Stream::DECLINED` (the default of `Nginx::Stream::Connection.stream_status`), the next phase for `Nginx::Stream::OK`, the wait of the session for `Nginx::Stream::DONE` and `Nginx::Stream::AGAIN`, and the end of the session for `Nginx::Stream::ABORT` or another status, and for an exception, which `error.log` records.
This holds since 2.7.3; up to 2.7.2 a session whose code raised or set a status other than `Nginx::Stream::DECLINED` after the sleep was neither ended nor continued, and an exception after the sleep also aborted the next session.

While the code of a TCP session sleeps, nginx reads nothing from the client, also on a `listen ... proxy_protocol`: the bytes that the client sends then stay for the phase after the code, such as `proxy_pass`, which sends them to the upstream. When `worker_shutdown_timeout` expires during the sleep, the session ends. This holds since 2.7.4.

In a UDP session, datagrams received while the code sleeps do not start the code again or move the deadline of that sleep (since 2.7.5). The session's first datagram remains available to the phase after the code. Later datagrams received during the wait are discarded: ngx_mruby does not queue them or replay their payloads to `proxy_pass` after the wait. This applies to each sleep when the code waits more than once.

Once the code has resumed and the session reaches `proxy_pass`, nginx handles subsequent datagrams of that session normally; they do not run the Ruby code again. `worker_shutdown_timeout` ends a UDP session whose code is still waiting. A configuration that needs every datagram to reach its upstream must avoid sleeping in the UDP stream handler, or arrange retransmission in its application protocol. Use the handler for session-level decisions, not processing that must run once for each datagram. See [the 2.7.5 release notes](../releases/v2.7.5.md).

When nginx reloads its configuration or stops with `QUIT` while the code of a UDP session sleeps, the code and the later phases go on after the sleep, but the client gets no reply (since 2.8.4): the worker that shuts down has closed its listening sockets, and a UDP session has no socket of its own. The text of `return` is not sent, and nginx ends a session that reaches `proxy_pass` before it sends anything to the upstream. In the access log, both have the status 200 and 0 bytes sent. A session that ends with another status, such as one that the code sets or that of an exception, keeps it. A client that sends its datagram again reaches a new worker. A TCP session goes on as it does without the reload.

```ruby
# sleep 3000 millisec
Nginx::Stream::Async.sleep 3000
```

A UDP session holds one of the `worker_connections` while its code waits, and two while `proxy_pass` waits for the upstream; the HTTP connections of the worker need them too. A sender can forge the source address of a datagram, so limit the sessions of the whole server with `limit_conn`, not those of each address:

```nginx
stream {
    limit_conn_zone $server_port zone=udp_wait:1m;

    server {
        listen 12345 udp;
        limit_conn udp_wait 200;
        mruby_stream_code 'Nginx::Stream::Async.sleep 100';
        proxy_pass 127.0.0.1:12346;
        proxy_responses 1;
        proxy_timeout 1s;
    }
}
```
