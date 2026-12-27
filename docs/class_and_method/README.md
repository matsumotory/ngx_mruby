# Ruby classes and methods

This is the mruby API documentation for ngx_mruby.

ngx_mruby provides mruby APIs to access and manipulate nginx internal data structure. 
You can use these classes and methods in handlers like `mruby_content_handler_code`.

Available APIs depend on your build configuration.
See [Configuring mrbgems](../install/README.md#2-configuring-mrbgems) and [Build options](../install/README.md#build-options) for the build configuration.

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
- [Nginx::Filter::Event Class](#nginxfilterevent-class)
- [Nginx::Filter::Body Class](#nginxfilterbody-class)
- [Nginx::Upstream Class](#nginxupstream-class)
- [Nginx::SharedDict Class](#nginxshareddict-class)
- [Nginx::MCP Module](#nginxmcp-module)
- [Nginx::Signature Module](#nginxsignature-module)
- [Nginx::Async Class](#nginxasync-class)
- [Nginx::Async::HTTP Class](#nginxasync-class)

## ngx_mruby stream module

The ngx_mruby stream module is an optional nginx module to handle TCP and UDP stream.

- [Nginx::Stream Class](#nginxstream-class)
- [Nginx::Stream::Connection Class](#nginxstreamconnection-class)
- [Nginx::Stream::Async Class](#nginxstreamasync-class)

## Where the methods work

Each method works in the handlers that the table names. Since v3.0.0, a
method of the HTTP module called in another handler of a request raises a
`RuntimeError` whose message names the method and the handler, for example
`Nginx::Headers_out#[]= is not available in a log handler`; it does not
return as if it had worked. The handler then ends as after any other
exception. [Methods that have no effect in a handler raise a `RuntimeError` there](../releases/v3.0.0.md#methods-that-have-no-effect-in-a-handler-raise-a-runtimeerror-there-826)
in the release notes of v3.0.0 lists what raised before.

The handlers of a request are `mruby_set` and `mruby_set_code` (an mruby_set
handler); the post_read, server rewrite, rewrite, access and content handlers
(the phase handlers); the log handlers; and the output header, body and event filters and body readers.

| Methods | Where they work | Elsewhere in a request |
|---|---|---|
| Reading the request: the getters of `Nginx::Request` (`uri`, `args`, `method`, `get_body`, `body_json` and the others), `Nginx::Headers_in#[]` and `#all`, `Nginx::Headers_out#[]` and `#all`, the reads of `Nginx::Var`, `Nginx::Connection`, the getters of `Nginx::Server` | every handler and filter of a request | none |
| Changing the request: `Nginx::Request#uri=`, `#args=`, `#method=`, `#request_line=`, `Nginx::Headers_in#[]=` and `#delete` | an mruby_set handler and the phase handlers | log handlers, output filters and body readers raise |
| Assigning variables: `Nginx::Var#NAME=`, `Nginx::Var#set` | every handler and filter of a request | none |
| The head of the response: `Nginx::Headers_out#[]=` and `#delete`, `Nginx.status_code=`, `Nginx.return` and `Nginx.send_header` with a status (a value from 0 up), `Nginx::Request#content_type=` | every handler and filter of a request but a log handler and a body reader, while nginx has not sent the response header | log handlers and body readers raise, and so do the other handlers once nginx has sent the response header (`... is not available after the response header is sent`) |
| Output: `Nginx.rputs`, `Nginx.echo` | the phase handlers and body filters | mruby_set handlers, log handlers, header filters, event filters and body readers raise |
| The body of a body filter: `Nginx::Filter#body`, `#body=`, `#output` | body filters | every other handler raises (`... can only be used in an output body filter`) |
| The event of an event filter: `Nginx::Filter::Event#name`, `#data`, `#json` | event filters | every other handler raises (`... can only be used in an output event filter`) |
| Changing the stream: `Nginx::Filter::Event#data=`, `#delete`, `#insert`, `#finish` (since v3.0.0-rc.5) | event filters with the parameter `change` | an event filter without it raises (`... changes the stream and needs the parameter "change" of mruby_output_event_filter`), and every other handler as in the row above |
| The body of a body reader: `Nginx::Filter::Body#data`, `#json`, `#size`, `#truncated?`, `#content_encoding` | body readers | every other handler raises (`... can only be used in an output body reader`) |
| `Nginx.redirect` | with a URL, every handler and filter of a request but an event filter and a body reader; with a local URI, the phase handlers (see [Nginx.redirect](#nginxredirecturl_or_internal_location-http_statusnginxhttp_moved_temporarily)) | event filters and body readers raise; a local URI raises in mruby_set handlers, log handlers, header filters and body filters, and in Ruby code of a phase handler that runs outside its fiber |
| `Nginx::Async.sleep`, `Nginx::Async::HTTP.sub_request` | see [Nginx::Async Class](#nginxasync-class) | log handlers, output filters and body readers raise; `sub_request` also in an mruby_set handler |
| `Nginx.return` and `Nginx.send_header` with a return code below 0 (`Nginx::DECLINED`), `Nginx::Request#unparsed_uri=`, `#protocol=`, `Nginx::Upstream`, `Nginx::Async::HTTP.last_response`, `Nginx::Request#sub_request?`, `Nginx::Request#store` | every handler and filter of a request | none |
| `Nginx::SharedDict` | every handler and filter of a request, `mruby_init_worker*`, `mruby_exit_worker*` and `mruby_ssl_handshake_handler*`; while nginx reads the configuration (`mruby_init*`, `mruby_server_context_handler_code`), every method but `[]` raises `RuntimeError` | none |
| `Nginx::Signature` | everywhere, in the stream module too, except for `RemoteKeys`; make the objects in `mruby_init*` or `mruby_init_worker*` | none |
| `Nginx::Signature::RemoteKeys` | `new` in `mruby_init*`, `mruby_server_context_handler_code` and `mruby_init_worker*`; `verify` in every handler and filter of a request and in `mruby_ssl_handshake_handler*` | a handler that cannot run `Nginx::Async::HTTP.sub_request` uses the keys that are there, and does not fetch them |
| `Nginx::Signature::HTTPMessage` and `WebBotAuth` | the HTTP module only: `new` as above, and `verify` where a request can be read, best in a rewrite or an access handler | `verify` in a subrequest raises |
| `Nginx.log`, `Nginx.errlogger`, the constants, `Nginx.module_name` and the other methods that need no request | everywhere | none |

Outside a request, in the code of `mruby_init*`, `mruby_init_worker*`,
`mruby_exit_worker*`, `mruby_ssl_handshake_handler*` and
`mruby_server_context_handler_code`, the methods of the rows that need a
request raise `this method can only be used while processing a request`, as
since v2.7.1 (see [Nginx.errlogger](#nginxerrloggerlog_level-string)).
`Nginx::SSL` works only in `mruby_ssl_handshake_handler*`, and
`Nginx::Server#add_listener` only in `mruby_server_context_handler_code`.

In the stream module, the methods of a session (`Nginx::Stream::Connection`
and `Nginx::Stream::Async.sleep`) work in `mruby_stream` and
`mruby_stream_code`, and raise `this method can only be used while
processing a stream session` elsewhere; `Nginx::Stream.add_listener` works
only in `mruby_stream_server_context_code`.

## rack-based-api mrbgem 

The rack-based-api mrbgem is an optional bundled mrbgem.
It provides [RACK](https://rack.github.io/) (Ruby Webserver Interface) compatible APIs to make development and testing easier.

- [RACK Compatible API](#rack-compatible-api)

## auto-ssl mrbgem

ngx_mruby v3.0.0 does not have the auto-ssl mrbgem (`Nginx::SSL::ACME::Client`
and `Nginx::SSL::ACME::Dehydrated`). The
[documentation of v2](https://github.com/matsumotory/ngx_mruby/blob/v2.7.2/docs/class_and_method/README.md#auto-ssl-mrbgem) describes it, and
[The auto-ssl mrbgem and `NGX_MRUBY_AUTO_SSL` are removed](../releases/v3.0.0.md#the-auto-ssl-mrbgem-and-ngx_mruby_auto_ssl-are-removed-640)
says why it was removed and what to use instead.

# Add classes and methods reference.

## built-in mrbgems

The default build adds the classes of the mrbgems that
[Default mrbgems](../reference/build.md#default-mrbgems) in the build
reference lists, with the class of each gem and a link to the repository
that documents it.

`Dir` comes from the mruby core gem mruby-dir
([mruby/mrbgems/mruby-dir](../../mruby/mrbgems/mruby-dir)). ngx_mruby v2 took it from
iij/mruby-dir, which the core gem started from; every method of that gem
stays. The differences:

- Reading or closing a closed `Dir` raises `IOError` instead of `RuntimeError`.
- `Dir.open` with a block no longer raises when the block closed the `Dir`.
- `Dir.foreach` with a block closes the `Dir` that it opened.
- `Dir` includes `Enumerable`, and has `Dir.children`, `Dir.empty?` and
  `Dir#each_child`. With the bundled mruby 4.1.1, `Dir.children` and
  `Dir#each_child` leave out `.` and `..`, as in CRuby. (With mruby 3.3.0
  they were aliases of `Dir.entries` and `Dir#each` and included them.)

`ENV` and `Process` come from the mruby core gems mruby-env and
mruby-process, and `Signal` from mruby-signal, which mruby-process depends
on. ngx_mruby v2 took `ENV` and `Process` from iij/mruby-env and
iij/mruby-process. The differences:

- `ENV.to_hash` is gone; `ENV.to_h` returns the variables as a Hash.
  `ENV` includes `Enumerable`.
- `Process.fork`, `Kernel#fork` and `Kernel#system` are gone. `Process`
  has `clock_gettime`, `times`, `wait` and `wait2`.
- `exit` in a handler raises `SystemExit`, and the handler answers 500;
  with v2 it ended the worker process. `sleep` without an argument
  raises `ArgumentError`; with v2 it waited until a signal came.

`Regexp` and `MatchData` come from mattn/mruby-onig-regexp, as in
ngx_mruby v2. After a match, `$~` holds the `MatchData`, and `$&`, `$+`,
`$1` onward and the variables of the text before and after the match are
read from it. In the block of `String#gsub`, `#gsub!` or `#scan`, `$~`,
`Regexp.last_match` and these variables are those of the match that the
block is called for:

```ruby
"a%20b%2Fc".gsub(/%([0-9A-F]{2})/) { $1.hex.chr }                          #=> "a b/c"
"a1b2".gsub(/(?<letter>[a-z])(?<digit>\d)/) { $~[:digit] + $~[:letter] }   #=> "1a2b"
```

Each match has a `MatchData` of its own (since v3.0.0-rc.5), so a `$~` that
the block keeps still has the groups and the positions of its match after
the method returned:

```ruby
matches = []
"a1b2".scan(/([a-z])(\d)/) { matches << $~ }
matches.map { |m| [m[1], m.begin(0)] }   #=> [["a", 0], ["b", 2]]
```

Up to 2.8.2, and in the pre-releases up to v3.0.0-rc.4, `$~[n]`,
`$~[:name]`, `$~.captures` and `Regexp.last_match[n]` gave the groups of the
first match for every match, and a kept `$~` lost its positions when the
method returned.

A match in a method that the block calls replaces them, where CRuby keeps
those of the block. They are `nil` when that match fails, or when the
method calls `#gsub`, `#scan` or `#split`. Read them into variables before
the block calls a method that matches:

```ruby
def digit(text)
  text =~ /(\d)/
  $1
end

"a1b2".gsub(/([a-z])(\d)/) { digit("z9"); $1 }                    #=> "99", "ab" with CRuby
"a1b2".gsub(/([a-z])(\d)/) { letter = $1; digit("z9"); letter }   #=> "ab"
```

These differences from CRuby remain as well:

- Both positions of a group that took no part in the match are -1, where
  CRuby gives `nil`. The group itself is `nil`, as with CRuby: `$~[:digit]` in
  the block of `"ab1".scan(/(?<letter>[a-z])|(?<digit>\d)/)` is `nil`, `nil`
  and `"1"`.
- After the method returned, CRuby has the last match in `$~`. Here, `$~` is
  `nil` after `#gsub` and `#scan`, except after a `#gsub` whose last match is
  empty and at the end of the String, which leaves that match. After a
  `#gsub!` that replaced something, `$~` is the first match. Read what you
  need in the block.
- `$+` is the last group of the regular expression, also when that group took
  no part in the match: after `"ab" =~ /(a)|(z)/`, it is `nil`, where CRuby
  gives `"a"`, the last group that took part. After a match without a group,
  `$+` is the whole match, where CRuby gives `nil`. This holds outside these
  blocks too.
- CRuby raises `RuntimeError` when the block changes the length of the String
  that the method was called on. Here, the method goes on with the changed
  String, and the groups are those of the String as it was when the current
  match was found (since v3.0.0-rc.5). To search the String as it was at the
  start, call the method on a copy (`s.dup.gsub(...)`), and write
  `s.replace(s.dup.gsub(...))` in place of `s.gsub!(...)`.

`$~`, the variables that are read from it and `Regexp.last_match` belong to
the run of a handler, and so does `$?`, the status of the last child
process. Each run starts with them `nil`: each handler and filter of a
request or of a stream session, and each hook. A run keeps its own across
`Nginx::Async.sleep`, `Nginx::Async::HTTP.sub_request` and
`Nginx::Stream::Async.sleep`, while other handlers of the worker run, and
they are gone when it ends. The methods that a handler calls belong to its
run: a match in one of them replaces `$1` of the handler, as it does in a
block (above). A later handler of the same request gets the text from
[`Nginx::Request#store`](#nginxrequeststore---hash):

```ruby
Nginx::Request.new.uri =~ %r{\A/users/(\w+)}
Nginx::Async.sleep 10
Nginx::Request.new.store[:user] = $1   # the group of the match above
```

`Digest` and `SecureRandom` come from two gems of this repository,
`mrbgems/digest` and `mrbgems/secure-random`, described below. ngx_mruby
v2 took them from iij/mruby-digest and monochromegane/mruby-secure-random.

`Vedis` (matsumotory/mruby-vedis) and `Cache`
(matsumotory/mruby-localmemcache), which the default build of v2 has, are
not in the default build of v3.0.0. The entries of these changes are under
[Behavior changes: read before upgrading](../releases/v3.0.0.md#behavior-changes-read-before-upgrading)
in the release notes of v3.0.0.

The `Redis` class was left out of the default build in v2.7.1 and is in it again since v2.7.2 (see "Redis is in the default build again" in [the v2.7.2 release notes](../releases/v2.7.2.md)).

You can also use the classes of the mruby core gems that `NGX_MRUBY_CORE_GEMS` in
[build_config.rb](../../build_config.rb) lists (the gems in [mruby/mrbgems](../../mruby/mrbgems)
of that name). [Core gems](../install/README.md#core-gems) in the install
guide says which core gems of mruby 4.1.1 are in the list, which are
left out and why. The changes that the bundled mruby brings to scripts are listed
under [Behavior changes: read before upgrading](../releases/v3.0.0.md#behavior-changes-read-before-upgrading)
in the release notes of v3.0.0, and
[Migrating from ngx_mruby v2 to v3.0.0](../migration/README.md) has the
steps for finding and changing the scripts that they affect.

### Large integers in JSON

`JSON.generate`, `JSON.pretty_generate`, `JSON.dump` and `to_json` write an
Integer of any size as a number. Up to v2.8.3, they wrote one of more than 63
bits as a string. `JSON.parse` gives a Float for a number that large, and other
receivers, JavaScript for example, keep 53 bits of a number: write `id.to_s`
where all the digits have to arrive.
[`Nginx::Request#body_json`](#nginxrequestbody_jsonpath---object) gives an Integer.

These methods write an Integer of any size themselves, also one in an Array or
a Hash: an `Integer#to_json` that a script defines is called for `id.to_json`
only.

### The limit of the steps of a regular expression

nginx handles no other request of the worker while a handler runs, a search
with a regular expression included. Some expressions need a number of steps
that grows with the square of the length of the String, or faster: `/\s+$/`
on a long run of spaces with another character after it, or `/(a+)+$/`. In
v3.0.0, as in 2.8.3 and later of the 2.x line, a search raises `RegexpError`
("search step limit over") when it takes more than 100,000,000 steps, and 100
more for each byte of the String. A step is one way back to another alternative
of the expression, one more round of a loop, one call of a group (`\g<name>`),
one character of `.*`, or one byte that is the same in a comparison with a group
(`\1`). 100,000,000 of them took 0.2 to 1 second in an optimized build on
linux/arm64, and take about 2 seconds for some unusual expressions. The searches
of one call of `String#gsub`, `#scan` or `#split` share the limit.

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
- The limit is a part of the onigmo of `mrbgems/mruby-onig-regexp`, which the
  build always uses, also on a machine that has an Onigmo or an Oniguruma for
  development (since v3.0.0).

### The regular expressions that a worker keeps

`Regexp.compile`, which each literal calls, keeps the expressions that it
made, so that a handler does not compile `/\Auser/` for each request. It keeps
up to 4096, whose sources have up to 1 MB together, and lets the oldest go. A
literal with a value in it, such as `/\A#{r.hostname}\z/`, is
one expression for each value. `Regexp.new` keeps nothing.

`String#match`, `String#match?` and `String#=~` also take a String, the source
of an expression, which they compile at each call (`match` and `match?` since
v3.0.0): `name.match?('\d+')` is `name.match?(/\d+/)`. A value of the client in
such a String is a part of the expression, so escape it with `Regexp.escape`.

### The numbers of `Kernel#rand`

`Kernel#rand`, `Array#shuffle` and `Array#sample` take their numbers from one
generator of the mrb_state. In v3.0.0, as in 2.8.3 and later of the 2.x line,
each worker gives it a seed of its own when it starts, before the
`mruby_init_worker` and `mruby_stream_init_worker` hooks. A seed that
`srand(n)` chose before the workers start, in `mruby_init_code` for example,
stays: all the workers then have the numbers of that seed.

This is about the generator that these methods share. `Random.new` without a seed
begins with the same numbers each time, in every worker: give it one, for
example `Random.new(rand(2**31))`.

The numbers are good for a choice between servers or for a sample of the
requests. They are not for a secret: who sees some of them can compute the
others. For a token, a session id, a nonce or a key, use
[SecureRandom](#securerandom), for example `SecureRandom.hex(16)`.

### Digest

`mrbgems/digest` computes the hashes with the EVP API of OpenSSL 3 and
HMAC with its `EVP_MAC` API. It has the classes and methods of
iij/mruby-digest, the gem of v2:

- `Digest::MD5`, `Digest::RMD160`, `Digest::SHA1`, `Digest::SHA256`,
  `Digest::SHA384` and `Digest::SHA512` are subclasses of `Digest::Base`.
  `Digest::Base.new` raises `NotImplementedError`. `new` of a class whose
  algorithm the OpenSSL of the process does not provide raises
  `NotImplementedError` as well: RIPEMD160 is in the default provider of
  OpenSSL since 3.0.7, and the FIPS provider has no MD5.
- The class methods `digest(data)` and `hexdigest(data)` return the digest
  of a String, as bytes or as lowercase hexadecimal digits. `file(path)`
  returns a new object that has taken the content of the file.
- The instance methods: `update(data)` and `<<` add a String and return the
  object. `digest`, `hexdigest` and `to_s` return the digest of the data so
  far, and the object can take more data afterwards. `digest!` and
  `hexdigest!` return the digest and reset the object, and `reset` resets
  it. `file(path)` adds the content of a file. `digest_length`, `length` and
  `size` return the length of the digest in bytes, and `block_length` the
  block size of the hash. `==` compares the digest with that of another
  object, or the hexdigest with a String. `dup` and `clone` copy the data
  that the object has taken.
- `Digest::HMAC.new(key, digest_class)` takes the class of the hash, for
  example `Digest::SHA256`. An HMAC object has `update`, `<<`, `digest`,
  `hexdigest`, `digest_length` and `block_length`, and `digest` and
  `hexdigest` leave it as it was. `dup` and `clone` raise `RuntimeError`.
  `Digest::HMAC.digest(data, key, digest_class)` and
  `Digest::HMAC.hexdigest(data, key, digest_class)` compute the HMAC of a
  String in one call.

```ruby
Digest::SHA256.hexdigest("abc")
# => "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
Digest::HMAC.hexdigest("what do ya want for nothing?", "Jefe", Digest::SHA256)
# => "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
```

`file` reads the whole file in the worker when a script calls it. The
differences from iij/mruby-digest are in the entry
[`Digest` and `SecureRandom` come from gems of ngx_mruby that need OpenSSL 3.0 or later](../releases/v3.0.0.md#digest-and-securerandom-come-from-gems-of-ngx_mruby-that-need-openssl-30-or-later-771)
of the release notes of v3.0.0.

### SecureRandom

`mrbgems/secure-random` takes the random bytes from `RAND_bytes` of
OpenSSL. OpenSSL seeds its generator from the operating system, and seeds
it again in each worker process that nginx forks. A call opens no file. It
has the methods of monochromegane/mruby-secure-random, the gem of v2, as
class methods of the class `SecureRandom`. In the first four, `n` is a
number of bytes, 16 when it is `nil` or not given, and is converted with
`to_int`:

- `random_bytes(n)` returns `n` random bytes.
- `hex(n)` returns `n` bytes as `2 * n` lowercase hexadecimal digits.
- `base64(n)` returns `n` bytes in Base64, with padding and without line
  breaks.
- `urlsafe_base64(n, padding = false)` returns `base64(n)` with `-` and `_`
  in place of `+` and `/`, and without `=` unless `padding` is true.
- `random_number(n)` returns an Integer of 0 or more and less than `n`, for
  an Integer `n` of 1 or more. `n` of 0 or less raises
  `NotImplementedError`, and a Float raises `ArgumentError`.
- `uuid` returns a random UUID of version 4, in lowercase.

The other methods call `random_bytes` through `self`, so a subclass of
`SecureRandom` that redefines `random_bytes` changes them too. The
differences from monochromegane/mruby-secure-random are in the same entry
of the release notes.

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

Every object has this method, so `Nginx::Var.new.server_name` returns `NGINX` as well, and not the variable `$server_name` ([Variables that a method hides](#variables-that-a-method-hides)).

# Nginx Class

## Class Methods

### Nginx.rputs(string)

Puts response text. In an `mruby_set*` handler, a log handler and a header filter, `Nginx.rputs` and `Nginx.echo` raise a `RuntimeError` (`Nginx.rputs is not available in a log handler`) before they keep any text (since v3.0.0; on v2 a log handler converted the argument and wrote no response bytes, and the other two added the text to the output of a later handler; see [Where the methods work](#where-the-methods-work)). In an `mruby_set*` handler, the request gets 500 when an exception then ends the code (since v3.0.0-rc.6; see [mruby_set](../directives/README.md#mruby_set-and-mruby_set_code)). Use `Nginx.log` to write to the error log.
If a post-read, server rewrite, rewrite, access or content handler raises an exception afterwards, the request gets 500 and the text is not sent, unless the response was already started, for example by the location that `Nginx.redirect` ran.
Since v2.7.1 this also holds for a handler that raises before it waits in `Nginx::Async`; in v2.7.0 such a handler sent the text with status 200.
In an output body filter, the text is not sent after an exception either: the client gets 500 without the response ([A filter that raises](../directives/README.md#a-filter-that-raises), since v3.0.0).
When an `mruby_set*` handler raises after it waited in `Nginx::Async.sleep`, the request gets 500, as described under [Nginx::Async#sleep](#nginxasyncsleepmsec). `Nginx::Async::HTTP.sub_request` raises a `RuntimeError` in an `mruby_set*` handler, and the request gets 500 when an exception then ends the code (since v3.0.0; on v2 nginx went on without waiting for the variable, and an exception after the call left the client without a response; see [the release notes of v3.0.0](../releases/v3.0.0.md#nginxasynchttpsub_request-raises-a-runtimeerror-in-an-mruby_set-handler-735)).
To end a content handler early after writing the text, leave it with `return` instead of `raise`.
Text that is not sent, after `Nginx::DECLINED`, a local `Nginx.redirect` or an exception, does not count in the `Content-Length` of the response that the client gets instead. In v3.0.0-rc.4 and earlier, the text before `Nginx::DECLINED` counted in it, and the next mruby handler of the request that wrote text sent the earlier text with it.

In a post_read or access handler, the text ends the request: nginx sends the response and does not go on with the phases, with or without `Nginx::Async.sleep` before. Since v3.0.0; on v2, such a handler that did not wait sent the response and nginx then went on with the next handlers, and closed the connection when the content phase tried to answer once more (see [the release notes of v3.0.0](../releases/v3.0.0.md#an-access-or-post_read-handler-that-writes-output-ends-the-request-after-the-response-715)).

```ruby
Nginx.rputs "hello ngx_mruby world!"
```

An argument that is not a String is converted with `to_s`, so `Nginx.rputs nil`
writes nothing, as `print nil` does in CRuby. A content handler that writes
nothing and sets no status answers 200 with an empty body (see
[Nginx.return](#nginxreturnnginx_status_code)).

When `to_s` is missing (a `BasicObject`, for example) or raises, `Nginx.rputs`
raises that exception (`NoMethodError` when `to_s` is missing), and since
v2.7.6 a `to_s` that returns something other than a String makes it raise
`TypeError`; up to v2.7.5 such a `to_s` could end the worker process. In each
case nothing is written.

### Nginx.echo(string)

Puts response text with a newline.
Like `Nginx.rputs`, the text is not sent when the handler raises an exception afterwards (since v2.7.1).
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

In an output filter, a return code below 0 leaves the status that the filter has
set.

The value is the result of the handler that calls it, not of the later handlers of the request (since v3.0.0).
A handler that calls none of `Nginx.return`, `Nginx.send_header` and `Nginx.status_code=` has no result, whatever an earlier handler of the request returned: a content handler of the main request without output answers 200 with an empty body (below), and a post_read or access handler goes on as with `Nginx::OK`.
On v2, a handler without a result returned the value that an earlier handler of the request had set, for example the `Nginx::DECLINED` of a server rewrite handler that runs for every request, so that a content handler without output went on to the next content handler (see [the release notes of v3.0.0](../releases/v3.0.0.md#a-handler-that-sets-no-result-does-not-take-the-result-of-an-earlier-handler-715)).
A rewrite or server rewrite handler without a result, or with `Nginx::OK`, goes on to the next phase handler, as with `Nginx::DECLINED` (since v3.0.0; on v2 nginx ended the request without a response, see [the release notes of v3.0.0](../releases/v3.0.0.md#a-rewrite-or-server-rewrite-handler-that-ends-without-a-result-goes-on-to-the-next-phase-handler-720)).
A return code below 0, such as `Nginx::DECLINED`, is the result of the handler only: it does not change the status of the response.
With a status from 0 up, the method raises a `RuntimeError` in a log handler (`Nginx.return is not available in a log handler`) and in any handler that runs after nginx has sent the response header (`... is not available after the response header is sent`), where the status would not reach the client (since v3.0.0; see [Where the methods work](#where-the-methods-work)). A return code below 0 works there. The status of the response in the log phase stays the one that was sent: when a log handler ends, it is put back, also after an exception (see [mruby_log_handler](../directives/README.md#mruby_log_handler-and-mruby_log_handler_code)).

A content handler that ends without output answers as nginx's `return 200;`
does: with the status it set, 200 when it set none, `Content-Length: 0` and an
empty body, and nginx keeps a keep-alive connection for the next request. It
sends no `Content-Type`, as the answers with output do not; nginx's
`return 200;` sends the one of `default_type`. A
request body that no handler read is discarded before the empty answer, as
before an answer with output. This
covers `Nginx::HTTP_OK` and the other statuses from 200 to 299 that nginx does
not answer by itself (for example `Nginx::HTTP_ACCEPTED`), a handler that
writes nothing or only `""` or `nil` with `Nginx.rputs`, and a handler that only
sets response headers. A HEAD request gets the same header, and the output
filters of the location run on the empty response. After the header of a
HEAD request, nginx keeps an otherwise reusable connection for the next
request, also in a location with an mruby output header or body filter, as
it does there for a handler with output. nginx answers
`Nginx::HTTP_CREATED`, `Nginx::HTTP_NO_CONTENT` (204 without a body) and the
statuses from 300 up by itself, for example with its error page. A status below
200 without output answers 500 with nginx's error page, and error.log gets a
line at the error level that ends with
`response body is empty. return NGX_HTTP_INTERNAL_SERVER_ERROR`.

```nginx
location /empty {
    mruby_content_handler_code 'Nginx.return Nginx::HTTP_OK';  # 200 with Content-Length: 0
}
```

In the other handlers, for example a rewrite or an access handler,
`Nginx::HTTP_OK` without output answers 500 with nginx's error page and logs
that line. In the content handler of a subrequest
(`Nginx::Async::HTTP.sub_request`, an SSI include, `auth_request`),
`Nginx::HTTP_OK` without output sets the status of the subrequest to 500 and
logs that line too. A content handler of a subrequest that writes nothing and
sets no status or another status below 300 ends the subrequest without a
response body, and the parent request answers.
A content handler of a subrequest that returns `Nginx::AGAIN` or `Nginx::DONE`, or
that calls `Fiber.yield` itself, does the same; `auth_request` answers 500 then
(since v3.0.0-rc.6; up to v3.0.0-rc.5, a parent request that waits for the
subrequest got no response after `Nginx::DONE` or a direct `Fiber.yield` there).

A post_read, server rewrite, rewrite or access handler ends the request without
a response when it writes no output and returns a status below 300 other than
`Nginx::HTTP_OK`, `Nginx::HTTP_CREATED` and `Nginx::HTTP_NO_CONTENT`, such as
`Nginx::HTTP_ACCEPTED`. So does a server rewrite or rewrite handler that returns
`Nginx::AGAIN`, or `Nginx::OK` after output, and a content handler that returns
`Nginx::AGAIN` or `Nginx::DONE`, or that calls `Fiber.yield` itself, and any of
these handlers that returns `Nginx::ERROR`, or `Nginx::HTTP_REQUEST_TIME_OUT` or
`Nginx::HTTP_CLIENT_CLOSED_REQUEST` without output. nginx then closes the
connection of the client, also when the client asked to keep it alive, and does
not handle a request that the client has already sent after this one on the same
connection. With HTTP/2 and HTTP/3, only the stream of the request ends. Since
v3.0.0-rc.6; up to v3.0.0-rc.5 a kept-alive connection stayed open, after the
last three values only in a location with a `post_action`. To let the request go
on, end the handler with `Nginx.return Nginx::DECLINED` (with `if` and `else`,
as above, when it also refuses requests); to answer it, write the response with
`Nginx.rputs`, or return a status that nginx answers, such as
`Nginx::HTTP_NO_CONTENT`.

Do not end a handler with `Nginx::DONE`: nginx reads it as "the handler goes on
with the request by itself", and nothing in a script does that. After a
post_read, server rewrite, rewrite or access handler, of a subrequest as well,
nginx leaves the request as it is: the client gets no response, and its
connection stays open. A content handler ends the request, as above. The value
means the same with and without a wait in `Nginx::Async` before it, and so does a
`Fiber.yield` that the code calls itself. A subrequest of the handler can still
run then, because `Nginx::Async::HTTP.sub_request` raised in a block that a
method written in C calls and the code went on. The handler does not run again at
its end, and nginx closes the connection of a request that has ended after it.

On the v2 line, a content handler that ends without output and with no
status or a status from 200 to 299 that nginx does not answer by itself
answers 500 instead (see [docs/releases/v3.0.0.md](../releases/v3.0.0.md)).

A handler that writes output with `Nginx.rputs` or `Nginx.echo` and calls
`Nginx.return` (or `Nginx.send_header`, `Nginx.status_code=`) before or after
the output sends the output with that status; when it calls them more than
once, the last call decides. This holds for post_read, server rewrite,
rewrite, access and content handlers, on the main request and in
subrequests, also after `Nginx::Async::HTTP.sub_request` resumed the
handler:

- A status from 200 up, other than `Nginx::HTTP_CLOSE` (below): the output
  goes out with that status and the `Content-Length` of the output, like
  nginx's own `return 401 "text";` without its `Content-Type`. An `error_page` of the location for the status
  does not apply to this response, as it does not apply to nginx's `return`
  with a text. For 301, 302, 303, 307 and 308, ngx_mruby adds no `Location`:
  set it with [Nginx::Headers_out](#nginxheaders_out-class) when the client
  needs it. For `Nginx::HTTP_NO_CONTENT` and `Nginx::HTTP_NOT_MODIFIED`,
  nginx sends the header without the output. The 304 keeps the
  `Content-Length` of the output, as nginx's own `return 304 "text";` does.
  A HEAD request gets the header, with the `Content-Length` of the output.
- A status below 200: 500 with nginx's error page, without the output.
  error.log gets a line at the error level that ends with
  `with the output is not the status of a final response. return NGX_HTTP_INTERNAL_SERVER_ERROR`.
- `Nginx::HTTP_CLOSE` (444), nginx's value for closing a connection without
  a response: the output is not sent, and nginx closes the connection, as
  for 444 without output. In a subrequest, this closes the connection of
  the client, as nginx's own `return 444` does there.
- `Nginx.redirect` with a URL after the output: the output goes out with
  200 and the `Location`, also when a status was set before the output.
- `Nginx.return 0` sets no status, and the output of a content handler gets
  200.
- A return code below 0, such as `Nginx::DECLINED`, after the output: the
  output is not sent, also not by a later handler of the request, and the
  phase gets the code. Before the output, such a code does not apply to it.

```nginx
location /api {
    mruby_access_handler_code '
         Nginx.rputs %({"error":"no key"})
         Nginx.return Nginx::HTTP_UNAUTHORIZED  # 401 with the JSON, not the error_page
    ';
    error_page 401 /401.html;
}
```

To answer with nginx's own response for a status, and with the
`error_page` of the location, set the status without output:
`Nginx.return Nginx::HTTP_UNAUTHORIZED` alone answers nginx's 401 page, or
`/401.html` in the location above.

This is the behavior since v3.0.0 (see
[the release notes of v3.0.0](../releases/v3.0.0.md#output-is-sent-with-the-status-that-the-handler-set-and-error_page-does-not-apply-to-it-779-783)).
On the v2 line, a status set before the first `Nginx.rputs` or
`Nginx.echo` does not apply to the output, which is sent with 200, and only a
content handler on the main request sends its output with a status set
after it, for `Nginx::HTTP_OK` and the statuses below 300 other than
`Nginx::HTTP_CREATED` and `Nginx::HTTP_NO_CONTENT`, a status below 200
included (since v2.7.2). For `Nginx::HTTP_CREATED`, `Nginx::HTTP_NO_CONTENT`
and the statuses from 300 up, nginx drops the output and sends its own
response for the status, through the `error_page` of the location. In the
other handlers and in subrequests, the output is sent only with
`Nginx::HTTP_OK` or without a status set after it.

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
status. In v2.8.2 and earlier, and in v3.0.0-rc.4 and earlier, an HTTP/1.1
client got the status line of the upstream whatever the filter set,
`Nginx::HTTP_OK` in a filter set the status 500, and the text of a body filter
could set the status 200.

A status does not keep a response from the client. A filter that refuses a
response replaces its body as well, or ends with an exception: the client then
gets 500, and nothing of the response
([A filter that raises](../directives/README.md#a-filter-that-raises)).

When a header filter sets a status from 200 up in place of the 101 of an
upstream, or in place of the 200 to `CONNECT`, the response has an empty body,
and the connection closes after it ([the directives](../directives/README.md#mruby_output_body_filter-mruby_output_body_filter_code-mruby_output_header_filter-and-mruby_output_header_filter_code)).

Don't confuse `Nginx.return` method with mruby's `return` statement.
ngx_mruby supports `return` statement in handler code as below.
It just returns from the handler. Since v3.0.0 this holds also for a `return`
inside a block or the body of `for` at the top level of the code: the code
after it does not run, and the response is the one that the code set before
it (see [the release notes of v3.0.0](../releases/v3.0.0.md#a-return-inside-a-block-or-a-for-body-of-handler-code-ends-the-code-561)).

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

Up to v2.7.22, a `return` inside a block or inside the body of `for` at the
top level of handler code does not return from the handler: mruby 3.3.0,
which those releases bundle, raises `LocalJumpError` (`unexpected return`) there, and
error.log records it as `mrb_run failed`. The handler then fails as after any
other exception: a rewrite or content handler answers 500, and the output
that the code wrote before the `return` is not sent (v2.7.0 sent it with 200;
see [Nginx.rputs](#nginxrputsstring)). v2.8.0, which bundles mruby 4.1.1,
ends the code there as v3.0.0 does. On every version, calling
`Nginx.return` in a block does not end the code: it sets the status, and the
code after the block still runs. To end the handler from a block in code
that also runs on v2.7.22 or earlier, leave the block with `break` and
`return` at the top level of the code, or put the code in a method (or in a
lambda, `->() do ... end.call`) and call it, so that the `return` returns
from the method or the lambda:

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
There the method writes the message to nginx's error log, without the client and request part (since v2.7.1; v2.7.0 raised a `RuntimeError` when the process had not handled a request yet, and otherwise wrote through the last request that the process had handled).

Code outside a request can also call `Nginx.module_name`, `Nginx.module_version`, `Nginx.nginx_version`, `Nginx.server_version`, `Nginx.configure`, `Nginx.remove_global_variable` and `server_name`, use the constants, and use classes that do not depend on a request, such as `Userdata`.
Since v2.7.1 the request-scoped methods raise a `RuntimeError` (`this method can only be used while processing a request`) there: the methods of `Nginx::Request`, `Nginx::Var`, `Nginx::Headers_in`, `Nginx::Headers_out`, `Nginx::Connection`, `Nginx::Server`, `Nginx::Filter`, `Nginx::Upstream` and `Nginx::Async`, and `Nginx.rputs`, `Nginx.echo`, `Nginx.return`, `Nginx.send_header`, `Nginx.status_code=` and `Nginx.redirect`.
In v2.7.0 they crashed the process when it had not handled a request yet, and otherwise returned or changed data of the last request that the process had handled.
`Nginx::Server#add_listener` works only in `mruby_server_context_handler_code`, and `Nginx::SSL` only in `mruby_ssl_handshake_handler*`.

### Nginx.log(log_level, string)

Alias for Nginx.errlogger.
Outside a request it writes to nginx's error log, as described under `Nginx.errlogger` (since v2.7.1).

### Nginx.module_name -> string

Returns module name `ngx_mruby`.

```ruby
Nginx.echo Nginx.module_name #=> ngx_mruby
```

### Nginx.module_version -> string

Returns ngx_mruby version as a string. v2.7.2 to v2.7.8 return `2.7.1`, not their own version; from v2.7.9 on, it is the version of the release ([v2.7.9.md](../releases/v2.7.9.md)). v3.0.0 and its alpha, beta and rc pre-releases return `3.0.0` ([v3.0.0.md](../releases/v3.0.0.md)).

```ruby
Nginx.echo Nginx.module_version #=> 3.0.0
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

A `url_or_internal_location` that is not a String is converted with `to_s`. When `to_s` is missing or raises, `Nginx.redirect` raises that exception, and since v2.7.6 a `to_s` that returns something other than a String makes it raise `TypeError`; up to v2.7.5 such a `to_s` could end the worker process. In each case no redirect is made.

The URL redirect returns HTTP status codes 3xx like `307 Temporary Redirect` with `Location` header to the client. An external URL (one that starts with `http://`, `https://` or `$scheme`) that contains a CR, an LF or a NUL raises `ArgumentError` (since v3.0.0) and no redirect is made.

The `http_status` of a URL redirect must be an Integer. Since v2.7.8, another value, `nil` included, makes `Nginx.redirect` raise `TypeError` (`String cannot be converted to Integer`, with the class of the value) and no redirect is made; up to v2.7.7 such a value gave a status line without a valid status, or no response for `nil`. An internal redirect has no status code and ignores `http_status`.

`Nginx.redirect` takes one or two arguments. Since v2.7.8, a third argument makes it raise `ArgumentError` (`wrong number of arguments (given 3, expected 1..2)`) and no redirect is made; up to v2.7.7 a call with three arguments raised no error, and its result was not defined.

```ruby
Nginx.redirect "http://ngx.mruby.org/", Nginx::HTTP_MOVED_PERMANENTLY
```

The internal redirect never returns response to the client. The original request is internally forwarded to
other location, then the location returns to a response to the client.
A location that contains a NUL raises `ArgumentError` (since v3.0.0) and no redirect is made. A CR or an LF is accepted, and nginx escapes it when it sends the request to an upstream.
See [error_page](http://nginx.org/en/docs/http/ngx_http_core_module.html#error_page) and
[internal](http://nginx.org/en/docs/http/ngx_http_core_module.html#internal) directives, and
[Creating NGINX Rewrite Rules](https://www.nginx.com/blog/creating-nginx-rewrite-rules/) for more about the internal redirect.

Check a value of the client before it becomes a part of the location: see [Paths built from a value of the client](#paths-built-from-a-value-of-the-client).

In a post_read, server rewrite, rewrite, access or content handler, the internal redirect takes effect when the handler ends (since v3.0.0): the code after the call runs first, and then nginx runs the phases of the other location, whose handlers answer the request and can wait like any handler.
The output and the status that the handler writes or sets are not sent; when the code writes output or sets a status after the call, error.log gets a line at the warn level that ends with `set after Nginx.redirect are not sent`.
Response headers that the handler sets, and changes that it makes to the request such as its arguments (`Nginx::Request#args=`), stay, also after the call: the answer of the other location carries those headers, and that location sees those arguments.
When the handler raises an exception, the request gets 500, and the redirect does not take effect.
When an mruby handler or filter of the other location raises an exception, the exception ends that handler as it does without the redirect: the request gets 500 unless its response was already started.
On v2 the internal redirect ran the handlers of the other location before the call returned, and the calling handler went on after the call and could answer the request as well (see [the release notes of v3.0.0](../releases/v3.0.0.md#nginxredirect-with-a-local-uri-takes-effect-when-the-handler-ends-728)).
In a log handler, `Nginx.redirect` with a local URI raises a `RuntimeError` and makes no internal redirect (since v3.0.0; see [the release notes of v3.0.0](../releases/v3.0.0.md#nginxredirect-with-a-local-uri-raises-a-runtimeerror-in-a-log-handler-770)); a URL works there as before.
In an `mruby_set*` handler, an output header filter and an output body filter, `Nginx.redirect` with a local URI raises a `RuntimeError` as well (`Nginx.redirect with a local URI is not available in an mruby_set handler`, `... in a header filter`, `... in a body filter`) and makes no internal redirect (since v3.0.0; see [the release notes of v3.0.0](../releases/v3.0.0.md#nginxredirect-with-a-local-uri-raises-a-runtimeerror-in-mruby_set-handlers-and-output-filters-833)); a URL works there as before. When an exception then ends the code, the request gets 500 (for `mruby_set*` handlers, see [mruby_set](../directives/README.md#mruby_set-and-mruby_set_code)). On v2 these handlers ran the handlers of the other location before the call returned. To send the request to another location, call `Nginx.redirect` from a rewrite or access handler.
Ruby code that ngx_mruby runs for a phase handler outside the handler's fiber, such as an `inspect` or a `backtrace` that an exception class redefines, has no end that could take the redirect, and the call raises there too (`Nginx.redirect with a local URI is not available without a running handler fiber`, since v3.0.0).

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

nginx resolves `.` and `..` in the URI that a client sends. It uses a path that a script gives to `Nginx.redirect`, `Nginx::Request#uri=` or `Nginx::Async::HTTP.sub_request` as it is, like a path that its own `rewrite` and `try_files` build from a variable. `/files/../private/a.txt` selects the location `/files/`, and names a file outside `/files/`, on disk and for an upstream that gets the path. So check a value of the client before it becomes a part of a path:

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
Since v2.7.1 its methods raise a `RuntimeError` when they are called anywhere else, for example in `mruby_content_handler_code`; in v2.7.0 such a call could crash the worker or return meaningless values.
A handshake whose code sets no certificate, also one whose code does not call `Nginx::SSL.new`, uses the server's `ssl_certificate` and `ssl_certificate_key` (since v2.7.1; in v2.7.0 a handshake whose code did not call `Nginx::SSL.new` could get the certificate that an earlier handshake on the same worker had set, or fail).

## Instance Methods

### Nginx::SSL#servername -> string

Returns the SNI server name from the client.
The client chooses this name, Treat it as untrusted input (see [Trust boundary](../security/trust-boundary.md)): look it up in a table of known names, and do not build a path from it.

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
On a `listen unix:`, whose connections have no port, it returns 0 (since v3.0.0-rc.5; before, it returned a number that was not a port).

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

Set the content type to the *response*. A value that contains a CR, an LF or a NUL raises `ArgumentError` (since v3.0.0).

Since v3.0.0, the value is nginx's type of the response, as one that `Nginx::Headers_out#[]=` sets for `Content-Type`: the filters of nginx that test the type (`gzip_types`, `charset_types`, `sub_filter_types`, `ssi_types` and the others) test the value, without a `charset=` parameter, also for the output of a content handler. So `gzip` compresses the response when `gzip_types` has the type, and `charset utf-8;` adds `; charset=utf-8` to a `text/plain` or `text/html` that has no charset.

With `ssi on;`, nginx runs the SSI commands in the output of a handler whose type is `text/html`, whoever wrote them: an `include` gets a location of the server, an `internal` one too. Escape the values of the client that a handler writes into HTML, and write `ssi off;` in a location whose handler does not write SSI commands.

A handler that runs before the content handler can set the type and leave the response to another one. A static file gets the value as its type; where `source_charset` is set, nginx takes the charset of the file from that directive, so set a type with another charset in an output filter there. The response of an upstream with a `Content-Type` and an error page of nginx have their own type, and nothing of the value is left in it.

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

### Nginx::Request#store -> Hash

Returns the store of the request, a Hash that is the same object in every
handler and filter of the request: the `mruby_set` handlers, the phase
handlers, the log handlers and the output header and body filters. The
first call creates it, empty. A handler uses it to pass values to a later
handler of the same request, without an nginx variable and without
turning the values into Strings. Since v3.0.0.

- The store belongs to the request, not to a location: it stays after an
  internal redirect (`error_page`, `try_files`, a named location,
  `Nginx.redirect` with a local URI).
- nginx keeps the store and the objects in it until it frees the request,
  after the log handlers. Do not keep the store in a global variable: the
  next request of the worker would see it.
- A subrequest gets an empty store of its own. It does not see the store of
  its main request, nor the main request the store of the subrequest. The
  store of a subrequest is kept until its main request is freed.
- A request whose handlers do not call the method allocates nothing for it.
- Outside a request, in the code of `mruby_init*`, `mruby_init_worker*`,
  `mruby_exit_worker*`, `mruby_ssl_handshake_handler*` and
  `mruby_server_context_handler_code`, it raises `this method can only be
  used while processing a request`.

```nginx
location /app {
    mruby_access_handler_code '
      r = Nginx::Request.new
      r.store[:tenant] = r.headers_in["X-Tenant"].to_s
    ';
    try_files $uri @app;
}

location @app {
    mruby_content_handler_code '
      Nginx.rputs "tenant: #{Nginx::Request.new.store[:tenant]}\n"
    ';
    mruby_log_handler_code '
      Nginx.log Nginx::LOG_NOTICE, "tenant=#{Nginx::Request.new.store[:tenant]}"
    ';
}
```

`try_files` sends a request for a file that does not exist to `@app`, an
internal redirect, and the content handler and the log handler there read
the value that the access handler stored.

### Nginx::Request#uri -> string

Returns an URI without the query parameters in the HTTP request line.

```ruby
# curl http://127.0.0.1/hello?a=1

r = Nginx::Request.new
Nginx.echo r.uri #=> /hello
```

### Nginx::Request#uri=(string)

Set the string to uri. An argument that is not a String raises `TypeError`, and a value that contains a NUL raises `ArgumentError` and changes nothing. The other Request setters that share the `TypeError` are `#args=`, `#content_type=`, `#method=`, `#protocol=`, `#request_line=` and `#unparsed_uri=`.

The value is the decoded path, as `uri` returns it, without a query: set the query with [args=](#nginxrequestargsstring). nginx encodes the path when it sends it to an upstream, as after its own `rewrite`: a space becomes `%20`, `%` becomes `%25` and `?` becomes `%3F` (since v3.0.0; on v2 it encodes only a CR and an LF, unless the URI of the client has an encoded byte). The variable `$uri` has the value as it was set, so a `proxy_pass` with `$uri` sends it without encoding.

```ruby
r = Nginx::Request.new
Nginx.echo r.uri = "/foo"
```

The location of the request stays the same, as after nginx's `rewrite ... break`, except in a post_read or server rewrite handler, after which nginx selects the location for the new path. Start the value with `/`: nginx appends it to the path of `root` as it is. Since v3.0.0, an empty value is the path `/`. See also [Paths built from a value of the client](#paths-built-from-a-value-of-the-client).

What nginx does with the new path in the location:

| Directive | A path that begins with the name of the location | Another path |
|---|---|---|
| `root`, `index` and the type of a file | nginx uses the new path. The type follows its extension (since v3.0.0; on v2.8.2 it followed the extension of the client's path). | the same |
| `proxy_pass` with a URI (`proxy_pass http://backend/v1/;`) | nginx replaces the name with the URI, as for a path of the client. | nginx sends the path whole, without the URI of the directive (since v3.0.0; on v2.8.2 nginx cut the length of the name off the path). |
| `alias` | nginx replaces the name with the path of the directive, as for a path of the client. In a location inside the one with the `alias`, the name is the one of the outer location. | nginx answers 500 and logs `"alias" cannot be used in location` (since v3.0.0; on v2.8.2 nginx cut the length of the name off the path). Use `root` in a location where a script removes the name. |
| `proxy_pass` without a URI (`proxy_pass http://backend;`), `grpc_pass` | nginx sends the new path with the query of the request (since v3.0.0; on v2 it sends the request target of the client). | the same |

`$request_uri` and [unparsed_uri](#nginxrequestunparsed_uri---string) stay the request target of the client, also in the access log, in a `proxy_cache_key` and for an `auth_request` service that gets them. When a script changes the path only for nginx itself, for example to look for a file, and `try_files` or `error_page` can then hand the request to an upstream, that upstream gets the new path, too. To send it the request target of the client, write `proxy_pass http://backend$request_uri;`, or set `r.unparsed_uri = r.unparsed_uri` after `uri=`.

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

Sets the string to unparsed_uri. A value that contains a CR, an LF or a NUL raises `ArgumentError` (since v3.0.0).

`proxy_pass` without a URI and `grpc_pass` send this value as the request target, as long as nginx itself has not changed the URI. A later `uri=` or `args=` makes them send the new path or the new query instead, so set `unparsed_uri=` last when a script sets them, too.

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

Sets the string to method. A value that contains a CR, an LF or a NUL raises `ArgumentError` (since v3.0.0).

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

Sets the string to args. A value that contains a CR, an LF or a NUL raises `ArgumentError` (since v3.0.0).

`$args` and `$arg_NAME` have the new value, and `proxy_pass` sends it. Since v3.0.0, `proxy_pass` without a URI (`proxy_pass http://backend;`) and `grpc_pass` send it too, as after nginx's `set $args` or `Nginx::Var#args=`: nginx makes the request target of `$uri` and the new query. On v2 they send the query of the client. The key of `proxy_cache` without a `proxy_cache_key` is made of the same target: requests that differ only in an argument that the script removes share one entry.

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

A script that has to see the whole body, such as one that looks for a value in it or verifies a signature over it, refuses `nil`: a check like `body.to_s.include?("x")` or `body && body.include?("x")` lets a body pass that it has not seen. In its location, set `client_body_buffer_size` to the largest body that it accepts, and `client_max_body_size` to the same value, so that nginx answers 413 to a larger one. For one value of a JSON body, [Nginx::Request#body_json](#nginxrequestbody_jsonpath---object) reads also a body in a temporary file.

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

### Nginx::Request#body_json(*path) -> object

Returns one value of the JSON request body: the value that `path` leads to, as `Hash#dig` of the parsed body would. Since v3.0.0.

The method reads the body in C where nginx keeps it, in memory or in the temporary file that nginx writes when the body is larger than `client_body_buffer_size`. It makes no Ruby String of the whole body and no Ruby objects for the values that it does not return, so it reads bodies that are larger than a Ruby String can be in the default build (10 MiB, `MRB_STR_LENGTH_MAX`), up to `client_max_body_size`. As with `get_body`, the location needs `mruby_enable_read_request_body on`.

```nginx
location /v1/messages {
    client_max_body_size 128m;
    mruby_enable_read_request_body on;
    mruby_access_handler_code '
        r = Nginx::Request.new
        model = begin
          r.body_json("model")
        rescue Nginx::JSONError
          Nginx.return Nginx::HTTP_BAD_REQUEST
          return
        end
        if model == "claude-opus-5-5"
          Nginx.return Nginx::DECLINED
        else
          Nginx.return Nginx::HTTP_FORBIDDEN
        end
    ';
    proxy_pass https://api.anthropic.com;
    # nginx checks the certificate of the API only with these lines
    proxy_ssl_server_name on;
    proxy_ssl_verify on;
    proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;
}
```

The path:

- Each element is a String or a Symbol, the name of a member of an object, or an Integer of 0 or more, the index of an element of an array. `r.body_json("messages", 0, "role")` returns the `role` of the first message.
- A path has 1 to 32 elements. The method raises `ArgumentError` for another number of elements and for a negative index, and `TypeError` for an element of another class.

The value:

| JSON | Ruby |
|---|---|
| string | String in UTF-8, with its escapes decoded (`\u00e9` and a pair of surrogates such as `\ud83d\ude00` included) |
| number without a fraction or an exponent | Integer; a number outside the 64 bits of a fixnum is an Integer of mruby-bigint, which the default build includes |
| number with a fraction or an exponent | Float (`1e400` is `Infinity`) |
| `true`, `false`, `null` | `true`, `false`, `nil` |
| array, object | a new Array or Hash of the values, as `JSON.parse` returns |

The method returns `nil` when the body has no value at the path: when a member or an element is missing, and when the path goes through a value that is not an object where it names a member, or not an array where it gives an index. `nil` is also the value of `null`.

What raises `Nginx::JSONError` (a `StandardError`):

- A body that is not one JSON text in UTF-8 as RFC 8259 defines it, anywhere in the body, also after the value that the path leads to: an empty body, a byte order mark, data after the value, a control character or an invalid escape in a string, invalid UTF-8, a number such as `01` or `1.`. The message gives the reason and the offset in bytes, for example `the request body is not valid JSON: an unexpected character at byte 17`.
- Arrays and objects nested more than 100 deep, as the default `max_nesting` of `JSON.parse` in CRuby.
- A name of the path that appears more than once in its object: `the name "model" appears more than once in its object`. Receivers of JSON disagree on repeated names (RFC 8259, section 4): many keep the last pair, some the first, so a proxy that approved one `model` could send the request to an upstream that serves another. A name that the path does not take may appear more than once. Names are compared after their escapes are decoded: `"mod\u0065l"` is `"model"`.
- In the value that the method returns, a name that appears more than once in an object and a number of more than 1024 bytes; in that value and in the names of the objects that the path goes through, a lone surrogate escape (`\ud800`). RFC 8259 allows these, so the message begins with `body_json cannot return the value` instead, for example `body_json cannot return the value: a number of more than 1024 bytes at byte 5`. They are allowed in the parts of the body that the method only checks.
- A value that has more than 524,288 values, as `max_values:` below counts them.

With the keyword argument `reject_case_variants: true` after the path, the method also raises `Nginx::JSONError` when an object that the path goes through has a name that differs only in case from the name that the path takes there, whether the object has that name itself or not: `the name "model" appears in another case in its object`. Some receivers of JSON ignore the case of names, and take `"Model"` for `"model"`; with the option, a handler decides only about bodies that both kinds of receivers read alike. The letters A to Z are compared without their case, and the other characters of Unicode that some receivers take for one of them count as that letter: `ſ` (U+017F) as `s`, the Kelvin sign (U+212A) as `k`, and `İ` (U+0130) and `ı` (U+0131) as `i`. A name that goes on after a NUL (`"model\u0000a"`) counts as the name before it, as a receiver in C may end it there. Names that the path does not take are not compared.

```ruby
model = r.body_json("model", reject_case_variants: true)
```

The method makes up to 524,288 values for the value that it returns. Each value in it counts, the returned value itself, `null` and each array and object included, and so does each name of an object: `[1,{"b":2}]` has five. For a value that has more, the method raises `Nginx::JSONError`, for example `body_json cannot return the value: more values than max_values at byte 1048580`. The limit bounds the memory of the worker, because a value of two bytes in the body, such as `[]`, is a Ruby object of tens of bytes: the objects of 524,288 values take up to about 40 MB, and the bytes of the Strings come on top. mruby frees the values of earlier requests some requests later, so a worker that gets such bodies one after another can hold several of them, about 200 MB in all. What does not reach the limit:

- A body of up to 1 MiB, the default of `client_max_body_size`. Each value takes two bytes or more with what separates it from the next one.
- A large body whose bytes are in long Strings: a request of 32 MB or of 128 MB that is mostly images in Base64 has far fewer values.
- Values that the method only checks: `r.body_json("model")` counts one for a `model` that is a String, whatever `messages` has.

The keyword argument `max_values:` gives another limit for the call, an Integer of 1 or more: a lower one where the script expects a small value, or a higher one for a location whose clients send larger ones. A client can write an array or an object where the script expects a String or a number: with `max_values: 1`, one that has elements raises instead of being made. The method raises `TypeError` for a value that is not an Integer, and `ArgumentError` for one below 1.

```ruby
model = r.body_json("model", max_values: 1)
metadata = r.body_json("metadata", max_values: 100)
```

The value is also bounded as other Ruby objects are: a String past the longest String of the build (`MRB_STR_LENGTH_MAX`, 10 MiB in the default build) and an Array past the longest Array (`MRB_ARY_LENGTH_MAX`, 131,072 elements in the default build) raise `ArgumentError`. The bytes of the Strings have no limit of their own beyond that, so keep `client_max_body_size` as small as the requests of the location allow.

What raises `RuntimeError`:

- The location does not read the body (`the request body has not been read`), or the body is not complete yet, for example in a handler that runs before nginx has read it.
- nginx cannot read its temporary file (`failed to read the request body`).

The `Content-Type` of the request is not checked: the script decides which media types it accepts, as upstreams differ there.

The first call of a request checks the whole body and records the place of each member of the top-level object; a later call of the same request reads only the member that its path starts with, and a body that is not valid JSON raises the same error at each call. The cost of the first call grows with the size of the body; on the measurement of the design document, it is a small part of what `JSON.parse` of the body costs (see [the JSON body read](../proposals/archive/json-body-read.md)). After an internal redirect, the first call reads the body again.

### Nginx::Request#document_root -> string

Returns the document root directory. It is configured by `root` directive. 
See the [ngx_http_core_module documentation](http://nginx.org/en/docs/http/ngx_http_core_module.html#root) for the directive.

```ruby
r = Nginx::Request.new
r.document_root #=> /usr/local/nginx-1.4.4
```

### Nginx::Request#uri_args -> hash

Returns the URL query parameters as a hash. The names and the values are as the client sent them, without the decoding of `%72` and `+`: `?%61=1` has the name `"%61"` and not `"a"`. When the query has several parameters of one name, the hash has the last one; `$arg_NAME` of nginx has the first one. A parameter without `=` has the value `""`: `?x&a=1` gives `{"x" => "", "a" => "1"}`.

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
Anywhere else, for example in a request handler, it raises a `RuntimeError` (`add_listener can only be used in mruby_server_context_handler_code`, since v2.7.1).
The `:address` must be a String, such as `"127.0.0.1:58101"` or `"58102"`. Since v2.7.8, a missing `:address` or one that is not a String makes it raise `TypeError` (`nil cannot be converted to String` or `Integer cannot be converted to String`, with the class of the value), and nginx stops reading the configuration with that exception; up to v2.7.7 such a value could end nginx while it read the configuration.

```ruby
s = Nginx::Server.new
s.add_listener({address: "127.0.0.1:58101"})
s.add_listener({address: "58102"})
s.add_listener({address: "58103", ssl: true})
s.add_listener({address: "[::1]:58104"})
s.add_listener({address: "unix:/path/to/nginx.sock"})
```

The address is written as in the `listen` directive of nginx: an IPv6 address goes in brackets, and `unix:` with a path names a UNIX-domain socket. Before v3.0.0-rc.5, nginx did not start with an IPv6 address, and with a `unix:` path longer than 13 characters it used another path or did not start.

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

The realip module replaces the address in the post-read phase, before the post-read handlers of ngx_mruby (since v3.0.0; on the 2.x line, after them), so every handler of a server with `set_real_ip_from` gets the address of the client. For a `set_real_ip_from` in a `location`, the module works after the rewrite handlers, and the handlers that run before that get the address of the load balancer. So decide on the address in an access handler, where it is the address of the client in both cases:

```nginx
set_real_ip_from 10.0.0.0/8;
real_ip_header X-Forwarded-For;

location /internal/ {
  mruby_access_handler_code '
    Nginx.return Nginx::HTTP_FORBIDDEN unless Nginx::Connection.new.remote_ip.start_with?("192.0.2.")
  ';
}
```

The address that such an early handler reads does not stay: the later handlers, an upstream (`proxy_set_header X-Real-IP $remote_addr;`) and the access log get the address of the client. This also holds when the request goes on in another location with a `set_real_ip_from` of its own, after `Nginx.redirect`, `error_page` or `try_files`. A variable that nginx computes from the address, such as one of `geo` or `map`, keeps the value of its first use in the request: do not read one in a handler that runs before the realip module.

The nginx variables `$realip_remote_addr` and `$realip_remote_port` have the address and the port of the load balancer.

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
v.backend = "192.168.0.1"   # $backend is declared with set or mruby_variable
Nginx.echo "$backend is #{v.backend}"
```

Also you can use your own variable.

__Notice__: You must declare the variable in nginx.conf with the `set`, `mruby_set` or `mruby_set_code` directive within the accessible context, or, since v3.0.0, with the [mruby_variable](../directives/README.md#mruby_variable) directive in the `http` block. You can *NOT* add a new variable from mruby code.

`mruby_variable` declares a variable for scripts to assign without a `set` that runs in the request, so that a value that a server rewrite handler assigns is not overwritten by a `set` of the server.

```nginx
location /foo {
  set $backend_user foo;
  mruby_set_code $auth '
    r = Nginx::Request.new
    backend_user = r.var.backend_user
    backend_pass = lookup_pass_for(backend_user)
    "Basic " + [backend_user + ":" + backend_pass].pack("m0")
  ';
  proxy_set_header Authorization $auth;
  proxy_pass  http://backend.example.com;
}
```

A variable that a log handler (`mruby_log_handler`, `mruby_log_handler_code`) assigns is written by an `access_log` whose `log_format` names it: the log handlers run before `access_log` since v3.0.0 (see [mruby_log_handler](../directives/README.md#mruby_log_handler-and-mruby_log_handler_code)).

## Instance Methods

### Nginx::Var#method_missing(symbol [, *args]) -> result

It is designed for providing accessor to nginx variable.
The method is called when `Nginx::Var#VARNAME` or `Nginx::Var#VARNAME=` is evaluated.
Set the 2nd arg to the variable if the symbol ends with `=`. Otherwise, returns the value.

The variable is looked up by the name in lowercase. Since v2.7.2, a name that is empty or made only of `=` raises `NoMethodError`, and a setter called without a value raises `ArgumentError` and leaves the variable as it was.

Since v3.0.0, the first `v.NAME` or `v.NAME = value` of a name in a worker process also defines the accessor as a method of `Nginx::Var`, and the later accesses of that name in the worker call the method instead of `method_missing`. The method reads and writes the variable as `method_missing` does: the same values, `nil` when it reads a name that is not a variable, the same exceptions and the same lines in `error.log`. A worker defines:

- a getter and a setter for each declared variable that scripts use: the variables of nginx and its modules, and the ones that `set` and `mruby_variable` declare;
- a getter for the first 16 names of prefix variables that scripts use, the variables whose names start with a prefix that nginx defines, such as `arg_`, `http_`, `cookie_` and `upstream_http_`. Any suffix makes such a name, so a worker keeps at most 16 of them.

Only a name in lowercase gets a method: the name has to be made of `a` to `z`, `0` to `9` and `_` (with `=` at the end for a setter). `v.Request_Method` reads `$request_method` through `method_missing` and defines nothing. No method is defined for a name that is not a variable, for a setter of a prefix variable, for an instance of a subclass of `Nginx::Var`, when `Nginx::Var` is frozen, or when `Nginx::Var` or one of its ancestors already has a method of that name.

The defined methods show in introspection: after the first `v.request_method` in a worker, `v.respond_to?(:request_method)` returns `true` and `Nginx::Var.instance_methods(false)` lists `request_method`. What they show depends on the requests that the worker has served, so two workers can answer differently. To tell whether a variable exists, use `Nginx::Var#exist?`. Once the method exists, a method of the same name that a script defines later on `Object` or `Kernel`, for example with a `def` at the top level of handler code, no longer hides the variable from `v.NAME`.

`Nginx::Connection#remote_ip`, `#remote_port`, `#local_ip` and `#local_port`, `Nginx::Server#document_root`, `#realpath_root` and `#path`, and `Nginx::Request#hostname`, `#authority`, `#filename`, `#user` and `#get_body` read their variables from nginx directly. Since v3.0.0, a method that a script defines on `Nginx::Var` does not change what they return.

### Variables that a method hides

`v.NAME` calls a method of that name when `Nginx::Var` or one of its ancestors has one, and reads the variable otherwise. Of the variables of nginx, this hides `$server_name`: `v.server_name` is [the method of ngx_mruby](#server_name---string) that returns `NGINX` for every server. The same goes for a variable that `set`, `map` or `mruby_variable` declares under the name of a method that every object has, such as `$hash`, `$class`, `$method`, `$run`, `$send` or `$set`, or of a method that a script defines at the top level.

Read such a variable with a direct call of `method_missing`, which never calls the method, and assign it with [`Nginx::Var#set`](#nginxvarsetname-value):

```ruby
v = Nginx::Var.new
v.server_name                    # => "NGINX"
v.method_missing(:server_name)   # => "www.example.com", the variable $server_name
```

`v.respond_to?(:server_name)` tells before the first access whether a method has the name. For the host that the client asked for, read `$host` (`v.host`) or `Nginx::Request#hostname`: `$server_name` is the first name of the `server` block.

### Nginx::Var#set(name, value)

Set the value to the nginx variable.

`name` is looked up in lowercase. Since v2.7.2, `set` does not change the String or Symbol passed as `name`.

```ruby
v = Nginx::Request.new.var
v.set "backend", "http://192.168.0.9/"  # Set "http://192.168.0.9/" to $backend
```

A `name` or a `value` that is not a String is converted with `to_s`. When `to_s` is missing, raises, or returns an object that is not a String, `set` raises that exception (a `TypeError` for the object that is not a String), and so does `Nginx::Var#<name>=`.

Since v3.0.0, `set` and `Nginx::Var#<name>=` raise when nginx cannot take the assignment, and the message names the variable as the script wrote it:

- `NameError` (`nginx variable $<name> is not defined (declare it with set or mruby_variable)`) for a name that nginx does not know. A name that begins with a prefix of nginx, such as `arg_` or `http_`, counts as one when no `set` or `mruby_set` declares it (`mruby_variable` does not declare such names).
- `RuntimeError` (`nginx variable $<name> cannot be changed by a script`) for a variable that nginx does not let scripts change, such as `$uri` or `$http_host`. Change the URI and the request headers with the setters of `Nginx::Request` and `Nginx::Headers_in`.
- `RuntimeError` (`nginx variable $<name> cannot be assigned by a script: the configuration does not refer to it`) for a variable without a set handler, such as one of `map` or `geo`, that nothing in the configuration refers to: nginx keeps no value of it in the request.
- `ArgumentError` (`the request arguments must not contain CR, LF or NUL`) for an assignment to `$args` whose value contains one of these bytes. Its set handler writes the request arguments that nginx sends on the request line to an upstream, as `Nginx::Request#args=` does. Another variable may hold such a byte, as nginx's own `set` directive stores one.

A handler that does not rescue the exception ends as after any other exception: its request answers 500, a log handler logs it, and `error.log` has the `mrb_run failed` line of the exception. `nginx -t` cannot find these mistakes, because the code decides the name when it runs; they show at the first request that runs the assignment. On v2, the assignment wrote a line at the `error` level to `error.log`, returned `nil`, and the request went on with the variable unchanged.

The value that `set` and `Nginx::Var#<name>=` assign is the one that nginx's `set` directive would assign: a variable with a set handler, such as `$args` or `$limit_rate`, gets it through that handler. `set` returns the value as a String.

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

The methods of `Nginx::Headers_in` and `Nginx::Headers_out` find the
headers whose name has the same length and the same bytes as the name
given, in any case: `"x-foo"` finds `X-Foo`, and `"X-Foo"` does not find
`X-Foo-Bar`. A name is a String or a Symbol; a name of another type raises
`TypeError`. A value of `[]=` is a String, `nil`, which deletes the
header, an Array, which adds one header for each element, or an object
whose `to_s` returns a String, which is converted as `Nginx::Var` converts
the values that a script assigns. `[]=` converts every value before it
changes the headers, so a `to_s` that raises, or that does not return a
String (`TypeError`), leaves them as they were.

## Instance Methods

<a id="nginxheaders_in---string"></a>

### Nginx::Headers_in#\[\](name) -> string, array or nil

Returns the value of the request header, an Array of the values when the
request has the header more than once, or `nil` when it has none. The value is
as the client sent it, and can begin or end with a tab.

```ruby
hin = Nginx::Headers_in.new
Nginx.rputs hin["User-Agent"] #=> curl/7.29.0
```

<a id="nginxheaders_instring-string"></a>

### Nginx::Headers_in#[]=(name, value)

Removes every request header of the name, then adds the value. The proxy
and grpc modules recognize a header that it adds by its name, as they
recognize the headers that the client sent: `proxy_pass` sends the value
of `proxy_set_header`, or its own value of `Host`, `Connection` and the
other headers that it sets itself, instead of the value of the script
(`grpc_pass` with `grpc_set_header` in the same way). To send the value of
the script in such a header, put it in a variable and give the variable to
`proxy_set_header`. A value for `Content-Length` or `Transfer-Encoding` has
no effect (since v3.0.0-rc.5): nginx writes these two headers for the body
that it sends to an upstream. `nil` removes the header from
`Nginx::Headers_in`. nginx also uses the new value of any other header itself;
see [Changed request headers in nginx](#changed-request-headers-in-nginx). A name or value that contains a CR, an LF or a NUL raises `ArgumentError` (since v3.0.0); an array value is rejected as a whole, so a control character in a later element leaves the headers unchanged.

```ruby
hin = Nginx::Headers_in.new
Nginx.rputs hin["User-Agent"] #=> curl/7.29.0

hin["User-Agent"] = "test-agent"
Nginx.rputs hin["User-Agent"] #=> test-agent

hin["X-Forwarded-Count"] = 2   # "2"
```

### Nginx::Headers_in#all -> hash

Returns the all http request headers. A name has one entry, whatever its case is in each header of the request: the key is the name as the first of these headers writes it, and the value is what `[]` returns, a String or an Array of the values (since v3.0.0; the 2.x line has an entry for each spelling, with the last value only).

The case of a key is the choice of the client, and over HTTP/2 and HTTP/3 the names are in lower case. So use the hash for a list of the headers, and [Nginx::Headers_in#\[\]](#nginxheaders_in---string), which finds a name in any case, to check a header.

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

<a id="nginxheaders_indeletestring"></a>

### Nginx::Headers_in#delete(name)

Removes every request header of the name.

```ruby
hin = Nginx::Headers_in.new
hin["X-Remove-Header"] = "to be deleted!"
hin.delete("X-Remove-Header")
Nginx.rputs hin["X-Remove-Header"] #=> nil
```

## Changed request headers in nginx

nginx uses some of the request headers itself. Since v3.0.0, it uses them as `delete` and `[]=` left them:

| Header | What nginx does with it |
|---|---|
| `Accept-Encoding` | `gzip`, `gzip_static` and `gunzip` decide whether the client gets a compressed response. After a delete, nginx sends it uncompressed. |
| `Range`, `If-Range` | nginx sends a part of the response, or the whole. An upstream does not get the `Range` in a location with an mruby body filter. |
| `If-Match`, `If-None-Match`, `If-Modified-Since`, `If-Unmodified-Since` | nginx answers 304 or 412, or sends the response. |
| `Authorization` | `auth_basic` checks the credentials that the client sent, and `$remote_user` has their user, also after `[]=`: a value that a script sets is for an upstream. After a delete, the client has no credentials. |
| `X-Forwarded-For` | `$proxy_add_x_forwarded_for` begins with it, and `geo` and `geoip` read it for the proxies that they trust. |
| `Expect` | nginx sends `100 Continue` before it reads the body. |
| `Upgrade` | nginx makes a tunnel when an upstream answers 101. |
| `Host`, `User-Agent`, `Referer`, `Cookie`, `Via`, `Content-Type` and others | The variables `$http_host`, `$http_user_agent`, `$http_referer`, `$http_cookie`, `$cookie_NAME`, `$http_via` and `$content_type` have the value, and so does the access log. |

This holds as well for a header that the client did not send: when a script adds `Accept-Encoding: gzip`, nginx compresses the response. On the 2.x line (since 2.8.3), nginx itself does not use a header that the client did not send and a script adds.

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

What nginx decided when it received the request does not follow the change: the length and the framing of the request body, whether the connection stays open, the `server` block that handles the request, and `$host`. nginx reads the body as the client sent it, and an upstream gets the `Content-Length` or `Transfer-Encoding` that nginx writes for the body that it sends. So `[]=` changes neither of these two headers (since v3.0.0-rc.5, and on the 2.x line since 2.8.3): the header of the client stays as it is, and no line is added, whether the name is written in other cases or with `_` for `-`. `delete`, and `[]=` with `nil`, remove the header of the client. That changes neither the body nor what an upstream gets, and `$content_length` has the length that nginx knows then. `Nginx::Signature::HTTPMessage` verifies the `Host` and the body that nginx received.

After a change, nginx reads the variables above again, and `$http_NAME` of any other request header, also when it had already used them, for example in an `if` of the `server` block. A variable that the configuration computes from a header, with `set`, `map` or `geo`, keeps the value that nginx has computed. A change in a subrequest does not reach the variables of the request headers in the request that made it. The two share the other variables, so what one of them sets, with `set` or `Nginx::Var`, the other one reads. Only the subrequest of a call of `sub_request` with options has [variables of its own](#the-options-of-sub_request).

`$http_authorization` has the credentials that a script set, also in the access log: leave it out of the log format when a script sets those of an upstream there. To keep the value of the client for the access log, store it in a variable of its own before the change:

```nginx
log_format client_agent '$remote_addr "$request" $status "$client_agent"';
server {
  set $client_agent "";
  access_log logs/access.log client_agent;

  location / {
    mruby_rewrite_handler_code '
      h = Nginx::Request.new.headers_in
      Nginx::Var.new.client_agent = h["User-Agent"].to_s
      h.delete "User-Agent"
      Nginx.return Nginx::DECLINED
    ';
    proxy_pass http://backend;
  }
}
```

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

Before v2.7.13, a change in one request could reach the other. A subrequest's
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
The names and values are those of
[Nginx::Headers_in](#nginxheaders_in-class).

nginx keeps the response headers of this table in fields of its own, and
`Nginx::Headers_out` reads and changes them there. The names are matched in
any case:

| Header | `[]=` | `[]` | `delete` |
|---|---|---|---|
| `Content-Type` | sets nginx's type of the response, which nginx's filters (`charset`, `gzip_types` and the others) read and nginx sends in one line; it is not a line of `all`; of an Array, the last element. As for a `Content-Type` from an upstream, a `charset=` parameter becomes nginx's charset and the filters test the type before it | nginx's type, or the lines of the name when nginx has none | clears nginx's type: the response has no `Content-Type` |
| `Location` | adds a line for each value and points nginx's field at the last; a value that starts with `/` is made absolute by nginx when `absolute_redirect` is on (the default), as for nginx's own redirects | the value of nginx's field, or the lines of the name when the field is not set | clears the field and removes the lines |
| `Date` | adds a line for each value and points nginx's field at the last: nginx does not send its own `Date` | as for `Location` | as for `Location`: nginx sends its own `Date` |
| `Server` | as for `Date`: nginx does not send its own `Server` | as for `Location` | as for `Location`: nginx sends its own `Server` |
| `Content-Length` | parses a non-negative decimal and sets nginx's length; a value that is not one, or an Array of more than one element, raises `ArgumentError`. The length a script sets is reconciled with the body before the headers go out: a handler that writes output sends the output's length, a header or phase handler sends the length nginx has for a proxied or static response, a value that differs is replaced by it with a `warn` line, and a length that is not known is sent chunked; when an mruby output body filter runs on a response whose length is known, the response sends the length of the body the filter produces, and the reconciliation does not apply there | the value set, or the length nginx knows for the response, or nil | removes the length: the response is chunked (HTTP/1.1) or close-delimited (HTTP/1.0) |
| `Transfer-Encoding` | adds nothing: nginx decides whether it sends the body in chunks, and writes the line for it. A script can still give the response all the headers of another one | `nil`, also when nginx sends the response in chunks | changes nothing |

`Content-Length` is one of nginx's own fields, as the rows above: the response
carries one `Content-Length`, the length nginx frames the body by. A value a
script sets that differs from that length is replaced by it, with a line in
`error.log` at the `warn` level, so the `Content-Length` always matches the
body; `#delete` sends the response without a `Content-Length` (chunked). nginx
sends the length of the output of `Nginx.rputs` (or of the file) as before.

## Instance Methods

<a id="nginxheaders_out---string"></a>

### Nginx::Headers_out#\[\](name) -> string, array or nil

Returns the value of the response header, an Array of the values when the
response has the header more than once, or `nil` when it has none.

```ruby
hout = Nginx::Headers_out.new
hout["X-NGX-MRUBY"] = "support"
Nginx.rputs hout["X-NGX-MRUBY"] #=> support
```

<a id="nginxheaders_outstring-string"></a>

### Nginx::Headers_out#[]=(name, value)

Removes every response header of the name, then adds the value. A name or value that contains a CR, an LF or a NUL raises `ArgumentError` (since v3.0.0); an array value is rejected as a whole, so a control character in a later element leaves the headers unchanged.

```ruby
hout = Nginx::Headers_out.new
hout["X-NGX-MRUBY"] = "support"
Nginx.rputs hout["X-NGX-MRUBY"] #=> support

hout["Content-Type"] = "application/json"   # one Content-Type line
hout["Set-Cookie"] = ["a=1", "b=2"]          # two Set-Cookie lines
```

### Nginx::Headers_out#all -> hash

Returns the all http response headers. As in [Nginx::Headers_in#all](#nginxheaders_inall---hash), a name has one entry, and several values are an Array (since v3.0.0).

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

<a id="nginxheaders_outdeletestring"></a>

### Nginx::Headers_out#delete(name)

Removes every response header of the name.

```ruby
hout = Nginx::Headers_out.new
hout["X-Remove-Header"] = "to be deleted!"
hout.delete("X-Remove-Header")
Nginx.rputs hout["X-Remove-Header"] #=> nil
```

# Nginx::Filter Class

Nginx::Filter class is designed to be used in the output body handlers.
Outside an output body filter, `Nginx::Filter#body`, `#body=` and `#output` raise a `RuntimeError` (`Nginx::Filter#body can only be used in an output body filter`): `#body=` and `#output` since v2.7.1, `#body` since v3.0.0 (it returned an empty string before the body filter had read the body, in a content handler and in a header filter).

__Notice__: You can *NOT* use `Nginx.rputs` and `Nginx.echo` in the output header and body handlers
(`mruby_output_header_filter`, `mruby_output_body_filter` and their `_code` forms).

When the code of an output header or body handler ends with an exception that it does not rescue, the client gets 500, and neither the headers nor the body of the response that the filter ran on (since v3.0.0; on v2, and in v3.0.0-rc.4 and earlier, that response went out). [A filter that raises](../directives/README.md#a-filter-that-raises) says what `error_page`, subrequests and a cache do then, and how a filter lets the response go on instead.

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

```console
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

```console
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
Outside an output body filter it raises a `RuntimeError` (since v3.0.0). In a header filter, which runs before the body has been read, it returned an empty string from v2.7.1 (v2.7.0 returned a string as long as `Content-Length` whose bytes were not the body, or raised an `ArgumentError` when the length was unknown or 10 MB or more).
To learn the length in a header filter, call `Nginx::Var.new.sent_http_content_length`, which reads the variable.
For a body of 10485760 bytes or more (10 MB, `MRB_STR_LENGTH_MAX` of `build_config.rb`) it raises an `ArgumentError`. A filter that lets such a response go on as it came rescues it; otherwise the client gets 500.
In a body filter it returns an empty string when nginx got no body to filter: for the response to HEAD, a 204 or a 304 of an upstream. In v2.8.2 and earlier, and in v3.0.0-rc.4 and earlier, it returned as many NUL bytes as the `Content-Length` of the upstream there.

```ruby
f = Nginx::Filter.new
response = f.body.upcase
```

### Nginx::Filter#body=(string)

Sets the string to the response body.
The response is sent with exactly this body, and `Content-Length` is its length; a 204 or a 304, and the response to HEAD, have no body, and no `Content-Length` when the body comes from an upstream that sent none (see [the directives](../directives/README.md#mruby_output_body_filter-mruby_output_body_filter_code-mruby_output_header_filter-and-mruby_output_header_filter_code)); since v2.7.1 this also holds when the body was written with `Nginx.rputs` or `Nginx.echo`.
A HEAD response with a known content length that is finalized by the output body filter sends its headers without body bytes and keeps an otherwise reusable connection available for the next request. This applies to both empty and nonempty replacement bodies. A 204 or 304 response through the output body filter, and a HEAD response without a known length through it, keep the connection as well, also when nginx needs more than one write for the header.
It can only be used in an output body filter; anywhere else it raises a `RuntimeError` (since v2.7.1).
A value that is not a String is converted with `to_s`. When `to_s` is missing or raises, `body=` raises that exception, and since v2.7.6 a `to_s` that returns something other than a String makes it raise `TypeError`; up to v2.7.5 such a `to_s` could end the worker process. In each case the body stays as it was.

```ruby
f = Nginx::Filter.new
f.body = "The original body is removed"
```

An empty String sends the response with `Content-Length: 0` and no body, and
so does a body filter that leaves the body of a response without a body
empty. v2.7.2 and earlier releases closed the connection there without a
response and logged `zero size buf in writer`; v2.7.3 sends the response as
well (see [docs/releases/v3.0.0.md](../releases/v3.0.0.md) and
[entry 8 of docs/releases/v2.7.3.md](../releases/v2.7.3.md#8-an-output-body-filter-can-send-an-empty-body-664)).

### Nginx::Filter#output

Alias for `Nginx::Filter#body=`.

# Nginx::Filter::Event Class

Since v3.0.0. The code of [mruby_output_event_filter](../directives/README.md#mruby_output_event_filter-and-mruby_output_event_filter_code) runs once for each listed event of a `text/event-stream` response, and `Nginx::Filter::Event.new` reads that event. Anywhere else its methods raise a `RuntimeError` (`Nginx::Filter::Event#name can only be used in an output event filter`).

```nginx
location /v1/responses {
    proxy_pass https://api.openai.com;
    # nginx checks the certificate of the API only with these lines
    proxy_ssl_server_name on;
    proxy_ssl_verify on;
    proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;
    proxy_buffering off;
    mruby_output_event_filter_code '
      e = Nginx::Filter::Event.new
      usage = e.json("response", "usage")
      Nginx::Var.new.llm_usage = "#{e.name} #{usage["input_tokens"]} #{usage["output_tokens"]}" if usage
    ' events=response.completed,response.incomplete max_size=4m;
}
```

## Instance Methods

### Nginx::Filter::Event#name -> string

Returns the name of the event: the value of its `event` field, or `message` when it has none.

### Nginx::Filter::Event#data -> string

Returns the data of the event: the values of its `data` fields joined with LF, as bytes (a String that is not checked as UTF-8).

### Nginx::Filter::Event#json(*path) -> object

Returns one value of the data of the event read as JSON, as [Nginx::Request#body_json](#nginxrequestbody_jsonpath---object) does for the request body: the same forms of the path, options, values and limits, and `nil` when the data has no value at the path. It raises `Nginx::JSONError` for data that is not one JSON text, with `the event data is not valid JSON` at the start of the message (for example `the event data is not valid JSON: unexpected end of the event data at byte 3`), and for a name of the path that appears more than once in its object; a value that the method cannot return gives a message that begins with `json cannot return the value`.

The first call for an event checks the whole data; a later call for the same event reuses that check.

```ruby
e = Nginx::Filter::Event.new
e.json("usage", "output_tokens")  # message_delta of the Messages API
e.json("message", "usage")        # message_start, a Hash
```

The next four methods change the stream, since v3.0.0-rc.5. They need the parameter [`change`](../directives/README.md#the-parameter-change) of the directive; in a filter without it they raise a `RuntimeError`. `#data=`, `#delete` and `#finish` decide what becomes of the event, and the last of them that the code calls counts. `#insert` works with each of them and with none. `#name`, `#data` and `#json` keep giving the event as it came.

### Nginx::Filter::Event#data=(string) -> string

Replaces the data of the event. Its name and its `id` and `retry` fields stay. The data is split at CR LF, LF and CR into lines, and the client gets it as one event with these lines joined with LF. An argument that is not a String raises `TypeError`.

```ruby
e = Nginx::Filter::Event.new
masked = e.data.gsub(/\d{4}-\d{4}-\d{4}-\d{4}/, "****")
e.data = masked if masked != e.data
```

### Nginx::Filter::Event#delete -> nil

Leaves the event out of the response.

### Nginx::Filter::Event#insert(*events) -> nil

Sends these events before the event. A second call adds its events after those of the first. An event is a String, the data of an event without a name (a client gives it the name `message`), or an Array `[name, data]`; `nil` or an empty String as the name also gives an event without a name.

A name with CR, LF or NUL or of more than 256 bytes raises `ArgumentError`, and so does an Array without exactly two elements. A value of another type raises `TypeError`. The method checks all of its events first, so after an exception none of them is sent.

### Nginx::Filter::Event#finish(*events) -> nil

Sends these events in the place of the event, and ends the response: the client gets a complete response, and nothing more of the upstream's. The events have the forms of `#insert`. Without an argument, the response ends after the event before this one. The filter knows no API and adds nothing: the events are what a client of the API needs to end normally ([the guide on guardrails](../guides/event-guardrail.md#the-last-events-of-each-api) has them for several APIs).

```ruby
# The events of the Chat Completions API have no name. The last one is [DONE].
e = Nginx::Filter::Event.new
last = { "id" => e.json("id"), "object" => "chat.completion.chunk", "created" => e.json("created"),
         "model" => e.json("model"),
         "choices" => [{ "index" => 0, "delta" => {}, "finish_reason" => "content_filter" }] }
e.finish JSON.generate(last), "[DONE]"
```

# Nginx::Filter::Body Class

Since v3.0.0. The code of [mruby_output_body_reader](../directives/README.md#mruby_output_body_reader-and-mruby_output_body_reader_code) runs once at the end of a response, and `Nginx::Filter::Body.new` reads the body that the reader kept. Anywhere else its methods raise a `RuntimeError` (`Nginx::Filter::Body#data can only be used in an output body reader`).

```ruby
b = Nginx::Filter::Body.new
if b.truncated?
  Nginx.log Nginx::LOG_WARN, "a body of #{b.size} bytes is larger than max_size"
else
  Nginx::Var.new.tool_count = (b.json("result", "tools") || []).size.to_s
end
```

## Instance Methods

### Nginx::Filter::Body#data -> string or nil

Returns the kept part of the body, as bytes (a String that is not checked as UTF-8): the whole body, or its first `max_size` bytes when `#truncated?` is `true`, and an empty String for an empty body. Returns `nil` for a response with a `Content-Encoding` other than `identity`, which the reader does not keep, and when the reader could not allocate the memory for the body (nginx then logs it at the `error` level).

### Nginx::Filter::Body#json(*path) -> object

Returns one value of the body read as JSON, as [Nginx::Request#body_json](#nginxrequestbody_jsonpath---object) does for the request body: the same forms of the path, options, values and limits, and `nil` when the body has no value at the path. It raises `Nginx::JSONError` for a body that is not one JSON text, with `the response body is not valid JSON` at the start of the message (an empty body gives `the response body is not valid JSON: no JSON value in the response body at byte 0`), and for a name of the path that appears more than once in its object; a value that the method cannot return gives a message that begins with `json cannot return the value`. It raises a `RuntimeError` when `#truncated?` is `true`, for a response with a `Content-Encoding` other than `identity`, and when `#data` is `nil`.

The first call checks the whole body; a later call reuses that check.

### Nginx::Filter::Body#size -> integer

Returns the length of the body in bytes, also the bytes that the reader did not keep. For a 206 response, these are the bytes that nginx sends for the requested ranges (see [mruby_output_body_reader](../directives/README.md#mruby_output_body_reader-and-mruby_output_body_reader_code)).

### Nginx::Filter::Body#truncated? -> true or false

Returns `true` when the body is longer than `max_size`, so that `#data` has only its first `max_size` bytes. It is `false` for a response with a `Content-Encoding` other than `identity`, whose body is not kept at all.

### Nginx::Filter::Body#content_encoding -> string or nil

Returns the `Content-Encoding` of the response when it is not `identity`, or `nil`.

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

The string is the whole name of an `upstream {}` block, compared case-insensitively as nginx compares upstream names. The method raises `RuntimeError` when no upstream has that name, and `TypeError` when the argument is not a String. Up to v2.7.2 the method compared only the length of the argument, so it also found the first upstream whose name started with it, and it did not check the class of the argument.

An object has its upstream only when `initialize` found it. On an object whose `initialize` raised, which a script can keep when it calls `initialize` again with `send` or creates the object with `allocate`, `#keepalive_cache`, `#keepalive_cache=`, `#server` and `#server=` raise `ArgumentError` (`uninitialized Nginx::Upstream`) since v2.7.9. Up to v2.7.8 they returned `nil` or ended the worker process (see [the v2.7.9 release notes](../releases/v2.7.9.md)). An `initialize` that succeeds afterwards gives the object its upstream. A copy made with `dup` or `clone` has no upstream, because mruby copies the instance variables of the object and not its data: these methods raise the same `ArgumentError` on it, and the original object keeps its upstream. Up to v2.7.8 they ended the worker process on a copy. Where a script needs a second object for the same upstream, it creates one with `Nginx::Upstream.new`.

```ruby
u = Nginx::Upstream.new "YOUR_UPSTREAM_NAME"
```

### Nginx::Upstream#keepalive_cache -> integer

Returns the keepalive cache of the upstream.

The cache is that of `mruby_upstream_keepalive`, a directive of the `upstream {}` block. For an upstream without a block, which nginx makes for an address in `proxy_pass`, this method and `#keepalive_cache=` raise `RuntimeError` (`the upstream has no upstream {} block`) since v2.8.3.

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

Returns the server that the current request goes to when it uses the upstream: the one that the request set with [`#server=`](#nginxupstreamserverstring), or else the one that the worker set last, or else that of the `upstream {}` block. Up to v2.8.2 it returned the one that the worker set last, also after the request had set another one.

In an upstream with a `zone` whose `server` has the parameter `resolve`, nginx replaces the server when its name resolves to another address, and removes it when the name no longer exists: since v3.0.0-rc.5, the method then returns the new server, or `nil` while there is none, also on an object that the code created before a wait in `Nginx::Async.sleep`.

```ruby
u = Nginx::Upstream.new "YOUR_UPSTREAM_NAME"
Nginx.echo u.server                           #=> 127.0.0.1:80
```

### Nginx::Upstream#server=(string)

Sets the string to the server of the upstream.

The servers of the upstream block that are not `backup` must have one address in all: `Nginx::Upstream.new` raises `RuntimeError` for more, for example for two `server` lines, or for one whose host name nginx resolved to two addresses. `backup` servers are not counted, and the method does not change them. An upstream with a `zone` is not supported: since v2.7.3 the method raises `RuntimeError` for one and leaves its server. Up to v2.7.2 it changed the server, and the change was not valid in the other workers (see "Not changed by this release" of the `Nginx::Upstream#server=` entry in [the v2.7.2 release notes](../releases/v2.7.2.md)).

The request that calls the method goes to this server when it uses the upstream, also when another request sets another server for the same upstream (since v2.8.3; up to v2.8.2 it went to the server that the worker had set last, not always to its own). A subrequest that sets no server goes to the one of the request that sent it, whatever the other subrequests set. When only subrequests set one, the request and its other subrequests go to the one set last among them.

The server is also that of the later requests of the worker that use the upstream and set none, until the worker exits or the configuration is reloaded; each worker keeps its own. A handler that chooses the server by the request (by its host or its user, for example) therefore sets one for every request, not only for some of them. A connection to an upstream server that nginx keeps (`keepalive`, `mruby_upstream_keepalive`) is used again only for the server that it leads to.

The servers that the requests set share the parameters and the counts of the `server` line that they replace. In an upstream with a `backup` server, once the attempts to reach the server that one request set have failed `max_fails` times (1 by default), the requests that set another server also go to the backup server, until `fail_timeout` has passed (10 seconds by default). `max_conns` limits the connections to all of them together.

The string is an IP address and a port: an IPv4 address is four decimal numbers, an IPv6 address goes in brackets, and `unix:` with a path names a UNIX-domain socket. The port is 80 when the string has none. A host name is not resolved, because the worker would serve no other client while it waited; give an IP address. An IPv4 address in a form that only a resolver reads, such as `127.1`, and `255.255.255.255` count as host names here. The method raises `TypeError` when the argument is not a String (since v2.7.3), `ArgumentError` when the string is empty or 256 bytes or longer, when it holds a NUL byte (since v2.7.3), and when it is a host name or anything else that nginx cannot read as an address (since v3.0.0 for these two; see the entries of the v3.0.0 release notes on [a host name](../releases/v3.0.0.md#nginxupstreamserver-raises-argumenterror-for-a-host-name-instead-of-resolving-it-680) and on [the other strings](../releases/v3.0.0.md#nginxupstreamserver-and-nginxstreamconnectionupstream_server-raise-argumenterror-for-a-string-that-cannot-be-a-server-680)), and `RuntimeError` when nginx fails while it reads the string; the server stays as it was then.

```ruby
u = Nginx::Upstream.new "YOUR_UPSTREAM_NAME"
s = u.server                                  #=> 127.0.0.1:80
u.server = "127.0.0.1:8080"                   #=> 127.0.0.1:8080
```

# Nginx::SharedDict Class

A shared dictionary: keys and values in shared memory that every worker of nginx reads and changes. The directive [mruby_shared_dict](../directives/README.md#mruby_shared_dict) of the `http` block declares it. Since v3.0.0.

```nginx
http {
    mruby_shared_dict counters 1m;

    server {
        location /count {
            mruby_content_handler_code '
              n = Nginx::SharedDict["counters"].incr "count"
              Nginx.rputs "request #{n} of all workers"
            ';
        }
    }
}
```

- A key is a String of 1 to 65535 bytes, of any bytes. A method raises `TypeError` for a key of another class, and `ArgumentError` for an empty or longer one.
- A value is a String, an Integer or a Float. Each entry has the class of the value that it was given last. An Integer has 64 bits (from -2\*\*63 to 2\*\*63 - 1), as a value and as the `delta` of `incr`; a method raises `RangeError` for another one.
- A time to live is a number of seconds, an Integer or a Float. It is rounded down to milliseconds and must be at least 1 ms and at most 4611686018427387 seconds (on a 64-bit machine); otherwise the method raises `ArgumentError`. An entry whose time to live has ended reads as missing.
- Each method reads and changes an entry under the lock of the zone, so that another worker sees it before or after the change, and no worker waits for the Ruby code of another. `keys`, and `set`, `add` and `incr` while they remove many expired entries, release the lock after about 256 entries. Two calls are two operations: for a counter, use `incr`, not `get` and `set`, and to write an entry only when there is none, use `add`.
- An exception of a method leaves the dictionary as it was, except that expired entries may be gone, and with `evict` the entries that `set`, `add` or `incr` removed to make room before it raised `Nginx::SharedDict::FullError`.
- While nginx reads the configuration (`mruby_init`, `mruby_server_context_handler_code`), the zone does not exist yet, and every method except `Nginx::SharedDict[]` raises `RuntimeError`.

## Class Methods

### Nginx::SharedDict\[\](name) -> shared_dict

Returns the dictionary that the directive `mruby_shared_dict` with that name declares. It is the same object each time. The method raises `KeyError` when no directive has the name. There is no `Nginx::SharedDict.new`.

## Instance Methods

### Nginx::SharedDict#get(key) -> string, integer, float or nil

Returns the value, or `nil` when there is no entry or its time to live has ended. A String value is a new String each time.

```ruby
dict = Nginx::SharedDict["counters"]
dict.set "state", "open"
dict.get "state"                              #=> "open"
dict.get "missing"                            #=> nil
```

### Nginx::SharedDict#set(key, value, ttl=nil) -> true

Sets the value and the time to live of the key, and creates the entry when there is none. Without `ttl`, the entry does not expire, also when it had a time to live before.

The method raises `TypeError` for a value that is not a String, an Integer or a Float, and `Nginx::SharedDict::FullError` when the zone has no room. The entry that was there before stays then.

```ruby
dict = Nginx::SharedDict["counters"]
dict.set "cooldown:provider-a", 1, 30         # expires in 30 seconds
```

### Nginx::SharedDict#add(key, value, ttl=nil) -> true or false

Creates the entry with the value and the time to live, as `set` does, and returns `true`, when the key has none or its time to live has ended. Otherwise it returns `false` and changes neither the value nor the time to live of the entry.

Of the workers that call it for the same key at the same time, one gets `true`. The others get `false`, and a `get` after that returns the value of the first one (while the entry is there: it can expire, be deleted, or be removed with `evict`).

The method raises the exceptions of `set`: `TypeError` for a value that is not a String, an Integer or a Float, also when the key has an entry, and `Nginx::SharedDict::FullError` when the zone has no room for a new entry.

```ruby
dict = Nginx::SharedDict["counters"]
dict.add "job:nightly", "worker 1", 60        #=> true
dict.add "job:nightly", "worker 2", 60        #=> false
dict.get "job:nightly"                        #=> "worker 1"
```

### Nginx::SharedDict#incr(key, delta=1, ttl=nil, create: true) -> integer, float or nil

Adds `delta`, an Integer or a Float, to the number of the key, and returns the sum. The sum of an Integer and a Float is a Float.

A missing or expired key is created with `delta` as its value and with `ttl`. With `create: false` it is not created, and the method returns `nil`. The time to live of an entry that exists does not change: in `incr key, 1, 60`, the 60 seconds start at the first call, and the counter starts again after them.

The method raises `TypeError` when the value of the key is a String or `delta` is not a number, `RangeError` when the sum of two Integers needs more than 64 bits, and `Nginx::SharedDict::FullError` when the zone has no room for a new entry. The entry stays as it was.

`ttl` comes before the keyword argument and not as one, because mruby makes a Hash for the keyword arguments of each call.

```ruby
dict = Nginx::SharedDict["counters"]
dict.incr "tokens:tenant-a", 120, 3600        #=> 120
dict.incr "tokens:tenant-a", 80, 3600         #=> 200
dict.incr "tokens:tenant-b", 1, create: false #=> nil
```

### Nginx::SharedDict#delete(key) -> true or false

Removes the entry. Returns `true` when there was one whose time to live had not ended, `false` otherwise.

### Nginx::SharedDict#keys(prefix="", limit=1024) -> array

Returns the keys that start with `prefix`, at most `limit` of them, in no particular order.

The method visits every entry of the zone until it has `limit` keys. It releases the lock after each 256 entries, so the other workers do not wait for the whole walk, but its own worker serves no other request until it ends: do not call it on every request with a zone of many entries. The result is not a snapshot: an entry that a worker adds or removes during the walk may be in it or not. The method raises `ArgumentError` for a `limit` below 0.

### Nginx::SharedDict#size -> integer

Returns the number of entries that the zone holds. An entry whose time to live has ended counts until an operation removes it: `get`, `set`, `add`, `incr`, `delete` and `keys` remove an expired entry that they meet, and each `set`, `add` and `incr` removes up to 2 more.

# Nginx::SharedDict::FullError Class

The exception, a `RuntimeError`, that `set`, `add` and `incr` raise when the zone has no room for an entry.

- Expired entries are removed first, until the new entry has room or none is left. Without `evict`, the method raises when that does not make room. A zone with many expired entries can make one call remove all of them; the call releases the lock after about 256 of them, and goes on.
- With `evict`, the least recently used entries are removed after them; `get`, `set`, `add` and `incr` count as use. A call removes at most 30 live entries, and still raises when that does not make room.
- An entry needs memory of its size class (128, 256, 512 bytes and so on) or whole pages, and a page that holds an entry of another size class is no room for it. A zone of entries of different sizes may thus have no room for an entry although the free memory in all is large enough; with `evict`, each call that raises has removed up to 30 live entries. One zone for each size of entry avoids it.
- For an entry that is larger than the zone, the method raises and removes no entry to make room. (Each `set`, `add` and `incr` removes up to 2 expired entries, whatever its result.)
- `set` writes a String into the memory of the entry when it fits there. Otherwise it needs room for the new value beside the old one, and an entry keeps the memory of its largest value until it is deleted or a larger value replaces it.

# Nginx::MCP Module

The parts of an MCP gateway. For an operator who runs an MCP service behind
nginx: the check of the headers of a request against its JSON-RPC body, a
limit per principal and tool, the detection of repeated calls, a cache of
the answers of `server/discover` and `tools/list`, a record for
`access_log`, and the answers when the service is slow or down. For an
operator who puts nginx in front of MCP servers that others run, in
addition: the refusals that MCP authorization asks for, the tools that each
principal, tenant or profile may call, the check of the tenant that a
request names, and the pinning of the definitions of the tools from the
answers of `tools/list`. Since v3.0.0. They come from `mrbgems/mcp`, a gem
of Ruby in the default build
([Default mrbgems](../reference/build.md#default-mrbgems)), and target the
Streamable HTTP transport of MCP revision 2026-07-28. The guides are
[Protect an MCP service with nginx](../guides/mcp-gateway.md),
[Authorize MCP tools per tenant](../guides/mcp-tool-authorization.md) and
[Show each MCP client its own tools](../guides/mcp-tool-profiles.md).

The operator's handlers call them. A method that refuses a request answers
it, with the HTTP status, a JSON-RPC error body (`Content-Type:
application/json`, with the `id` of the request when it has one) and the
headers of the refusal, and returns `false`; the handler then does nothing
more. Such a method works where `Nginx.rputs` and `Nginx.return` do, in a
phase handler (see [Where the methods work](#where-the-methods-work)).

```ruby
# the access handler of the location that relays the MCP service
r = Nginx::Request.new
mcp = Nginx::MCP::Request.current
ok = mcp.check(["2026-07-28"])
principal = r.store[:principal].to_s   # set by the handler that validated the token
ok = ok && Nginx::MCP::Limit.new("mcp_limits", 5, 3600).check(principal, mcp)
ok = ok && Nginx::MCP::Repeat.new("mcp_repeats", 2, 60).check(principal, mcp)
Nginx::MCP::Cache.new("mcp_cache").serve(mcp, r.headers_in["Authorization"]) if ok
```

The values of the arguments of a call are never kept or written: `Repeat`
keeps a SHA-256 of them, and `log_variables` assigns no value of them.

## Constants

| Constant | Value | Meaning |
|---|---|---|
| `Nginx::MCP::PROTOCOL_VERSION` | `"2026-07-28"` | The revision whose requests carry `Mcp-Method` and `Mcp-Name` |
| `Nginx::MCP::PARSE_ERROR` | -32700 | The body is not JSON (JSON-RPC 2.0) |
| `Nginx::MCP::INVALID_REQUEST` | -32600 | The body is not a JSON-RPC request (JSON-RPC 2.0) |
| `Nginx::MCP::METHOD_NOT_FOUND` | -32601 | `Nginx::MCP.method_not_found`: the endpoint does not serve the method (JSON-RPC 2.0) |
| `Nginx::MCP::HEADER_MISMATCH` | -32020 | `HeaderMismatch` of MCP: a header is missing or does not match the body |
| `Nginx::MCP::UNSUPPORTED_PROTOCOL_VERSION` | -32022 | `UnsupportedProtocolVersionError` of MCP |
| `Nginx::MCP::LIMIT_EXCEEDED` | -31001 | `Nginx::MCP::Limit` refused the call |
| `Nginx::MCP::REPEATED_CALL` | -31002 | `Nginx::MCP::Repeat` refused the call |
| `Nginx::MCP::SERVICE_UNAVAILABLE` | -31003 | `Nginx::MCP.unavailable` answered (the service did not answer in time, could not be reached, or is taken down), or `Nginx::MCP::Limit` could not count the call because its zone was full (503) |
| `Nginx::MCP::AUTHORIZATION_REQUIRED` | -31004 | `Nginx::MCP.unauthorized`: the request has no token, or one that the validation refused (401) |
| `Nginx::MCP::INSUFFICIENT_SCOPE` | -31005 | `Nginx::MCP.insufficient_scope`: the token lacks a scope that the request needs (403) |
| `Nginx::MCP::TOOL_NOT_ALLOWED` | -31006 | `Nginx::MCP::Policy#check` refused the tool, or `Nginx::MCP::Request#check_tenant` refused a request that names another tenant (403) |
| `Nginx::MCP::TOOL_NOT_PINNED` | -31007 | `Nginx::MCP::Pin#check` refused the call: the definition of the tool changed, the backend does not list the tool, or the answer of `tools/list` of the backend could not be read (403) |

MCP 2026-07-28 reserves the codes from -32020 to -32099 for its own errors
and asks that other codes be allocated outside the range that JSON-RPC 2.0
reserves, -32768 to -32000. The codes of these parts are therefore from
-31001 on, one for each kind of refusal, so that the `$mcp_result` of
[Nginx::MCP.log_variables](#nginxmcplog_variablesprefix--mcp_) tells
them apart.

## Nginx::MCP::Request

The JSON-RPC request of the current HTTP request. The location needs
[`mruby_enable_read_request_body on`](../directives/README.md#mruby_enable_read_request_body):
the values come from [Nginx::Request#body_json](#nginxrequestbody_jsonpath---object)
with `reject_case_variants: true`, without a Ruby String of the whole body. A
body that has a name that the parts read (`method`, `params`, the `name` of a
`tools/call` and the others below) twice, or also in a form that a service could
take for it, in another case (`"Name"`) or with a NUL after it
(`"name\u0000"`), is refused, as the service behind may take one for the other.

### Nginx::MCP::Request.current -> request

Returns the request, read at the first call and kept in
[Nginx::Request#store](#nginxrequeststore---hash), so that every handler of
the HTTP request, after an internal redirect too, gets the same object. A
body that is not JSON, or that is not a JSON-RPC request (no `"jsonrpc":
"2.0"`, a `method` that is not a String, or that differs only in such a form
from a method that the parts check, for example `Tools/Call`, an `id` that is
not an Integer or a String of up to 1024 bytes), is answered by `#check`. A location that does not read the body
raises a `RuntimeError`, as `body_json` does.

### Nginx::MCP::Request#id, #rpc_method, #name, #protocol_version, #client_name, #client_version, #cursor

The `id`, the `method`, for `tools/call` and `prompts/get` the
`params.name` and for `resources/read` the `params.uri`, the protocol version in
`params._meta` (`io.modelcontextprotocol/protocolVersion`), the `name` and
the `version` of `io.modelcontextprotocol/clientInfo` there, and
`params.cursor`. A value that the body does not have is `nil`.
`clientInfo` is what the client says of itself: use it in a record, not in
a decision.

### Nginx::MCP::Request#arguments -> object

The `params.arguments` of a `tools/call`, read from the body at the first
call.

### Nginx::MCP::Request#tool_call? -> true or false

`true` for a `tools/call`.

### Nginx::MCP::Request#retry? -> true or false

`true` for a request that retries an earlier one with `inputResponses` or
`requestState` in its `params`.

### Nginx::MCP::Request#check(versions = ["2026-07-28"]) -> true or false

Checks the request against the protocol versions of the Array `versions`,
and returns `true`, or answers it with 400, or the status that the table
names, and returns `false`:

| What | Error |
|---|---|
| Another HTTP method than POST, with which MCP sends every JSON-RPC message | 405, -32600 (`Invalid Request: an MCP request is a POST`), with `Allow: POST` |
| A `Content-Type` other than `application/json`, with another `charset` than `utf-8`, or given twice; a request without the header passes | 415, -32600 (`Invalid Request: the body must be application/json in UTF-8`) |
| A `Content-Encoding` other than `identity` | 415, -32600 (`Invalid Request: the body must have no Content-Encoding`), with `Accept-Encoding: identity` |
| A body that is not JSON, or that has a name that the parts read twice, or also in another case or with a NUL after it (`"name"` and `"Name"` or `"name\u0000"`), or more values in what the parts read than [Nginx::Request#body_json](#nginxrequestbody_jsonpath---object) makes (524,288) | -32700, without an `id` |
| A body that is not a JSON-RPC request, or whose `method` differs only in case, or in what follows a NUL, from one that the parts check | -32600 |
| A header `MCP-Protocol-Version` that differs from the protocol version in the body | -32020 |
| A protocol version that `versions` does not hold | -32022, with `data` `{"supported": versions, "requested": the version}` |
| For revision 2026-07-28 and later: the header `MCP-Protocol-Version`, `Mcp-Method`, or for `tools/call`, `resources/read` and `prompts/get` `Mcp-Name`, missing, given twice, or different from the body | -32020; the message names the header |
| For revision 2026-07-28 and later: a body without its protocol version in `params._meta` | -32020 (`the protocol version is missing in the body`): the header has no value to match |
| No protocol version in the header or in the body, while `versions` does not hold 2025-03-26 | -32020 (`the header MCP-Protocol-Version is missing`) |

The protocol version is that of the header `MCP-Protocol-Version`, or,
without it, that of `params._meta`. A request without either is of revision
2025-03-26 when `versions` holds it, as the specification lets a server
that serves clients older than 2025-06-18 assume, and is refused with
-32020 otherwise, as it asks of a server that does not. A value of
`Mcp-Name` of the form `=?base64?...?=` is decoded before the comparison,
and an invalid Base64 form does not match. The headers `Mcp-Param-*` are not
compared: they depend on the `x-mcp-header` marks of each tool, which the
service that reads the body checks.

A request of an earlier revision that `versions` holds is not checked: its
headers are not trusted, and the other parts use its body. With the
default, such a request is refused with -32022, as the specification asks
of an intermediary that applies a policy on the headers.

### Nginx::MCP::Request#check_tenant(tenant, *sources) -> true or false

Checks that each place of `sources` that names a tenant names `tenant`, the
tenant of the validated principal, so that an agent cannot switch tenants
through an argument or a header, and returns `true`; otherwise it answers
403 with the error -31006 (`The request names another tenant`) and returns
`false`. A source is the name of a header, a String (for example
`"Mcp-Param-Tenant"`; a value of the form `=?base64?...?=` is decoded), or
the path of a value under `params` of the JSON-RPC body, an Array (for
example `["arguments", "tenant"]`). A source that the request does not have
passes; a header given twice, an invalid Base64 form, a value that is not a
String, and a body whose value at the path cannot be read, or that has a name
of the path in another case (`Tenant` for `tenant`) or with a NUL after it, are
refused. The query of the URL is no source, and it goes on to the service unless
the location drops it
([Authorize MCP tools per tenant](../guides/mcp-tool-authorization.md#what-to-keep-in-mind)).
It raises `ArgumentError` for a source of another class.

```ruby
mcp.check_tenant(tenant, ["arguments", "tenant"], "Mcp-Param-Tenant")
```

## Nginx::MCP::Limit

### Nginx::MCP::Limit.new(dict, limit, window, policy = "mcp") -> limit

A limit of `limit` calls of a principal to one tool in each window of
`window` seconds, counted in the shared dictionary named `dict`
([mruby_shared_dict](../directives/README.md#mruby_shared_dict)), which every
worker of one nginx shares. The tool is the `name` of a `tools/call`, and
the `method` of another request. `policy` names the policy in the
`RateLimit` headers; it may not hold a quote, a backslash or a control
character. The windows are fixed, aligned on the epoch: the window of an
hour ends on the hour. It raises `ArgumentError` for a `limit` below 0, a
`window` below 1 and an invalid `policy`.

### Nginx::MCP::Limit#check(principal, request) -> true or false

Adds the call of `principal` (a String, for example the subject of the
validated token) to the count of its window. Up to `limit`, it returns
`true`. Above it, it answers 429 and returns `false`, with:

- the headers `RateLimit-Policy: "mcp";q=LIMIT;w=WINDOW`,
  `RateLimit: "mcp";a=0;w=SECONDS` (draft-ietf-httpapi-ratelimit-headers-12)
  and `Retry-After: SECONDS`, the seconds until the window ends;
- the error -31001 with the message `Rate limit exceeded` and `data`
  `{"limit": LIMIT, "window": WINDOW, "retryAfter": SECONDS}`.

The client chooses the names that it calls, also those of tools that the
service does not have. In one window, the first 100 names of tools and
methods of a principal have a count each, and the names after them share one
count, with the same `limit`.

The count of a window is an entry of the dictionary that expires with the
window, and takes 256 bytes of the zone. Declare the zone without `evict`, so
that no count goes away before its window ends, and with room for the counts
of every principal of a window: one per tool or method that it calls and one
more, at most 102, which is up to 26 KiB for each principal.
When the zone has no room
([Nginx::SharedDict::FullError](#nginxshareddictfullerror-class)), the
method logs it at the level `error` and answers 503 with `Retry-After` and
the error -31003 (`The gateway cannot count the call`): the call is not let
through uncounted.

## Nginx::MCP::Repeat

### Nginx::MCP::Repeat.new(dict, threshold, window) -> repeat

The detection of a `tools/call` that a principal repeats with the same tool
and the same arguments more than `threshold` times in a window of `window`
seconds, counted in the shared dictionary named `dict`. The count is kept
under the SHA-256 of the principal, the name of the tool and the arguments
as JSON with the keys of every object sorted, so that arguments that differ
only in the order of their keys are the same call. Arguments that hold more
than 1000 values, at any depth, are compared in the order in which the client
wrote them: a sort of the names of a large body would keep the worker from
its other requests. It raises
`ArgumentError` for a `threshold` or a `window` below 1.

### Nginx::MCP::Repeat#check(principal, request) -> true or false

Counts a `tools/call` and returns `true` up to `threshold`; above it, it
answers 429 with `Retry-After` and the error -31002 (`The call repeats an
earlier call with the same arguments`, `data` `{"retryAfter": SECONDS}`), and
returns `false`. Arguments with a repeated name in an object, with a
number that a Float cannot hold, or with more than 524,288 values, are
answered with 400 and -32700. Another request passes uncounted. The keys come from the
arguments, so use a zone of its own with `evict`. When that zone has no
room, the method logs it at the level `error` and returns `true`: the
detection is a heuristic, and a zone filled with the keys of some callers
does not stop the calls of others.

## Nginx::MCP::Cache

A cache of the answers of `server/discover` and `tools/list` of the
service, which keeps each answer for the `ttlMs` that it gives, and shares
it as its `cacheScope` allows (MCP 2026-07-28, "Caching").

### Nginx::MCP::Cache.new(dict, max_size = 65536, namespace = "") -> cache

The cache in the shared dictionary named `dict`. A result whose JSON is
longer than `max_size` bytes is not kept. `namespace` separates the
answers of several services that share the dictionary.

### Nginx::MCP::Cache#serve(request, token) -> true or false

In an access handler: answers a `server/discover` or a `tools/list` from
the cache and returns `true`, or returns `false`. `token` is the credential
of the request, the value of its `Authorization` header. The answer is the
kept `result` in a JSON-RPC response with the `id` of the request, with
`ttlMs` set to the milliseconds that are left, and `Content-Type:
application/json`, also when the service sent it in an SSE stream. In a
location that a subrequest runs, call it in a rewrite handler instead: nginx
runs no access handler for a subrequest
([a sample](../guides/mcp-tool-profiles.md)).

When the cache does not answer, the method prepares the body reader of the
location ([Nginx::MCP.read_response](#nginxmcpread_response)) to keep the
answer of the service. It keeps an answer with the status 200 whose result
is complete (`resultType` `"complete"`), whose `ttlMs` is above 0, and whose
`cacheScope` is `"public"`, for every request of the same server name
(`$server_name`) and port, host (`$host`), path and query (the MCP endpoint),
method, protocol version and `cursor`, or
`"private"`, for the requests with the same `token` as well, under a
SHA-256 of it; an answer without `cacheScope`, or
with `"private"` for a request without a token, is not kept. A request
that retries with `inputResponses` or `requestState`, one without an `id`, and
one whose `cursor` is not a String neither gets nor fills the cache. When the
service answers by another header of the request, or by another value of its
body, such as the capabilities or the name of the client in `params._meta`, put
that value into the `namespace`.

In a location that also pins `tools/list`, call `#serve` after
[Nginx::MCP::Pin#check](#nginxmcppincheckrequest---true-or-false). A
`tools/list` then skips the cache until the pinning has read an answer of
the backend from its first page to its last, and while it marks the
backend as unread, and
the cache keeps only answers that the pinning has read: a change of a
definition is found when the cached answer expires and the next answer
reaches the pinning.

The entry of an answer expires after its `ttlMs`, at most a year. `Nginx::SharedDict::FullError`
of a full zone is written to the error log at the level `warn`, and the
answer is not kept. An answer from the cache has the members of the result in the
order of the service, after `ttlMs`.

## Nginx::MCP::Policy

### Nginx::MCP::Policy.new(tools) -> policy

The tools that each principal, tenant or profile may call. `tools` is a
Hash from a name (converted to a String) to an Array of the names of its
tools. A name that the Hash does not have may call no tool. It raises
`ArgumentError` for a `tools` that is not a Hash, or a value that is not an
Array of Strings. Build it once per worker, for example in
[mruby_init_worker_code](../directives/README.md#mruby_init_worker-and-mruby_init_worker_code)
into a constant, not in each request.

```ruby
POLICY = Nginx::MCP::Policy.new(
  "reader" => ["search_documents"],
  "writer" => ["search_documents", "write_note"],
)
```

### Nginx::MCP::Policy#allow?(name, tool) -> true or false

`true` when the policy lets `name` call `tool`.

### Nginx::MCP::Policy#check(name, request) -> true or false

For a `tools/call`, returns `true` when the policy lets `name` (the
principal, the tenant or the profile of the validated request) call its
tool, or answers 403 with the error -31006 (`The tool is not allowed`) and
returns `false`. Another request passes. The answer of `tools/list` is not
filtered: it still lists the tools that the name may not call.
[Show each MCP client its own tools](../guides/mcp-tool-profiles.md) selects
the tools of the list with `#allow?`. When the
name comes from the scopes of the token, and another scope would allow the
tool, answer with `Nginx::MCP.insufficient_scope` and that scope instead,
as MCP authorization asks, so that the client can ask for it: `#allow?`
tells which name would.

## Nginx::MCP::Pin

The pinning of the definitions of the tools of one backend, so that a tool
whose definition the backend changes after the tools were approved is not
called. For each tool in an answer of `tools/list`, the body reader
([Nginx::MCP.read_response](#nginxmcpread_response)) computes a SHA-256 of
its `name`, `title`, `description`, `icons`, `inputSchema`, `outputSchema`
and `annotations`, and of any member whose name differs from one of these
only in case or in what follows a NUL, as JSON with the keys of every object sorted, and keeps
it in a shared dictionary with the `x-mcp-header` marks of its
`inputSchema`. A tool seen for the first time is recorded; a tool whose
digest differs from its record, or whose definition cannot be read any more,
is marked as stopped, and the reader logs it at the level `warn`. A tool
with a name of more than 1024 bytes gets no record, and its calls are
refused as those of a tool that the backend does not list. The answer goes on
unchanged, once the pinning has read it to its end and compared its
definitions; the client gets nothing of it before that.

### Nginx::MCP::Pin.new(dict, backend, scope = "", max_size = 262144) -> pin

The pinning in the shared dictionary named `dict` for the backend named
`backend`, a non-empty String that the operator chooses (for example the
tenant whose server it is). `scope` separates the sets of tools of one
backend when it gives different sets to different profiles or tenants: tool
names are unique only within one server, and the set may change with the
authorization of the request. `max_size` is the most bytes of the zone that
the records of the backend, with this `scope`, may take. A record takes 256
bytes for a tool with a name of up to about 50 characters, so the default of
256 KiB is about 1,000 tools. It raises `ArgumentError` for an empty or
non-String `backend` and for a `max_size` that is not an Integer of 1 or
more.

A tool for whose record `max_size`, or the zone, has no room gets none: its
calls are refused as those of a tool that the backend does not list. Its
definition then has no record to be compared with, so from that tool on, no
tool of the backend gets a new record, also when it is smaller and would have
room, or when a later answer defines the tool in another way. The tools that
have a record are still compared and can be called, and a backend that fills
its `max_size` leaves the room of the others. The error log says it once, at
the level `error`, with the number of tools of the answer that got no record
and with what to make larger:

- `max_size`: after a reload with a larger one, the next answers of
  `tools/list` record the tools that have no record. The records that are
  there stay. The definition of such a tool that arrives then becomes its first
  record, so look through the list of tools of the server before you make
  `max_size` larger.
- the zone: a reload with another size empties it, so the next answers record
  every tool.

When several workers read the same new tool at the same moment, the first
record stays and counts once, and the definitions that the others read are
compared with it.

Declare the zone for the pinning alone and without `evict`, so that no record
goes away while nginx runs, and with room for the `max_size` of every backend,
and a few KiB more
([mruby_shared_dict](../directives/README.md#mruby_shared_dict)). A
restart of nginx empties the records; a reload keeps a zone of the same
name and size.

### Nginx::MCP::Pin#check(request) -> true or false

In an access handler, after the checks of the request and of the policy.
For a `tools/list`, it prepares the body reader to pin the tools of the
answer, has nginx hold the answer back for it, and returns `true`; it refuses
one whose own values could make the answer unreadable (below). For a `tools/call`, it returns `true` when the
tool is pinned and the headers `Mcp-Param-*` agree with its marks, or
answers and returns `false`:

| What | Answer |
|---|---|
| The backend is marked as unread | 403, -31007 (`The answer of tools/list of the backend could not be read`) |
| The definition of the tool changed | 403, -31007 (`The definition of the tool changed`) |
| The definition of the tool has an `x-mcp-header` mark that is not valid, or could not be read when the tool was first seen (a number that a Float cannot hold, or a nesting that is too deep) | 403, -31007 (`The definition of the tool is not valid`) |
| The tool is not in an answer of the backend that the pinning has read from its first page to its last | 403, -31007 (`The backend does not list the tool`) |
| No answer of `tools/list` of the backend has been read from its first page to its last since the records were emptied | 400, -32020 (`Header mismatch: the gateway has no definition of the tool; call tools/list`) |
| A header `Mcp-Param-NAME` of a mark of the tool is missing while the arguments have a value at its property, is given without such a value, is given twice, or does not match the value (an Integer digit by digit, as said below), or the arguments have the name of the property twice or also in another case | 400, -32020; the message names the header |

Another request passes. Its answer goes on as it comes, up to a list of tools
in it ([below](#what-reaches-the-client)).

The answer of a `tools/list` has values of its
request: the `id`, the `progressToken` in each notification of progress, and
others in the text of an error. An answer that the reader cannot read stops
the calls of every client, so a `tools/list` goes on without the headers
`Range` and `If-Range`, with which a client asks for a part of the answer, and
without `Accept-Charset`, and these requests are answered here:

| What | Answer |
|---|---|
| A `tools/list` without an `id`, or whose `cursor` is not a String | 400, -32600 (`Invalid Request: a tools/list needs an id`, `Invalid Request: the cursor is not a String`) |
| A `progressToken` that is not an Integer or a String of up to 1024 bytes | 400, -32600 |
| A body of more than 32 KiB | 413, -32600 (`Invalid Request: the body of a tools/list has up to 32768 bytes`) |

An error of the backend can have the whole body of the request in its text, in
which JSON takes up to 6 bytes for one: with a `max_size` of the reader of
`256k` or more, that error can be read.

On -32020, MCP 2026-07-28 asks a client to call
`tools/list` again and retry, and the answer of that `tools/list` records
the tools: this is how the records come back after a restart. Once an
answer has been read from its first page (a `tools/list` without a
`cursor`) to its last (a page without `nextCursor`), a tool that the
backend does not list gets 403, so that a client does not call
`tools/list` again for a tool that the backend does not have; a last page
read alone, as a client in the middle of its pages sends it after a
restart, does not count. A backend of three pages or more can still get a
403 for a tool of a middle page, when one client reads the first page and
another the last after the records were emptied, before any client reads
that middle page. Each page of a paginated answer is pinned on its own.

A mark is valid, as Streamable HTTP 2026-07-28 ("Schema Extension") asks,
when it is a token of RFC 9110, differs from the other marks of the tool
also when the case is ignored, and is on a property of the type
`integer`, `string` or `boolean`, also with `null` (`["string", "null"]`),
or on a property without `type`; the pinning finds the marks through
`properties` only, and takes a mark more than 30 properties deep, and those
of a tool with more than 64, or with marks on the properties of more than 8
objects, for marks that are not valid. A client excludes a tool with a mark that is not valid,
so the pinning records such a tool as not valid, logs it at the level
`warn`, and refuses its calls.

A value of a mark compares as the specification gives it: a String as it
is, an Integer in decimal, `true` and `false` in lower case, after the
Base64 form `=?base64?...?=` is decoded. For an Integer, the header has the
digits of the value, all of them also for a number that a Float cannot hold, and
may have a fraction of zeros after them: `42`, `42.0` and `42.000` match 42, and
`-0.0` matches 0. `41.99999999999999999999`, `42.0.1`, `042` and `42.` do not
match 42. The body may write an Integer with a fraction of zeros or with an
exponent as well: `42.0` and `4.2e1` in the body are 42 for this comparison. A
number that the body writes in this way is compared as the Float nearest to it,
so that, unlike in the header, `41.99999999999999999999` in the body is 42 too.
Such a number of 2\*\*53 or more, or of -2\*\*53 or less, matches no header, as a
Float does not hold every Integer there. The headers `Mcp-Param-*` of a request
of an earlier revision than 2026-07-28 are not checked.

The body reader changes the records only for an answer of the backend with
a status of success (2xx) to a `tools/list` that `#check` prepared. It
compares every tool in that answer. In an SSE stream
these are the tools of each event that has a `result`, whatever the name of
the event and the `id` of the response, as clients differ there.

#### What reaches the client

In a location with the body reader, a client gets no list of tools of the
backend that the pinning has not read. This holds for the answers of an upstream
(`proxy_pass`); an answer that a handler writes itself goes on.

- nginx holds the header and the body of an answer with a status of success to a
  `tools/list` back, up to the `max_size` of the reader, until the answer has
  ended and the pinning has read it, also when it comes from `proxy_cache`. The
  answer then goes on unchanged, with a definition that changed as well: the
  calls of that tool are refused.
- The client gets 502, and nothing of the answer, when the answer is one that
  the pinning cannot read (below), is larger than the `max_size`, breaks off, or
  is in a stream that the backend does not end before `proxy_read_timeout`. It
  also gets 502 for a stream that has neither a response with the `id` of the
  request nor a list of tools. An answer that breaks off, and such a stream,
  change no record. `error_page 502` can answer the
  request, as with [Nginx::MCP.unavailable](#nginxmcpunavailablestatus--nil-retry_after--5---false).
- When the client leaves before the answer has ended, it has got nothing of it,
  and the records stay as they are.
- The answer of another request, such as a `tools/call`, goes on as it comes,
  without a wait. nginx looks in its JSON, or in the events of its stream, for a
  message whose `result` has the member `tools`, as some clients take a response
  from any answer by its `id`. The response ends before that member, as one that
  breaks off, and the error log says so at the level `error`. It ends in the
  same way at a message that is not JSON, at a NUL outside the strings of a
  text, which JSON in UTF-16 or UTF-32 has, and at a line of a stream that clients
  read in more than one way (the last two points of the list below). `tools`
  deeper in a result, such as in `structuredContent`, is no list of tools for a
  client. An answer that nginx
  cannot search gets 502: one with a `Content-Encoding` (set `proxy_set_header
  Accept-Encoding "";`), or with another charset than those below.
- An answer to any request gets 502 when its status is 1xx (100 to 199), or when
  nginx finds no status line at its start and takes it for one of HTTP/0.9. nginx
  would send the bytes of both on, and a client would find a response in them that
  the gateway has not read. The status 103 (Early Hints) is none of these: nginx
  reads the answer that comes after it.
- A redirect (3xx) to any other place than a path of this server gets 502: a
  client that follows it would get its next answer from elsewhere. nginx makes
  a path of a URL of the backend in `proxy_pass`
  ([proxy_redirect](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_redirect)).

After an answer with `result.tools` that was read whole, the mark "unread"
of the backend goes away. When the reader cannot read an answer that can have
definitions, the client gets 502, the backend is marked as unread, and the reason
goes to the error log at the level `error`:

- it is larger than the `max_size` of the reader, or compressed: correct the
  configuration (`max_size=`, `proxy_set_header Accept-Encoding "";`);
- it is not JSON, or, in a stream, an event is not, or it is a JSON array, or
  JSON with the type `text/event-stream`;
- it has `result.tools`, and a repeated name, a lone surrogate escape, a number
  of more than 1024 bytes, in a stream a number that a Float cannot hold, a
  nesting of more than 100 arrays and objects, or more values than
  [Nginx::Request#body_json](#nginxrequestbody_jsonpath---object) makes (524,288);
- it has `result`, `tools` or the `name` of a tool in another case, also with a
  character that some clients take for a letter, such as U+017F for `s`, or with
  a NUL after it;
- its `Content-Type` names another charset than `utf-8`, `us-ascii`,
  `iso-8859-1` and `windows-1252`;
- `tools` is no array, or a tool has no `name`;
- a line of a stream has VT, FF, FS, GS, RS, NEL, U+2028 or U+2029 outside the
  data of a message: some clients end a line there, and could find a
  definition after it;
- a stream has a line that clients read in more than one way: one that ends with
  a CR alone, one with another field than `data`, `event`, `id` and `retry`, also
  after a second byte order mark, or data in several lines right after a byte
  order mark. A server ends each line with LF or CR LF. A
  comment (a line that starts with `:`), and one byte order mark at the start of
  the stream, are read as the HTML Standard says.

Any other answer (a refusal of the parts, a 502 of nginx, another status than
2xx, a JSON-RPC error of the backend, a result without `tools`, an empty
body, a page of HTML with the type `text/html`, and a stream without an event
that has a `result`) has no definition
for a client and changes nothing, so that a malformed request of one client
cannot stop the calls of another. This holds for valid JSON with a value that
the reader cannot read as well, such as an error that repeats a lone surrogate
escape of the request; the result in the log is then `unread`.

## Module Methods

### Nginx::MCP.unauthorized(resource_metadata, scope = nil) -> false

Answers 401 with the error -31004 and `WWW-Authenticate: Bearer
resource_metadata="URL"`, which tells the client where the protected
resource metadata (RFC 9728) is, as MCP authorization asks. With `scope`,
the header has `scope="SCOPE"` as well. When the request carried a Bearer
token in its `Authorization` header, the message is `The access token is
not valid` and the header has `error="invalid_token"`; without one, and
for a header of another scheme, the message is `Authorization required`
and the header has no error code (RFC 6750, section 3.1). It raises `ArgumentError` for a value that is not a String or
that holds a quote, a backslash, a control character or a byte outside
ASCII.

```ruby
Nginx::MCP.unauthorized("https://mcp.example.com/.well-known/oauth-protected-resource/mcp", "mcp:read")
```

### Nginx::MCP.insufficient_scope(scope, resource_metadata, description = nil) -> false

Answers 403 with `WWW-Authenticate: Bearer error="insufficient_scope",
scope="SCOPE", resource_metadata="URL"`, with `error_description` when
`description` is given, and the error -31005 with `data` `{"scope":
SCOPE}`. `scope` holds the scopes that the request needs, separated by
spaces: the specification asks for all of them in one answer. The message
is `description`, or `The access token does not have the scope that the
request needs`. It raises `ArgumentError` as `unauthorized` does.

### Nginx::MCP.method_not_found -> false

Answers 404 with the error -32601 (`Method not found`), as MCP 2026-07-28
asks of a server that does not serve the method of the request.

### Nginx::MCP.read_response

The code of a body reader of the location that relays the service
([mruby_output_body_reader_code](../directives/README.md#mruby_output_body_reader-and-mruby_output_body_reader_code)
`'Nginx::MCP.read_response'`). For an answer of the service to a request
that `Nginx::MCP::Request.current` has read, it reads the JSON-RPC response,
in a JSON body or in an SSE stream (the first event whose `data` lines hold
a response with the `id` of the request; the stream is read as the HTML
Standard says, with a byte order mark and with the line ends CR LF, LF and
CR), records the code of its error, or
`ok`, for `log_variables`, pins the tools of an answer of `tools/list` that
`Pin#check` prepared, which goes on to the client after that, and keeps the
answer that `Cache#serve` prepared; in
a location that pins, only an answer that the pinning has read. A body reader
with code of its own calls this method for each response: without it, an answer
that `Pin#check` prepared does not go on, and the client gets 502. A body
larger than the `max_size` of the reader, compressed, or without such a
response records `unread` and is not kept, and so does a response that the
reader cannot read, for example with a repeated name, a lone surrogate escape
or, in a stream, a number that a Float cannot hold. A JSON body is read where nginx keeps it,
without a Ruby String of the whole body; an SSE stream is parsed in Ruby. The answers that the parts wrote
themselves are not read.

### Nginx::MCP.log_variables(prefix = "mcp_")

In a log handler: assigns the variables `PREFIXmethod`, `PREFIXtool`,
`PREFIXclient`, `PREFIXclient_version`, `PREFIXresult` and `PREFIXcache`,
which [mruby_variable](../directives/README.md#mruby_variable) declares,
for `access_log`: the method, the name of the tool (or the URI of the
resource), the name and the version of the client, the result (`ok`, the
code of a JSON-RPC error, or `unread`) and the state of the cache (`hit` or
`miss` for `server/discover` and `tools/list`). A value that the request does
not have leaves its variable as it is; a value is cut to 256 bytes. The
method assigns nothing for a request that `Nginx::MCP::Request.current` has
not read.

### Nginx::MCP.unavailable(status = nil, retry_after = 5) -> false

Answers the request with `status`, `Retry-After: retry_after` and the error
-31003. With `status` `nil`, in the location of `error_page 502 504`, it
answers with the status of the error: 504 when the service did not send the
header of its response in time (`proxy_read_timeout`, or
[mruby_upstream_first_byte_timeout](../directives/README.md#mruby_upstream_first_byte_timeout)),
502 when nginx could not reach it. A status below 500 answers 503. The
messages are `The MCP service did not answer in time` (504), `The MCP
service cannot be reached` (502) and `The MCP service is not available`
(any other status, such as the 503 of a handler that refuses calls while
the service is taken down).

### Nginx::MCP.answer(status, code, message, data = nil, headers = nil) -> false

Answers the request with `status` and a JSON-RPC error, for a refusal that the
other methods do not have. `code` is an Integer, `message` a String, `data` a
value that goes into the error as JSON, and `headers` a Hash from the name of a
response header to its value, or to an Array of the values of several headers of
that name. The error has the `id` of the request that
`Nginx::MCP::Request.current` has read. Use a code of your own outside the
range from -32768 to -32000, or one of the constants of `Nginx::MCP`.

```ruby
Nginx::MCP.answer(403, Nginx::MCP::TOOL_NOT_ALLOWED, "The client has no tool profile")
```

### Nginx::MCP.reply(status, body, result, headers = nil)

Answers the request with `status` and `body`, the text of a JSON-RPC response,
as `application/json`. `result` is what `log_variables` assigns to
`PREFIXresult`: `"ok"`, or the code of an error as a String. `headers` is as in
`answer`.

### Nginx::MCP.sse_message(data, id) -> hash or nil

The JSON-RPC response with `id` in `data`, the text of an SSE stream: the first
event whose `data:` lines hold an object with that `id` and with `result` or
`error`. It skips the notifications before it, and returns `nil` for a stream
without the response.

### Nginx::MCP.canonical_json(value) -> string

The JSON of `value` with the keys of every object sorted.

# Nginx::Signature Module

Verifies tokens and signatures with public keys, with the OpenSSL that
nginx uses: a JWT, usually the access token of an authorization server
([Nginx::Signature::JWT](#nginxsignaturejwt)); the signature of a request
(RFC 9421, HTTP Message Signatures;
[Nginx::Signature::HTTPMessage](#nginxsignaturehttpmessage)), also that of a
crawler or an agent
([Nginx::Signature::WebBotAuth](#nginxsignaturewebbotauth)); and a signature
over bytes, for example that of a webhook
([Nginx::Signature::Keys#verify](#nginxsignaturekeysverifyalgorithm-signature-data-kid--nil---true)).
It runs in the worker, without a call to another service for each token. The
public keys come from a file
([Nginx::Signature::Keys](#nginxsignaturekeys)) or from the URL of the issuer
([Nginx::Signature::RemoteKeys](#nginxsignatureremotekeys)). Since v3.0.0. It
comes from `mrbgems/signature`, a gem in C and Ruby in the default build
([Default mrbgems](../reference/build.md#default-mrbgems)), needs OpenSSL
3.0 or later, and works in the HTTP and in the stream module, also in an
nginx without `--with-http_ssl_module`; `RemoteKeys` and a signed request are
for the HTTP module only. The guides are
[Verify access tokens in nginx](../guides/verify-tokens.md), for an MCP
gateway [Authorize MCP tools per tenant](../guides/mcp-tool-authorization.md),
and for crawlers and agents
[Tell signed agents apart](../guides/signed-agents.md).

```ruby
# mruby_init: read when nginx starts and when it reloads its configuration
$tokens = Nginx::Signature::JWT.new(
  Nginx::Signature::Keys.load("/etc/nginx/keys/issuer.jwks"),
  algorithms: ["RS256", "ES256"],
  issuer: "https://auth.example.com",
  audience: "https://api.example.com",
  type: "at+jwt")
```

```ruby
# an access handler
r = Nginx::Request.new
begin
  token = Nginx::Signature::JWT.bearer(r.headers_in["Authorization"])
  r.store["claims"] = $tokens.verify(token)
rescue Nginx::Signature::Unavailable => e
  Nginx.log Nginx::LOG_ERR, "token not checked: #{e.reason}"
  Nginx.return Nginx::HTTP_SERVICE_UNAVAILABLE
rescue Nginx::Signature::Error => e
  Nginx.log Nginx::LOG_INFO, "token refused: #{e.reason}"
  Nginx.return Nginx::HTTP_UNAUTHORIZED
end
```

Every `verify` returns when the signature and every rule hold, and raises
otherwise ([Failures](#failures-of-nginxsignature)). An exception that no
code rescues ends the request with 500, so a script that forgets the
`rescue` refuses the request. Make the objects once, in `mruby_init` or
`mruby_init_worker` (`mruby_stream_init` or `mruby_stream_init_worker` in
the stream module), and call only `verify` in a handler: `nginx -t` then
shows a mistake in the rules or the keys, and no request parses a key. All
servers of the `http` block share the global variables and the constants: give
the rules of each server a name of their own, or keep them in a Hash with a key
for each server, as the samples of the guides do.

The module creates no signature. It has no HMAC algorithm (`HS256`), no
`none` and no encrypted token (JWE).

## Nginx::Signature::Keys

A set of public keys: RSA of 2048 to 8192 bits, EC on P-256, P-384 and
P-521, and Ed25519.

### Nginx::Signature::Keys.load(path, kid: nil) -> keys

Reads the keys of a file. The formats are a JWK Set or one JWK in JSON (RFC
7517), and one public key in PEM (`BEGIN PUBLIC KEY`). `kid:` gives a key in
PEM its id; a JWK has its own. The worker, or the master in `mruby_init`,
waits for the disk.

A key of a JWK Set that cannot verify a signature here is left out, as RFC
7517 asks: an unknown `kty` or `crv`, a symmetric key (`oct`), `use` other
than `sig`, `key_ops` without `verify`, an `alg` that is not an algorithm of
the key's type, an RSA key of another size, a point that is not on its
curve, an Ed25519 key of small order (one of the few points for which anyone
can make a signature) or not in the form of RFC 8032, and a key with its
private part (`d`), which must not be in a set that is published. `x5c`,
`x5t`, `x5u` and `jku` are not read. A key in PEM has to pass the same checks
of its size and its point.

Raises `ArgumentError`, whose message starts with the path, when no key
remains, the text is not one of the formats, an object has the same name
twice, or the text is longer than 65536 bytes or has more than 64 keys. The
message has no part of the text. A file that cannot be opened raises the
exception of `File.open`.

### Nginx::Signature::Keys.new(text, kid: nil) -> keys

The same for the text of such a file in a String.

### Nginx::Signature::Keys#size, #kids

The number of the keys, and an Array of the ids of those that have one.

### Nginx::Signature::Keys#verify(algorithm, signature, data, kid = nil) -> true

Returns `true` when `signature` is a signature of the String `data` by a key
of the set, and raises otherwise. `algorithm` is one of the names of
`algorithms:` [below](#nginxsignaturejwtnewkeys-algorithms-issuer-audience-type-nil-leeway-60-max_size-8192---jwt).
`signature` holds the bytes of the form that JWS uses: 64 bytes for Ed25519,
`r` and `s` one after the other for ECDSA (64, 96 or 132 bytes, not DER),
the length of the modulus for RSA.

With `kid`, only the keys with that id are looked at. Exactly one of them
must fit the algorithm: the keys are never tried one after another. The
script checks the time and everything else that the data says. When the
sender signs several parts joined to one text, the script first checks the
form of the parts, so that the same text cannot be cut in another way.

```ruby
# A webhook whose sender signs "timestamp.body" with Ed25519 and sends the
# signature in base64 with its padding (=). The location has
# mruby_enable_read_request_body on, and client_body_buffer_size is at least
# the largest body that the sender may send.
r = Nginx::Request.new
body = r.body
time = r.headers_in["X-Example-Timestamp"].to_s
signature = r.headers_in["X-Example-Signature"].to_s.unpack("m")[0]
# Digits only: the signature covers the joined text and does not say where the
# time ends, so a part of the body could be moved into the time. And at most
# five minutes from now, so that a copy of the request is refused after that.
# The body is nil when nginx wrote it to a temporary file, because it is larger
# than client_body_buffer_size: without the check, "#{body}" would be empty and
# the signature of an empty body would do for it.
unless body && time =~ /\A[0-9]+\z/ && (Time.now.to_i - time.to_i).abs <= 300
  Nginx.return Nginx::HTTP_UNAUTHORIZED
  return
end
begin
  $hook_keys.verify "Ed25519", signature, "#{time}.#{body}"
rescue Nginx::Signature::Error
  Nginx.return Nginx::HTTP_UNAUTHORIZED
end
```

## Nginx::Signature::RemoteKeys

The JWK Set that an issuer publishes at a URL, which a location of nginx
fetches. It takes the place of a `Keys` in `JWT.new`, `HTTPMessage.new` and
`WebBotAuth.new`, or its `verify` is called directly. Only in `http {}`.

```nginx
http {
    mruby_shared_dict issuer_keys 256k;
    proxy_cache_path /var/cache/nginx/issuer_keys keys_zone=issuer_keys_cache:1m;

    mruby_init_code '
        $tokens = Nginx::Signature::JWT.new(
          Nginx::Signature::RemoteKeys.new("/_jwks", "issuer_keys"),
          algorithms: ["RS256", "ES256"],
          issuer: "https://auth.example.com",
          audience: "https://api.example.com",
          type: "at+jwt")
    ';

    server {
        # the jwks_uri of the issuer
        location = /_jwks {
            internal;
            proxy_pass https://auth.example.com/jwks.json;
            # instead of a proxy_set_header of http or server, such as Host $host, which
            # is a name of this server
            proxy_set_header Host $proxy_host;
            proxy_ssl_server_name on;
            proxy_ssl_name $proxy_host;
            proxy_ssl_verify on;
            proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;
            proxy_connect_timeout 2s;
            proxy_read_timeout 2s;
            proxy_next_upstream_timeout 3s;
            subrequest_output_buffer_size 64k;
            proxy_ignore_client_abort on;
            proxy_cache issuer_keys_cache;
            proxy_cache_valid 200 10s;
            # with the URL of proxy_pass: $uri is the name of this location, so two
            # issuers on one host would share a response without it
            proxy_cache_key "$proxy_host$uri https://auth.example.com/jwks.json";
            proxy_cache_use_stale off;
            proxy_buffering on;
            aio off;
            # with X-Accel-Redirect, the issuer could answer from a location of this
            # server, an internal one too, and without its allow, deny and access
            # handlers
            proxy_ignore_headers X-Accel-Redirect X-Accel-Expires X-Accel-Buffering Cache-Control Expires Set-Cookie Vary;
        }
    }
}
```

### Nginx::Signature::RemoteKeys.new(location, dict, max_age: 600, retry_after: 30, stale: 86400, wait: 2000, max_waiting: 64) -> remote_keys

| Argument | Type | What it does |
|---|---|---|
| `location` | String | The location whose response is the set. It has to be in every server whose handlers call `verify`. The set is stored under this name, so two sets in one dictionary need two names, also when they are in two servers |
| `dict` | String | The name of an [mruby_shared_dict](../directives/README.md#mruby_shared_dict). Give it 256k and no `evict`, and use it for nothing else |
| `max_age:` | Integer, seconds | A set older than this is fetched again |
| `retry_after:` | Integer, seconds | The time after a fetch, good or not, in which there is no other |
| `stale:` | Integer, seconds | How long after `max_age` the set stays in use while no new one can be fetched |
| `wait:` | Integer, milliseconds | How long a request that has no key for its token waits for the fetch of another request |
| `max_waiting:` | Integer | How many requests of all workers wait for one fetch. The next ones go on at once with what is there |

Raises `KeyError` when no `mruby_shared_dict` has the name, `ArgumentError`
for another argument that is not of its type or range, and `RuntimeError` in
the stream module. It fetches nothing: the first `verify` does.

### Nginx::Signature::RemoteKeys#verify(algorithm, signature, data, kid = nil) -> true

As [Keys#verify](#nginxsignaturekeysverifyalgorithm-signature-data-kid--nil---true),
with the keys of the set. Raises `Nginx::Signature::Unavailable` when there
is no set: the first fetch failed, or `max_age` and `stale` are over. The
formats and limits of the set are those of `Keys.load`.

**When the set is fetched.** One request of all workers fetches the set, with
[`Nginx::Async::HTTP.sub_request`](#nginxasynchttpsub_requestlocation-querynil-method-nil-body-nil-headers-nil),
and the worker serves other requests meanwhile. It is fetched

- when there is none, for example at the first request after a start. The
  other requests wait up to `wait` for it and then raise `Unavailable`;
- when it is older than `max_age`. The other requests go on with the old keys;
- when no key has the `kid` of the token, because the issuer may have added
  one. The other requests with a `kid` that no key has wait up to `wait`, and
  requests whose key is there do not. A token without a `kid` and a signature
  that does not verify fetch nothing. For a signed request, the `keyid` of the
  signature takes the place of the `kid`. For `WebBotAuth` it is the thumbprint
  of a key, and a key outside of its `nbf` and `exp` counts as one that is not
  there.

After a fetch there is no other for `retry_after`, so a client that sends
tokens with made-up ids causes one fetch in this time. It also means that a
token of a key that the issuer has just begun to use can get `Unverified` for
up to `retry_after` when the set was fetched right before. The workers share
the set and the fetches in the dictionary, which a reload of nginx keeps.

At most `max_waiting` requests wait for one fetch, so tokens with made-up ids that
arrive during it do not make nginx hold a request for each of them. A request
above this number goes on as one whose `wait` is over: without a set, `verify`
raises `Unavailable`, and for an id that no key has, `Unverified`. This also holds
for a token of a key that the issuer has just added, until the fetch has ended. A
request with two signatures can wait twice, and then counts twice. `limit_req`
and `limit_conn` bound the requests that wait only where nginx runs them before
the handler that calls `verify`: before an access or a content handler, and not
before a rewrite handler.

**When a fetch fails.** A status other than 200, a response without a key that
`Keys.load` would take and a response of another location leave the set of before
in use, until it is `max_age` and `stale` old. The error log has a line with the
location and the reason, for example
`Nginx::Signature::RemoteKeys: no new keys from /_jwks: the status is 502`.
nginx goes to another location for `X-Accel-Redirect` in the response, and for a
`try_files` or a `rewrite` of the location. The response of that location is not
used, whatever it is, and the line says that it `came from another location`.
The response of a fetch that took so long that a later one has already brought
a set is not used, and the log says so at the level `warn`.

**A key that the issuer withdraws** is accepted until a new set with a key that
can be used has been fetched, for `max_age` and `stale` at most. A response with
the status 200 that has no keys, only keys of types that are not supported, or
no set at all does not remove the keys of before. To drop them at once, restart
nginx, and not earlier than 15 seconds after the issuer has changed its set: the
cache of the location is on the disk and outlives a restart.

**When a client cancels its requests.** When the client of the request that
fetches cancels it over HTTP/2, or closes its HTTP/2 or HTTP/3 connection, nginx
runs no Ruby code of the request after the fetch. The set is not stored, and no
other request fetches until 5 seconds after the fetch began. Meanwhile the keys
of before stay in use, and without any, `verify` raises `Unavailable`.

Over HTTP/2, nginx still receives the response and puts it into the cache of the
location. The first request that comes 5 to 10 seconds after the fetch began gets
it from the cache at once, before its client can cancel it. A client that goes on
canceling HTTP/2 requests thus delays a new set by about 5 seconds, except in
these cases:

- No request comes in that time. The next fetch then goes to the issuer, and the
  client can cancel it again.
- The handler waits for something else before it calls `verify`
  (`Nginx::Async.sleep`, `sub_request`). The request can then be canceled before
  it fetches, and the cache does not help. Call `verify` first.
- The location has no cache, or not the directives below that keep it working.

Over HTTP/3, a client that closes its connection ends the fetch itself, so the
cache gets no response. A new set arrives when the request that fetches comes
from another client. With about 100 connections per second that were closed in
this way, this took 15 to more than 30 seconds.

In these cases and over HTTP/3, the client can keep a new set away for as long
as it goes on. The keys of before then stay in use until they are `max_age` and
`stale` old, and after that `verify` raises `Unavailable`. Where a withdrawn key
must not be accepted for so long, do not accept HTTP/3 in the servers whose
handlers call `verify`, or give a smaller `stale:`.

**The location.** With the directives above, the issuer gets nothing of the
client's request, neither a header nor the body nor its `Host`. Write all of them,
also those with the default value: a location takes over what `http` and `server`
set, for example `proxy_set_header Host $host`, or `proxy_buffering off` for
streams.

- `proxy_ssl_verify on`, `proxy_ssl_trusted_certificate` and
  `proxy_ssl_server_name on`: whoever can answer in the name of the issuer
  chooses the keys, and nginx does not check the certificate by default.
- `proxy_set_header Host $proxy_host` and `proxy_ssl_name $proxy_host`: the name
  in `proxy_pass`. A location without a `proxy_set_header` takes over those of
  `http` and `server`, and `$host` is a name of this server there, not one of the
  issuer. The issuer could answer such a name with an error, and then no request
  gets keys, or with the keys of another customer, which `verify` would use for
  every request. `proxy_ssl_verify` does not show it, because nginx checks the
  certificate for the name in `proxy_pass`. With one `proxy_set_header` in the
  location, it takes over none, so the issuer does not get a credential that the
  server sends to its own services either.
- `subrequest_output_buffer_size 64k`: the default is one memory page, 4k or
  8k. A larger response ends the request that fetches it without an answer,
  and the error log says `too big subrequest response`. The set of before
  stays in use for the others, and every 5 seconds another request fetches and
  ends in the same way.
- `proxy_ignore_client_abort on`: without it, nginx gives up the fetch when
  the client of the request that fetches closes its connection.
- `proxy_cache` with `proxy_cache_valid 200 10s`: nginx keeps the response for
  the next request, as described above. The time has to be longer than the 5
  seconds after which another request may fetch. With a `retry_after:` below 11,
  a fetch can get the same response again. nginx makes the directory of
  `proxy_cache_path`, but not the one above it.
- `proxy_cache_key` with the URL of `proxy_pass`: `$uri` is the name of the
  location and not the path at the issuer. Without the URL, two servers whose
  locations have the same name share one response when their issuers are on one
  host, such as two realms of an authorization server, also when each has a
  dictionary of its own: a server then refuses the tokens of its issuer and
  accepts those that the other issuer signs in its name. The same happens to two
  issuers behind one `upstream` when the key does not have their hosts (below). A
  key with a variable of the client's request, such as `$request_uri`, gives each
  URL a response of its own.
- `proxy_cache_use_stale off`: otherwise nginx can answer with an old response
  when the issuer fails. It would count as a new set, and `stale:` would not end
  its use.
- `proxy_buffering on` and `aio off`: without buffering, nginx caches nothing,
  and with `aio threads` a request waits for the cache and can be canceled
  meanwhile.
- `proxy_ignore_headers`: with `X-Accel-Redirect`, whoever answers for the issuer
  or the agent could send nginx to a location of this server, also an `internal`
  one. For a subrequest, nginx runs no `allow`, no `deny`, no `auth_basic` and no
  access handler there. `RemoteKeys` does not use the response, but the request to
  that location has run. With `X-Accel-Expires`, `Cache-Control` or
  `Expires`, the issuer would choose the time, and with `X-Accel-Buffering` it
  could turn the buffering off. nginx does not cache a response with
  `Set-Cookie`, which a load balancer may add, or with `Vary: *`.
- `proxy_connect_timeout`, `proxy_read_timeout` and
  `proxy_next_upstream_timeout`, so that a fetch ends within 5 seconds also when
  the name of the issuer has several addresses that do not answer. They are not
  a limit for the whole fetch: `proxy_read_timeout` is the time between two
  reads, so a response that arrives in small parts can take longer.

nginx resolves the name in `proxy_pass` when it starts and when it reloads its
configuration, and not again. When the addresses of the issuer change, reload
nginx, or name an `upstream` whose `server` has the parameter
[`resolve`](https://nginx.org/en/docs/http/ngx_http_upstream_module.html#resolve),
which also needs a `zone` and a `resolver`. `$proxy_host` is then the name of the
`upstream`: name it after the host of the issuer, or write that host in the place
of each `$proxy_host` of the location, in `proxy_ssl_name`,
`proxy_set_header Host` and `proxy_cache_key`. Two issuers behind one `upstream`
that tells them apart by the host can have the same URL, and would share one
response without their hosts in the key.

When you change the URL in `proxy_pass`, change it in `proxy_cache_key` too, and
give the location another name: the dictionary has the set of the earlier URL
under the name of the location, and a reload keeps it.

**Where `verify` can fetch.** The phase handlers can. An mruby_set handler,
the log handlers, the filters, the handler of the TLS handshake and a block
that a method in C calls (`gsub`) cannot run a subrequest: `verify` uses the
set that is there, and raises `Unavailable` when there is none. Call `verify`
in an access handler: nginx does not run the access handlers for the
subrequest that fetches the set, but it does run a server rewrite handler
and a rewrite handler of the `server` block, which would then wait for itself.

## Nginx::Signature::JWT

The rules for a token, in the compact form of a signed JWT (RFC 7519, RFC
7515).

### Nginx::Signature::JWT.bearer(value) -> string or nil

The token of the value of an `Authorization` header with the scheme
`Bearer`, in any case, or `nil`. `verify(nil)` raises with the reason
`:missing`, so the result goes to `verify` as it is.

### Nginx::Signature::JWT.new(keys, algorithms:, issuer:, audience:, type: nil, leeway: 60, max_size: 8192) -> jwt

| Argument | Type | What it does |
|---|---|---|
| `keys` | `Nginx::Signature::Keys` or `Nginx::Signature::RemoteKeys` | The keys of the issuer |
| `algorithms:` | Array of Strings, required | The values of `alg` that are accepted, compared byte for byte: `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256`, `ES384`, `ES512`, `Ed25519` and `EdDSA`. `EdDSA` is the older name of `Ed25519` (RFC 9864) and is accepted only with an Ed25519 key; list both when the issuer may use either |
| `issuer:` | String, Array of Strings or `:any`, required | `iss` is one of them. An Array is for one issuer with several names, not for several issuers (below) |
| `audience:` | String, Array of Strings or `:any`, required | `aud`, a String or an Array, holds one of them |
| `type:` | String | `typ`, compared without case and without the prefix `application/`: `"at+jwt"` for the access tokens of RFC 9068. Not checked when left out |
| `leeway:` | Integer, seconds | The difference of the clocks that `exp`, `nbf` and `iat` allow |
| `max_size:` | Integer, bytes | A longer token is refused before anything is decoded |

`algorithms:`, `issuer:` and `audience:` have no default. A gateway that
does not compare the audience accepts a token that was issued for another
service, so a configuration that does not want the check says `:any`.

**Several issuers.** Nothing ties a key of `keys` to a value of `issuer:`: a
token that any of the keys signed is accepted with any `iss` of the Array. So
give an Array only for one issuer that uses more than one name. For issuers
that do not trust each other, make a `Keys` or a `RemoteKeys` and a `JWT` for
each (RFC 8725, section 3.8). In one `JWT` with the keys of both, the first issuer could sign
a token that says it is from the second. A handler that accepts both asks the
second `JWT` when the first raises `Unverified`, which means that none of its
keys has the `kid` of the token. The first refuses a token without a `kid`,
or with a `kid` that both issuers use, as `Invalid`. `:any` with the keys of
several issuers has the same limit: `iss` in the claims does not show which
of them signed.

Raises `ArgumentError` for an argument that is missing or not of its type,
and for an algorithm that is not in the list, `none` and `HS256` included;
the message names the argument. Raises `NotImplementedError` for an
algorithm that the OpenSSL of the process does not provide, which its
configuration can decide (a FIPS provider).

### Nginx::Signature::JWT#verify(token) -> hash

Returns the claims, a Hash with String keys, or raises. In this order:

1. The token is at most `max_size` bytes, and three parts joined by two
   dots, the first two not empty.
2. The header is base64url as RFC 7515 defines it (no padding, no white
   space, no other character, and no bits after the last byte) and one JSON
   object. `alg` is one of `algorithms:`, `crit` is not there, `kid` is a
   String when it is there, and `typ` is that of `type:`. A key or a URL of a
   key in the header (`jwk`, `jku`, `x5c`, `x5u`) is not used.
3. The signature is base64url. With a `kid`, the key is one with that id;
   without, it is any key of the set. Exactly one of them fits the
   algorithm. A key without an id, for example one in PEM without `kid:`,
   verifies only a token without a `kid`.
4. The signature is good.
5. The payload is base64url and one JSON object. Then `exp` is there and not
   over; `nbf` and `iat`, when they are there, are not in the future; each of
   the three is a number. Last, `iss` and `aud` are compared byte for byte.

The JSON of the header and of the payload is refused when it is not UTF-8,
when an object has the same name twice, a name has U+0000 or a String half
of a surrogate pair, or when more than 32 arrays and objects are inside of
each other, so that a service behind nginx cannot read another value from
the same token. An Integer above the range of mruby becomes a Float.

## Nginx::Signature::HTTPMessage

The rules for a signed request (RFC 9421, HTTP Message Signatures). The
client sends the fields `Signature-Input`, which names what it signed, and
`Signature`.

```ruby
# mruby_init: the partners of this API sign their requests
$partners = Nginx::Signature::HTTPMessage.new(
  Nginx::Signature::Keys.load("/etc/nginx/keys/partners.jwks"),
  algorithms: ["ed25519"],
  authority: "api.example.com",
  components: ["@method", "@target-uri", "content-digest"],
  tag: "example-partner-api",
  max_age: 300)
```

```ruby
# an access handler; the location has mruby_enable_read_request_body on, because
# components: lists content-digest
r = Nginx::Request.new
begin
  partner = $partners.verify(r).keyid
rescue Nginx::Signature::Error => e
  Nginx.log Nginx::LOG_INFO, "request refused: #{e.reason}"
end
# nil: the request is refused, or its key has no id
if partner
  r.store["partner"] = partner
else
  Nginx.return Nginx::HTTP_FORBIDDEN
end
```

### Nginx::Signature::HTTPMessage.new(keys, algorithms:, authority:, components:, tag:, max_age:, leeway: 10, scheme: nil) -> message

| Argument | Type | What it does |
|---|---|---|
| `keys` | `Nginx::Signature::Keys` or `Nginx::Signature::RemoteKeys` | The keys of the clients. `keyid` of the signature is the `kid` of the key |
| `algorithms:` | Array of Strings, required | The algorithms that are accepted, by their names in RFC 9421: `ed25519`, `ecdsa-p256-sha256`, `ecdsa-p384-sha384`, `rsa-pss-sha512` and `rsa-v1_5-sha256` |
| `authority:` | String, Array of Strings or `:any`, required | The names under which clients reach this server, with the port when it is not the default one of the scheme: `"api.example.com"`, `"api.example.com:8443"` |
| `components:` | Array of Strings, required | What a signature must cover at least: names of header fields in lower case, `@method`, `@target-uri`, `@authority`, `@scheme`, `@request-target`, `@path` and `@query`. `[]` asks for nothing but the authority |
| `tag:` | String, required | The parameter `tag` of the signature, which names the application |
| `max_age:` | Integer, seconds, required | How long after its `created` a signature is accepted. An earlier `expires` ends it earlier |
| `leeway:` | Integer, seconds | The difference of the clocks that `created` and `expires` allow |
| `scheme:` | `"https"` or `"http"` | The scheme that the client used, when TLS ends in front of this nginx. The scheme of the connection when left out |

A required argument has no default, so that a check that is left out shows in
the configuration. `authority:` matters even when every client is honest: a
signature that covers only `@authority` is good for any request to that name.
A server that receives such a request can send it on to this one with its own
name in `Host`, and nginx serves it from the default server of the port. The
list refuses that request.

`:any` compares the name with nothing, so a request that was signed for
another server is accepted. A signature then need not cover a name at all
unless `components:` lists `@authority` or `@target-uri`: with `[]`, one that
covers nothing is accepted, and whoever has seen it can put it on any request.

`@target-uri` covers `@scheme`, `@authority`, `@path` and `@query` as well.
Unless `authority:` is `:any`, a signature must cover `@authority` or
`@target-uri`.

Raises `ArgumentError`, `NotImplementedError` and `TypeError` as
[Nginx::Signature::JWT.new](#nginxsignaturejwtnewkeys-algorithms-issuer-audience-type-nil-leeway-60-max_size-8192---jwt)
does, and `RuntimeError` in the stream module.

### Nginx::Signature::HTTPMessage#verify(request) -> verified

Returns an [Nginx::Signature::Verified](#nginxsignatureverified), or raises.
`request` is an `Nginx::Request`.

A request can have several signatures. Those with the `tag` of the rules are
candidates, and the first two of them are verified; the first good one is
returned. When none is good, `verify` raises the first `Invalid`, and the first
of the other errors only when none is `Invalid`: a signature that is wrong is
not hidden by one before it that cannot be judged. For each candidate, in this
order:

1. The fields are Dictionaries of Structured Fields (RFC 9651) of at most 8192
   bytes, with at most 32 members, 32 components in a signature and 16
   parameters. The signature has `created`, and no component twice.
2. `created` is not in the future and not more than `max_age` seconds ago,
   and `expires` is not over.
3. It covers what `components:` lists, and everything that it covers is in
   the request.
4. The authority of the request is one of `authority:`.
5. `alg`, when it is there, is one of `algorithms:`. With a `keyid`, the key
   is one with that id; without, any key of the set. Exactly one key and one
   algorithm fit. `keyid` of the result is the id of that key in both cases.
6. The signature is good.
7. When `components:` lists `content-digest`: `Content-Digest` (RFC 9530) has
   a `sha-256` or a `sha-512`, and those that it has are the digests of the
   body.

The values that the signature covers are those that nginx received, and not
`uri` or `args`, which nginx decodes and a rewrite changes. A header field is
its value in the request without the white space around it, and the lines of a
field that comes several times are joined by a comma and a space. So verify in
a rewrite or an access handler, before a script changes a request header or
the method, and not behind an `error_page`, which changes the method to `GET`.
A field that nginx drops ([ignore_invalid_headers](https://nginx.org/en/docs/http/ngx_http_core_module.html#ignore_invalid_headers))
is not in the request.

**What is signed.** Only what `components` of the result lists. A header that
is not in the list can be changed by anyone between the client and nginx, so
name the fields that a decision uses in `components:`. A signature that covers
`content-digest` says nothing about the body unless `components:` lists it
too: only then is the body compared.

In HTTP/1.1, the request line can have a whole URI
(`GET http://api.example.com/a HTTP/1.1`). The authority is then that of the
URI, as it is for `$host` of nginx, and `Host` can have another name, which the
signature does not cover. Send `$host` or a fixed name to the upstream
(`proxy_set_header Host $host;`), and not `$http_host`.

**The body.** With `content-digest` in `components:`, the location needs
[mruby_enable_read_request_body](../directives/README.md#mruby_enable_read_request_body)
`on`; without it, `verify` raises `RuntimeError`. A body that nginx wrote to a
temporary file is refused with `:too_large`, because reading the file would
block the worker: set `client_body_buffer_size` to the largest body that the
location accepts.

nginx does not keep a body that it passes on while it arrives
(`proxy_request_buffering off`, the same directive for FastCGI, uwsgi and SCGI,
and `grpc_pass`), or that it throws away, for example because it is larger than
`client_max_body_size`. `verify` then raises `RuntimeError`, also when the
signature is good. This concerns filters and log handlers, and every handler of
a location that nginx goes to after that, by `error_page` or by
`X-Accel-Redirect`.

**The same request twice.** A signature can be sent again until it expires. To
refuse the second one, ask the clients for a `nonce` and keep it, after
`verify`, so that only signed requests fill the dictionary:

```ruby
# nginx.conf: mruby_shared_dict nonces 4m; without evict, so that incr raises
# and the request ends with 500 when the dictionary is full
begin
  s = $partners.verify(Nginx::Request.new)
  # 320 is max_age and twice leeway
  first = s.nonce && Nginx::SharedDict["nonces"].incr("#{s.keyid} #{s.nonce}", 1, 320) == 1
rescue Nginx::Signature::Error => e
  Nginx.log Nginx::LOG_INFO, "request refused: #{e.reason}"
end
Nginx.return Nginx::HTTP_FORBIDDEN unless first
```

A nonce of 88 characters with a short `keyid` takes 256 bytes of the
dictionary. So 1m holds about 4000 of them, which is 12 requests in a second
for 320 seconds. When it is full, good requests end with 500 as well: choose
the size for the most requests that you expect.

**What is not supported.** `@query-param`, and the parameters `sf`, `bs` and
`tr` of a component: `verify` of a signature that covers one of them raises
`Unverified` with `:unsupported`. `hmac-sha256`, which needs a secret that both
sides have, is not one of the algorithms. The module verifies no response and
signs nothing.

## Nginx::Signature::Verified

What `verify` of a signed request returns.

| Method | Value |
|---|---|
| `label` | The label of the signature in the two fields. It has no meaning |
| `keyid` | The id of the key that verified the signature, also when the signature has no `keyid`: the `kid` of the key, or `nil` when it has none. For `WebBotAuth`, the thumbprint of the key. A handler that tells the clients apart by it refuses `nil` |
| `algorithm` | The name of the algorithm in RFC 9421 |
| `created`, `expires` | The times in seconds, Integers; `expires` may be `nil` |
| `nonce` | The parameter `nonce`, or `nil` |
| `tag` | The parameter `tag` |
| `components` | What the signature covers, an Array of Strings: `["@method", "@target-uri"]`. The member `a` of the field `x-b` is `x-b;key="a"` |
| `agent` | The URL of the agent for `WebBotAuth`, and `nil` for `HTTPMessage` |

## Nginx::Signature::WebBotAuth

The rules for the request of a crawler or an agent that signs as the draft of
Web Bot Auth says. The class follows revision
[-01](https://www.ietf.org/archive/id/draft-ietf-webbotauth-httpsig-protocol-01.html)
of 2026-10-29. Until the draft is an RFC, the class follows its later
revisions, also in a minor release of v3.

```nginx
mruby_variable $agent "";

mruby_init_code '
    $agents = Nginx::Signature::WebBotAuth.new(
      { "https://agent.example" => Nginx::Signature::Keys.load("/etc/nginx/keys/agent.jwks") },
      authority: "www.example.com")
';

# one limit for the clients without a good signature, by their address, and
# one for each agent: limit_req counts no request whose key is empty
map $agent $unsigned_client {
    default "";
    ""      $binary_remote_addr;
}
limit_req_zone $unsigned_client zone=unsigned:1m rate=2r/s;
limit_req_zone $agent           zone=agents:1m   rate=20r/s;

server {
    listen 443 ssl;
    server_name www.example.com;
    ssl_certificate     /etc/nginx/tls/server.pem;
    ssl_certificate_key /etc/nginx/tls/server.key;

    location / {
        mruby_rewrite_handler /etc/nginx/ruby/identify_agent.rb cache;
        limit_req zone=unsigned burst=5;
        limit_req zone=agents burst=20;
        proxy_pass http://127.0.0.1:8080;
    }
}
```

```ruby
# /etc/nginx/ruby/identify_agent.rb
r = Nginx::Request.new
if r.headers_in["Signature-Input"]
  begin
    Nginx::Var.new.set "agent", $agents.verify(r).agent
  rescue Nginx::Signature::Invalid => e
    Nginx.log Nginx::LOG_INFO, "agent signature refused: #{e.reason}"
    Nginx.return Nginx::HTTP_FORBIDDEN unless e.reason == :missing
  rescue Nginx::Signature::Error
    # An agent or a key that is not known here. The request goes on as one
    # without a signature.
  end
end
```

Take signed requests over TLS only, as the draft recommends: whoever reads a
signature on its way can send it again until it expires.

The verification chooses the limit, so it runs before `limit_req`, and a
request that the handler refuses counts for neither limit. Each bad signature
costs one or two verifications. To bound them, count the refusals of each
address in a shared dictionary. Above a limit, verify nothing for the address and
treat its requests as unsigned. The guide
[Tell signed agents apart](../guides/signed-agents.md) has that handler, and
fetches the keys from the URL of the agent.

### Nginx::Signature::WebBotAuth.new(agents, authority:, algorithms: ["ed25519"], components: ["@authority"], max_age: 86400, leeway: 10, scheme: nil) -> agents

`agents` is a Hash from the URL of an agent, as the agent writes it in
`Signature-Agent`, to its `Keys` or `RemoteKeys`. The operator lists the agents:
the class does not fetch keys from a URL that a request names. The other
arguments are those of
[Nginx::Signature::HTTPMessage.new](#nginxsignaturehttpmessagenewkeys-algorithms-authority-components-tag-max_age-leeway-10-scheme-nil---message),
and the tag is `web-bot-auth`.

`verify` is that of
[Nginx::Signature::HTTPMessage](#nginxsignaturehttpmessageverifyrequest---verified)
with these rules besides:

- The signature has `expires` and `keyid`. `keyid` is the thumbprint (RFC
  7638, SHA-256) of the key, which `Keys` computes from the key itself; the
  `kid` in the file does not count.
- It covers the member of `Signature-Agent` with its own label
  (`"signature-agent";key="sig1"` for the signature `sig1`). The older form of
  the field, one String, is accepted when the signature covers the field. A
  proxy that gives the signature another label, which RFC 9421 allows, makes it
  one that is refused with `:coverage`.
- The URL in `Signature-Agent` is one of `agents`, compared byte for byte: a `/`
  at the end makes it another URL. It is the URL of the key directory, usually
  `https://agent.example/.well-known/http-message-signatures-directory`, and
  some agents write only `https://agent.example`. A signature of another agent is
  `Unverified`, whatever its `alg` says.
- The key is looked up among the keys of that agent only, so that an agent
  cannot sign in the name of another one.
- A key with `nbf` or `exp` in its JWK is used only between these times, with
  `leeway`. The keys that RFC 9421 publishes with their private part for
  tests are refused.

A signature of `@authority` alone, which `components:` asks for by default as
the draft does, is good for every URL and method of the server until it
expires, also for anyone else who has read it. Use it to choose the limit of
a client, and not to give access to data. An agent that signs more can be
asked for more, for example `["@authority", "@method", "@path"]`.

## Failures of Nginx::Signature

```
Nginx::Signature::Error < StandardError   # reason -> symbol
  Nginx::Signature::Invalid               # the token or signature is refused
  Nginx::Signature::Unverified            # what is known here cannot judge it
  Nginx::Signature::Unavailable           # there are no keys
```

| Class | `reason` | When |
|---|---|---|
| `Invalid` | `:missing` | `verify(nil)`: the request has no token |
| | `:too_large` | The token is longer than `max_size` |
| | `:malformed` | A part of the token does not have the form of steps 1 to 3 and 5, `kid` is not a String, `exp` is missing, or `exp`, `nbf` or `iat` is not a number |
| | `:encrypted` | The token has the five parts of an encrypted one (JWE) |
| | `:algorithm` | `alg` is missing or not one of `algorithms:` |
| | `:critical` | The header has `crit` |
| | `:type` | `typ` is missing or not that of `type:` |
| | `:key` | The key with this `kid` is not for the algorithm, or more than one key fits |
| | `:signature` | The signature does not verify |
| | `:expired` | `exp` is over |
| | `:not_yet_valid` | `nbf` or `iat` is in the future |
| | `:issuer` | `iss` is missing or not one of `issuer:` |
| | `:audience` | `aud` is missing or holds none of `audience:` |
| `Unverified` | `:unknown_key` | No key has the `kid` of the token |
| `Unavailable` | `:no_keys` | `RemoteKeys` has no set: it could not be fetched, or not in this handler |

`Keys` has its keys in memory and never raises `Unavailable`. For an access
token, every failure means no access. Answer 401 to `Invalid` and `Unverified`,
and 503 to `Unavailable`, which says nothing about the token: a client that
gets 401 would ask for a new token, which cannot be verified either.

For a signed request:

| Class | `reason` | When |
|---|---|---|
| `Invalid` | `:missing` | The request has no signature with the tag |
| | `:malformed` | `Signature-Input`, `Signature` or a Dictionary that a component names is not one, the label has no signature, a component comes twice, `created` is missing (for `WebBotAuth` also `expires` or `keyid`), or a parameter is not of its type |
| | `:too_large` | A field has more bytes, members, components or parameters than step 1 allows, or the body is in a temporary file |
| | `:not_yet_valid` | `created` is in the future |
| | `:expired` | `created` is more than `max_age` seconds ago, or `expires` is over |
| | `:coverage` | The signature does not cover what it must, or it covers a field that the request does not have or a component of a response (`@status`, `req`) |
| | `:authority` | The request is for a name that is not one of `authority:` |
| | `:algorithm` | `alg` is not one of `algorithms:`, or the signature has none and several of them fit the key |
| | `:key` | The key with this `keyid` is not for the algorithm, more than one key fits, or, for `WebBotAuth`, the key is one that RFC 9421 publishes |
| | `:signature` | The signature does not verify |
| | `:digest` | `Content-Digest` has no digest that is known here, or one that is not of the body |
| `Unverified` | `:unknown_key` | No key has the `keyid`; for `WebBotAuth` also when the key is outside of its `nbf` and `exp` |
| | `:unknown_agent` | The agent is not one of `agents` |
| | `:unsupported` | The signature covers a component that this module does not support |
| `Unavailable` | `:no_keys` | As above, for `RemoteKeys` |

A request that has to be signed is refused for every failure. Where a signature
is optional, as for the agents above, `Invalid` is a reason to refuse the
request. `Unverified` and `Unavailable` are none: the signature may be good.

A wrong use raises other exceptions: a token or a text that is not a String
raises `TypeError`, an unknown algorithm in `Keys#verify` `ArgumentError`,
and a verification that OpenSSL cannot start `RuntimeError`. `verify` of a
signed request raises `RuntimeError` in a subrequest, which has a URI that
nobody signed, when the body is needed and was not read or not kept, and in a
log handler for a request that nginx ended early (the client closed the
connection), whose target nginx does not keep.

**What a script may log.** The message of an exception is the reason in
words. It never has a part of the token, the claims, the signature, a header,
the `kid` or `keyid` of the client or the text of an OpenSSL error, so `reason` and
`message` may go to a log, and so may `kids`, the ids of the operator's own
keys. Do not log the token: whoever reads the log could use it until it
expires. The claims can hold personal data; log the ones that are needed.
nginx itself writes the headers of a request, `Authorization` included, to
the error log at the level `debug` when it is built with `--with-debug`. For a
signed request, log the `agent` and the ids of your own keys, and neither the
fields of the signature nor the nonce. Do
not send the reason to the client, which needs only that the token is
invalid (RFC 6750).

**The time of a verification.** It is computation: the worker serves nothing
else meanwhile. ngx_mruby has not measured these times. Published results of
`openssl speed` for one core, of processors that their authors do not name,
give the order of magnitude:

| Algorithm | [OpenSSL 3.3.2](https://gist.github.com/calvinbui/4d135393004e43a4d67a16869c7dd10d), x86-64 | [OpenSSL 1.1.1f](https://www.feistyduck.com/library/openssl-cookbook/online/openssl-command-line/performance.html), x86-64 |
|---|---|---|
| RSA 2048 | 21 µs | 45 µs |
| RSA 4096 | 68 µs | - |
| ECDSA P-256 | 80 µs | 152 µs |
| ECDSA P-384 | 817 µs | - |
| ECDSA P-521 | 799 µs | - |
| Ed25519 | 147 µs | - |

At 100 µs, 1000 verifications in a second take a tenth of the time of a
worker. Prefer RS256, ES256 or Ed25519 where you choose the algorithm, and
run `openssl speed rsa2048 ecdsap256 ed25519` on your machine for numbers of
your own. A client can send tokens with a bad signature on purpose; each
costs at most one verification, a signed request at most two, and `limit_req`
bounds the requests of a client before an access handler runs. In the
configuration of [Nginx::Signature::WebBotAuth](#nginxsignaturewebbotauth) the
verification chooses the limit and so runs before it, and the handler has to
bound the bad signatures itself.

The module keeps no result. When a profile says that the verification is the
main cost, a script can keep the claims of good tokens in a shared dictionary:
the SHA-256 of the token as the key, the claims as JSON as the value, and a
time to live of at most 60 seconds and at most the rest of the token's life.
A token in it stays accepted for that time after its key was withdrawn.

# Nginx::Async Class

## Instance Methods

### Nginx::Async#sleep(msec)

Sleeps in non-blocking way.
It's currently supported in the set, post_read, server rewrite, rewrite, access and content handlers.
nginx applies `limit_conn` and `limit_req` after the rewrite phase and before the access phase. While a handler that runs before them (`mruby_set`, post-read, server rewrite or rewrite) waits here, `limit_conn` does not count the request, and `limit_req` rejects it only after the wait. To limit how many requests of a client wait, wait in an access or content handler and set `limit_conn` for its location.
When the sleep ends, nginx calls the handler again, which goes on with the code after the sleep, and the phase of the handler handles its result as for a handler that did not wait (since v3.0.0).
An access handler without a result then goes on with the next access handler under `satisfy all` and allows the request under `satisfy any`; a 401 or 403 under `satisfy any` lets nginx try the next access handler; a post_read handler without a result goes on with the next phase.
While the handler waits, nginx does not run its code again.
When the client of an HTTP/1.x request closes the connection during the sleep, the code still goes on after it, because nginx does not read from the client while the handlers run.
The request keeps its connection, one of the `worker_connections`, until then, so a client that sends requests and closes at once can use them up; `limit_conn` counts such a request until the sleep ends (see [Limit the requests that wait](../concepts/async.md#limit-the-requests-that-wait)).
When nginx ends the request during the sleep, for example when `worker_shutdown_timeout` expires in a worker that shuts down, the code after the sleep does not run, `ensure` clauses included; see [Waiting without blocking](../concepts/async.md).
On v2 the timer ended the handler with the rules of the content phase: an access or post_read handler without a result answered and then closed the connection, and a 401 or 403 under `satisfy any` ended the request (see [the release notes of v3.0.0](../releases/v3.0.0.md#an-access-or-post_read-handler-that-waits-in-nginxasyncsleep-ends-as-without-the-wait-715)).
An `mruby_set*` handler that sleeps sets its variable when the code returns, and the request goes on, as described under [mruby_set](../directives/README.md#mruby_set-and-mruby_set_code).
In a content handler (`mruby_content_handler*`) nginx waits for the handler since v2.7.3: the code after the sleep runs, and the request gets the response that the handler writes or the status that it returns. Up to v2.7.2 the request ended at the sleep without a response (see "Known limitations" in [the v2.7.1 release notes](../releases/v2.7.1.md#known-limitations)).
A handler of the location that `Nginx.redirect` sends the request to can sleep like any handler, since v3.0.0: the redirect takes effect when the calling handler ends (see [Nginx.redirect](#nginxredirecturl_or_internal_location-http_statusnginxhttp_moved_temporarily)). On v2 a content handler there ended the request at the sleep.
After the sleep, a content handler can wait for `Nginx::Async::HTTP.sub_request` as well (since v3.0.0; v2.7.3 raises a `RuntimeError` there).
In a block that a method written in C calls, such as the block of `String#gsub` or `Array#sort`, the handler cannot wait: the timer is armed, and then `Fiber.yield` raises `FiberError`. The sleep then deletes its timer, and `Nginx::Async::HTTP.sub_request` leaves its subrequest running to its end without waiting for it, before the exception leaves the method (nginx makes no body for its answer, and the body filters of its location do not run; the response of the request does not wait for that subrequest either, but the next request of the connection does; with HTTP/1.x, when a request body that no handler has read is not complete at the response, nginx closes the connection after the subrequest instead), so a handler that rescues it and waits again waits until that wait is over, and a `Fiber.yield` that the handler calls itself afterwards is handled as one without that wait (since v3.0.0). Call these methods outside such a block, or in one that can wait: for `sort`, use `sort_by` and wait in its block.
A rewrite or access handler that returns `Nginx::DECLINED` after the sleep lets the request go on to the next phase as without the sleep, and a later mruby handler that sets no status does not answer 500 (since v3.0.0 and v2.7.5; up to v2.7.4 the request went on with the status 500, see [the v2.7.5 release notes](../releases/v2.7.5.md)).
In a log handler (`mruby_log_handler`, `mruby_log_handler_code`) and in the
output filters (`mruby_output_header_filter*`, `mruby_output_body_filter*`),
nginx cannot resume a handler that waits, so it raises a `RuntimeError` (since v2.7.1; in v2.7.0 a sleep in a log handler could crash the worker, and a sleep in a filter stopped the filter there and sent the response unfiltered).
If the handler raises an exception after the call returns, the request gets 500 and the output of `Nginx.rputs` is not sent, unless the response was already started, for example by the location that `Nginx.redirect` ran.
Then the 500 is not sent either.
This holds since v2.7.1; in v2.7.0 the client got no response, the output of `Nginx.rputs` with status 200, or the status that the handler had set before the exception.

```ruby
Nginx::Async.sleep 3000    # Sleep 3000 millisec
```

# Nginx::Async::HTTP Class

## Instance Methods

### Nginx::Async::HTTP#sub_request(location, query=nil, method: nil, body: nil, headers: nil)

Sends a sub request in non-blocking way, waits for its end, and returns its response, an `Nginx::Async::HTTP::Response` with the same status, headers and body as `Nginx::Async::HTTP.last_response` (since v3.0.0; v2 returns `nil`). The location must be a String; a non-String raises `TypeError`. Without the options `method:`, `body:` and `headers:`, the subrequest is a GET with the client's request headers that carries no request body and no Content-Length, whatever the client sent, so an upstream that the subrequest's location proxies to receives neither (since v3.0.0). With one of them, it is the request that the call states; see [the options](#the-options-of-sub_request) below.
A query given as a String that contains a CR, an LF or a NUL raises `ArgumentError` (since v3.0.0); a query given as a Hash is URL-encoded.
A location that contains a NUL raises `ArgumentError` (since v3.0.0), and no subrequest is made.
Check a value of the client before it becomes a part of the location: see [Paths built from a value of the client](#paths-built-from-a-value-of-the-client).
It's supported in the post_read, server rewrite, rewrite, access and content handlers. In an `mruby_set*` handler it raises a `RuntimeError`, because nginx does not wait for a subrequest there, and the request gets 500 when an exception then ends the code: call it in a rewrite or access handler and set the variable with [Nginx::Var#set](#nginxvarsetname-value) (since v3.0.0; on v2 the request went on without waiting for the variable).
nginx applies `limit_conn` and `limit_req` after the rewrite phase and before the access phase, and once for a request together with its subrequests. How they bound a wait for a subrequest depends on the handler:

- In an access or content handler, nginx has already applied the limit of the request, and rejects the requests over it before the handler runs.
- In a post_read, server rewrite or rewrite handler, a limit that only the location of the request has does not bound the wait, as with [Nginx::Async#sleep](#nginxasyncsleepmsec). A limit of the location of the subrequest, its own or that of the `server` or `http` block, applies to the subrequest, and no longer to the request itself. The request goes on after a rejected subrequest; to reject it too, call `Nginx.return` with the status of `Nginx::Async::HTTP.last_response`.

nginx does not run the access checks of the location in the subrequest, so do not take the location from client input (see [mruby_access_handler](../directives/README.md#mruby_access_handler-and-mruby_access_handler_code)).
When the subrequest ends, nginx calls the handler again, which goes on with the code after the call, and the phase of the handler handles its result as for a handler that did not wait, as after [Nginx::Async#sleep](#nginxasyncsleepmsec); the code of the handler runs once.
In a location to which the `mirror` directive sends a copy of a request, the copy ends when its handlers have ended, and nginx then answers the next request on the connection of the client (since v3.0.0-rc.5). nginx runs no post_read and no access handler for such a copy, as for any subrequest.
A content handler can wait for it also after `Nginx::Async.sleep` (since v3.0.0; v2.7.3 raises a `RuntimeError` there, because nginx would not finish the request after the subrequest).
Like `Nginx::Async.sleep`, it raises a `RuntimeError` in a log handler and in
the output filters (since v2.7.1; v2.7.0 started the subrequest there).
If the handler raises an exception after the call returns, the request gets 500 and the output of `Nginx.rputs` is not sent, unless the response was already started, for example by the location that `Nginx.redirect` ran.
Then the 500 is not sent either.
This holds since v2.7.1, as for `Nginx::Async.sleep`.

The body of the response is the whole body that the location of the subrequest sends, after the output body filters of that location (`mruby_output_body_filter`, `sub_filter` or `gunzip`, for example), also when it is a `proxy_pass` with `proxy_buffering` on or off (since v3.0.0 and v2.8.2).
nginx copies the body into one buffer of `subrequest_output_buffer_size`, which the location of the subrequest sets, and which is one memory page of the system by default.
When the response is larger than that buffer, nginx logs `too big subrequest response` at level `error` and ends the request: the code after the call does not run, and the client gets no response.
Raise `subrequest_output_buffer_size` in the location of the subrequest for larger responses.
In v2.8.1 and earlier, and in v3.0.0-rc.3 and earlier, the body of a subrequest with an upstream was only what nginx had read from the upstream last: with `proxy_buffering off`, the last part of a body that arrived in more than one read, or nothing when the upstream sent no `Content-Length`; with `proxy_buffering on`, a body larger than `proxy_buffer_size` came cut; and the body did not go through the output body filters of the location.

```ruby
res = Nginx::Async::HTTP.sub_request "/example", "q1=foo&q2=bar" # Send a sub request with the parameters, and get its response

res = Nginx::Async::HTTP.last_response                     # The same response, also on v2

Nginx.rputs res.body                                       #=> "hello world"
Nginx.rputs res.headers                                    #=> {"Date" => "Thu, 29 Nov 2018 07:55:22 GMT", ...}
Nginx.rputs res.status                                     #=> 200
```

The query is a String, or a Hash that `Nginx::Utils.encode_parameters` turns into one:

```ruby
Nginx::Async::HTTP.sub_request "/example", { "q1" => "foo", "q2" => "a b" }   # q1=foo&q2=a%20b
```

#### The options of sub_request

Since v3.0.0-rc.5, a call can give the subrequest a method, a body and headers, for example to call an HTTP API through a location whose `proxy_pass` names it.
The guide [Call an HTTP API from a handler](../guides/http-api.md) has a sample.

```ruby
res = Nginx::Async::HTTP.sub_request "/_introspect",
        method: "POST",
        body: Nginx::Utils.encode_parameters({ "token" => token }),
        headers: { "Content-Type" => "application/x-www-form-urlencoded",
                   "Authorization" => "Basic #{credentials}" }

Nginx::Async::HTTP.sub_request "/_ledger", "tenant=#{tenant}",
  method: "PUT", body: JSON.generate(usage), headers: { "Content-Type" => "application/json" }
```

| Option | Type | When omitted | What it does |
|---|---|---|---|
| `method:` | String | `"GET"` | The method of the subrequest: `GET`, `HEAD`, `POST`, `PUT`, `DELETE`, `OPTIONS`, `PATCH`, `MKCOL`, `COPY`, `MOVE`, `PROPFIND`, `PROPPATCH`, `LOCK` or `UNLOCK`, in capitals. |
| `body:` | String | no body | The request body, sent with its `Content-Length`. A `POST`, `PUT` or `PATCH` without a body has `Content-Length: 0`, and the other methods have no `Content-Length`. |
| `headers:` | Hash | no header | The request headers. A key is a String or a Symbol. A value is a String, an Array of Strings (one header line for each), or `nil` (no line). |

A call with at least one option states the whole request: the subrequest has the method, the body and the headers of the call, and no header and no body of the client's request, also when the option that is given is only one of the three.
To pass a header of the client on, read it: `"X-Request-Id" => r.headers_in["X-Request-Id"]`, which adds nothing when the client did not send it.
The body is copied once into the memory of the request, which nginx frees when the request ends.
The response is as without options; that of a `HEAD` has the status and the headers, and an empty body.

A Hash in the place of the query is the options when it has the key `:method`, `:body` or `:headers`, and the query otherwise, also without braces (`sub_request "/x", q1: "foo"`).
Give a query parameter with one of these names as a String key or in a query String: `{ "method" => "x" }`.

A mistake raises before the subrequest starts, so that nothing is sent:

- `ArgumentError` for a method outside the list, for a header name that is empty or not a token of [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110#section-5.6.2), for a header value with a control character other than the horizontal tab (a CR, an LF and a NUL among them), for the headers `Content-Length` and `Transfer-Encoding`, which `body:` decides, also with `_` for `-`, for a `Host` that nginx would refuse in a request (a value that is not one host, with or without a port, or more than one value), for an option with another name, and for options that are not a Hash. The message names the header and never holds its value, which can be a credential.
- `TypeError` for a method or a body that is not a String, for headers that are not a Hash, and for a header name or value of another type than those of the table.

A subrequest whose service cannot be reached or does not answer in time raises nothing: `status` is the status that nginx ended it with, for example 502 or 504, and the body is empty.

The location of the subrequest is a location like any other, and its directives apply to the request, except its access checks (`allow`, `deny`, `auth_basic`, `mruby_access_handler` and the like):

- `proxy_pass` sends the method, the headers and the body of the call. By default the proxy module sets `Host` to the name in `proxy_pass` and `Connection` itself, and leaves out `Keep-Alive`, `TE`, `Expect` and `Upgrade` (nginx 1.31.11 also `Proxy-Connection`, which nginx 1.30.9 sends): set another `Host` with `proxy_set_header Host`, not in `headers:`. A location without a `proxy_set_header` takes over those of the `server` and `http` blocks, such as `proxy_set_header Host $host`: write `proxy_set_header Host $proxy_host` in the location of another service. In a call without options, `$host` is the name in the client's request, so the client would choose the name that the service is asked for. `proxy_method`, `proxy_set_header`, `proxy_set_body`, `proxy_pass_request_headers off` and `proxy_pass_request_body off` replace or drop what the call gives. In a location with an mruby body filter, its own or an inherited one, the service does not get a `Range` of `headers:`, and the call returns the whole body that the filter made ([mruby_output_body_filter](../directives/README.md#mruby_output_body_filter-mruby_output_body_filter_code-mruby_output_header_filter-and-mruby_output_header_filter_code)); to get a part, call a location without a body filter.
- nginx follows `X-Accel-Redirect` in the response of a service to another location of the same `server` block, also to an `internal` one, and runs no `allow`, no `deny`, no `auth_basic` and no access handler there for a subrequest: write `proxy_ignore_headers X-Accel-Redirect;` in the location of every service that is not meant to choose one. In a location with `fastcgi_pass`, `uwsgi_pass`, `scgi_pass` or `grpc_pass`, that directive has no effect: write `fastcgi_ignore_headers`, `uwsgi_ignore_headers`, `scgi_ignore_headers` or `grpc_ignore_headers` there. The other headers that `proxy_ignore_headers` takes change only how nginx delivers and caches the response.
- `client_max_body_size` of that location (1m by default) applies to `body:`: a larger body ends the subrequest with 413.
- `$request_method` is the method of the client's request in a subrequest as well, also in the parameters that `fastcgi_params`, `uwsgi_params` and `scgi_params` send. `Nginx::Request#method` in a handler of the location is that of the call.
- nginx sends a `POST`, a `PATCH` or a `LOCK` that a server may have received to the next server of the `upstream` block only with `proxy_next_upstream ... non_idempotent`.

The subrequest of a call with options has variables of its own, so the call and the client's request do not change the variables of each other:

- A variable that nginx computes from the headers or the body of a request (`$http_cookie`, `$http_host`, `$proxy_add_x_forwarded_for`, `$content_type`) comes from the call, also when the client's request or an earlier call used it before. The variables of the connection and of the request line, such as `$remote_addr` and `$request_uri`, are those of the client.
- The length of `body:` is in `$content_length`; `$http_content_length` is empty. Remove a `proxy_set_header` that passes either on as `Content-Length`, also one that the location takes over from the `server` or `http` block: nginx sends the right line itself.
- `$host` is the host of the `Host` in `headers:`, in lower case and without the port, which `$request_port` has. In a call without a `Host`, it is the first name in `server_name` of the `server` block, as in a request without one, and empty when the block has no name. It does not come from the client's request. When the location needs the name there, pass it on: `headers: { "Host" => Nginx::Var.new.host }`.
- The address of the client is the exception, in an nginx with the realip module: the module writes it to the connection, which the subrequest shares with the client's request, not to a variable. When `set_real_ip_from` trusts the address of the connection in the location of the service, also inherited from the `server` or `http` block, and `headers:` has the header that `real_ip_header` names, the module takes the address from the call, unless it already took one from the client's request. The new address stays for the rest of the client's request: for the `allow` and `deny` that nginx checks after the call, for its `$remote_addr`, also when something read that variable before the call, and for its access log. To send that header, turn the module off in the location of the service: `real_ip_header X-Not-Sent` there, with the name of a header that no call sends.
- A variable that the configuration or a script gives its value (`set`, `mruby_set`, `mruby_variable`, `map`, `auth_request_set`, a named capture) has the value that it has at the call, so the location can use what `Nginx::Var` assigned. This holds as well for a `map` of a header or of `$host` that the client's request used before the call: its value then comes from the client's request, and reaches the service when a directive of the location names the variable. With `map $host $name`, for example, `proxy_set_header Host $name` can send the name in the client's request, which `proxy_set_header Host $host` does not. A value that uses the length of a request (`$content_length`, `$http_content_length`, `$http_transfer_encoding`) is the exception: nginx computes such a `map` from the call. The `set`, `if` and `mruby_set` directives of the `server` block itself run again for a subrequest, also for one without options, and replace the value: declare a variable that a script assigns with `mruby_variable`, not with a `set` in the `server` block. A variable that `set` declares under a name that begins like nginx's own families, such as `$http_NAME` or `$cookie_NAME`, does not keep its value: nginx computes it from the headers of the call.
- A value that the location or its handlers give a variable stays in the subrequest.
- `$request_id` is that of the client's request, so `proxy_set_header X-Request-Id $request_id` sends the service the id that the access log of the client's request has.

A call without options shares the variables with the client's request, as nginx does for its own subrequests: a variable that the location of the subrequest, or a handler of it, sets has that value in the client's request when the subrequest has ended, whether the client sent a body or not. When a handler of the subrequest changes a request header, the client's request still gets the variables that the subrequest sets, and not those of the request headers ([Changed request headers in nginx](#changed-request-headers-in-nginx)).

In this subrequest, `set`, `if`, `mruby_set` and every handler and filter read the length of the client's request: `$content_length`, `$http_content_length` and `$http_transfer_encoding`, and the two headers in `Nginx::Headers_in`. A location that checks a request can refuse it for its size.

The directives that nginx runs after the rewrite phase of the location, such as `proxy_set_header`, `fastcgi_param` and `grpc_set_header`, read these three variables as empty there, also through a `map` (since v3.0.0-rc.5). So a location that passes them on to its upstream passes no length of a body that does not follow.

Do not copy the length into another variable and send that one as `Content-Length` or `Transfer-Encoding` from the location of the subrequest: with `set $length $content_length;` and `proxy_set_header Content-Length $length;`, the upstream gets the length of a body that the subrequest does not have. Remove the `proxy_set_header`: nginx writes the right lines itself.

In nginx, a variable of a `map`, or of another directive that computes a value, keeps the value of its first use for the client's request and its subrequests. A value that uses the length is the exception (since v3.0.0-rc.5): the client's request keeps its own, and this subrequest keeps two. `set`, `if`, `mruby_set` and the handlers and filters have the one with the length of the client's request, and the directives after the rewrite phase have the one without a length.

### Nginx::Async::last_response -> http_response

Returns the response of the last sub request. 
See [Nginx::Async::HTTP#sub_request](#nginxasynchttpsub_requestlocation-querynil-method-nil-body-nil-headers-nil) for usage.

# Nginx::Async::HTTP::Response Class

Response class returned from Nginx::Async::last_response.
See [Nginx::Async::HTTP#sub_request](#nginxasynchttpsub_requestlocation-querynil-method-nil-body-nil-headers-nil) for usage.

## Instance Methods

### Nginx::Async::HTTP::Response#body -> string

Returns the response body of the last sub request. 
See [Nginx::Async::HTTP#sub_request](#nginxasynchttpsub_requestlocation-querynil-method-nil-body-nil-headers-nil) for usage.

### Nginx::Async::HTTP::Response#headers -> hash

Returns the response headers of the last sub request. As in [Nginx::Headers_out#all](#nginxheaders_outall---hash), a name has one entry, and several values, such as those of two `Set-Cookie`, are an Array (since v3.0.0; the 2.x line has the last value of each spelling of a name). The key is the name as the first of the headers writes it, and the upstream chooses its case. `Content-Type` is not among them. A script that decides on a header looks for the key without regard to its case:

```ruby
res = Nginx::Async::HTTP.sub_request "/example"
_, role = res.headers.find { |name, _| name.downcase == "x-role" }
```

See [Nginx::Async::HTTP#sub_request](#nginxasynchttpsub_requestlocation-querynil-method-nil-body-nil-headers-nil) for usage.

### Nginx::Async::HTTP::Response#status -> integer

Returns the HTTP response status of the last sub request. 
When the sub request ended before a response header (an upstream that could not be connected to or did not answer within `proxy_read_timeout`, nginx's own `return 404`/`301`/`503`, a handler that raised or returned a status), this is the status nginx finalized it with (200, the finalization status from 100 up, or 500), and the body is empty (since v3.0.0 and v2.7.18; before, the status was 0).
See [Nginx::Async::HTTP#sub_request](#nginxasynchttpsub_requestlocation-querynil-method-nil-body-nil-headers-nil) for usage.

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

- `HTTP_<NAME>` has the value of a request header. The values of several headers of one name are joined with `, `, those of `Cookie` with `; `, as in the `$http_` variables of nginx (up to v2.8.2, it had the last one only).
- `rack.input` has the request body for every method (up to v2.8.2, it was empty except for POST and PUT). The location needs `mruby_enable_read_request_body on`. Reading `rack.input` raises `RuntimeError` when the request has a body that nginx has not read, or that nginx keeps in a temporary file because it is larger than `client_body_buffer_size` ([Nginx::Request#get_body](#nginxrequestget_body---string-or-nil)). It is empty for a request without a body, and in the subrequest that `auth_request` makes, which has none.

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

An application reads `env["rack.input"]` with the methods of `StringIO` from [mrbgems/mruby-stringio](../../mrbgems/mruby-stringio), such as `read`, `gets` and `each`, but not with `puts`, `print`, `printf`, `putc`, `readline` and `readlines`, which raise `NoMethodError`:

```nginx
location /upload {
  mruby_enable_read_request_body on;
  mruby_content_handler_code '
    run Proc.new { |env|
      begin
        line = env["rack.input"].gets(chomp: true)   # the first line of the body
        line ? [200, {}, [line]] : [400, {}, []]     # nil: the request has no body
      rescue RuntimeError
        [413, {}, []]   # the body is not in memory
      end
    }
  ';
}
```

Check a limit that comes from the request before the call: `each` raises `ArgumentError` for the limit 0, and `each` and `gets` raise `RangeError` for one that is too large for an Integer of 64 bits (since v3.0.0-rc.6 and v2.8.4; before, `each` did not end for the limit 0).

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
Anywhere else, for example in `mruby_stream_code` or `mruby_stream_init_worker_code`, it raises a `RuntimeError` (since v2.7.1).
As for `Nginx::Server#add_listener`, the `:address` must be a String: since v2.7.8, a missing `:address` or one that is not a String raises `TypeError`, and nginx stops reading the configuration.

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

The values of the session status that `Nginx::Stream::Connection.stream_status` returns and `.stream_status=` sets.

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

As for `Nginx::Upstream.new`, the string is the whole name of an `upstream {}` block of the `stream {}` block, compared case-insensitively; the method raises `RuntimeError` when no upstream has that name, and `TypeError` when the argument is not a String (since v2.7.3; up to v2.7.2 it also found an upstream whose name started with the argument).

On an object whose `initialize` raised, one created with `allocate`, or a copy made with `dup` or `clone` (mruby copies the instance variables of the object and not its data), `#upstream_server` and `#upstream_server=` raise `ArgumentError` (`uninitialized Nginx::Stream::Connection`) since v2.7.9; up to v2.7.8 they returned `nil` or ended the worker process (see [the v2.7.9 release notes](../releases/v2.7.9.md)). The original of a copy keeps its upstream; where a script needs a second object for the same upstream, it creates one with `Nginx::Stream::Connection.new`. The other methods do not use the upstream and work on such an object.

```ruby
# == nginx.conf ==
#   upstream dynamic_server0 {
#    server 127.0.0.1:58080;
#  }
c = Nginx::Stream::Connection.new "dynamic_server0"
```

### Nginx::Stream::Connection#upstream_server

Returns the server that the current session goes to when it uses the upstream: the one that the session set with [`#upstream_server=`](#nginxstreamconnectionupstream_server-1), or else the one that the worker set last, or else that of the `upstream {}` block. Up to v2.8.2 it returned the one that the worker set last, also after the session had set another one. In an upstream with a `zone` whose `server` has the parameter `resolve`, it is the one that the upstream has when the method is called, or `nil` while there is none (since v3.0.0-rc.5), as for [`Nginx::Upstream#server`](#nginxupstreamserver---string).

```ruby
# == nginx.conf ==
#   upstream dynamic_server0 {
#    server 127.0.0.1:58080;
#  }
c = Nginx::Stream::Connection.new "dynamic_server0"
c.upstream_server #=> "127.0.0.1:58080"
```

### Nginx::Stream::Connection#upstream_server=

Sets the server of the upstream that `Nginx::Stream::Connection.new` named. As for `Nginx::Upstream#server=`, the servers of the upstream block that are not `backup` must have one address in all, and `backup` servers are not changed. An upstream with a `zone` is not supported: since v2.7.3 the method raises `RuntimeError` for one and leaves its server.

The session that calls the method goes to this server when it uses the upstream, also when another session sets another server for the same upstream (since v2.8.3; up to v2.8.2 it went to the server that the worker had set last, not always to its own). The server is also that of the later sessions of the worker that use the upstream and set none, until the worker exits or the configuration is reloaded; each worker keeps its own. Code that chooses the server by the session (by the address of the client, for example) therefore sets one for every session, not only for some of them. The servers that the sessions set share the parameters and the counts of the `server` line in the same way as those of [`Nginx::Upstream#server=`](#nginxupstreamserverstring).

The string is an IP address and a port, such as `127.0.0.1:12345` or `[::1]:12345`, or `unix:` with a path; host names are not resolved and raise. A string without a port is accepted, and the port is then 0. The method raises `TypeError` when the argument is not a String (since v2.7.3), `ArgumentError` when the string is empty or 256 bytes or longer, when it holds a NUL byte, and when it is a host name or anything else that nginx cannot read as an address (since v3.0.0; v2 raises `RuntimeError` for these, for a NUL byte since v2.7.3; see [the v3.0.0 release notes](../releases/v3.0.0.md#nginxupstreamserver-and-nginxstreamconnectionupstream_server-raise-argumenterror-for-a-string-that-cannot-be-a-server-680)), and `RuntimeError` when nginx fails while it reads the string; the server stays as it was then.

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

On a `listen unix:`, whose connections have no ports, `remote_port` and `local_port` return 0 (since v3.0.0-rc.5; before, they returned a number that was not a port).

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

On a `listen ... proxy_protocol`, returns the source address of the PROXY protocol header that nginx read when the connection was accepted, as a String. `proxy_protocol_ip` is another name of the same method, and both are also instance methods. The method returns `nil` when the connection has no such address: on a listen without `proxy_protocol`, and for the headers `PROXY UNKNOWN` (version 1) and `LOCAL` (version 2). This holds since v3.0.0 and v2.7.4.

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
This holds since v2.7.3; up to v2.7.2 a session whose code raised or set a status other than `Nginx::Stream::DECLINED` after the sleep was neither ended nor continued, and an exception after the sleep also aborted the next session.

In a block that a method written in C calls, such as the block of `String#gsub` or `Array#sort`, the code cannot sleep: the timer is armed, and then `Fiber.yield` raises `FiberError`. The sleep then deletes its timer before the exception leaves it, so code that rescues it and sleeps again sleeps as long as it asks, and a `Fiber.yield` that the code calls itself afterwards is handled as one without that wait (since v3.0.0). Call `Nginx::Stream::Async.sleep` outside such a block, or in one that can wait: for `sort`, use `sort_by` and sleep in its block.

While the code of a TCP session sleeps, nginx reads nothing from the client, also on a `listen ... proxy_protocol`: the bytes that the client sends then stay for the phase after the code, such as `proxy_pass`, which sends them to the upstream. This holds since v3.0.0 and v2.7.4.

A session runs its code once (since v3.0.0 and v2.7.5): datagrams received while the code sleeps do not start it again or move the deadline of that sleep. The session's first datagram remains available to the phase after the code. Later datagrams received during the wait are discarded: ngx_mruby does not queue them or replay their payloads to `proxy_pass` after the wait. This applies to each sleep when the code waits more than once. In v2.7.4, each such datagram started the code again in another fiber of the session, and only the last run went on after its sleep.

Once the code has resumed and the session reaches `proxy_pass`, nginx handles subsequent datagrams of that session normally; they do not run the Ruby code again. A configuration that needs every datagram to reach its upstream must avoid sleeping in the UDP stream handler, or arrange retransmission in its application protocol. Use the handler for session-level decisions, not processing that must run once for each datagram.

When `worker_shutdown_timeout` expires in a worker that shuts down, a session whose code waits ends: the code after the sleep does not run, and `error.log` gets `shutdown timeout` at the `info` level (since v3.0.0). In v2, a TCP session ends during the wait since v2.7.4, and a UDP session since v2.7.5; the TCP path logs `the session ends during the wait of its code` instead. See the entries ["A UDP stream session runs its code once"](../releases/v3.0.0.md#a-udp-stream-session-runs-its-code-once-datagrams-that-arrive-while-the-code-waits-do-not-start-it-again-727) and ["A stream session that waits when `worker_shutdown_timeout` expires ends then"](../releases/v3.0.0.md#a-stream-session-that-waits-when-worker_shutdown_timeout-expires-ends-then-727) of the release notes of v3.0.0, and [the v2.7.5 release notes](../releases/v2.7.5.md).

When nginx reloads its configuration or stops with `QUIT` while the code of a UDP session sleeps, the code and the later phases go on after the sleep, but the client gets no reply (since v3.0.0-rc.6 and v2.8.4): the worker that shuts down has closed its listening sockets, and a UDP session has no socket of its own. The text of `return` is not sent, and nginx ends a session that reaches `proxy_pass` before it sends anything to the upstream. In the access log, both have the status 200 and 0 bytes sent. A session that ends with another status, such as one that the code sets or that of an exception, keeps it. A client that sends its datagram again reaches a new worker. A TCP session goes on as it does without the reload.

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
