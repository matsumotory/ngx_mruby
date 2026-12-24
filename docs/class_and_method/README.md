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
- [Digest Class](https://github.com/iij/mruby-digest)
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

The `Redis` class was left out of the default build in 2.7.1 and is in it again since 2.7.2 (see "Redis is in the default build again" in [the 2.7.2 release notes](../releases/v2.7.2.md)).

You can also use the classes of the core gems that
[ngx-mruby-core.gembox](https://github.com/matsumotory/ngx_mruby/blob/master/mrbgems/ngx-mruby-core.gembox) names. They behave as in
mruby 3.3, which 2.x bundled up to 2.7.22; [mruby3-compat](https://github.com/matsumotory/ngx_mruby/blob/master/mrbgems/mruby3-compat/README.md) lists what differs.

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

# Nginx Class

## Class Methods

### Nginx.rputs(string)

Puts response text. In an HTTP log handler, `Nginx.rputs` and `Nginx.echo` convert their argument as usual and write no response bytes. Use `Nginx.log` to write to the error log.
If a post-read, server rewrite, rewrite, access or content handler raises an exception afterwards, the request gets 500 and the text is not sent, unless the response was already started, for example by the location that `Nginx.redirect` ran.
Since 2.7.1 this also holds for a handler that raises before it waits in `Nginx::Async`; in 2.7.0 such a handler sent the text with status 200.
In an `mruby_set*` handler, a log handler or an output filter, the text is not sent after an exception either, and the request goes on as after an exception without output: `Content-Length` does not count the text (since 2.7.1).
For an `mruby_set*` handler this holds when the code raises before it waits in `Nginx::Async`. When it raises after `Nginx::Async.sleep`, the request gets 500; when it raises after `Nginx::Async::HTTP.sub_request`, nginx has already gone on with the content phase without waiting for the variable, so the 500 is not sent and the client gets no response, as described under [Nginx::Async#sleep](#nginxasyncsleepmsec).
To end a content handler early after writing the text, leave it with `return` instead of `raise`.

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

In a subrequest (`Nginx::Async::HTTP.sub_request`, an SSI include,
`auth_request`), only `Nginx::HTTP_OK` without output answers 500. A content
handler that writes nothing there and sets no status or another status below
300 ends the subrequest without a response body, and the parent request
answers. After output, a status other than `Nginx::HTTP_OK` ends the
subrequest without a response body as well.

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
See [error_page](http://nginx.org/en/docs/http/ngx_http_core_module.html#error_page) and
[internal](http://nginx.org/en/docs/http/ngx_http_core_module.html#internal) directives, and
[Creating NGINX Rewrite Rules](https://www.nginx.com/blog/creating-nginx-rewrite-rules/) for more about the internal redirect.

The internal redirect runs the handlers of the other location before the call returns.
When an mruby handler or filter of that location raises an exception, the exception ends that handler as it does without the redirect: the request gets 500 unless its response was already started.
The exception does not reach the code that called `Nginx.redirect`, which goes on after the call.
This holds since 2.7.3; up to 2.7.2 the exception reached the calling code, which could rescue it, and nginx did not finish the request.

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
The client chooses this name, Treat it as untrusted input (see [Trust boundary](../README.md#trust-boundary)): look it up in a table of known names, and do not build a path from it.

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

Set the string to uri. An argument that is not a String raises `TypeError`. The other Request setters that share this behavior are `#args=`, `#content_type=`, `#method=`, `#protocol=`, `#request_line=` and `#unparsed_uri=`. Since 2.8.2, a value that contains a CR, an LF or a NUL marks the request quoted, so that nginx's proxy module escapes the URI (to `%0D`, `%0A` or `%00`) before it sends it to an upstream; the grpc module always escapes it. The variable `$uri` has the value as it was set, so a `proxy_pass` with `$uri` sends it without escaping. Other values are sent as before.

```ruby
r = Nginx::Request.new
Nginx.echo r.uri = "/foo"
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

### Nginx::Request#authority -> string

Returns authority without userinfo.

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

Returns the request body as a string, or `nil` when it is not in memory: nginx writes a body that does not fit in `client_body_buffer_size` to a temporary file.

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

Returns the URL query parameters as a hash.

```ruby
# curl http://127.0.0.1/hello?a=1&b=2

r = Nginx::Request.new
Nginx.echo r.uri_args #=> {"a" => "1", "b" => "2"}
```

### Nginx::Request#uri_args=(hash)

Set the hash to uri_args.

```ruby
r = Nginx::Request.new
r.uri_args = {"a" => "10", "b" => "20"}
```

### Nginx::Request#post_args -> hash

Returns the request body as a hash. 
The method assume the content type is `application/x-www-form-urlencoded`.

```ruby
# curl http://127.0.0.1/hello?a=1&b=2

r = Nginx::Request.new
Nginx.echo r.uri_args #=> {"a" => "1", "b" => "2"}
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
```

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

Returns the client IP address. It's same as nginx variable `$remote_addr`.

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

### Nginx::Headers_in#\[\](string) -> string

Returns the value of the http request header.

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

### Nginx::Headers_in#all -> hash

Returns the all http request headers.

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

Delete the field from the http request headers.

```ruby
hin = Nginx::Headers_in.new
hin["X-Remove-Header"] = "to be deleted!"
hin.delete("X-Remove-Header")
Nginx.rputs hin["X-Remove-Header"] #=> nil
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

```ruby
f = Nginx::Filter.new
response = f.body.upcase
```

### Nginx::Filter#body=(string)

Sets the string to the response body.
The response is sent with exactly this body, and `Content-Length` is its length; since 2.7.1 this also holds when the body was written with `Nginx.rputs` or `Nginx.echo`.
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
            u.server = "127.0.0.1:58081"          # Change 'server' to 127.0.0.1:58081 from 127.0.0.1:80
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

Returns the server of the upstream.

```ruby
u = Nginx::Upstream.new "YOUR_UPSTREAM_NAME"
Nginx.echo u.server                           #=> 127.0.0.1:80
```

### Nginx::Upstream#server=(string)

Sets the string to the server of the upstream.

The servers of the upstream block that are not `backup` must have one address in all: `Nginx::Upstream.new` raises `RuntimeError` for more, for example for two `server` lines, or for one whose host name nginx resolved to two addresses. `backup` servers are not counted, and the method does not change them. The new server is that peer's for every later request that the worker sends to the upstream, not only for the current request, until the worker exits or the configuration is reloaded; each worker keeps its own. An upstream with a `zone` is not supported: since 2.7.3 the method raises `RuntimeError` for one and leaves its server. Up to 2.7.2 it changed the server, and the change was not valid in the other workers (see "Not changed by this release" of the `Nginx::Upstream#server=` entry in [the 2.7.2 release notes](../releases/v2.7.2.md)).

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
A content handler that runs in the location that `Nginx.redirect` runs from Ruby code still ends the request at the sleep, because the handler that called `Nginx.redirect` goes on after the call and may answer the request itself.
After `Nginx::Async.sleep`, a `Nginx::Async::HTTP.sub_request` in the same rewrite or access handler can be followed by `Nginx.return Nginx::DECLINED` to let a later phase answer (since 2.7.6), but writing the response with `Nginx.rputs` or `Nginx.echo` after it raises a `RuntimeError` (since 2.7.18); in a content handler the subrequest itself raises (since 2.7.3). See [Nginx::Async::HTTP#sub_request](#nginxasynchttpsub_requestlocation-string_or_hashnil).
A rewrite or access handler that did not itself sleep is unaffected: when it issues a subrequest after a handler of an earlier phase of the same request slept, the subrequest starts at once (since 2.7.6). Up to 2.7.5 it started only when the next event of the client connection arrived, for example when the client closed it, and until then the client got no response.
A rewrite or access handler that returns `Nginx::DECLINED` after the sleep lets the request go on to the next phase as without the sleep, and a later mruby handler that sets no status does not answer 500 (since 2.7.5; up to 2.7.4 the request went on with the status 500, see [the 2.7.5 release notes](../releases/v2.7.5.md)).
In a log handler (`mruby_log_handler`, `mruby_log_handler_code`) and in the
output filters (`mruby_output_header_filter*`, `mruby_output_body_filter*`),
nginx cannot resume a handler that waits, so it raises a `RuntimeError` (since 2.7.1; in 2.7.0 a sleep in a log handler could crash the worker, and a sleep in a filter stopped the filter there and sent the response unfiltered).
From a handler that `Nginx::Async::HTTP.sub_request` has resumed, `Nginx::Async.sleep` raises a `RuntimeError` (since 2.7.18), as a second subrequest does; see [Nginx::Async::HTTP#sub_request](#nginxasynchttpsub_requestlocation-string_or_hashnil).
If the handler raises an exception after the call returns, the request gets 500 and the output of `Nginx.rputs` is not sent, unless the response was already started, for example by the location that `Nginx.redirect` ran.
Then the 500 is not sent either.
This holds since 2.7.1; in 2.7.0 the client got no response, the output of `Nginx.rputs` with status 200, or the status that the handler had set before the exception.

```ruby
Nginx::Async.sleep 3000    # Sleep 3000 millisec
```

# Nginx::Async::HTTP Class

## Instance Methods

### Nginx::Async::HTTP#sub_request(location, string_or_hash=nil)

Sends a sub request in non-blocking way. The location must be a String; a non-String raises `TypeError`. The subrequest is a GET that carries no request body and no Content-Length, whatever the client sent, so an upstream that the subrequest's location proxies to receives neither (since 2.8.2).
A query given as a String that contains a CR, an LF or a NUL raises `ArgumentError` (since 2.8.2); a query given as a Hash is URL-encoded.
It's currently supported in the `set`, `rewrite` and `access` handlers.
nginx applies `limit_conn` and `limit_req` after the rewrite phase and before the access phase, and once for a request together with its subrequests. How they bound a wait for a subrequest depends on the handler:

- In an access handler, nginx has already applied the limit of the request, and rejects the requests over it before the handler runs.
- In a rewrite handler, a limit that only the location of the request has does not bound the wait, as with [Nginx::Async#sleep](#nginxasyncsleepmsec). A limit of the location of the subrequest, its own or that of the `server` or `http` block, applies to the subrequest, and no longer to the request itself. The request goes on after a rejected subrequest; to reject it too, call `Nginx.return` with the status of `Nginx::Async::HTTP.last_response`.
- nginx does not wait for a subrequest of an `mruby_set` handler, so a limit of the `server` or `http` block applies to the request and does not bound the subrequests.

nginx does not run the access checks of the location in the subrequest, so do not take the location from client input (see [mruby_access_handler](../directives/README.md#mruby_access_handler-and-mruby_access_handler_code)).
In a content handler that has waited in `Nginx::Async.sleep`, it raises a `RuntimeError` (since 2.7.3), because nginx would not finish the request after the subrequest.
In a rewrite or access handler that has waited in `Nginx::Async.sleep`, the subrequest is allowed and the handler can return `Nginx::DECLINED` after it to let a later phase answer (since 2.7.6); writing the response with `Nginx.rputs` or `Nginx.echo` after it instead raises a `RuntimeError` (since 2.7.18), because nginx would otherwise run the handler again when the subrequest ends. The 3.0 line writes the response there.
Like `Nginx::Async.sleep`, it raises a `RuntimeError` in a log handler and in
the output filters (since 2.7.1; 2.7.0 started the subrequest there).
From a handler that `Nginx::Async::HTTP.sub_request` has resumed, a second `Nginx::Async::HTTP.sub_request` or `Nginx::Async.sleep` raises a `RuntimeError` (since 2.7.18), because nginx resumes the handler from inside its finalization of the subrequest; issue one subrequest per handler on the 2.x line, or rescue the error. The 3.0 line runs a sequence of subrequests from one handler. This guard is for a handler resumed by a subrequest, not by a timer: a `Nginx::Async.sleep` after `Nginx::Async.sleep` is unaffected, and a subrequest after `Nginx::Async.sleep` is allowed (writing the response after it is covered above).
If the handler raises an exception after the call returns, the request gets 500 and the output of `Nginx.rputs` is not sent, unless the response was already started, for example by the location that `Nginx.redirect` ran.
Then the 500 is not sent either.
This holds since 2.7.1, as for `Nginx::Async.sleep`.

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

Returns the response headers of the last sub request. 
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

```ruby
# == nginx.conf ==
#   upstream dynamic_server0 {
#    server 127.0.0.1:58080;
#  }
c = Nginx::Stream::Connection.new "dynamic_server0"
c.upstream_server #=> "127.0.0.1:58080"
```

### Nginx::Stream::Connection#upstream_server=

Sets the server of the upstream that `Nginx::Stream::Connection.new` named. As for `Nginx::Upstream#server=`, the servers of the upstream block that are not `backup` must have one address in all, and `backup` servers are not changed. The new server is that peer's for every later session that the worker sends to the upstream, until the worker exits or the configuration is reloaded; each worker keeps its own. An upstream with a `zone` is not supported: since 2.7.3 the method raises `RuntimeError` for one and leaves its server.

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
  Nginx::Stream.log Nginx::Stream::LOG_NOTICE, ¥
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
