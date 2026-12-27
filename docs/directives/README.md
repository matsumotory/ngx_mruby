# Overview

ngx_mruby enables you to run mruby scripts on nginx. For example, you can implement:

* [your own auth mechanism](../use_case/README.md#file-based-access-list) like nginx [auth_basic](https://docs.nginx.com/nginx/admin-guide/security-controls/configuring-http-basic-authentication/)
* [reverse proxy with your own backend selection algorithm](../use_case/README.md#reverse-proxy)
* [content handler that returns any HTTP response](../use_case/README.md#hello-world)

See [use cases](../use_case) page for more examples.
The scripts can be invoked at any of nginx HTTP phases. See [nginx phases doc](http://nginx.org/en/docs/dev/development_guide.html#http_phases) for more details of the phases.

ngx_mruby provides 2 modules. One is HTTP module for HTTP, the other is Stream module for TCP/UDP stream.
See [HTTP module directives](#http-module-directives) and [Stream module directive](#stream-module-directives) section for more details.

Here is a simple example of a content handler for HTTP.

**nginx.conf**
```nginx
location /hello {
    mruby_content_handler /path/to/hello.rb;
}
```

**/path/to/hello.rb**
```ruby
Nginx.echo "Hello World"
```

```console
$ curl http://127.0.0.1/hello
Hello World
```

'mruby_content_handler' is a directive to specify a mruby script file that is invoked at NGX_HTTP_CONTENT_PHASE to generate the response.
You will get 'Hello World' as a HTTP response body if you access '/hello' endpoint.

'Nginx.echo' is a method to creates a response body. ngx_mruby provides classes for accessing or manipulating nginx internal data structures. See [classes for ngx_mruby](../class_and_method) for more information.

## Caching compile code

By default, mruby script is compiled whenever it is invoked.
You can enable compiled code cache with 'cache' argument for performance.

**nginx.conf**
```nginx
location /hello {
    mruby_content_handler /path/to/hello.rb cache;
}
```

A script file without 'cache' that cannot be read or compiled when it is invoked fails that request only: nginx closes the connection without a response, or answers 500 for `mruby_set`, and `error.log` has the line `failed to recompile` and the exception of the file.
Since 2.8.3 the handlers that run after it are not affected; up to 2.8.2 the next handler that ran in the worker could fail too.

## Inline code

You can write mruby code in nginx.conf instead of creating a script file. The compiled code is cached.

**nginx.conf**
```nginx
location /hello {
    mruby_content_handler_code '
        Nginx.echo "Hello World"
    ';
}
```

## Nginx variables

You can set nginx variable by a mruby script.
The following example set a value returned from 'proxy.rb' to the variable '$backend'.

**nginx.conf**
```nginx
location /proxy {
    mruby_set $backend /path/to/proxy.rb;
}
```

Also you can enable caching, or write inline mruby code as same as other directives.

**nginx.conf**
```nginx
location /proxy {
    mruby_set $backend /path/to/proxy.rb cache;
}
```

**nginx.conf**
```nginx
location /proxy {
    mruby_set_code $backend '
        backends = [
          "test1.example.com",
          "test2.example.com",
          "test3.example.com",
        ]
        backends[rand(backends.length)]
   ';
}
```

## Hooks on initialization phases

ngx_mruby provides hooks invoked on several nginx initialization phases as below.
See nginx [Core Modules](http://nginx.org/en/docs/dev/development_guide.html#core_modules) doc for more about initialization phases.

```nginx
http {
  mruby_init /path/to/init.rb;
  mruby_init_worker /path/to/init_worker.rb;
  mruby_exit_worker /path/to/exit_worker.rb;
  server {
    location / {
      mruby_content_handler /path/to/handler.rb;
    }
  }
}
```

## Script file as a handler

You can run a ruby script file directly without location definition. 
In the following example, the script is exposed at http://127.0.0.1/YOUR_MRUBY_SCRIPT.rb

```nginx
location ~ \.rb$ {
    mruby_add_handler on;
}
```

# HTTP module directives

* [mruby_init and mruby_init_code](#mruby_init-and-mruby_init_code)
* [mruby_init_worker and mruby_init_worker_code](#mruby_init_worker-and-mruby_init_worker_code)
* [mruby_exit_worker and mruby_exit_worker_code](#mruby_exit_worker-and-mruby_exit_worker_code)
* [mruby_ssl_handshake_handler and mruby_ssl_handshake_handler_code](#mruby_ssl_handshake_handler-and-mruby_ssl_handshake_handler_code)
* [mruby_add_handler](#mruby_add_handler)
* [mruby_post_read_handler and mruby_post_read_handler_code](#mruby_post_read_handler-and-mruby_post_read_handler_code)
* [mruby_server_rewrite_handler, mruby_server_rewrite_handler_code, mruby_rewrite_handler and mruby_rewrite_handler_code](#mruby_server_rewrite_handler-mruby_server_rewrite_handler_code-mruby_rewrite_handler-and-mruby_rewrite_handler_code)
* [mruby_access_handler and mruby_access_handler_code](#mruby_access_handler-and-mruby_access_handler_code)
* [mruby_content_handler and mruby_content_handler_code](#mruby_content_handler-and-mruby_content_handler_code)
* [mruby_log_handler and mruby_log_handler_code](#mruby_log_handler-and-mruby_log_handler_code)
* [mruby_set and mruby_set_code](#mruby_set-and-mruby_set_code)
* [mruby_output_body_filter, mruby_output_body_filter_code, mruby_output_header_filter and mruby_output_header_filter_code](#mruby_output_body_filter-mruby_output_body_filter_code-mruby_output_header_filter-and-mruby_output_header_filter_code)
* [ruby_enable_read_request_body](#mruby_enable_read_request_body)
* [mruby_upstream_keepalive](#mruby_upstream_keepalive)

*TODO*

* Add missing directives
  * mruby_server_context_handler_code
  * mruby_cache
* Add examples

## mruby_init and mruby_init_code

```
Syntax:  mruby_init /PATH/TO/YOUR/MRUBY/SCRIPT.rb [cache];
Default: -
Context: http
Phase:   initialize master process
```

```
Syntax:  mruby_init_code 'YOUR MRUBY CODE HERE';
Default: -
Context: http
Phase:   initialize master process
```
'mruby_init' and 'mruby_init_code' are called at initialized time in the context of the master process.

## mruby_init_worker and mruby_init_worker_code

```
Syntax:  mruby_init_worker /PATH/TO/YOUR/MRUBY/SCRIPT.rb [cache];
Default: -
Context: http
Phase:   initialize worker process
```

```
Syntax:  mruby_init_worker_code 'YOUR MRUBY CODE HERE';
Default: -
Context: http
Phase:   initialize worker process
```

After initializing nginx master process, it creates worker processes.
'mruby_init_worker' and 'mruby_init_worker_code' are called when worker processes are created.

An exception that the code does not rescue ends the worker, and nginx does not start that worker again: `error.log` says `exited with fatal code 2 and cannot be respawned`, and nginx answers no request once every worker has ended this way.
`nginx -t` does not run the code, so it does not find the exception.
Rescue the errors of calls that can fail, such as a connection to Redis, and connect again in the handler that needs the connection.
The same applies to `mruby_stream_init_worker` and `mruby_stream_init_worker_code`.

The code runs outside any request.
`Nginx.log` writes to nginx's error log here (since 2.7.1; 2.7.0 raised a `RuntimeError`).
Request-scoped methods such as `Nginx::Request`, `Nginx::Var` and `Nginx.rputs` raise a `RuntimeError` here (since 2.7.1; in 2.7.0 they crashed the worker).
See [Nginx.errlogger](../class_and_method/README.md#nginxerrloggerlog_level-string) for what code outside a request can call.

## mruby_exit_worker and mruby_exit_worker_code

```
Syntax:  mruby_exit_worker /PATH/TO/YOUR/MRUBY/SCRIPT.rb [cache];
Default: -
Context: http
Phase:   exit worker process
```

```
Syntax:  mruby_exit_worker_code 'YOUR MRUBY CODE HERE';
Default: -
Context: http
Phase:   exit worker process
```

'mruby_exit_worker' and 'mruby_exit_worker_code' are called when a worker process is shutdown or terminated.

The code runs outside any request.
`Nginx.log` writes to nginx's error log here (since 2.7.1).
Request-scoped methods such as `Nginx::Request`, `Nginx::Var` and `Nginx.rputs` raise a `RuntimeError` here (since 2.7.1; in 2.7.0 they used the last request that the worker had handled, or crashed the worker when it had handled none).
See [Nginx.errlogger](../class_and_method/README.md#nginxerrloggerlog_level-string) for what code outside a request can call.

## mruby_ssl_handshake_handler and mruby_ssl_handshake_handler_code

```
Syntax:  mruby_ssl_handshake_handler /PATH/TO/YOUR/MRUBY/SCRIPT.rb [cache];
Default: -
Context: server
Phase:   SSL handshake
```

```
Syntax:  mruby_ssl_handshake_handler_code 'YOUR MRUBY CODE HERE';
Default: -
Context: server
Phase:   SSL handshake
```

'mruby_ssl_handshake_handler' and 'mruby_ssl_handshake_handler_code' are called when SSL handshake is started.
Both are enabled only if ngx_mruby is compiled with OpenSSL.

The code runs for a TLS connection, before any request on it, and uses [Nginx::SSL](../class_and_method/README.md#nginxssl-class) to read the server name and to set the certificate.
`Nginx::SSL.log` writes to the log of the connection, and `Nginx.log` writes to nginx's error log (since 2.7.1).
Request-scoped methods such as `Nginx::Request`, `Nginx::Var` and `Nginx.rputs` raise a `RuntimeError` here (since 2.7.1; in 2.7.0 they used the last request that the worker had handled, or crashed the worker when it had handled none).
See [Nginx.errlogger](../class_and_method/README.md#nginxerrloggerlog_level-string) for what code outside a request can call.

## mruby_add_handler

```
Syntax:  mruby_add_handler on | off;
Default: off
Context: server, location
Phase:   initialize master process
```

When set to the value on, mruby scripts are added as handlers.
You can run the script files directly without endpoint definition.
nginx maps the URI to a file with `root` or `alias`, as it does for static files. A URI whose file does not exist gets 404.
A URI that nginx does not map to a file gets 500 (since 2.8.3; up to 2.8.2 the request got no response): that is the case in a location with `alias` when a `rewrite ... break` changed the URI, or when a script took it out of the location with `Nginx::Request#uri=`. Use `root` in such a location.
The script is read and compiled at each request, also with `mruby_cache on`. A file that cannot be read or compiled fails the request for it only (see [Caching compile code](#caching-compile-code)).

## mruby_post_read_handler and mruby_post_read_handler_code

```
Syntax:  mruby_post_read_handler /PATH/TO/YOUR/MRUBY/SCRIPT.rb [cache];
Default: -
Context: server
Phase:   NGX_HTTP_POST_READ_PHASE
```

```
Syntax:  mruby_post_read_handler_code 'YOUR MRUBY CODE HERE';
Default: -
Context: server
Phase:   NGX_HTTP_POST_READ_PHASE
```

'mruby_post_read_handler' and 'mruby_post_read_handler_code' are called at NGX_HTTP_POST_READ_PHASE.
nginx's [realip module](https://nginx.org/en/docs/http/ngx_http_realip_module.html) works in the same phase, after these handlers: in a server with `set_real_ip_from`, `Nginx::Connection#remote_ip` and `$remote_addr` are still the address of the load balancer here. Decide on the address of the client in an access handler ([Nginx::Connection#remote_ip](../class_and_method/README.md#nginxconnectionremote_ip)).
It is first phase of HTTP request handling.

## mruby_server_rewrite_handler, mruby_server_rewrite_handler_code, mruby_rewrite_handler and mruby_rewrite_handler_code

```
Syntax:  mruby_server_rewrite_handler /PATH/TO/YOUR/MRUBY/SCRIPT.rb [cache];
Default: -
Context: server, location
Phase:   NGX_HTTP_SERVER_REWRITE_PHASE
```

```
Syntax:  mruby_server_rewrite_handler_code 'YOUR MRUBY CODE HERE';
Default: -
Context: server, location
Phase:   NGX_HTTP_SERVER_REWRITE_PHASE
```

```
Syntax:  mruby_rewrite_handler /PATH/TO/YOUR/MRUBY/SCRIPT.rb [cache];
Default: -
Context: server, location
Phase:   NGX_HTTP_REWRITE_PHASE
```

```
Syntax:  mruby_rewrite_handler_code 'YOUR MRUBY CODE HERE';
Default: -
Context: server, location
Phase:   NGX_HTTP_REWRITE_PHASE
```

The rewrite handlers are mainly used for URL rewrite.
'mruby_server_rewrite_handler' and 'mruby_server_rewrite_handler_code' are used in a server block (and outside a location).
'mruby_rewrite_handler' and 'mruby_rewrite_handler_code' are used in a location block.

TODO: I'm not sure if the above contexts are correct.

## mruby_access_handler and mruby_access_handler_code

```
Syntax:  mruby_access_handler /PATH/TO/YOUR/MRUBY/SCRIPT.rb [cache];
Default: -
Context: server, location
Phase:   NGX_HTTP_ACCESS_PHASE
```

```
Syntax:  mruby_access_handler_code 'YOUR MRUBY CODE HERE';
Default: -
Context: server, location
Phase:   NGX_HTTP_ACCESS_PHASE
```

'mruby_access_handler' and 'mruby_access_handler_code' are basically for authentication and authorization.
A handler that refuses a request returns a status, for example `Nginx.return Nginx::HTTP_FORBIDDEN`. The last `Nginx.return` counts, so do not write a `Nginx.return Nginx::DECLINED` after it: use `if` and `else`, as in the example of [Nginx.return](../class_and_method/README.md#nginxreturnnginx_status_code). Text that it writes with `Nginx.rputs` or `Nginx.echo` and without another status after it is the response with status 200, and ends the request; since 2.8.3 the later phases, `proxy_pass` among them, do not run after it (see [Nginx.rputs](../class_and_method/README.md#nginxrputsstring)).

nginx skips the access phase in a subrequest, which `Nginx::Async::HTTP.sub_request`, an SSI include and `auth_request` create: neither these handlers nor `allow`, `deny` and `auth_basic` run there.
A location that they protect answers a subrequest without the check, so do not let client input choose the location of a subrequest.

## mruby_content_handler and mruby_content_handler_code

```
Syntax:  mruby_content_handler /PATH/TO/YOUR/MRUBY/SCRIPT.rb [cache];
Default: -
Context: server, location
Phase:   NGX_HTTP_CONTENT_PHASE
```

```
Syntax:  mruby_content_handler_code 'YOUR MRUBY CODE HERE';
Default: -
Context: server, location
Phase:   NGX_HTTP_CONTENT_PHASE
```

mruby_content_handler and mruby_content_handler_code are normally used for generating a HTTP response.

## mruby_log_handler and mruby_log_handler_code

```
Syntax:  mruby_log_handler /PATH/TO/YOUR/MRUBY/SCRIPT.rb [cache];
Default: -
Context: server, location
Phase:   NGX_HTTP_LOG_PHASE
```

```
Syntax:  mruby_log_handler_code 'YOUR MRUBY CODE HERE';
Default: -
Context: server, location
Phase:   NGX_HTTP_LOG_PHASE
```

'mruby_log_handler' and 'mruby_log_handler_code' are called at the end of request processing for logging.
In an HTTP log handler, `Nginx.rputs` and `Nginx.echo` convert their argument as usual and write no response bytes. Use `Nginx.log` to write to the error log.

## mruby_set and mruby_set_code

```
Syntax:  mruby_set $VARNAME /PATH/TO/YOUR/MRUBY/SCRIPT.rb [cache];
Default: -
Context: server, location
Phase:   NGX_HTTP_SERVER_REWRITE_PHASE, NGX_HTTP_REWRITE_PHASE
```

```
Syntax:  mruby_set_code $VARNAME 'YOUR MRUBY CODE HERE';
Default: -
Context: server, location
Phase:   NGX_HTTP_SERVER_REWRITE_PHASE, NGX_HTTP_REWRITE_PHASE
```

'mruby_set' and 'mruby_set_code' are called at one of the rewrite phases to set a nginx variable.

The variable gets the value of the code as a String: a String as it is, `nil` as an empty string, and any other value through its `to_s`.
`nil` gives an empty string also when the code has set a status with `Nginx.return` (since 2.8.4). For a variable by which an `if` refuses a request, return a String such as `"1"`.
Since 2.7.6, a value whose `to_s` is missing (a `BasicObject`, for example), raises, or returns something other than a String counts as an exception of the code, as described below: ngx_mruby logs the exception, which is a `TypeError` when `to_s` returns something other than a String.
Up to 2.7.5 such a value could end the worker process.

If the code raises an exception before it waits in `Nginx::Async.sleep` or `Nginx::Async::HTTP.sub_request`, ngx_mruby logs it, the variable is set to an empty string (as when the code returns `nil`), also when an earlier directive of the location gave it a value, and the request goes on. The `RegexpError` of a search that takes more steps than [its limit](../class_and_method/README.md#the-limit-of-the-steps-of-a-regular-expression) gives 500 instead: whether it comes depends on the value that the code looks at, which can be one of the client.
Text that the code wrote with `Nginx.rputs` or `Nginx.echo` before the exception is not sent and does not count in the `Content-Length` of the response.
If the code raises after such a call returned, the request gets 500 and the output of `Nginx.rputs` is not sent, as described under [Nginx::Async#sleep](../class_and_method/README.md#nginxasyncsleepmsec).

Since 2.8.2, when the variable is `$args`, a value that contains a CR, an LF or a NUL is rejected as `Nginx::Request#args=` rejects it, because `$args` writes the request arguments that nginx sends on the request line to an upstream. ngx_mruby logs the exception and does not store the value. Without a wait, the request goes on without arguments: `$args` is empty, the arguments that the client sent are gone, and `Nginx::Var#args` returns nil. After `Nginx::Async.sleep`, the request gets 500. Another variable keeps such a value.

In 2.x, if the code waits in `Nginx::Async.sleep`, the directives of the same rewrite script after the `mruby_set` run before the sleep ends, without the value. A `return`, or a `rewrite` that redirects, among them sends its response at once, with the value that the variable had before (empty when nothing had set it; up to 2.8.3 the value could be that of another variable, which an earlier directive of the script had set). `$args` is the exception: it is empty while its code waits, so that neither its earlier value nor the query of the client is left. Otherwise, when the code returns the value, the request ends without a response (no status line is sent, and nginx closes the connection), unless an earlier handler of the request had returned `Nginx::DECLINED`; only then does the request go on to the next handler, with the variable set. If the code has to wait, use 3.0.0, which fixed this ([release notes of 3.0.0](https://github.com/matsumotory/ngx_mruby/blob/next/docs/releases/v3.0.0.md#an-mruby_set-handler-that-waits-in-nginxasyncsleep-sets-its-variable-and-the-request-goes-on-715)), or wait in a rewrite or access handler instead and set the variable there with `Nginx::Var#set`.
A later `mruby_set` or `mruby_set_code` of the same script also starts while the code of an earlier one sleeps, and each sets its own variable (since 2.8.3; up to 2.8.2 the value of code that had slept went into the variable of the last one). When several of them sleep, the first that ends moves the request on, and a later phase can run before the others have set their variables; 3.0.0 waits for all of them. An exception, a status such as `Nginx::HTTP_FORBIDDEN` or text of `Nginx.rputs` from one of the others then does what it does after a subrequest of an `mruby_set*` handler (see [Nginx::Async::HTTP#sub_request](../class_and_method/README.md#nginxasynchttpsub_requestlocation-string_or_hashnil)).

To refuse a request with a status such as `Nginx::HTTP_FORBIDDEN` after `Nginx::Async::HTTP.sub_request`, prefer an [access handler](#mruby_access_handler-and-mruby_access_handler_code): nginx waits for it before the location answers. nginx does not wait for the code of `mruby_set*`. When the location has begun to answer in the meantime, the client gets the result of the code as long as nothing of that response has gone out (since 2.8.4). Otherwise nginx closes the connection without a response, for example when the location puts its response together from parts (`slice`) or includes (SSI), and a load balancer in front can then stop using the server for a while (see [Nginx::Async::HTTP#sub_request](../class_and_method/README.md#nginxasynchttpsub_requestlocation-string_or_hashnil)).

## mruby_output_body_filter, mruby_output_body_filter_code, mruby_output_header_filter and mruby_output_header_filter_code

```
Syntax:  mruby_output_body_filter /PATH/TO/YOUR/MRUBY/SCRIPT.rb [cache];
Default: -
Context: server, location
Phase:   
```

```
Syntax:  mruby_output_body_filter_code 'YOUR MRUBY CODE HERE';
Default: -
Context: server, location
Phase:   
```

```
Syntax:  mruby_output_header_filter /PATH/TO/YOUR/MRUBY/SCRIPT.rb [cache];
Default: -
Context: server, location
Phase:   
```

```
Syntax:  mruby_output_header_filter_code 'YOUR MRUBY CODE HERE';
Default: -
Context: server, location
Phase:   
```

The filters are used for processing a response. The header filters are for HTTP header, the body filters are for HTTP body.

A filter runs only at the level of its directive: one in a `server` block does not run for the responses of its locations, and one in a location does not run for a nested location or for an `if` block that matches.
Give the filter in each location that needs it.

A body filter reads the response body with `Nginx::Filter#body` and can replace it with `Nginx::Filter#body=` (or `#output`).
The response then has exactly that body, and `Content-Length` is its length.
Since 2.7.1 this also holds when the body was written with `Nginx.rputs` or `Nginx.echo`; in 2.7.0 such a response kept the length that `Nginx.rputs` had produced, so a replacement body of another length was cut or padded.

The body filter makes a new body from the whole one, so nginx cuts no range out of a response that goes through it (since 2.8.3): a request with a `Range` header for a static file or a cached response gets the whole new body with 200, and nginx adds no `Accept-Ranges`.
The same holds for the response of an upstream that does not come from a cache (since 2.8.4): in a location with a body filter, nginx makes the request to the upstream without the `Range` of the client, with `proxy_pass`, `fastcgi_pass`, `uwsgi_pass`, `scgi_pass` and `grpc_pass`. The upstream sends the whole response, the filter reads all of it, and the client gets the whole new body with 200. nginx then takes the whole response from the upstream for every such request, also when the client asks for a few bytes of a large file, and keeps it in memory for the filter. `$http_range`, `Nginx::Headers_in` and `access_log` still have the header of the client. A `Range` that a script adds to a request without one goes to the upstream, as before, and the filter runs on the part; so does one that a script sets after it has deleted the `Range` of the client (`headers_in.delete("Range")`, then `headers_in["Range"] = ...`). Where the filter hides or checks something in the body, do not set a value there that comes from the client. A content handler that another module gives to the location, such as `js_content`, does not find the header either.
Up to 2.8.3, the upstream got the header, and the filter ran on the part that it sent, so a filter that looks for a text in the body did not find one that began or ended outside of the part (see [the 2.8.4 release notes](../releases/v2.8.4.md)). There, `proxy_set_header Range "";` and `proxy_set_header If-Range "";` in the location give the filter the whole body.

A `Range` that the configuration itself sends goes to the upstream: with `proxy_set_header Range $http_range;` (`grpc_set_header Range $http_range;`, `fastcgi_param HTTP_RANGE $http_range;` and so on), also when the location takes the line from the `server` or `http` level, the filter runs on the part that the upstream sends, and the 206 keeps the `Content-Range` of the upstream. Use it only for a filter that gives the right result for any part of the body and leaves its length as it is, never for one that hides or checks something in the body: the client chooses where the part begins and ends. nginx passes the `If-Range` of the client on, as before, so the upstream sends the whole response in place of a part when the file has changed since the client got its first part.
An upstream can also take the range from a header with another name, such as `x-ms-range`, or from an argument of the URI. nginx passes both on, so in front of such an upstream a filter that hides or checks something in the body needs `proxy_set_header x-ms-range "";`, or a location that does not pass the argument on.

In a location with the `slice` directive of nginx, nginx asks the upstream for the response in parts. The body filter runs once, on the whole body, when it has all the parts (since 2.8.3), and the whole body is in memory, as without `slice`.
The slice module starts with the part that has the first byte of a `Range`. For a range that starts after the first part, the filter has no whole body, and the client gets 416. To send the whole new body with 200 instead, remove the header in an access handler: `Nginx::Request.new.headers_in.delete("Range")`.
When a part does not come, is longer than its range, or gives another length of the whole body in its `Content-Range` than the first part, nginx closes the connection without a response. The length changes when the file on the upstream changes while nginx asks for its parts, or when the first part comes from a cache that has the parts of an older file. nginx also closes the connection when it goes to another location for a part, for an `error_page` or the `X-Accel-Redirect` of the upstream: the response of that location is no part of the body. `error_page` applies to the first part, whose response is that of the request. The response to HEAD has no `Content-Length` when the body has more than one part, and the filter does not run for it.
Up to 2.8.2, the filter ran for each part on its own, and a response of more than one part did not come whole.
In a location with `slice` and only a header filter, the client gets the range. When the filter sets another status than 200, the response has no range: it has the whole body, or, for a range that starts after the first part, the client gets 416 (since 2.8.4; up to 2.8.3 such a response ended before its `Content-Length`).

A body filter runs when it has the whole body, and the header of the response waits for it.
When the upstream ends the response before its `Content-Length`, the filter does not run, and nginx closes the connection of the client without a response. Since 2.8.3 it does so at once; up to 2.8.2 the client waited for `send_timeout`. With `fastcgi_pass`, up to 2.8.2 the filter could also run on the part of the body that had arrived, with NUL bytes after it up to the `Content-Length`, and the client got the result as a whole response (see [the 2.8.3 release notes](../releases/v2.8.3.md)).

A filter of nginx can answer with a status instead of sending the header, as `image_filter` does with 415 for an image larger than `image_filter_buffer` when nginx knows the length of the response: a file, a response of an upstream with `Content-Length`, or a body written with `Nginx.rputs`. The client then gets the response for that status, which `error_page` can replace, and the output filters of the location run once more, on that response (since 2.8.4); up to 2.8.3, nginx closed the connection without a response in a location with a body filter.
When nginx does not know the length, as with a chunked response of an upstream, `image_filter` measures the image while it reads the body. The client gets 415 there with or without a body filter, in earlier versions as well. The connection does not stay for the next request then, and a page that `error_page` takes from an upstream does not reach the client.

A response whose length nginx does not know when it sends the header, such as a chunked response of an upstream or one that ends when the upstream closes the connection, reaches the client without running the body filter, and `error.log` gets `body filter don't support chunked response` at the `notice` level.
Do not rely on a body filter to hide a value in such a response.

In a location that a subrequest runs, such as one that an SSI page includes with `<!--# include virtual=... -->`, the body filter works on the body of the subrequest, and the parent response goes on after it with the rest of the page.
When the page includes more than one location, nginx sends the body of each include in the order of the page, after the includes before it.
Since 2.7.10 this also holds for an include that is not the first of the page and has a body filter, when its content handler wrote the body with `Nginx.rputs` or `Nginx.echo`, or when a rewrite handler of the location wrote with them before the request went on to the content; up to 2.7.9 the client got at most the part of the page before such an include, and nginx closed the connection after `send_timeout` (see [the 2.7.10 release notes](../releases/v2.7.10.md)).

A header filter runs before the body has been read.
There `Nginx::Filter#body` returns an empty string and `Nginx::Filter#body=` raises a `RuntimeError` (both since 2.7.1).

A response that ends at its header, the response to a HEAD request or a 204 or 304, sends no body after the header in a location with an output filter, and nginx keeps an otherwise reusable connection for the next request.
Up to 2.7.11, nginx closed the connection after such a response when it passed a header filter in a location without a body filter, or a body filter, except a HEAD response with a known length through a body filter, which keeps its connection since 2.7.5 (see [the 2.7.12 release notes](../releases/v2.7.12.md)).

For the response to HEAD, a 204 or a 304 of an upstream, nginx has no body to give to a body filter, whatever `Content-Length` it has: `Nginx::Filter#body` returns an empty string there. When the filter leaves the body as it is, the `Content-Length` of the upstream stays. When it sets one, the response has no `Content-Length`, because the length that the response with a body would have is not known, unless the filter also set another status, with which the body goes out.
Since 2.8.3; up to 2.8.2 the filter saw as many NUL bytes as the `Content-Length` of the upstream (see [the 2.8.3 release notes](../releases/v2.8.3.md)).

nginx's `dav` module answers a PUT with a header alone. The header goes out at once, and a body filter does not run (since 2.8.3); up to 2.8.2 the client got no response in a location with a body filter.

nginx connects the client with the upstream after the 101 of an upstream to a request with `Upgrade` (WebSocket), and after the 200 to `CONNECT` in a location with `tunnel_pass` (nginx 1.31.0 and later). What follows the header is no body and does not go through the filters: the header goes out at once, and a body filter does not run.
A header filter can refuse the connection: when it sets another status from 200 up, for example with `Nginx.return 403`, the client gets that status with an empty body, without the page of an `error_page`, nginx ends the request to the upstream, and the connection of the client closes (since 2.8.3). After `Nginx.redirect` with a path, the client gets the response of the other location, and the connection closes as well. After an exception in the filter, nginx ends the request to the upstream as well, and the client gets 500. The upstream has seen the request by then, so a check of the client belongs in an access handler.
Up to 2.8.2, the status of the filter had no effect on the connection.

`Nginx::Async.sleep` and `Nginx::Async::HTTP.sub_request` raise a `RuntimeError` in both kinds of filter (since 2.7.1), because nginx cannot resume a filter that waits.

`Nginx.redirect` with a path makes the internal redirect after the filter: the response of the other location takes the place of the one that the filter ran on (since 2.8.3; see [Nginx.redirect](../class_and_method/README.md#nginxredirecturl_or_internal_location-http_statusnginxhttp_moved_temporarily)).

### A filter that raises

When the code of a header filter or a body filter ends with an exception that it does not rescue, the response goes out as it was before the filter, with its headers and its body, and with what the code had changed until then. Its status is 500 (since 2.8.3 also for the response of an upstream over HTTP/1.1; up to 2.8.2 the client got the status of the upstream there). `error.log` has the exception at the `error` level (`mrb_run failed`).

A filter that keeps something from the client, such as one that masks a value or refuses a response, therefore rescues the exception and answers with a body of its own, or with an empty one:

```nginx
location /profile {
    proxy_pass http://backend;
    proxy_set_header Accept-Encoding "";    # the filter reads no compressed body
    mruby_output_header_filter_code '
      Nginx::Headers_out.new.delete "X-Account"
    ';
    mruby_output_body_filter_code '
      f = Nginx::Filter.new
      begin
        unless f.body.empty?                # the response to HEAD
          profile = JSON.parse(f.body)
          profile.delete "email"
          f.body = JSON.generate(profile)
        end
      rescue Exception => e
        Nginx.log Nginx::LOG_ERR, "the filter failed: #{e.message}"
        f.body = JSON.generate("error" => "the response cannot be checked")
        Nginx.return Nginx::HTTP_INTERNAL_SERVER_ERROR
      end
    ';
}
```

- The `begin` holds everything that can raise, `Nginx::Filter#body` included: it raises an `ArgumentError` for a body of 10485760 bytes or more (10 MB, `MRB_STR_LENGTH_MAX` in `build_config.rb`), so such a body goes out unfiltered without the `rescue`. `rescue Exception` holds the exceptions that a plain `rescue` lets through as well, such as `SystemStackError`.
- The headers of the response go out in both cases. The header filter deletes the one that must not go out, because it also runs for the responses for which the body filter does not run. A header filter whose code can raise deletes such a header first.
- A header filter cannot replace the body. A location that has to hold the body back does the check in a body filter.
- For the response to HEAD, the body filter runs with an empty body. Without the test for it, `JSON.parse` raises, and a client that sends HEAD, such as a health check, gets the status 500.
- A body filter does not run for a response without `Content-Length`, such as a chunked one or most 304s: its headers, as the header filter left them, and its body go out as they are. A body that must not go out needs an upstream that sends `Content-Length`.

v3 sends 500 without the response after such an exception.

## mruby_enable_read_request_body

```
Syntax:  mruby_enable_read_request_body on | off;
Default: off
Context: server, location
Phase:   initialize master process
```

When set to the value on, ngx_mruby reads a HTTP request body before calling mruby code.

Due to nginx event driven nature, a request body is not always read when invoking a handler like mruby_content_handler.
The directive force to read the request body.

When the body is not complete yet, a post-read, server rewrite, rewrite, access or content handler runs once nginx has read the rest of it, and the request then goes on with the later phases, also with a phase handler that waits for a subrequest, such as `auth_request`.
If the client closes the connection or `client_body_timeout` expires first, nginx ends the request and the handler does not run; after `client_body_timeout` nginx closes the connection without a response, and the access log records status 408.
Before 2.7.1, a server rewrite, rewrite or content handler whose body was not complete never ran, and the client got no response; after a post-read or access handler had waited for the body, a later phase handler that waits for a subrequest, such as `auth_request`, was not resumed.
It is also resumed when nginx has read the last part of the body without a wait (since 2.8.3).

A post-read and a server rewrite handler run before nginx selects the location of the request, and so before it compares the body with the `client_max_body_size` of that location. For them, the limits are:

- A request whose `Content-Length` is larger than the `client_max_body_size` of the server and of every location in it gets 413 before nginx reads the body, and the handler does not run. With `client_max_body_size 0` for the server or for one of the locations, there is no such limit. A named location does not count: when one of these handlers or a `return` of the server block gives a status whose `error_page` is a named location, the request has the limit of this item, also if the named location has a larger one.
- A body with a `Content-Length` up to the largest of these limits is read, and the handler runs. nginx then applies the limit of the location that it selects. When only one location takes large bodies, nginx therefore reads such a body for the other locations too, and answers 413 after that. To keep the smaller limits, read the body in access handlers of the locations instead, or give the location with the larger limit a server of its own.
- While nginx reads a body without a `Content-Length` (chunked, or over HTTP/2 or HTTP/3 without the header), it applies the limit of the server, also when the location has a larger one.

nginx has not selected a location when it answers the 413 of the first and of the last item, so it uses the configuration of the `server` block. An `error_page 413`, an `add_header` with `always`, an `access_log` or a `mruby_log_handler` that only a location has does not apply to these responses: write it in the `server` block too.

Up to 2.8.2, nginx read a body of any `Content-Length` for these two handlers, and compared it with the limit afterwards.

`mruby_set` and `mruby_set_code` handlers, log handlers and header and body filters cannot wait for the rest of the body, because nginx goes on as soon as they return.
They see the body only when it is complete before they run: when an earlier handler or module has read it, or, for HTTP/1.x with a `Content-Length` header, when the whole body is in the buffer that nginx read the request headers into (`client_header_buffer_size`, or a buffer of `large_client_header_buffers` when the headers needed one).
A chunked body, an HTTP/2 or HTTP/3 body, and a body of which only a part is in that buffer count as not complete, even when the rest has already arrived.
Otherwise they run without the body (`Nginx::Request#body` returns `nil`), and ngx_mruby logs that at the `info` level.
A body that a post-read, server rewrite, rewrite, access or content handler is still waiting for does not count as complete either: when nginx ends that read without the rest of the body (the client closes the connection, `client_body_timeout` expires, or nginx answers 400 or 413 to the body), a log handler or a filter that runs afterwards runs at once, without waiting for the rest, and the waiting handler does not run.
`Nginx::Request#body` then returns the part of the body that nginx had read before it ended the read, or `nil` when that part did not fit in `client_body_buffer_size` and nginx had written it to a temporary file.
A later handler that can wait, or a module such as `proxy_pass`, still reads the whole body. Since 2.8.3, every handler that runs after nginx has read the body gets it, a header filter and a log handler included, also when an earlier handler, or the `set` directive of nginx, has read `Nginx::Request#body`, `$request_body` or `$request_body_file` before the body was complete, or a subrequest, which has no body, has read them. The access log has the body as well; only when the `set` directive or a subrequest read the variable too early, and no handler of ngx_mruby has run since nginx read the body, nginx writes `-` as it does without ngx_mruby.
A variable that nginx computes from `$request_body`, such as the one of a `map`, keeps the value of its first use in the request, as the variables of nginx do: read it only after the body is complete.
To give these handlers the whole body, read it first in a handler that can wait and runs before them, such as a server-level `mruby_post_read_handler_code`.
Before 2.7.1, such a handler did not run its code when the body was not complete, and the body read that it had started ran the phases of the request again when it completed (since 2.7.1 it runs at once, without waiting for the rest of the body, as described above).

## mruby_upstream_keepalive

```
Syntax:  mruby_upstream_keepalive connections;
Default: -
Context: upstream
Phase:   initialize master process
```

Activates the cache for connections to upstream servers.
It works as ngx_http_upstream_module's [keepalive](https://nginx.org/en/docs/http/ngx_http_upstream_module.html#keepalive) without the parameter `local`, but `keepalive_requests`, `keepalive_time` and `keepalive_timeout` do not apply to its connections.

All locations that use the `upstream {}` block share the cache, and a request takes any cached connection to the address of its server, also one that another location opened with other settings of `proxy_ssl_verify`, `proxy_ssl_certificate`, `proxy_ssl_name` or `proxy_http_version`.
Give locations whose settings differ an `upstream {}` block each.
Since nginx 1.29.7, nginx's own `keepalive 32 local` is on by default and does not share connections between locations; `keepalive 0;` in the block turns it off and leaves the connections to `mruby_upstream_keepalive`.

`sticky learn` with the parameter `header` (nginx 1.29.6 and later) and `least_time header inflight` (nginx 1.31) of the same `upstream {}` block work as they do with nginx's `keepalive`.
Before 2.7.17, `sticky learn ... header` had to come after `mruby_upstream_keepalive` in the block, and `least_time header inflight` did not count the time of the header.

A connection whose request body nginx has not finished sending is not kept, as nginx's `keepalive` does not keep one; before 2.7.17 it was kept and reused for a later request.
A worker that is ending, after a reload or `nginx -s quit`, keeps no connection either (since 2.8.4). Up to 2.8.3 it kept the connection of a response that it finished then, and `error.log` got `open socket #... left in connection ...` at the `alert` level when the worker ended.
In a module built with `--with-compat` and without `--with-http_ssl_module` and loaded into an nginx that has SSL, a TLS connection to an `https` upstream is not kept, because the module cannot shut the connection's SSL down; nginx opens a new connection for each request. Build the module with `--with-http_ssl_module` to reuse those connections. Before 2.7.17, such a build did not answer the `https` upstream requests of a block with `mruby_upstream_keepalive`.

# Stream module directives

ngx_mruby also supports TCP/UDP stream. The stream module directives are similar to The HTTP module directives.
The code of `mruby_stream` and `mruby_stream_code` runs in the session's access phase. When a UDP handler waits in `Nginx::Stream::Async.sleep`, later datagrams of that session do not restart it or extend its current wait. Those later payloads are discarded, not queued for the phase after the code; the first datagram remains available. See [Nginx::Stream::Async#sleep](../class_and_method/README.md#nginxstreamasyncsleep) before using a wait in a UDP proxy.

When several `server` blocks have the same `listen` address and nginx chooses among them by `server_name` (nginx 1.25.5 and later), the code that runs is that of the default server of the address: the first of the blocks, or the one with `default_server`. nginx reads the name from the TLS handshake in a later phase, with `listen ... ssl` as well as with `ssl_preread on`. The code of another block does not run, also when nginx then answers with that block, and nginx does not report it. The directives `allow` and `deny` of nginx work in the same phase and in the same way.
An access control for such an address therefore belongs in its default server, where it decides for the connections of every name. For code of its own for each name, give each name a `listen` address of its own. With the event method epoll or kqueue (the default on Linux, FreeBSD and macOS), nginx can pass a connection on to that address by the name, and the code of the `server` that gets the connection runs:

```nginx
stream {
  map $ssl_preread_server_name $listen_of_name {
    a.example.com 127.0.0.1:12351;
    b.example.com 127.0.0.1:12352;
  }

  server {
    listen 12350;
    ssl_preread on;
    pass $listen_of_name;
  }

  server {
    listen 127.0.0.1:12351;
    mruby_stream /path/to/a.rb;
    proxy_pass 192.0.2.10:443;
  }

  server {
    listen 127.0.0.1:12352;
    mruby_stream /path/to/b.rb;
    proxy_pass 192.0.2.11:443;
  }
}
```

`ssl_preread` and `$ssl_preread_server_name` come from the nginx module `ngx_stream_ssl_preread_module`, which nginx does not build by default. The example needs an nginx configured with `--with-stream_ssl_preread_module`; without that module, nginx does not start with it (`unknown directive "ssl_preread"`). `build.sh` does not give the option by default: set `NGINX_CONFIG_OPT_ENV` to all the nginx options that you need, this one among them ([Using build.sh](../install/README.md#3-a-using-buildsh)).

Here are examples of the stream module directives.

#### nginx.conf
```nginx
server {
    mruby_stream /path/to/stream.rb;
}
```

#### nginx.conf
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

#### nginx.conf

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

The code of `mruby_stream_init` and `mruby_stream_init_code` runs once for each configuration, in the master process, when nginx has read the `stream` block: before nginx opens its ports and the log files of the configuration, and before it starts the workers.
An exception that the code does not rescue refuses the configuration, as one in `mruby_init` does. nginx does not start with it, and in a reload the master process and its workers go on with the configuration that they have. The line `mrb_run failed. error: ...` names the exception and the line of the configuration where the `stream` block ends.
In a reload, `error.log` has that line; `nginx -s reload` does not find the exception. `nginx -t` runs the code, and exits with 1 when it raises. Run `nginx -t` before each reload.
When nginx refuses a configuration for a reason that it finds after the `stream` block, for example a port that it cannot open, the code has already run, and what it changed outside nginx stays changed.
Before v2.8.4, the code ran after nginx had opened its ports, and an exception in a reload ended the master process.

*TODO*

* Add descriptions to the above examples
* Add directive references like HTTP module
