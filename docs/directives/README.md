# Directives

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

When the script file of a handler, of `mruby_set` or of an output header or body filter without 'cache' cannot be read or compiled at the time it is invoked, only that request fails: it gets 500, which `error_page` can replace, and `error.log` has the line `failed to recompile` and the exception of the file. For a filter, the 500 takes the place of the response, as after an exception of its code ([A filter that raises](#a-filter-that-raises)). A log handler runs after the response, which does not change.
This holds since v3.0.0-rc.5; up to v3.0.0-rc.4 nginx closed the connection without a response in most of these cases, and the next handler that ran in the worker could fail too.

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

## Messages logged while nginx reads the configuration

While nginx reads the configuration, ngx_mruby logs these messages at the `info` level:

* `ngx_mruby/VERSION (mruby/VERSION) mechanism enabled`, once for the `http {}` block
* `compile info: code->code.file=(...)` or `compile info: code->code.string=(...)` for each directive with Ruby code, in `http {}` and in `stream {}`
* `target variable=(...)` for each `mruby_set` and `mruby_set_code`

nginx logs what happens while it reads the configuration through its startup log, not through the log that `error_log` configures.
The startup log is the file given with `nginx -e` (nginx 1.19.5 and later), or else the error log path compiled into nginx (`--error-log-path`, `logs/error.log` under the prefix by default), and its level is `notice` whatever `error_log` says.
nginx uses the configured `error_log` only after it has read the configuration. So:

* A start of nginx does not write these messages, whatever the level of `error_log`.
* `nginx -t` raises the startup log to `info`, so it writes them to the startup log.
* A reload (`nginx -s reload`) reads the new configuration through the `error_log` of the running configuration, so it writes them when that `error_log` is at `info` or `debug`.

A script file that cannot be opened, or an argument that a directive does not accept, is still logged at `emerg`, and nginx stops.

In ngx_mruby v2 these messages were logged at `notice`, so the startup log wrote them at every start, also with `error_log ... warn;` ([#320](https://github.com/matsumotory/ngx_mruby/issues/320)).
From v3 on, to see them, run `nginx -t -e stderr`, read the startup log after `nginx -t`, or reload with `error_log` at `info`.

## Messages logged around the code of a handler

When the code of a handler or filter runs for a request, or `mruby_stream_code` for a session, ngx_mruby logs messages around it at the `info` level.
They are in the log when `error_log` is at `info` or `debug`, and not at `notice` or above, the default level `error` included.
For an access handler with `Nginx.return Nginx::DECLINED`, they are these, each followed by the client, the server and the request:

```
hooked mruby inline access code: 28 bytes
ngx_mruby INFO ngx_mrb_run_request:1413: already finish this fiber, can not resume
ngx_mruby INFO ngx_mrb_finalize_rputs:412: mrb_run info: rputs_chain is null and return NGX_OK
```

The messages are:

* `hooked mruby file-based NAME code: ...` and `hooked mruby inline NAME code: ... bytes`, with the path of the script or the length of the code in the directive, before the code of a phase handler, of `mruby_set` or of the body filter runs. `NAME` is the phase (`post_read`, `server_rewrite`, `rewrite`, `access`, `content` or `log`), `set_handler`, or `body_filter_handler` (inline `body_filter_inline_handler`). The other filters, the body reader and `mruby_stream_code` have no such message
* `mrb_run info: ai=...` when the request reads and compiles the script file again, without the parameter `cache` and without `mruby_cache on`
* `set variable key:... len:...`, with the name and the length of the value, for each nginx variable that the code sets through `Nginx::Var`
* `already can resume this fiber` when the code waits (`Nginx::Async`). When nginx calls a phase handler again after the wait, it logs its `hooked` message again
* `the handler waits; its code is not run again` when nginx runs the phases while the code of a phase handler or `mruby_stream_code` still waits, for example for another datagram of a UDP session
* `no reply to the UDP client on shutdown` when a later phase, such as `return`, sends to the client of a UDP session whose `mruby_stream_code` waited until its worker began to shut down ([Nginx::Stream::Async#sleep](../class_and_method/README.md#nginxstreamasyncsleep))
* `already finish this fiber, can not resume` when the code has ended, also with an exception, which is logged at `error`
* `fiber done in request phase` and `mrb_run info: return value len:...`, with the length of the value, for the result of `mruby_set`
* `mrb_run info: rputs_chain is null and return NGX_OK`, in most cases, when a phase handler or the body filter has ended without output

The name and the number before the message are the function and the line of the source, so they change between versions.
In stream, the messages start with `ngx_mruby-stream-module` instead of `ngx_mruby`.
A program that counts the messages of nginx at the `info` level counts these as well: this is why `error_log.t` and `syslog.t` of nginx's own test suite fail when every request runs handlers ([Results of nginx-tests](../test/README.md#results-of-nginx-tests)).

Other messages at the `info` level are described with their directives, for example [mruby_enable_read_request_body](#mruby_enable_read_request_body) and [mruby_output_event_filter](#mruby_output_event_filter-and-mruby_output_event_filter_code).

# HTTP module directives

* [mruby_init and mruby_init_code](#mruby_init-and-mruby_init_code)
* [mruby_init_worker and mruby_init_worker_code](#mruby_init_worker-and-mruby_init_worker_code)
* [mruby_exit_worker and mruby_exit_worker_code](#mruby_exit_worker-and-mruby_exit_worker_code)
* [mruby_ssl_handshake_handler and mruby_ssl_handshake_handler_code](#mruby_ssl_handshake_handler-and-mruby_ssl_handshake_handler_code)
* [mruby_server_context_handler_code](#mruby_server_context_handler_code)
* [mruby_add_handler](#mruby_add_handler)
* [mruby_cache](#mruby_cache)
* [mruby_post_read_handler and mruby_post_read_handler_code](#mruby_post_read_handler-and-mruby_post_read_handler_code)
* [mruby_server_rewrite_handler, mruby_server_rewrite_handler_code, mruby_rewrite_handler and mruby_rewrite_handler_code](#mruby_server_rewrite_handler-mruby_server_rewrite_handler_code-mruby_rewrite_handler-and-mruby_rewrite_handler_code)
* [mruby_access_handler and mruby_access_handler_code](#mruby_access_handler-and-mruby_access_handler_code)
* [mruby_content_handler and mruby_content_handler_code](#mruby_content_handler-and-mruby_content_handler_code)
* [mruby_log_handler and mruby_log_handler_code](#mruby_log_handler-and-mruby_log_handler_code)
* [mruby_set and mruby_set_code](#mruby_set-and-mruby_set_code)
* [mruby_variable](#mruby_variable)
* [mruby_shared_dict](#mruby_shared_dict)
* [mruby_output_body_filter, mruby_output_body_filter_code, mruby_output_header_filter and mruby_output_header_filter_code](#mruby_output_body_filter-mruby_output_body_filter_code-mruby_output_header_filter-and-mruby_output_header_filter_code)
* [mruby_output_event_filter and mruby_output_event_filter_code](#mruby_output_event_filter-and-mruby_output_event_filter_code)
* [mruby_output_body_reader and mruby_output_body_reader_code](#mruby_output_body_reader-and-mruby_output_body_reader_code)
* [mruby_enable_read_request_body](#mruby_enable_read_request_body)
* [mruby_upstream_keepalive](#mruby_upstream_keepalive)
* [mruby_upstream_first_byte_timeout](#mruby_upstream_first_byte_timeout)
* [mruby_output_filter and mruby_output_filter_code (removed)](#mruby_output_filter-and-mruby_output_filter_code-removed)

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
`Nginx.log` writes to nginx's error log here (since v2.7.1; v2.7.0 raised a `RuntimeError`).
Request-scoped methods such as `Nginx::Request`, `Nginx::Var` and `Nginx.rputs` raise a `RuntimeError` here (since v2.7.1; in v2.7.0 they crashed the worker).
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
`Nginx.log` writes to nginx's error log here (since v2.7.1).
Request-scoped methods such as `Nginx::Request`, `Nginx::Var` and `Nginx.rputs` raise a `RuntimeError` here (since v2.7.1; in v2.7.0 they used the last request that the worker had handled, or crashed the worker when it had handled none).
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
`Nginx::SSL.log` writes to the log of the connection, and `Nginx.log` writes to nginx's error log (since v2.7.1).
Request-scoped methods such as `Nginx::Request`, `Nginx::Var` and `Nginx.rputs` raise a `RuntimeError` here (since v2.7.1; in v2.7.0 they used the last request that the worker had handled, or crashed the worker when it had handled none).
See [Nginx.errlogger](../class_and_method/README.md#nginxerrloggerlog_level-string) for what code outside a request can call.

## mruby_server_context_handler_code

```
Syntax:  mruby_server_context_handler_code 'YOUR MRUBY CODE HERE';
Default: -
Context: server
Phase:   read the configuration, in the master process
```

The code runs once for its `server` block, while nginx reads the configuration, in the master process.
It configures the server: [`Nginx::Server#add_listener`](../class_and_method/README.md#nginxserveradd_listenerhash) adds a `listen` address to it.
No request exists yet, so the request-scoped methods raise a `RuntimeError` here.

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
A URI that nginx does not map to a file gets 500 (since v3.0.0-rc.5; up to v3.0.0-rc.4 the request got no response): that is the case in a location with `alias` when a `rewrite ... break` changed the URI, or when a script took it out of the location with `Nginx::Request#uri=`. Use `root` in such a location.
The script is read and compiled at each request, also with `mruby_cache on`. A file that cannot be read or compiled, such as a directory, gives 500 to the request for it only (see [Caching compile code](#caching-compile-code)).

## mruby_cache

```
Syntax:  mruby_cache on | off;
Default: off
Context: server, location
Phase:   initialize master process
```

When set to the value on, nginx compiles the script files of the post-read, server rewrite, rewrite, access, content and log handlers, the header, body and event filters and `mruby_set` of the server or location once, when it reads the configuration, as the parameter `cache` does for one directive.
`mruby_ssl_handshake_handler` and the init and exit hooks take only their own parameter `cache`.
With off, a script file without `cache` is read from disk and compiled for every request, so that a change of the file takes effect at the next request (see [Caching compile code](#caching-compile-code)).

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
It is first phase of HTTP request handling.
nginx's [realip module](https://nginx.org/en/docs/http/ngx_http_realip_module.html) works in the same phase, before these handlers (since v3.0.0; on the 2.x line, after them): in a server with `set_real_ip_from`, `Nginx::Connection#remote_ip` and `$remote_addr` are the address of the client here, and `$realip_remote_addr` is that of the load balancer. The module has read the header of `real_ip_header` by then, so a handler that changes this header does not change the address. For a `set_real_ip_from` in a `location`, which nginx has not selected yet, decide on the address in an access handler ([Nginx::Connection#remote_ip](../class_and_method/README.md#nginxconnectionremote_ip)).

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
A handler that refuses a request returns a status, for example `Nginx.return Nginx::HTTP_FORBIDDEN`. The last `Nginx.return` counts, so do not write a `Nginx.return Nginx::DECLINED` after it: use `if` and `else`, as in the example of [Nginx.return](../class_and_method/README.md#nginxreturnnginx_status_code).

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
In an HTTP log handler, the methods that change the request, the head of the response or the output, such as `Nginx.rputs`, `Nginx.return` and `Nginx::Headers_out#[]=`, raise a `RuntimeError`, because the response is already sent (since v3.0.0; on v2 `Nginx.rputs` and `Nginx.echo` wrote no response bytes there; see [Where the methods work](../class_and_method/README.md#where-the-methods-work)). Use `Nginx.log` to write to the error log, and `Nginx::Var` to pass values to `access_log`.

Since v3.0.0, they run first in the log phase, before `access_log`: an `access_log` whose `log_format` names a variable that a log handler assigns with `Nginx::Var` writes the assigned value. When a location has both, the handler of `mruby_log_handler` runs before that of `mruby_log_handler_code`. They also run before the log-phase handlers of the other modules whose postconfiguration runs before that of ngx_mruby; a module whose postconfiguration runs later adds its log-phase handlers after them.

A log handler does not change the status that `access_log` and the later log-phase handlers write. After each log handler, the status of the response is the one that was sent, also when the handler raised an exception, which still goes to `error.log`.

In a log handler, `Nginx.redirect` with a local URI raises a `RuntimeError` and makes no internal redirect, because the log-phase handlers after it run on the same request (since v3.0.0; see [the release notes of v3.0.0](../releases/v3.0.0.md#nginxredirect-with-a-local-uri-raises-a-runtimeerror-in-a-log-handler-770)).

On v2, the log handlers ran after `access_log`, and the access log line had the values of the variables from before them (see [the release notes of v3.0.0](../releases/v3.0.0.md#access_log-writes-the-variables-that-mruby-log-handlers-set-and-the-status-that-was-sent-770)).

```nginx
log_format with_value '$request_uri $status $log_value';

server {
    access_log logs/access.log with_value;

    location = /assign {
        set $log_value "unset";
        mruby_content_handler_code 'Nginx.rputs "assign"';
        mruby_log_handler_code 'Nginx::Var.new.log_value = "from-ruby"';
    }
}
```

The access log line of `GET /assign` is `/assign 200 from-ruby`.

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

When the code returns `nil`, the variable is an empty string, also when the code has set a status with `Nginx.return` (since v3.0.0-rc.6). For a variable by which an `if` refuses a request, return a String such as `"1"`.

If the code raises an exception before it waits in `Nginx::Async.sleep`, ngx_mruby logs it, the variable is set to an empty string (as when the code returns `nil`), also when an earlier directive of the location gave it a value, and the request goes on. The `RegexpError` of a search that takes more steps than [its limit](../class_and_method/README.md#the-limit-of-the-steps-of-a-regular-expression) gives 500 instead: whether it comes depends on the value that the code looks at, which can be one of the client. For `$args`, `Nginx::Var#args` is then `nil`, as for a request without a query. When an exception ends the code after one of the calls that are listed below, the request gets 500 instead.
If the code raises after the sleep, the request gets 500, as described under [Nginx::Async#sleep](../class_and_method/README.md#nginxasyncsleepmsec).

The value of the code is converted to a String with `to_s`. When the value has no `to_s`, when `to_s` raises, or when it returns an object that is not a String, ngx_mruby logs the exception (a `TypeError` for the object that is not a String) and the request gets 500, with or without a sleep. Unlike an exception of the code, which leaves the variable empty, such a value ends the request: the code returned a value that the variable cannot hold.

Since v3.0.0, when the variable is `$args`, a value that contains a CR, an LF or a NUL is rejected in the same way as a value that cannot be converted: ngx_mruby logs an `ArgumentError` and the request gets 500, with or without a sleep. Other variables keep such a value.

When a call that could answer or end the request on v2 raises in the code of `mruby_set` or `mruby_set_code` on v3 and an exception ends the code, that of the call or another one, the request gets 500 and does not go on, so that a request that the code meant to refuse does not reach the upstream of its location (since v3.0.0-rc.6; up to v3.0.0-rc.5 the variable was empty and the request went on). These calls are:

- `Nginx::Async::HTTP.sub_request`, because nginx does not wait for a subrequest of the rewrite script. Call it in a rewrite or access handler, and set the variable there with `Nginx::Var#set` ([the release notes of v3.0.0](../releases/v3.0.0.md#nginxasynchttpsub_request-raises-a-runtimeerror-in-an-mruby_set-handler-735)).
- `Nginx.redirect` with a local URI, because the rewrite script goes on after the handler. A redirect with a URL works there ([the release notes of v3.0.0](../releases/v3.0.0.md#nginxredirect-with-a-local-uri-raises-a-runtimeerror-in-mruby_set-handlers-and-output-filters-833)).
- `Nginx.rputs` and `Nginx.echo`, because the handler has no output of its own ([the release notes of v3.0.0](../releases/v3.0.0.md#methods-that-have-no-effect-in-a-handler-raise-a-runtimeerror-there-826)).
- `exit`, which raises `SystemExit`, when this exception ends the code ([the release notes of v3.0.0](../releases/v3.0.0.md#exit-in-a-handler-raises-systemexit-instead-of-ending-the-worker-process-766)).

The request gets 500 in the same way when an exception ends the code after one of the following calls. On v2 they worked or did nothing, and code after them could refuse the request; on v3 they raise:

- `Nginx::Filter#body` ([the release notes of v3.0.0](../releases/v3.0.0.md#methods-that-have-no-effect-in-a-handler-raise-a-runtimeerror-there-826)).
- An assignment to a variable that nginx does not know, does not let scripts change or keeps no value of ([the release notes of v3.0.0](../releases/v3.0.0.md#assigning-a-variable-that-nginx-does-not-know-or-does-not-let-scripts-change-raises-854)).
- `Nginx::Upstream#server=` with a host name, or with an address that only the system resolver reads, such as `127.1` ([the release notes of v3.0.0](../releases/v3.0.0.md#nginxupstreamserver-raises-argumenterror-for-a-host-name-instead-of-resolving-it-680)).
- `Nginx::Headers_out#[]=` with a `Content-Length` that is not one non-negative decimal ([the release notes of v3.0.0](../releases/v3.0.0.md#content-length-set-through-nginxheaders_out-is-nginxs-own-length-874)).

Code that rescues the exception and ends without one goes on. After any other exception of code that has not slept, except the `RegexpError` above, the variable is empty and the request goes on, also past an mruby access handler that sets no result, which answered 500 on v2 ([the release notes of v3.0.0](../releases/v3.0.0.md#a-handler-that-sets-no-result-does-not-take-the-result-of-an-earlier-handler-715)). `error.log` has the exception:

```
mrb_run failed: return 500 HTTP status code to client: error: #<RuntimeError: Nginx.redirect with a local URI is not available in an mruby_set handler>
```

To send the request to another location, or to refuse it, call `Nginx.redirect` or `Nginx.return` in a rewrite or access handler.

When the code waits in `Nginx::Async.sleep`, the directives of the same rewrite script after the `mruby_set` run before the sleep ends, without the value: they read the value that the variable had before, which is empty when nothing had set it (since v3.0.0-rc.6; up to v3.0.0-rc.5 the value could be that of another variable, which an earlier directive of the script had set). `$args` is the exception: it is empty while its code waits, so that neither its earlier value nor the query of the client is left. When the code returns, the variable is set and the request goes on with the next handler of its phase, as without the sleep, so the later phases (`proxy_pass`, a content handler) read the value. A status that the code sets with `Nginx.return` does not end the request, with or without the sleep. Since v3.0.0; on v2, a request whose code slept ended without a response, unless an earlier handler of the request had returned `Nginx::DECLINED`, and a status set after the sleep ended the request with that status (see [the release notes of v3.0.0](../releases/v3.0.0.md#an-mruby_set-handler-that-waits-in-nginxasyncsleep-sets-its-variable-and-the-request-goes-on-715)).

A later `mruby_set` or `mruby_set_code` of the same script also starts while the code of an earlier one sleeps, and each sets its own variable. When several of them sleep, the request goes on when the last one has ended, so the later phases read the values of all. An exception after the sleep of one answers 500, and the others do not go on. Since v3.0.0-rc.5; up to v3.0.0-rc.4 the code of the later one did not run, and its variable got the value of the earlier one.

## mruby_variable

```
Syntax:  mruby_variable $VARNAME [value];
Default: -
Context: http
Phase:   initialize master process
```

Since v3.0.0. Declares the variable `$VARNAME` for scripts to assign with `Nginx::Var`, without a `set` that runs in the request. nginx needs a variable to be declared before a script can assign it, and before `proxy_set_header`, `add_header`, `log_format` and the other directives can read it. A `set` does declare it, but it also runs in its phase: a `set` at the `server` level runs in the server rewrite phase after the handler of `mruby_server_rewrite_handler` or `mruby_server_rewrite_handler_code`, and overwrites the value that the handler assigned.

Until a script, or a `set`, assigns the variable in a request, it reads as `value`, which may contain variables, as the value of `set` may. Without `value`, the variable reads as the empty string. An assignment replaces the value for the rest of the request, as `set` does; the next request starts again from `value`.

nginx computes `value` when the request reads the variable for the first time, not in a phase as `set` does, and keeps the result for the rest of the request. Nothing runs for a request that does not read the variable. The time of that first read decides what a variable in `value` gives:

- With `mruby_variable $t "$request_time";`, when only `access_log` reads `$t`, the log line has the time of the whole request (for example `0.152`), where `set $t $request_time;` in the location gives the time at the rewrite phase (`0.000`). When a server rewrite handler reads `Nginx::Var.new.t` first, the value is fixed at that read (`0.000`), and the access log line has `0.000` too.
- With `mruby_variable $up "$upstream_addr";`, a `log_format` or an `add_header` that reads `$up` gives the address of the upstream (for example `127.0.0.1:8080`), where `set $up $upstream_addr;` gives the empty string, because nginx has chosen no upstream in the rewrite phase. A read in a rewrite or access handler fixes the empty string for the rest of the request.
- The value is kept with the variables of the request, which an internal redirect keeps and a subrequest shares with its main request, as for `set`. A default that a subrequest reads first, such as `"$uri"`, has the value of the subrequest for the main request as well.

To fix the value at a phase, assign it in that phase, with `set` or a handler.

`mruby_variable` refuses, when nginx reads the configuration, a name that nginx or another module defines with a value of its own: `nginx -t` fails for `$uri` or `$args`, for the names of the variables of a request header, an argument or a cookie (`$http_NAME`, `$arg_NAME`, `$cookie_NAME` and the other prefixes), for a variable of `map` or `geo` before or after the directive, and for a second `mruby_variable` of the same name. A named capture of a regular expression with the same name, in a `location`, an `if` or a `map` (`(?<agent_key>...)` for `$agent_key`), is refused as well, before or after the directive: nginx gives such a variable a get handler that ngx_mruby cannot tell from that of another module, so the message names both causes.

The directives that only assign a variable and are accepted before or after `mruby_variable` are `set`, `mruby_set`, `mruby_set_code` and the other directives built on ngx_devel_kit; the directive and they both assign the variable. A directive of another module that only assigns a variable may be accepted in one order and refused in the other: `auth_request_set` is refused before `mruby_variable` and accepted after it, because it gives the variable its own get handler only when the variable has none.

The directive is only allowed in the `http` block, because nginx declares a variable for the whole `http` block. Its value is the same in every location.

```nginx
http {
    mruby_variable $agent_id "-";
    mruby_variable $agent_tier "-";

    log_format agent '$request_uri $status $agent_id $agent_tier';

    # the API keys, each with the id for the log and the tier
    mruby_init_code '
      AGENTS = {
        "<API key of agent 1>" => ["agent-1", "paid"],
        "<API key of agent 2>" => ["agent-2", "free"],
      }
    ';

    upstream backend {
        server 127.0.0.1:8080;
    }

    server {
        access_log logs/agent.log agent;

        mruby_server_rewrite_handler_code '
          r = Nginx::Request.new
          id, tier = AGENTS[r.headers_in["X-Agent-Key"].to_s]
          if id
            r.var.agent_id = id
            r.var.agent_tier = tier
          else
            Nginx.return Nginx::HTTP_UNAUTHORIZED
          end
        ';

        location / {
            proxy_set_header X-Agent-Key "";
            proxy_set_header X-Agent-Id $agent_id;
            proxy_set_header X-Agent-Tier $agent_tier;
            proxy_pass http://backend;
        }
    }
}
```

A request with the key of agent 1 reaches the backend with `X-Agent-Id: agent-1` and `X-Agent-Tier: paid`, without the key, and its access log line is `/ 200 agent-1 paid`. A request without a listed key gets 401, and its access log line is `/ 401 - -`, with the values of the declarations.

## mruby_shared_dict

```
Syntax:  mruby_shared_dict NAME SIZE [evict];
Default: -
Context: http
Phase:   -
```

Since v3.0.0. Declares the shared dictionary `NAME`: a zone of `SIZE` bytes of nginx's shared memory with keys and values that every worker reads and changes. A script gets it with `Nginx::SharedDict["NAME"]`; see [Nginx::SharedDict](../class_and_method/README.md#nginxshareddict-class) for its methods. The directive may appear several times, with different names. Scripts in `stream {}` have no `Nginx::SharedDict`.

A Ruby global variable is the variable of one worker, so a counter in it counts the requests of one worker. An entry of a shared dictionary is one for all workers, and `incr` changes it without losing the change of another worker.

When the zone has no room for a new entry, `set`, `add` and `incr` remove the expired entries, and raise `Nginx::SharedDict::FullError` when that does not make room. With `evict`, they then remove the least recently used entries, also entries whose time to live has not ended, at most 30 in one call. They still raise when that does not make room, so a handler rescues `Nginx::SharedDict::FullError` with `evict` as well. It happens when entries of different sizes share a zone: nginx's slab allocator gives memory to entries of another size only when a whole page is free, and 30 small entries may be spread over as many pages. Use one zone for each size of entry, for example one for counters and one for cached responses. Use `evict` for a cache, and for counters whose keys come from outside, such as a counter per client address, since clients could fill the zone with keys otherwise. Leave it out for a budget or for the cooldown of a credential: an entry that goes away lets requests through that the limit should have stopped.

nginx refuses the configuration when the name is empty or the same as that of another `mruby_shared_dict` or of a zone of another module, when it cannot read the size, when the size is below 8 memory pages (32k with pages of 4 KB), and when the third parameter is not `evict`.

A reload keeps the entries of a zone whose name and size stay the same, and starts with an empty zone when the size has changed. `evict` may change at a reload. The entries are lost when nginx stops, and a binary upgrade starts with empty zones.

An entry takes 112 bytes, its key and its value, rounded up by nginx's slab allocator to a power of two, or to whole pages above half a page.

```nginx
http {
    mruby_shared_dict budgets 1m;

    # the API keys, each with the requests that it may send in a day
    mruby_init_code '
      DAILY_REQUESTS = { "<API key of client 1>" => 1000, "<API key of client 2>" => 5000 }
    ';

    server {
        listen 8080;

        # all workers count the requests of a key together
        location / {
            mruby_access_handler_code '
              key = Nginx::Request.new.headers_in["X-Api-Key"].to_s
              limit = DAILY_REQUESTS[key]
              if limit.nil?
                Nginx.return Nginx::HTTP_UNAUTHORIZED
              else
                n = Nginx::SharedDict["budgets"].incr "requests:#{key}", 1, 86400
                Nginx.return n > limit ? Nginx::HTTP_TOO_MANY_REQUESTS : Nginx::DECLINED
              end
            ';
            proxy_pass http://127.0.0.1:8081;
        }
    }
}
```

The handler checks the key against the list before it counts. If it counted every key that a client sends, a client with made-up keys would never reach the limit, and would fill the zone, after which `incr` raises and nginx answers 500.

## mruby_output_body_filter, mruby_output_body_filter_code, mruby_output_header_filter and mruby_output_header_filter_code

```
Syntax:  mruby_output_body_filter /PATH/TO/YOUR/MRUBY/SCRIPT.rb [cache];
Default: -
Context: http, server, location, if in location
Phase:   
```

```
Syntax:  mruby_output_body_filter_code 'YOUR MRUBY CODE HERE';
Default: -
Context: http, server, location, if in location
Phase:   
```

```
Syntax:  mruby_output_header_filter /PATH/TO/YOUR/MRUBY/SCRIPT.rb [cache];
Default: -
Context: http, server, location, if in location
Phase:   
```

```
Syntax:  mruby_output_header_filter_code 'YOUR MRUBY CODE HERE';
Default: -
Context: http, server, location, if in location
Phase:   
```

The filters are used for processing a response. The header filters are for HTTP header, the body filters are for HTTP body.

A filter given in the `http` block, in a `server` block or in a `location` runs in the locations, nested locations and `if` blocks below it that give no filter of the same kind of their own (since v3.0.0; up to v2, it ran only at the level of its directive, see [the release notes of v3.0.0](../releases/v3.0.0.md#output-filters-given-at-http-or-server-level-or-in-a-location-run-in-the-locations-below-them-835)).

A local header filter replaces the inherited header filter. A local body filter works the same way. The other kind is still inherited.
For example, every location of this server runs the header filter, and `/api` also runs its own body filter:

```nginx
server {
    mruby_output_header_filter_code 'Nginx::Request.new.headers_out["X-Served-By"] = "ngx_mruby"';

    location / {
        root html;
    }

    location /api {
        mruby_content_handler /path/to/api.rb cache;
        mruby_output_body_filter /path/to/body_filter.rb cache;
    }
}
```

There is no directive that turns an inherited filter off. Give the filter in the locations that should run it instead, or give the location that should not run it a filter of the same kind that does nothing, such as `mruby_output_body_filter_code 'nil';`. The response still goes through that filter, so what this section says of a location with a body filter, for example on `Range`, holds there.

A body filter reads the response body with `Nginx::Filter#body` and can replace it with `Nginx::Filter#body=` (or `#output`).
The response then has exactly that body, and `Content-Length` is its length.
Since v2.7.1 this also holds when the body was written with `Nginx.rputs` or `Nginx.echo`; in v2.7.0 such a response kept the length that `Nginx.rputs` had produced, so a replacement body of another length was cut or padded.

The body filter makes a new body from the whole one, so nginx cuts no range out of a response that goes through it: a request with a `Range` header for a static file or a cached response gets the whole new body with 200, and nginx adds no `Accept-Ranges`. In v2.8.2 and earlier, and in v3.0.0-rc.4 and earlier, the header announced the range, which did not fit the new body.
The same holds for the response of an upstream that does not come from a cache: in a location with a body filter, its own or an inherited one, nginx makes the request to the upstream without the `Range` of the client, with `proxy_pass`, `fastcgi_pass`, `uwsgi_pass`, `scgi_pass` and `grpc_pass`, and also without the one that a script sets with `Nginx::Headers_in#[]=` or gives to a subrequest in the `headers:` of `Nginx::Async::HTTP.sub_request`. The upstream sends the whole response, the filter reads all of it, and the client gets the whole new body with 200. nginx then takes the whole response from the upstream for every such request, also when the client asks for a few bytes of a large file, and keeps it in memory for the filter. `$http_range`, `Nginx::Headers_in` and `access_log` still have the header of the client. A content handler that another module gives to the location, such as `js_content`, does not find the header.
In v2.8.3 and earlier, and in v3.0.0-rc.5 and earlier, the upstream got the header, and the filter ran on the part that it sent, so a filter that looks for a text in the body did not find one that began or ended outside of the part. There, `proxy_set_header Range "";` and `proxy_set_header If-Range "";` in the location give the filter the whole body.

A `Range` that the configuration itself sends goes to the upstream: with `proxy_set_header Range $http_range;` (`grpc_set_header Range $http_range;`, `fastcgi_param HTTP_RANGE $http_range;` and so on), also when the location takes the line from the `server` or `http` level, the filter runs on the part that the upstream sends, and the 206 keeps the `Content-Range` of the upstream. Use it only for a filter that gives the right result for any part of the body and leaves its length as it is, never for one that hides or checks something in the body: the client chooses where the part begins and ends. nginx passes the `If-Range` of the client on, as before, so the upstream sends the whole response in place of a part when the file has changed since the client got its first part.
An upstream can also take the range from a header with another name, such as `x-ms-range`, or from an argument of the URI. nginx passes both on, so in front of such an upstream a filter that hides or checks something in the body needs `proxy_set_header x-ms-range "";`, or a location that does not pass the argument on.

In a location with the `slice` directive of nginx, nginx asks the upstream for the response in parts. The body filter runs once, on the whole body, when it has all the parts, and the whole body is in memory, as without `slice`.
The slice module starts with the part that has the first byte of a `Range`. For a range that starts after the first part, the filter has no whole body, and the client gets 416. To send the whole new body with 200 instead, remove the header in an access handler: `Nginx::Request.new.headers_in.delete("Range")`.
When a part does not come, is longer than its range, or gives another length of the whole body in its `Content-Range` than the first part, nginx closes the connection without a response. The length changes when the file on the upstream changes while nginx asks for its parts, or when the first part comes from a cache that has the parts of an older file. nginx also closes the connection when it goes to another location for a part, for an `error_page`, after an exception in a header filter for example, or for the `X-Accel-Redirect` of the upstream: the response of that location is no part of the body. `error_page` applies to the first part, whose response is that of the request. The response to HEAD has no `Content-Length` when the body has more than one part, and the filter does not run for it.
In v2.8.2 and earlier, and in v3.0.0-rc.4 and earlier, the filter ran for each part on its own, and a response of more than one part did not come whole.
In a location with `slice` and only a header filter, the client gets the range. When the filter sets another status than 200, the response has no range: it has the whole body, or, for a range that starts after the first part, the client gets 416.

A body filter runs when it has the whole body, and the header of the response waits for it.
When the upstream ends the response before its `Content-Length`, the filter does not run, and nginx closes the connection of the client without a response. In v2.8.2 and earlier, and in v3.0.0-rc.4 and earlier, the client waited for `send_timeout` first. With `fastcgi_pass`, those versions could also run the filter on the part of the body that had arrived, with NUL bytes after it up to the `Content-Length`, and the client got the result as a whole response.

A filter of nginx can answer with a status instead of sending the header, as `image_filter` does with 415 for an image larger than `image_filter_buffer` when nginx knows the length of the response: a file, a response of an upstream with `Content-Length`, or a body written with `Nginx.rputs`. The client then gets the response for that status, which `error_page` can replace, and the output filters of the location run once more, on that response. In v2.8.3 and earlier, and in v3.0.0-rc.5 and earlier, nginx closed the connection without a response in a location with a body filter.
When nginx does not know the length, as with a chunked response of an upstream, `image_filter` measures the image while it reads the body. The client gets 415 there with or without a body filter, in earlier versions as well. The connection does not stay for the next request then, and a page that `error_page` takes from an upstream does not reach the client.

In a location that a subrequest runs, such as one that an SSI page includes with `<!--# include virtual=... -->`, the body filter works on the body of the subrequest, and the parent response goes on after it with the rest of the page.
When the page includes more than one location, nginx sends the body of each include in the order of the page, after the includes before it.
Since v2.7.10 this also holds for an include that is not the first of the page and has a body filter, when its content handler wrote the body with `Nginx.rputs` or `Nginx.echo`, or when a rewrite handler of the location wrote with them before the request went on to the content; up to v2.7.9 the client got at most the part of the page before such an include, and nginx closed the connection after `send_timeout` (see [the v2.7.10 release notes](../releases/v2.7.10.md)).

A header filter runs before the body has been read.
There `Nginx::Filter#body` and `Nginx::Filter#body=` raise a `RuntimeError` (`#body=` since v2.7.1; `#body` since v3.0.0, it returned an empty string from v2.7.1).

A response that ends at its header, the response to a HEAD request or a 204 or 304, sends no body after the header in a location with an output filter, and nginx keeps an otherwise reusable connection for the next request.
Up to v2.7.11, nginx closed the connection after such a response when it passed a header filter in a location without a body filter, or a body filter, except a HEAD response with a known length through a body filter, which keeps its connection since v2.7.5 (see [the v2.7.12 release notes](../releases/v2.7.12.md)).

For the response to HEAD, a 204 or a 304 of an upstream, nginx has no body to give to a body filter, whatever `Content-Length` it has: `Nginx::Filter#body` returns an empty string there. When the filter leaves the body as it is, the `Content-Length` of the upstream stays. When it sets one, the response has no `Content-Length`, because the length that the response with a body would have is not known, unless the filter also set another status, with which the body goes out.
In v2.8.2 and earlier, and in v3.0.0-rc.4 and earlier, the filter saw as many NUL bytes as the `Content-Length` of the upstream.

nginx's `dav` module answers a PUT with a header alone. The header goes out at once, and a body filter does not run; in v2.8.2 and earlier, and in v3.0.0-rc.4 and earlier, the client got no response in a location with a body filter.

nginx connects the client with the upstream after the 101 of an upstream to a request with `Upgrade` (WebSocket), and after the 200 to `CONNECT` in a location with `tunnel_pass` (nginx 1.31.0 and later). What follows the header is no body and does not go through the filters: the header goes out at once, and a body filter does not run.
A header filter can refuse the connection: when it sets another status from 200 up, for example with `Nginx.return 403`, the client gets that status with an empty body, without the page of an `error_page`, nginx ends the request to the upstream, and the connection of the client closes. After an exception in the filter, nginx ends the request to the upstream as well, and the client gets 500. The upstream has seen the request by then, so a check of the client belongs in an access handler.
In v2.8.2 and earlier, and in v3.0.0-rc.4 and earlier, the status of the filter had no effect on the connection.

`Nginx::Async.sleep` and `Nginx::Async::HTTP.sub_request` raise a `RuntimeError` in both kinds of filter (since v2.7.1), because nginx cannot resume a filter that waits. A filter that calls `Fiber.yield` ends as after an exception.

`Nginx.redirect` with a local URI raises a `RuntimeError` in both kinds of filter and makes no internal redirect, because nginx is sending the response of the request (since v3.0.0; see [the release notes of v3.0.0](../releases/v3.0.0.md#nginxredirect-with-a-local-uri-raises-a-runtimeerror-in-mruby_set-handlers-and-output-filters-833)). A redirect with a URL sets `Location` and the status there, as before.

### A filter that raises

When the code of a header filter or a body filter ends with an exception that it does not rescue, the client gets 500 in place of the response: the filter has not checked or changed all of it, so none of its headers and nothing of its body go out. Since v3.0.0; on v2, and in v3.0.0-rc.4 and earlier, the client got the response as it was, with the status 500 or with that of the upstream (see [the release notes of v3.0.0](../releases/v3.0.0.md#the-response-does-not-go-out-when-the-code-of-an-output-filter-raises)). `error.log` has the exception at the `error` level (`mrb_run failed`), as in the other handlers. The same holds for a filter whose script file cannot be read or compiled at the request. `mruby_output_event_filter` with the parameter `change` stops a stream in the same way ([The parameter change](#the-parameter-change)).

This holds for every response: a static file, `return`, a handler, an upstream, a cached response, and a page that nginx makes itself, such as a redirect, a 401, a 404 or the 502 for an upstream that it cannot reach. The 500 takes the place of that page as well, without its `Location` or `WWW-Authenticate`. A filter that reads each body as JSON raises for the HTML of such a page, so a filter of the `server` block tests the type or the status of the response first.

- `error_page` handles the 500. Without one, the client gets nginx's own page, on which the filters of the location do not run. nginx uses `error_page` once for a request: when the filter raises on a page that nginx made itself, such as a 404, the `error_page` for 500 applies only with `recursive_error_pages on`.
- When the location of the `error_page` has an upstream, that upstream gets the body of the request, also one that nginx wrote to a file. With `proxy_request_buffering off` (`fastcgi_request_buffering` and the like), and with `grpc_pass`, nginx passes the body on to the first upstream without keeping it: the second upstream can then wait for a body that does not come, and the client gets 504 after `proxy_read_timeout`, as after an `error_page` for a status of the first upstream.
- The location of an `error_page` runs its own filters, also those that it takes from the `server` or `http` block. When such a filter raises on the page as well, the client gets nginx's own page. A location of an `error_page` that must not run a filter of the server gives one of the same kind that does nothing, such as `mruby_output_body_filter_code 'nil';`.
- nginx closes a connection of HTTP/1.1 after a 500, as after every 500 of its own.
- In a subrequest, the 500 is the response of the subrequest: a page with an SSI include has the page of the 500 in place of the include, `auth_request` answers 500 after an exception in a header filter (nginx sends no body there, so no body filter runs), and `Nginx::Async::HTTP.sub_request` gives the status 500 and an empty body.
- `proxy_cache` and the like keep the response of the upstream when a body filter refused it. They keep none when a header filter did, because nginx reads no more of the response then.
- When a header filter raises, nginx does not read the body of the response. The code of `mruby_output_body_reader` runs for nginx's own page only, and that of `mruby_output_event_filter` does not run, so code that records the usage in a response gets nothing of it.
- When a body filter raises, the code of `mruby_output_body_reader`, which comes before it, has run for the response, and runs again for nginx's own page. `Nginx::Var.new.status` is 500 in the second run.
- With `slice`, a header filter runs for each slice, and the header of the response goes out with the first one. When the filter raises on a later slice, the response ends there as an incomplete one, and nginx closes the connection.
- The body filter runs for the response to HEAD of an upstream too, and `Nginx::Filter#body` is an empty string there. A filter that raises for an empty body, such as one that calls `JSON.parse`, answers a health check with HEAD with 500. Test `f.body.empty?` first.
- `Nginx::Filter#body` raises an `ArgumentError` for a body of 10485760 bytes or more (10 MB, `MRB_STR_LENGTH_MAX` in `build_config.rb`). Files and downloads that can be as large belong in a location without a body filter, or their filter rescues the exception.

To let the response go on when the code fails, rescue the exception. The response goes out with what the code had changed until then, so assign the body last:

```nginx
location /status {
    proxy_pass http://backend;
    mruby_output_body_filter_code '
      f = Nginx::Filter.new
      begin
        status = JSON.parse(f.body)
        status["served_by"] = "edge"
        f.body = JSON.generate(status)
      rescue => e
        Nginx.log Nginx::LOG_WARN, "the body goes on as it came: #{e.message}"
      end
    ';
}
```

A filter that has to keep something from the client, such as one that masks a value or refuses a response, does not rescue the exception, or answers in the `rescue` with a body of its own. A response without `Content-Length`, such as a chunked one or nginx's own 304, does not run a body filter: its headers and its body go out as they are, also when the filter would raise for it ([Filters](../concepts/filters.md)). So delete a header that must not go out in a header filter, which runs for these responses too.

## mruby_output_event_filter and mruby_output_event_filter_code

```
Syntax:  mruby_output_event_filter /PATH/TO/YOUR/MRUBY/SCRIPT.rb [cache] events=NAME[,NAME...] [max_size=SIZE] [change] [on_error=stop|pass];
Default: -
Context: http, server, location, if in location
Phase:   
```

```
Syntax:  mruby_output_event_filter_code 'YOUR MRUBY CODE HERE' events=NAME[,NAME...] [max_size=SIZE] [change] [on_error=stop|pass];
Default: -
Context: http, server, location, if in location
Phase:   
```

Since v3.0.0. Reads a response whose media type is `text/event-stream` (Server-Sent Events) as events, and runs the code once for each event whose name is listed in `events=`, with [Nginx::Filter::Event](../class_and_method/README.md#nginxfilterevent-class) reading that event. Without the parameter `change`, the filter only reads: every byte of the response goes on unchanged and as soon as nginx has it, and the code runs after nginx's next filter took the bytes of its event. That filter may still hold the bytes, for a slow client or `limit_rate`, when the code runs. With `change` (since v3.0.0-rc.5), the code runs before its event goes on and can change the stream: [The parameter change](#the-parameter-change) says what is different then.

```nginx
mruby_variable $llm_output_tokens;
log_format llm '$remote_addr "$request" $status $mruby_event_count $mruby_event_first_time $llm_output_tokens';

server {
    location /v1/messages {
        proxy_pass https://api.anthropic.com;
        # nginx checks the certificate of the API only with these lines
        proxy_ssl_server_name on;
        proxy_ssl_verify on;
        proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;
        proxy_buffering off;
        proxy_set_header Accept-Encoding "";
        mruby_output_event_filter_code '
          e = Nginx::Filter::Event.new
          Nginx::Var.new.llm_output_tokens = e.json("usage", "output_tokens").to_s
        ' events=message_delta;
        access_log logs/llm.log llm;
    }
}
```

- `events=` lists the names of the events for the code, separated by commas, each 1 to 256 bytes. An event without an `event` field is named `message`, as in a browser. The parameter is required.
- `max_size=` is the largest data of a listed event that the code gets, 1m (1 MiB) by default. The data of a larger event is not kept past that size, the code does not run for it, `$mruby_event_oversize` names it, and nginx logs a line at the `info` level. Its bytes go on to the client unchanged. The terminal events of the OpenAI Responses API (`response.completed` and the like) carry the whole response with its output, so a location that lists them sets the size above the responses that it expects.
- `change` and `on_error=` are described [below](#the-parameter-change).
- The parameters come after the code (after `cache` in the file form), in any order.
- The file form without `cache` and without `mruby_cache on` reads and compiles the script from disk for every listed event, not once per request, and the worker waits for the read. A stream of many listed events reads it as often, so give `cache` (or `mruby_cache on`) outside development.
- Each read and each assignment of `Nginx::Var` takes memory from the request's pool, which nginx gives back only when the request ends. Code that reads or assigns a variable for every listed event makes the memory of one response grow with its number of listed events. For an event that comes many times in a stream, keep the running value in `Nginx::Request#store` and assign the variable once, at the last event. The example above assigns once per response, because a Messages stream has one `message_delta`.
- The filter reads the responses of any status whose `Content-Type` is `text/event-stream`, without case and parameters. Other responses, and responses without a body (to a HEAD request, a 204 or 304), pass without it.
- A filter given in the `http` block, in a `server` block or in a `location` runs in the locations below it that give no event filter of their own, as the other output filters do, also in the named location of an `error_page`. A location with its own event filter runs only its own, with its own parameters.
- It is an output filter of its own: `mruby_output_header_filter` and `mruby_output_body_filter` of the same location work as before, and a body filter passes a stream on unread.
- The filter reads the bytes as nginx passes them on and does not decode `Content-Encoding`. A compressed stream gives the code no listed event, so the code does not run, and nginx logs nothing about it at the `info` level or above. A location that proxies to a provider that may compress its stream, as the Anthropic API does for a client that accepts gzip, clears the header with `proxy_set_header Accept-Encoding "";`, as the example above does.

The filter frames the stream by the rules of "Interpreting an event stream" of the HTML Standard, on the bytes as they arrive, also when nginx gets an event, a line or a CR LF in several reads: a UTF-8 byte order mark at the start is skipped; lines end with CR, LF or CR LF; a line that starts with `:` is a comment; `event` sets the name of the event and `data` adds a line to its data; `id`, `retry` and other fields are skipped; an empty line ends the event, which counts when it has data. Names and data are compared and given as bytes, without the UTF-8 decoding of a browser. An event that the stream does not end with an empty line does not count.

The code runs once for each listed event that a read of the upstream completed, in their order, after nginx's next filter took the bytes of that read. An exception in the code is logged at the `error` level, as in the other handlers, and the stream goes on. The code runs as a filter: it may read the request (`Nginx::Request`, `Nginx::Var`, `Nginx::Request#store`) and assign variables; `Nginx.rputs`, `Nginx::Request#headers_out` changes, `Nginx::Filter#body` and `Nginx::Async` raise a `RuntimeError`.

An event whose listed name comes in an `event` field after a `data` line, while the event still had an unlisted name, is not given to the code, because the filter did not keep that data line. nginx logs it at the `info` level.

The filter sets these variables, which `access_log` and a log handler read at the end of the request; they are not found for a response that the filter did not read:

| Variable | Value |
|---|---|
| `$mruby_event_count` | The number of events of the response, listed or not. |
| `$mruby_event_last` | The name of the last event (at most 256 bytes). |
| `$mruby_event_first_time` | The time from the start of the upstream attempt that served the response to its first event, in seconds with milliseconds (`0.250`); not found without an upstream or an event. |
| `$mruby_event_oversize` | The name of the last listed event larger than `max_size`; not found when there was none. |
| `$mruby_event_end` | Since v3.0.0-rc.5, for a filter with `change`: `finish` when the code ended the response with `Nginx::Filter::Event#finish`, `error` when the filter ended or refused it because it could not check it; not found otherwise. |

### The parameter change

Since v3.0.0-rc.5. With `change`, the code of a listed event runs before the event goes on to the client, and can replace its data (`Nginx::Filter::Event#data=`), leave it out (`#delete`), send events before it (`#insert`), or send last events in its place and end the response (`#finish`). Code that calls none of them sends the event on byte for byte. [The guide on guardrails](../guides/event-guardrail.md) has samples that the tests run.

```nginx
location /mcp {
    proxy_pass http://mcp_backend;
    proxy_buffering off;
    proxy_set_header Accept-Encoding "";
    proxy_set_header Range "";
    proxy_set_header If-Range "";
    mruby_output_event_filter_code '
      e = Nginx::Filter::Event.new
      masked = e.data.gsub(/\d{4}-\d{4}-\d{4}-\d{4}/, "****")
      e.data = masked if masked != e.data
    ' events=message change;
}
```

These parts of a response reach the client without a check, so a filter that has to enforce a rule needs more than this directive:

- a response that is not `text/event-stream`, such as the one JSON body with which a model API answers a request without `"stream": true`, or with which an MCP server may answer any request;
- an event whose name `events=` does not list, comments, and whatever the code does not look at.

When the filter cannot check an event, or the whole response, `on_error=` decides:

| Why | `on_error=stop` (default) | `on_error=pass` |
|---|---|---|
| The response has a `Content-Encoding` other than `identity`, is a part of a stream (status 206), or has several ranges (status 206 with the media type `multipart/byteranges`) | The client gets 502, which `error_page` can handle, and nothing of the response, its headers included, from a handler as from the upstream (below). | The response goes on unchecked. |
| The code raised an exception that it did not rescue, or called `Fiber.yield` | The response ends as an incomplete one. | The event goes on as it came, without the events of `#insert`, and the filter goes on with the next event. |
| A listed event is larger than `max_size` | The same. | The same. |
| An event that went on under a name that is not listed gets a listed name in a later `event` field | The same; the event has no empty line then, and a client discards it. | The same. |
| There is no memory to hold the event or to write what the code sends | The same. | The same. |

An incomplete response is one that the client can tell from a complete one: nginx closes an HTTP/1.1 connection without the last chunk, and resets the stream of HTTP/2 and HTTP/3. The events before the failure go out first; a client of HTTP/3 may drop those that it had not read before the reset. A client of HTTP/1.0, or of a location with `chunked_transfer_encoding off`, cannot tell, because a stream to it ends with the connection in both cases. nginx reads no more of the upstream's response, as after `#finish` (below). It logs every case of the table at the `error` level with its reason. `on_error=` without `change` is a configuration error.

About the responses that the filter refuses:

- The media type of a response with several ranges is that of its parts only in its body, so the filter cannot tell whether they are parts of a stream. With `change`, it refuses every such response of the location, also one that is not a stream. A client can ask for ranges with the header `Range`; `proxy_set_header Range "";` and `proxy_set_header If-Range "";`, as in the example, make the upstream send the whole response. nginx itself cuts no range out of a stream that a filter with `change` reads, so a client that asks for one gets the whole stream, checked.
- The 502 has none of the headers that the response had so far: those of the upstream, and those that a handler set before. The headers of `add_header` with the parameter `always` are set later, and it has them.
- The output of a handler (`Nginx.rputs`, `Nginx.echo`), or of a handler that relays the response of a `Nginx::Async::HTTP.sub_request`, is refused as the response of an upstream is. Before its header, the client gets 502, which `error_page` can handle, and `$status` is 502 in the access log; after its header, the response ends as an incomplete one (above). In a subrequest, such as a part of an SSI page or the location of a `sub_request`, a 502 before the header is the response of the subrequest, which the parent reads: a page puts its body where the include was, and the location of a `sub_request` gives its status. `$mruby_event_end` is `error`, and the parent keeps its own `$status`.
- The filter sees the headers of the upstream or of the handler that made the response. A `Content-Encoding` that `add_header` sets comes after it and is not refused.
- The page of `error_page` is a response like any other. When its location has a filter with `change` and the page is a stream itself, that filter reads it, and refuses it when it cannot check it; the client then gets the 502 page of nginx, from a handler as from the upstream.

What is different from a filter that only reads:

- An event is held from its first field line until the filter knows that the code does not run for it. An `event` field with a name that is not listed lets it go on from the end of that line, however large it is. Any other event is held until its empty line, or, when it has no name so far and `events=` does not list `message`, until it is larger than `max_size`. A comment before the first field goes on at once.
- `max_size=` bounds the whole event with its field names and line ends, not its data alone.
- An event that the response ends without an empty line is not sent, and nginx logs it at the `info` level. A client that follows the HTML Standard discards such an event.
- The filter writes an event with the line end of the first line of the event for which the code runs, and a space after the colon of each field. It splits the data at CR LF, LF and CR into one `data` field for each line, so that no value from Ruby starts a field or an event of its own. A replaced event keeps its name and its `id` and `retry` fields, and loses its comments and other fields.
- The header of the response goes out without `Content-Length`, `Last-Modified`, `ETag` and `Accept-Ranges`, which describe the stream of the upstream. Another header that does so, such as `Content-Digest`, is left to the operator (`proxy_hide_header`).
- While a slow client still has to take what the filter sent, the filter takes no new input, and nginx reads no more of the upstream (with `proxy_buffering on`, nginx goes on writing the response to its temporary file, as without the filter).
- The memory of a response is the held event, its data (each at most `max_size`), what one run of the code sends, and what the code keeps itself, in `Nginx::Request#store` for example. `max_size` does not bound the last one.
- `$mruby_event_count` and `$mruby_event_last` count and name the events of the upstream that the filter read, also those that the code left out, and not those that it added. `$status` stays the status of the header that was sent.

What `#finish` does to the rest of the response:

- The client gets a complete response: the last chunk of HTTP/1.1, whose connection it can use again, or the end of the stream of HTTP/2 and HTTP/3. The code runs for no later event.
- nginx reads no more of the upstream's response and closes the connection to it. When nginx had already read that response to its end, the connection goes back to `keepalive`.
- Without an upstream (a content handler, a file, a hit of the cache), the filter drops the rest until the handler ends the response. In a subrequest, such as a part of an SSI page, the subrequest ends and not the page.
- `proxy_cache` stores the response of the upstream, not the changed one, and only when nginx had read it to its end before `#finish`, or before a failure. The filter runs again for each hit, so code that fails for an event of the stored response fails for each hit too. A refusal (502) stores nothing. `proxy_store` stores no response of a filter with `change`.

[The design document](../proposals/archive/sse-event-filter.md) has the reasons for the design of the filter and its measurements, and [that of `change`](../proposals/archive/sse-event-edit.md) those of the changing form.

## mruby_output_body_reader and mruby_output_body_reader_code

```
Syntax:  mruby_output_body_reader /PATH/TO/YOUR/MRUBY/SCRIPT.rb [cache] [max_size=SIZE];
Default: -
Context: http, server, location, if in location
Phase:   
```

```
Syntax:  mruby_output_body_reader_code 'YOUR MRUBY CODE HERE' [max_size=SIZE];
Default: -
Context: http, server, location, if in location
Phase:   
```

Since v3.0.0. Keeps the body of each response, of any length and with either framing (`Content-Length` or chunked), and runs the code once at the end of the response, with [Nginx::Filter::Body](../class_and_method/README.md#nginxfilterbody-class) reading what it kept. The reader only reads: every byte of the response goes on unchanged and in the call of the filter chain that brought it, nothing is held back, and the code cannot change the response; only the last bytes wait for the code (below). An answer whose list of tools [Nginx::MCP::Pin](../class_and_method/README.md#what-reaches-the-client) has to compare is the exception: nginx holds it back until the code has read it. [The body reader guide](../guides/body-reader.md) shows what it is for.

```nginx
mruby_variable $mcp_tools;
log_format mcp '$remote_addr "$request" $status $mcp_tools';

server {
    location /mcp {
        proxy_pass http://mcp_backend;
        proxy_set_header Accept-Encoding "";
        mruby_output_body_reader_code '
          b = Nginx::Filter::Body.new
          tools = b.json("result", "tools") rescue nil
          Nginx::Var.new.mcp_tools = tools.map { |t| t["name"] }.join(",") if tools.is_a?(Array)
        ' max_size=4m;
        access_log logs/mcp.log mcp;
    }
}
```

- `max_size=` is the largest part of the body that the code gets, 1m (1 MiB) by default, the same as the `max_size=` of the event filter. A larger body is kept up to that size: `Nginx::Filter::Body#truncated?` is `true`, `#data` gives its first `max_size` bytes, `#size` the length of the whole body, and `#json` raises a `RuntimeError`. Every byte still goes on to the client. The kept part is in memory, outside the request pool, from the first byte of the response until the code has run: the length of the body when the header gives it, up to `max_size`, and otherwise a buffer that starts at 4 KiB and doubles as the body grows, up to `max_size`.
- The reader needs the bytes of a response that it keeps in memory, so nginx does not use `sendfile` for such a response, one without a `Content-Encoding`. nginx reads the parts of the response that are in a file, a static file or a response of an upstream that nginx buffered to a temporary file, into its output buffers (`output_buffers`) and writes them from there, also the bytes past `max_size`, which the reader only counts. A reader given in the `http` or `server` block does this in every location below it, so give it in the locations whose responses the code reads, and not above a location that serves large files.
- The parameter comes after the code (after `cache` in the file form).
- The code runs in the call of the filter chain that brings the end of the response, before that call passes its bytes on. The end is the last byte of a body whose length the header gave (`Content-Length`), and otherwise the last buffer of the response: the last bytes reach the client after the code, so a code that takes time delays the end of the response by that time. What the code records (a variable, an entry of a shared dictionary) is in place before the client has the end of the response, for example before an agent that got a list of tools sends its next request.
- A response that does not end (the upstream closed the connection before the end of the body, the client went away, a timeout) runs no code. A response without a body (to a HEAD request, a 204 or 304, also one that nginx relays from an upstream) runs no code either. Every other response runs it once, of any status, an empty body included (`#data` is an empty String).
- The reader reads the bytes as the content handler or the upstream gave them, before nginx's own output filters such as `ssi`, `sub_filter` and `gzip` change them. The range filter is the exception, because nginx runs it before the reader: when nginx answers a request with a `Range` header with 206, as it does for a static file, the reader keeps the bytes that nginx sends, the requested range, or a `multipart/byteranges` body with its boundaries for several ranges, and `#size` counts them. Check the status (`Nginx::Var.new.status`) before reading such a body as JSON. It does not decode `Content-Encoding`: a response with a `Content-Encoding` other than `identity` is not kept, its code runs with `#data` `nil` and `#content_encoding` naming the encoding, and `#json` raises a `RuntimeError`. A location that proxies to a server that may compress its response clears the header with `proxy_set_header Accept-Encoding "";`, as the example above does.
- In a location that a subrequest runs, such as one that an SSI page includes, the reader of that location reads the body of the subrequest and runs at its end; the reader of the page reads the bytes of the page itself.
- A reader given in the `http` block, in a `server` block or in a `location` runs in the locations below it that give no body reader of their own, as the other output filters do. A location with its own reader runs only its own, with its own `max_size`.
- It is an output filter of its own: `mruby_output_header_filter`, `mruby_output_body_filter` and `mruby_output_event_filter` of the same location work as before. With `mruby_output_body_filter`, the reader reads the body before the body filter changes it, and its code runs before the body filter sends the response.
- The code runs as a filter that only reads the response. It may read the request (`Nginx::Request`, `Nginx::Var`, `Nginx::Request#store`), assign variables, use `Nginx::SharedDict` and log with `Nginx.log`. `Nginx.rputs`, changes of `Nginx::Request#headers_out`, `Nginx.redirect`, `Nginx::Filter#body` and `Nginx::Async` raise a `RuntimeError`, also with `mruby_output_body_filter` in the same location, where that filter still holds the response header back when the code runs. An exception in the code is logged at the `error` level, as in the other handlers, and the response goes on.
- The file form without `cache` and without `mruby_cache on` reads and compiles the script from disk for every response, and the worker waits for the read; give `cache` (or `mruby_cache on`) outside development.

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
Before v2.7.1, a server rewrite, rewrite or content handler whose body was not complete never ran, and the client got no response; after a post-read or access handler had waited for the body, a later phase handler that waits for a subrequest, such as `auth_request`, was not resumed.
It is also resumed when nginx has read the last part of the body without a wait (since v2.8.3 and v3.0.0-rc.5).

A post-read and a server rewrite handler run before nginx selects the location of the request, and so before it compares the body with the `client_max_body_size` of that location. For them, the limits are:

- A request whose `Content-Length` is larger than the `client_max_body_size` of the server and of every location in it gets 413 before nginx reads the body, and the handler does not run. With `client_max_body_size 0` for the server or for one of the locations, there is no such limit. A named location does not count: when one of these handlers or a `return` of the server block gives a status whose `error_page` is a named location, the request has the limit of this item, also if the named location has a larger one.
- A body with a `Content-Length` up to the largest of these limits is read, and the handler runs. nginx then applies the limit of the location that it selects. When only one location takes large bodies, nginx therefore reads such a body for the other locations too, and answers 413 after that. To keep the smaller limits, read the body in access handlers of the locations instead, or give the location with the larger limit a server of its own.
- While nginx reads a body without a `Content-Length` (chunked, or over HTTP/2 or HTTP/3 without the header), it applies the limit of the server, also when the location has a larger one.

nginx has not selected a location when it answers the 413 of the first and of the last item, so it uses the configuration of the `server` block. An `error_page 413`, an `add_header` with `always`, an `access_log` or a `mruby_log_handler` that only a location has does not apply to these responses: write it in the `server` block too.

(Up to v2.8.2 and v3.0.0-rc.4, nginx read a body of any `Content-Length` for these two handlers, and compared it with the limit afterwards.)

`mruby_set` and `mruby_set_code` handlers, log handlers and header and body filters cannot wait for the rest of the body, because nginx goes on as soon as they return.
They see the body only when it is complete before they run: when an earlier handler or module has read it, or, for HTTP/1.x with a `Content-Length` header, when the whole body is in the buffer that nginx read the request headers into (`client_header_buffer_size`, or a buffer of `large_client_header_buffers` when the headers needed one).
A chunked body, an HTTP/2 or HTTP/3 body, and a body of which only a part is in that buffer count as not complete, even when the rest has already arrived.
Otherwise they run without the body (`Nginx::Request#body` returns `nil`), and ngx_mruby logs that at the `info` level.
A body that a post-read, server rewrite, rewrite, access or content handler is still waiting for does not count as complete either: when nginx ends that read without the rest of the body (the client closes the connection, `client_body_timeout` expires, or nginx answers 400 or 413 to the body), a log handler or a filter that runs afterwards runs at once, without waiting for the rest, and the waiting handler does not run.
`Nginx::Request#body` then returns the part of the body that nginx had read before it ended the read, or `nil` when that part did not fit in `client_body_buffer_size` and nginx had written it to a temporary file.
A later handler that can wait, or a module such as `proxy_pass`, still reads the whole body. Every handler that runs after nginx has read the body gets it, a header filter and a log handler included, also when an earlier handler, or the `set` directive of nginx, has read `Nginx::Request#body`, `$request_body` or `$request_body_file` before the body was complete, or a subrequest, which has no body, has read them. The access log has the body as well; only when the `set` directive or a subrequest read the variable too early, and no handler of ngx_mruby has run since nginx read the body, nginx writes `-` as it does without ngx_mruby.
A variable that nginx computes from `$request_body`, such as the one of a `map`, keeps the value of its first use in the request, as the variables of nginx do: read it only after the body is complete.
To give these handlers the whole body, read it first in a handler that can wait and runs before them, such as a server-level `mruby_post_read_handler_code`.
Before v2.7.1, such a handler did not run its code when the body was not complete, and the body read that it had started ran the phases of the request again when it completed (since v2.7.1 it runs at once, without waiting for the rest of the body, as described above).

## mruby_upstream_keepalive

```
Syntax:  mruby_upstream_keepalive connections [shared];
Default: -
Context: upstream
Phase:   initialize master process
```

Activates the cache for connections to upstream servers. Write `keepalive 0;` in the same block:

```nginx
upstream backend {
    server 127.0.0.1:8081;
    keepalive 0;
    mruby_upstream_keepalive 16;
}
```

nginx itself keeps 32 connections of a block that has no `keepalive` (since nginx 1.29.7, so in every nginx that v3 supports), as `keepalive 32 local` does, and it keeps a connection before this directive can. Without `keepalive 0;`, this directive gets only the connections that nginx gives up, for example after `keepalive_requests` requests, and neither `connections` nor `shared` decides what the locations of the block use.

With `keepalive 0;`, it works as ngx_http_upstream_module's [keepalive](http://nginx.org/en/docs/http/ngx_http_upstream_module.html#keepalive) with the parameter `local`:

- A request gets only a connection that a request of the same location opened (since v3.0.0-rc.5). Locations that share an `upstream {}` block can so differ in what belongs to the connection: the client certificate (`proxy_ssl_certificate`), the check of the server (`proxy_ssl_verify`, `proxy_ssl_name`) and the version of HTTP (`proxy_http_version`). An `if` block that takes the request counts as a location of its own.
- With `shared`, every location of the block uses every connection, as with `keepalive N` without `local`, and as this directive did in v3.0.0-rc.4 and earlier and does on the 2.x line. Use it when many locations with the same settings send requests to one block, so that they need fewer connections.
- `connections` is the number of idle connections that a worker keeps for the block, of all its locations together.
- A connection stays until the upstream closes it, or until its place is needed for a newer one: the limits of nginx's `keepalive_requests`, `keepalive_time` and `keepalive_timeout` do not apply to it.

Two settings differ from request to request in one location when they hold variables (`proxy_ssl_certificate $file`, `proxy_ssl_name $host`): the connections of that location are shared by all of them, as with nginx's `keepalive`.
With `proxy_ssl_session_reuse off`, each connection opens a TLS session with the certificate of its own location. Set it in locations of one block that have different client certificates, or give each of them an `upstream {}` block: with `on`, the default, the locations of a block share the TLS session of each server, and with it the certificate that opened the session.

`sticky learn` with the parameter `header` (nginx 1.29.6 and later) and `least_time header inflight` (nginx 1.31) of the same `upstream {}` block work as they do with nginx's `keepalive`.
Before v3.0.0-alpha.5, `sticky learn ... header` had to come after `mruby_upstream_keepalive` in the block, and `least_time header inflight` did not count the time of the header.

A connection whose request body nginx has not finished sending is not kept, as nginx's `keepalive` does not keep one; before v3.0.0-alpha.5 it was kept and reused for a later request.
A worker that is ending, after a reload or `nginx -s quit`, keeps no connection either. In v2.8.3 and earlier, and in v3.0.0-rc.5 and earlier, it kept the connection of a response that it finished then, and `error.log` got `open socket #... left in connection ...` at the `alert` level when the worker ended.
In a module built with `--with-compat` and without `--with-http_ssl_module` and loaded into an nginx that has SSL, a TLS connection to an `https` upstream is not kept, because the module cannot shut the connection's SSL down; nginx opens a new connection for each request. Build the module with `--with-http_ssl_module` to reuse those connections. Before v3.0.0-alpha.5, such a build did not answer the `https` upstream requests of a block with `mruby_upstream_keepalive`.

## mruby_upstream_first_byte_timeout

```
Syntax:  mruby_upstream_first_byte_timeout TIME;
Default: mruby_upstream_first_byte_timeout 0;
Context: http, server, location
Phase:   -
```

Since v3.0.0. Bounds the time in which an upstream server has to send the header of its response. `0` sets no bound. A block without the directive takes the value of the block around it. The directive runs no Ruby.

nginx has one timeout for an upstream that sends nothing, `proxy_read_timeout`, and it counts between two reads, for the header and the body alike. A location that relays the streams of a model API needs it longer than the longest pause of a stream, so that a server that accepts the request and never answers holds it for as long. With the directive, that server is given up after `TIME`, and a response that has begun has all of `proxy_read_timeout` for each pause.

```nginx
upstream model_api {
    server 192.0.2.10:8080;
    server 192.0.2.11:8080;
}

server {
    listen 8080;

    location /v1/ {
        mruby_upstream_first_byte_timeout 20s;
        proxy_read_timeout 600s;
        proxy_next_upstream error timeout non_idempotent;
        proxy_buffering off;
        proxy_pass http://model_api;
    }
}
```

- The time starts when nginx has chosen the server, so the connection, the TLS handshake and the sending of the request are in it. It ends when nginx has read the whole header of the response; a 103 (Early Hints) does not end it. Each attempt has the whole time: with two servers that do not answer, the client waits for twice `TIME`.
- When it ends, nginx does what it does when `proxy_read_timeout` ends. The server counts as failed (`max_fails`). With `proxy_next_upstream timeout`, nginx sends the request to the next server, a POST only with `non_idempotent`: the first server may have begun to work on it. Otherwise the client gets 504. nginx logs `upstream timed out` at the level `error`, and before it a line with the name of the directive and the time at the level `info`.
- nginx's own timeouts stay, and the first one that ends counts.
- It works for `proxy_pass`, `fastcgi_pass`, `uwsgi_pass`, `scgi_pass`, `memcached_pass` and `grpc_pass`, to an `upstream {}` block or to an address that is written in one of them (`proxy_pass http://192.0.2.10:8080;`).
- It does not work for an address that nginx takes from a variable (`proxy_pass http://$address;`), except when the value names an `upstream {}` block, or the address and port of another directive such as `proxy_pass`. nginx makes the peer of such an address without a function that a module can wrap. A request without the deadline for this reason logs a line at the level `warn` at its end (a subrequest only with `log_subrequest on`). The location in which the request ends decides whether the line is logged: when an `error_page`, or another internal redirect, has taken the request from the location with the address to one that sends it to no upstream, the line is logged if that last location has a time, whether the first one has a time or not.
- With `proxy_request_buffering off`, and always with `grpc_pass`, nginx passes the request body on as the client sends it, and the client may be what is slow. While nginx has begun to send such a request and has not sent the whole body, the time starts again each time it ends. After that it runs once more, so the server has between one and two times `TIME` to answer after the body. A server that stops reading such a body is not given up by the directive, also when the client has sent all of it, but by `proxy_send_timeout` (with `grpc_pass`, `grpc_send_timeout`). nginx counts that timeout only while it waits for the server to take more of the request, so a value as short as `TIME` limits neither a slow client nor the pauses of a stream. A request whose body nginx has read whole before it chooses the server, and the connection and the TLS handshake of every request, have `TIME` as otherwise.

A configuration without the directive runs no code for it. In one with it, a proxied request of about 21,400 instructions runs about 260 more with a deadline, and about 50 more in a location without one (measured on 2026-11-30; see [the test documentation](../test/README.md#first-byte-deadline-scenarios-in-the-comparison)).

## mruby_output_filter and mruby_output_filter_code (removed)

Both directives were removed in v1.17.2. `nginx -t` rejects a configuration that has one of them, with the message `mruby_output_filter{,_code} was deleted from v1.17.2, you should use mruby_output_body_filter{,_code} for response body, or use mruby_output_header_filter{,_code} for response headers.`
Use [mruby_output_body_filter and mruby_output_header_filter](#mruby_output_body_filter-mruby_output_body_filter_code-mruby_output_header_filter-and-mruby_output_header_filter_code) instead.

# Stream module directives

The stream module directives run Ruby for TCP and UDP sessions in the `stream {}` block, which has an mruby state of its own.
nginx compiles the code of each directive once, when it reads the configuration.

Each hook takes one directive in a context: the file and the inline form of a hook are the same hook. `nginx -t` refuses a second one with `"NAME" directive is duplicated`, as for the HTTP directives: `mruby_stream` and `mruby_stream_code` in one `server` or in the `stream` block, either of them twice, and both forms (or one form twice) of `mruby_stream_init`, `mruby_stream_init_worker` or `mruby_stream_exit_worker` in the `stream` block. One `mruby_stream` or `mruby_stream_code` in the `stream` block and one in a `server` are allowed: the one of the server is its handler. `mruby_stream_server_context_code` runs once per directive. Before v3.0.0, the later directive of a hook replaced the earlier one without a message.

The code of `mruby_stream` and `mruby_stream_code` runs in the session's access phase. When a UDP handler waits in `Nginx::Stream::Async.sleep`, later datagrams of that session do not restart it or extend its current wait. Those later payloads are discarded, not queued for the phase after the code; the first datagram remains available. See [Nginx::Stream::Async#sleep](../class_and_method/README.md#nginxstreamasyncsleep) before using a wait in a UDP proxy.

* [mruby_stream_init and mruby_stream_init_code](#mruby_stream_init-and-mruby_stream_init_code)
* [mruby_stream_init_worker and mruby_stream_init_worker_code](#mruby_stream_init_worker-and-mruby_stream_init_worker_code)
* [mruby_stream_exit_worker and mruby_stream_exit_worker_code](#mruby_stream_exit_worker-and-mruby_stream_exit_worker_code)
* [mruby_stream and mruby_stream_code](#mruby_stream-and-mruby_stream_code)
* [mruby_stream_server_context_code](#mruby_stream_server_context_code)

**nginx.conf**

```nginx
stream {
  mruby_stream_init_code '
    Userdata.new.allowed = ["127.0.0.1"]
  ';

  upstream backend {
    server 127.0.0.1:8080;
  }

  server {
    listen 12346;
    mruby_stream_code '
      c = Nginx::Stream::Connection
      c.stream_status = Nginx::Stream::ABORT unless Userdata.new.allowed.include?(c.remote_ip)
    ';
    proxy_pass backend;
  }
}
```

The guide [Allow TCP connections in Ruby](../guides/tcp.md) has a sample that CI runs.

## mruby_stream_init and mruby_stream_init_code

```
Syntax:  mruby_stream_init /PATH/TO/YOUR/MRUBY/SCRIPT.rb;
Default: -
Context: stream
Phase:   initialize master process
```

```
Syntax:  mruby_stream_init_code 'YOUR MRUBY CODE HERE';
Default: -
Context: stream
Phase:   initialize master process
```

The code runs once for each configuration, in the master process, when nginx has read the `stream` block: before nginx opens its ports and the log files of the configuration, and before it starts the workers.
Each worker gets a copy of what it leaves in the mruby state of the `stream {}` block.

An exception that the code does not rescue refuses the configuration, as one in `mruby_init` does. nginx does not start with it, and in a reload the master process and its workers go on with the configuration that they have. The line `mrb_run failed. error: ...` names the exception and the line of the configuration where the `stream` block ends.
In a reload, `error.log` has that line; `nginx -s reload` does not find the exception. `nginx -t` runs the code, and exits with 1 when it raises. Run `nginx -t` before each reload.
When nginx refuses a configuration for a reason that it finds after the `stream` block, for example a port that it cannot open, the code has already run, and what it changed outside nginx stays changed.
Before v2.8.4 and v3.0.0-rc.6, the code ran after nginx had opened its ports, and an exception in a reload ended the master process.

## mruby_stream_init_worker and mruby_stream_init_worker_code

```
Syntax:  mruby_stream_init_worker /PATH/TO/YOUR/MRUBY/SCRIPT.rb;
Default: -
Context: stream
Phase:   initialize worker process
```

```
Syntax:  mruby_stream_init_worker_code 'YOUR MRUBY CODE HERE';
Default: -
Context: stream
Phase:   initialize worker process
```

The code runs in each worker process when nginx starts it, outside any session.
Session-scoped methods such as `Nginx::Stream::Connection.remote_ip` raise a `RuntimeError` here; `Nginx::Stream.log` writes to nginx's error log.

## mruby_stream_exit_worker and mruby_stream_exit_worker_code

```
Syntax:  mruby_stream_exit_worker /PATH/TO/YOUR/MRUBY/SCRIPT.rb;
Default: -
Context: stream
Phase:   exit worker process
```

```
Syntax:  mruby_stream_exit_worker_code 'YOUR MRUBY CODE HERE';
Default: -
Context: stream
Phase:   exit worker process
```

The code runs in each worker process when nginx stops it, outside any session.

## mruby_stream and mruby_stream_code

```
Syntax:  mruby_stream /PATH/TO/YOUR/MRUBY/SCRIPT.rb;
Default: -
Context: stream, server
Phase:   NGX_STREAM_ACCESS_PHASE
```

```
Syntax:  mruby_stream_code 'YOUR MRUBY CODE HERE';
Default: -
Context: stream, server
Phase:   NGX_STREAM_ACCESS_PHASE
```

The code runs once per session, in the access phase of the stream module, before nginx reads data from the client and before it connects to the upstream of `proxy_pass`.
It reads the session through [Nginx::Stream::Connection](../class_and_method/README.md#nginxstreamconnection-class), and closes the session by setting `Nginx::Stream::Connection.stream_status = Nginx::Stream::ABORT`.
In the `stream` block, the code applies to every `server` that has none of its own.

When several `server` blocks have the same `listen` address and nginx chooses among them by `server_name`, the code that runs is that of the default server of the address: the first of the blocks, or the one with `default_server`. nginx reads the name from the TLS handshake in a later phase, with `listen ... ssl` as well as with `ssl_preread on`. The code of another block does not run, also when nginx then answers with that block. The directives `allow` and `deny` of nginx work in the same phase and in the same way.
Since v3.0.0-rc.6, nginx logs a line at the level `warn` for such a block while it reads the configuration, so `nginx -t` shows it: `the mruby_stream code of server "NAME" in FILE:LINE does not run for connections to ADDRESS`, with the default server of the address. A start of nginx, `nginx -t` and `nginx -s` print the line on the terminal. In a reload, the line is in `error.log` only when its level is `warn`, `notice`, `info` or `debug` (the default is `error`). A block that has the same script or the same inline code as the default server, or takes that of the `stream` block, gets no line.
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

## mruby_stream_server_context_code

```
Syntax:  mruby_stream_server_context_code 'YOUR MRUBY CODE HERE';
Default: -
Context: server
Phase:   read the configuration, in the master process
```

The code runs once for its `server` block, while nginx reads the configuration.
[`Nginx::Stream.add_listener`](../class_and_method/README.md#nginxstreamadd_listener) adds a `listen` address to the server.
