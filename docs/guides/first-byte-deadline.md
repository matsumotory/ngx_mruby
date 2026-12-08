# Give up an upstream that does not start its response

New in v3.0.0; you can try it in v3.0.0-alpha.5. nginx has one timeout for an upstream that sends nothing,
`proxy_read_timeout`, and it counts between two reads, for the header of
the response and for each pause of its body alike. A location that relays
the streamed responses of a model API needs it longer than the longest
pause of a stream, often several minutes. On v2, a server that accepts the
request and never answers holds the client for that long as well.

[`mruby_upstream_first_byte_timeout`](../directives/README.md#mruby_upstream_first_byte_timeout)
bounds only the wait for the header of the response. When the time ends,
nginx gives the server up as when `proxy_read_timeout` ends: it sends the
request to the next server as `proxy_next_upstream` says, or answers 504.
A response that has begun keeps all of `proxy_read_timeout` for each pause.
The directive runs no Ruby.

## The sample

The upstream has two servers. The first accepts the request and sends
nothing for 5 seconds, as a model API that does not begin its response
would; its handler is the script below. The second is a backup that answers
at once. The deadline is 1 second, and `proxy_next_upstream error timeout`
lets nginx try the backup when it ends.

```sample
label: development
case: test/t/cases/guides.rb
conf: test/conf/conf.d/79-guide-first-byte.conf
script: test/html/guide_first_byte_slow.rb
request: test/html/guide_first_byte.request
response: test/html/guide_first_byte.response
```

The case sends the request and gets the answer of the backup after about 1
second. Without the directive, nginx would wait for the first server, and
the client would get its answer after 5 seconds.

## What to keep in mind

- The time starts when nginx has chosen a server, so the connection, the
  TLS handshake and the sending of the request are in it. It ends when
  nginx has read the whole header of the response. Each attempt has the
  whole time: with two servers that do not answer, the client waits twice
  as long.
- nginx sends a POST to the next server only with
  `proxy_next_upstream ... non_idempotent`. The first server may have begun
  to work on the request, which then runs twice.
- The directive does not work for an address that nginx takes from a
  variable (`proxy_pass http://$address;`), except when the value names an
  `upstream {}` block. Such a request logs a line at the level `warn`.
- With `proxy_request_buffering off`, and always with `grpc_pass`, the
  client sends the body while the time runs, and the time starts again
  until nginx has sent the whole body.
- [The directive reference](../directives/README.md#mruby_upstream_first_byte_timeout)
  lists the modules that it works with and its cost per request.
