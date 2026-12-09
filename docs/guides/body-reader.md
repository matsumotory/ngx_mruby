# Read a whole response body

New in v3.0.0, in development on the `next` branch; no pre-release has it
yet. To try it now, build ngx_mruby from the `next` branch, as
[Installing from source](../install/README.md#installing-from-source) in
the installation guide does. A gateway sometimes needs what a response says, not only that it
passed: the names of the tools that an MCP server lists in its answer to
`tools/list`, or the usage that a JSON API reports at the end of a response
that is not streamed. Such responses are often sent chunked, without a
`Content-Length`, because the server does not know the length when it
starts. On v2, the only Ruby filter of a response body is
`mruby_output_body_filter`, which reads a response of known length as one
buffer and passes a chunked response on unread (nginx logs `body filter
don't support chunked response`), so Ruby cannot see what such a response
says.

[`mruby_output_body_reader`](../directives/README.md#mruby_output_body_reader-and-mruby_output_body_reader_code)
keeps the body of each response, chunked or with a `Content-Length`, up to
`max_size`, and runs its code once at the end of the response. The code
reads the body with
[`Nginx::Filter::Body`](../class_and_method/README.md#nginxfilterbody-class):
`#data` gives the bytes and `#json(*path)` one value of the body read as
JSON, as
[`Nginx::Filter::Event#json`](../class_and_method/README.md#nginxfiltereventjsonpath---object)
does for an event. The arguments are the keys of nested objects. For
example, `b.json("result", "tools")` gives
the value of `tools` in the object `result`. The reader only
reads: every byte goes on to the client unchanged, and only the last bytes
of a response wait for the code.

## The sample

The location relays the answers of an MCP server. The client sends
`POST /mcp` with the JSON-RPC request
`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`. In the test, a second
server answers in place of an MCP server, with two tools, chunked, without
a `Content-Length` (`guide_body_reader_upstream.rb` below). The reader
reads the array `result.tools` of the answer, assigns the names of the
tools, joined with commas, to the variable `$mcp_tools` that
`mruby_variable` declares, and `access_log` writes it. In place of the
names, the log shows `truncated` for a body larger than `max_size`,
`not-json` when `#json` raises `Nginx::JSONError`, as it does for a body
that is not JSON, and `-`, the value that the
configuration sets for the variable with `mruby_variable`, when
`result.tools` is missing or is not an array.

```sample
label: development
case: test/t/cases/guides.rb
conf: test/conf/conf.d/103-guide-body-reader.conf
script: test/html/guide_body_reader_upstream.rb
script: test/html/guide_body_reader.rb
compared: test/html/guide_body_reader.expected
```

The case sends this request once. It checks that the client gets
`HTTP/1.1 200 OK` with `Transfer-Encoding: chunked`, and that the body
begins as the answer of the stand-in does and names the tools `search` and
`fetch`. Then it compares the line that nginx appended to the access log
with the line of `guide_body_reader.expected`.

## What to keep in mind

- The code runs at the end of the response, before nginx passes the last
  bytes on, so the end of the response waits for the code. Keep the code
  short: read the values that you need and record them. What it records
  (a variable, a counter of a
  [shared dictionary](../directives/README.md#mruby_shared_dict)) is in
  place before the
  client has the end of the response.
- The code cannot change the response or hold it back: by the end, nginx
  has sent the header and the bytes before the last ones. To act on what a
  response said, record it in a shared dictionary and let an access handler
  decide on the next request.
- `max_size=` bounds the part of the body that the code gets, 1 MiB by
  default. The reader keeps that part in memory for each response from its
  first byte to its end, in a buffer of the length of the body, up to
  `max_size`. A larger body is kept up to that size,
  `Nginx::Filter::Body#truncated?` is `true` and `#json` raises a
  `RuntimeError`, as it does for an encoded body; for a body that is not
  JSON it raises `Nginx::JSONError`. An exception that the code does not
  rescue is written to the error log at the `error` level. The client
  still gets every byte.
- A response that does not end (the upstream closed the connection early,
  the client went away) runs no code, nor does a response without a body
  (to a HEAD request, a 204 or 304). A response of any status runs it,
  an empty body included. For a 206 (a request with a `Range` header to a
  static file, for example), the reader keeps the bytes of the ranges that
  nginx sends, not the whole resource.
- nginx does not use `sendfile` for a response that the reader keeps: it
  reads a static file, or a response that it buffered to a temporary file,
  into memory and writes it from there, also the bytes past `max_size`.
  Give the reader in the locations whose responses the code reads, not in
  a `server` block that also serves large files.
- The reader does not decode `Content-Encoding`. For a compressed response
  `#data` is `nil` and `#content_encoding` names the encoding. In front of
  a server that compresses its answers for a client that accepts gzip,
  clear the header with `proxy_set_header Accept-Encoding "";`.
- Give `cache` (or `mruby_cache on`) to the file form: without it, nginx
  reads and compiles the script for every response.
- For a stream of server-sent events, use
  [the event filter](event-filter.md), which runs for each event as it
  arrives, instead of keeping the whole stream.
- [The directive reference](../directives/README.md#mruby_output_body_reader-and-mruby_output_body_reader_code)
  has what the code may call and how the reader works with subrequests and
  the other output filters.
