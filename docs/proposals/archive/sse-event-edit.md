# Proposal: an SSE event filter that can change events

Status: done. Decided on 2026-12-20 as the third of the four capabilities
of item 20 of section 7 of [the v3 plan](../v3-plan.md) (step 9(c) of
section 6 of the plan): the code of a listed event can replace the event,
remove it, or end the stream after last events that the code gives, and only
where the configuration asks for it. It was implemented in one pull request
to `next`, which moved this proposal here. The content is now in the
reference ([the parameter change](../../directives/README.md#the-parameter-change)
and [Nginx::Filter::Event](../../class_and_method/README.md#nginxfilterevent-class)),
in the guide
[Apply a guardrail to a streamed response](../../guides/event-guardrail.md),
and in the entries of [the release notes of v3.0.0](../../releases/v3.0.0.md);
the tests are in `test/t/cases/event_change.rb` and `test/t/cases/guides.rb`,
and the performance comparison has the scenarios `event_change_pass_50` and
`event_change_data_50`. This document keeps the design and its reasons.
Sections 3 to 6 describe what was built, and section 7 says where that
differs from the design and what the implementation found.

## 1. What it is for

A model API streams its answer, and an MCP server streams the result of a
tool, as Server-Sent Events (SSE). A gateway that applies a guardrail to
such a response has to act on an event before the client has it:

- replace the event, for example to mask a number in a tool's result;
- remove the event;
- stop the response: send last events that let the client end normally,
  and send nothing more of the upstream's stream.

The event filter could not do this before. It ran its code after the
bytes of the event went on to the client.

The checks that fit here are those that the worker can do in memory:
words, patterns, the names of tools, the size or the shape of a result.
A check by an external service is not possible inside the filter
(section 6).

## 2. What the filter does without `change`

As of `next` at `82f7e2240` (read on 2026-12-22), and still today:

- `mruby_output_event_filter` and `mruby_output_event_filter_code` take
  `events=NAME[,NAME...]` and `max_size=SIZE` after the code.
  `src/http/ngx_http_mruby_event.c` frames the stream in C by the rules of
  the HTML Standard, passes every buffer on unchanged, and then runs the
  code once for each listed event that the call completed.
- In that code, `Nginx::Filter::Event#name`, `#data` and `#json` read the
  event. `Nginx.rputs`, changes of the response headers, `Nginx::Filter`
  and `Nginx::Async` raise a `RuntimeError`.
- An exception in the code is logged and the stream goes on. An event
  larger than `max_size` goes on without the code, with a line at the
  `info` level.
- A stream with a `Content-Encoding` gives the code no event, and nothing
  about it reaches the log at the `info` level or above.
- `mruby_output_body_filter` passes a response without `Content-Length`
  on unread, so it does not change streams either.
- [The design of the event filter](sse-event-filter.md) left a
  filter that changes the stream out, and item 13 of section 7 of the plan
  keeps the reference proxy at forwarding every event unchanged. Both stay:
  the reference proxy does not use this feature.

These behaviors are right for a filter that only observes. For a guardrail
the last three would let a response through unchecked, so the changing form
treats them differently (sections 3.4 and 3.5).

## 3. The API

### 3.1 The configuration

```
mruby_output_event_filter /PATH/TO/SCRIPT.rb [cache] events=NAME[,NAME...]
                          [max_size=SIZE] [change] [on_error=stop|pass];
mruby_output_event_filter_code 'CODE' events=NAME[,NAME...]
                          [max_size=SIZE] [change] [on_error=stop|pass];
```

| Parameter (since v3.0.0-rc.5) | When omitted | What it does |
|---|---|---|
| `change` | the filter only reads, as before | The code runs before its event goes on to the client, and may change the stream. |
| `on_error=` | `stop` | What happens when the filter cannot check an event (section 3.4): `stop` ends the response as an incomplete one, `pass` sends the event as it came. Without `change`, the parameter is a configuration error. |

With `change`, `max_size=` (1 MiB by default, as before) bounds the whole
event as the filter holds it, with its field names and line ends.

### 3.2 The methods

Methods of `Nginx::Filter::Event`, since v3.0.0-rc.5. They work only in
a filter with `change`; in a filter that only reads they raise a
`RuntimeError` that names the parameter.

| Method | What it does |
|---|---|
| `#data = string` | Replaces the data of the event. Its name and its `id` and `retry` fields stay. The value is the string; the other methods give `nil`. |
| `#delete` | Does not send the event. |
| `#insert(*events)` | Sends these events before this one. A second call adds events after those of the first. |
| `#finish(*events)` | Sends these events in the place of this one, then ends the response. |

- An event for `#insert` and `#finish` is a String, the data of an event
  without a name, or an Array `[name, data]`. `nil` or an empty String as
  the name also gives an event without a name.
- `#data=`, `#delete` and `#finish` decide what happens to the event. The
  last of them that the code calls counts. `#insert` works with each of
  them and with none.
- Code that calls none of them sends the event on byte for byte.
- `#name`, `#data` and `#json` keep giving the event as it came, also after
  `#data=`.
- A name with CR, LF or NUL, or longer than 256 bytes, raises
  `ArgumentError`, and so does an Array without exactly two elements. An
  argument of another type raises `TypeError`. A method checks all of its
  events before it takes one.

### 3.3 Examples

The samples are in the guide
[Apply a guardrail to a streamed response](../../guides/event-guardrail.md),
and `test/t/cases/guides.rb` runs them:

- a card number in the result of an MCP tool is masked with `#data=`
  (`test/html/guide_event_mask.rb`);
- a stream of the Chat Completions API ends at a refused word, also when the
  word is split between two chunks, with a chunk whose `finish_reason` is
  `content_filter` and `[DONE]` (`test/html/guide_event_stop.rb`). Its access
  handler refuses a request for more than one choice;
- the deltas of a Messages stream are held in `Nginx::Request#store` with
  `#delete` until enough text came after them to rule a phrase out, and sent
  with `#insert` (`test/html/guide_event_phrase.rb`).

### 3.4 When the filter cannot check an event

The cases:

1. The stream is compressed: a `Content-Encoding` other than `identity`.
2. The response is a part of a stream: status 206, also with several ranges
   (`multipart/byteranges`), where the header does not tell whether the parts
   are those of a stream.
3. The code raises an exception that it does not rescue, or calls
   `Fiber.yield`.
4. A listed event is larger than `max_size`.
5. An event that went on under an unlisted name gets a listed name in a
   later `event` field (section 4.1).
6. nginx cannot allocate the memory for an event, or passes a part of the
   response in a file only.

| | `on_error=stop` (default) | `on_error=pass` |
|---|---|---|
| 1 and 2, known before the response header is sent | The client gets 502, which `error_page` can handle, without the headers of the response. For the output of a handler, nginx closes the connection without a response (section 4.5). | The response goes on unchecked. |
| 3 to 6, after the header is sent | The events before this one go out. Then the response ends as an incomplete one: HTTP/1.1 closes the connection without the last chunk, HTTP/2 and HTTP/3 reset the stream. | The event goes on as it came, without the events of `#insert`, and the filter goes on with the next event. |

In both forms nginx writes a line at the `error` level with the reason. For
case 1 it names `proxy_set_header Accept-Encoding "";`, and for case 2
`proxy_set_header Range "";`.

Code that wants a normal end when something in it fails rescues the
exception and calls `#finish` itself: only the code knows the format of the
API.

### 3.5 What passes without a check

The guide says this in the first place, because a guardrail is as good as
what it sees:

- A response that is not `text/event-stream`. A model API answers a request
  without `"stream": true` with one JSON body, and an MCP server may answer
  any request with `application/json` (the specification lets it choose). An
  access handler can refuse the first:

  ```nginx
  mruby_enable_read_request_body on;
  mruby_access_handler_code '
    stream = begin
               Nginx::Request.new.body_json("stream")
             rescue Nginx::JSONError
               nil
             end
    Nginx.return Nginx::HTTP_BAD_REQUEST unless stream == true
  ';
  ```

  `mruby_output_body_filter` can change a JSON body whose length the header
  gives.
- An event whose name `events=` does not list. The Responses API repeats the
  text of its deltas in `response.output_text.done`,
  `response.content_part.done`, `response.output_item.done` and
  `response.completed`, so a check of the text lists those as well.
- Comments, and the text of an event that the code does not look at, such as
  the input of a tool in `input_json_delta`.

A client could ask for several ranges of a stream, and an upstream that honors
them answers with `multipart/byteranges`. That is no way around the filter: it
refuses every such response (case 2 of section 3.4). The samples clear `Range`
and `If-Range`, so that the client gets the whole stream instead of a 502.

### 3.6 The last events of each API

What the code gives to `#finish` so that a client ends normally. The meaning of
the events is from the specifications and the documentation of the APIs, and what
a client library does with them from its source (section 9). No library was run.

| API | Last events | What the source says |
|---|---|---|
| Chat Completions | a chunk with `finish_reason` `content_filter` for each open choice, then `[DONE]` | The API description defines `content_filter` for omitted content and `[DONE]` as the last frame of a normal completion. A frame with an `error` object reports a failure after the start; the Python library raises for it. |
| Responses | `response.incomplete`, with `status` `incomplete` and `incomplete_details.reason` `content_filter`; or `response.failed`, or `error` | Each has a `sequence_number`. `response.incomplete` and `response.failed` carry a whole `response` object: the code can keep the one of `response.created` in the store. `error` needs only `code`, `message` and `param`. |
| Messages | `content_block_stop` for the open block, `message_delta` with a `stop_reason`, `message_stop` | A refusal of the API itself ends in this way, with `stop_reason` `refusal` and `stop_details`, which may be `null`. An `error` event reports a failure; the Python library raises for it. |
| Gemini, `streamGenerateContent?alt=sse` | a chunk whose candidate has a `finishReason`, such as `SAFETY` | The reference says that an empty `finishReason` means that the model has not stopped. It names no event that ends the stream; the JavaScript library reads to the end of the body. |
| MCP, Streamable HTTP | the JSON-RPC response, a result or an error, with the `id` of the request | Revisions 2025-11-25 and 2026-07-28 both say that the stream should end after the response. The TypeScript library does not reconnect once it has it. |

Three things for the guide:

- A client may act on the reason. The documentation of the Messages API
  describes a fallback in the client libraries that asks another model after
  a `refusal`. A gateway that does not want this uses another reason, such as
  `end_turn` after a text block of its own.
- In MCP 2025-11-25 a client may resume a stream that ended without the
  response, with a GET and `Last-Event-ID`, and the server may send the
  refused event again. So a `#finish` for a request always gives a JSON-RPC
  response or error, and the filter also covers GET. Revision 2026-07-28 has
  no resumption.
- In revision 2026-07-28 a server takes the closed stream as the cancellation
  of the request. In 2025-11-25 it should not, so a tool may go on running
  after `#finish`.

## 4. How nginx carries it out

The line numbers are those of nginx 1.31.11. Compared with 1.30.9, the three
functions of the upstream module that section 4.4 names are the same, the
proxy module has no other line that sets `u->keepalive` or `u->length`, and
`ngx_event_pipe.c` differs only in the handling of `single_buf`. The tests of
section 8 pass with both.

### 4.1 What is held, and for how long

The scan of today finds the lines, the names and the ends of the events. With
`change`, the filter also decides when the bytes of an event may go on:

- An event is held from its first field line. When an `event` field gives it
  a name that is not listed, it goes on from the end of that line, and the
  rest of the event is not held. So `max_size` does not matter for a large
  event that is not listed.
- Every other event is held until its empty line. Then it goes on if it is
  not listed or has no data, and otherwise the code runs and decides.
- An event without a name so far, in a filter that does not list `message`,
  goes on when it reaches `max_size`, as an unlisted one.
- An event that went on this way and then gets a listed name is case 5 of
  section 3.4. The client has not got its empty line, and a client that
  follows the HTML Standard discards an event without one.
- A comment before the first field of an event goes on at once, so a
  heartbeat is not delayed.
- An event that the stream ends without an empty line is dropped, with a line
  at the `info` level. A client discards it too.

The filter waits for nothing but the rest of the event: an event that nginx
gets in one read goes on in the same call.

### 4.2 The path of the bytes

- Events that go on unchanged are passed as slices of the buffers of the
  upstream, without a copy, as nginx's `sub_filter` does
  (`ngx_http_sub_filter_module.c`, 285–607). An input buffer counts as read
  only when its slices have been sent.
- The part of an event at the end of a call that is not complete yet is
  copied, because nginx uses the buffer again. The copy is outside the
  request pool. An event that came in several reads is in one block when its
  code runs.
- What the code writes is built in blocks of its own while the code runs and
  copied to the output after it, so that nothing of it is sent when the code
  fails. All blocks are outside the pool, belong to the state of the filter
  and are used again, so that a long stream does not grow the memory of the
  request, and an exception, which leaves the C code with `longjmp`, leaves no
  block behind.
- While bytes that the filter gave to the next filter still wait for a slow
  client, the filter takes no new input: it leaves the input buffers unread
  and sets its bit in `r->buffered`. nginx then stops reading the upstream,
  as without the filter. lua-nginx-module does the same for its body filter
  and names the memory as the reason.

The memory for one response is the held event (at most `max_size`), its joined
data (at most `max_size`), what one run of the code writes, and what the code
keeps itself.

### 4.3 How an event is written

By the HTML Standard ("Parsing an event stream"), a line ends with CR LF, LF or
CR, one space after the colon is removed, and the values of several `data`
lines are joined with LF. So the filter writes:

- `event: NAME` when there is a name, then the `id` and `retry` lines that the
  event had (for `#data=` only), then one `data: LINE` for each line of the
  data, then an empty line. The space after the colon keeps a space at the
  start of a value.
- The data is split at CR LF, CR and LF. A value from Ruby can therefore not
  start a field or an event of its own; the client gets these line ends as LF.
  JSON has them only as escapes in its strings.
- NUL is allowed in the data by the grammar of the standard and goes through.
  The bytes are not checked as UTF-8, as `#data` gives them unchecked.
- The line ends are those of the first line of the event for which the code
  runs. The standard allows a mix, but some clients do not: the Python library
  of the Messages API and the JavaScript library of Gemini look for LF LF, CR CR
  or CR LF CR LF as the end of an event, and miss an empty line with CR LF after
  a line with LF.

A replaced event loses its comments and its fields that the standard does not
define. A byte order mark at the start of the stream stays in its place. When
an event is not sent, the LF of its last CR LF is not sent either, also when
it comes in the next read. The `id` of the event that `#finish` replaces is not
sent, so a client that resumes names the event before it.

### 4.4 The end after `#finish`

1. The filter sends the last events and marks the response as ended. From then
   on it takes every buffer that comes and sends nothing of it, except the
   empty buffer that carries nginx's own mark of the end (`last_buf`).
2. It tells the upstream module that the response is complete: `u->length = 0`
   without buffering, `u->pipe->upstream_done = 1` with buffering. It does so
   again in each later call, because the proxy module may set the length anew:
   with `proxy_pass_trailers on` and without buffering, when it has read the
   last chunk and not all of the trailers (`ngx_http_proxy_module.c`, 2577).
3. The upstream module then ends the request as after a complete response:
   `ngx_http_upstream_process_non_buffered_request` (3993–3999) or
   `ngx_http_upstream_process_request` (4492–4496) calls
   `ngx_http_upstream_finalize_request` with 0, which sends the mark of the end
   (4941–4948).

The filter does not make a `last_buf` of its own: nginx sends one in step 3,
and the chunked filter would write a second last chunk
(`ngx_http_chunked_filter_module.c`, 187–199).

What follows from this:

| | Result |
|---|---|
| The client | HTTP/1.1 gets the last chunk and keeps its connection. HTTP/2 gets END_STREAM, HTTP/3 the end of the stream. |
| The connection to the upstream | It is closed, and the rest is not read. The proxy module sets `u->keepalive` only when it has read the end of the response (`ngx_http_proxy_module.c`, 2462–2464 and 2584–2585), and the keepalive module drops a connection without it (`ngx_http_upstream_keepalive_module.c`, 315). When the end was already read, the connection is clean and is kept. |
| `proxy_buffering on` | The same, with what nginx already read and wrote to its temporary file dropped. `off` is still the right setting for a stream. |
| An upstream that closes its connection in the middle of the response | The response of the client is complete all the same, when nginx had read the event for which the code called `#finish`. With buffering, only the end of a response without a length (`p->length == -1`) is the whole response for the filter; in the other cases it takes step 2, and nothing is stored. |
| `proxy_cache` | A response that nginx has not read to its end is not stored: the filter sets `u->cacheable = 0` before step 2, and nginx frees the cache entry and deletes the temporary file (4890–4907). When nginx had read it all before `#finish`, the stored copy is complete. |
| `proxy_store` | It is turned off for every response of a filter with `change`, because nginx would store the cut response, or leave its temporary file when the filter turned it off at `#finish`. |
| No upstream (a content handler, a file, a cache hit) | The rest is taken and dropped until the handler ends the response. |
| A subrequest | nginx marks the end of the subrequest, not of the main response (`ngx_http_send_special`, `ngx_http_request.c`, 3878–3907). |

The cache always holds the bytes of the upstream, not the changed ones, and the
filter runs again for each hit.

### 4.5 The end after a failure

With `on_error=stop`, the filter passes the events before the failed one on and
stops the upstream as in step 2 of section 4.4, with `u->cacheable = 0` under
the same rule. Once those events have left nginx (none of the filter's buffers
is busy and no later filter holds output), it returns `NGX_ERROR`; until then it
returns `NGX_AGAIN` and keeps its bit in `r->buffered`, so that a slow client
still gets them. `ngx_http_output_filter` then
marks the connection with `c->error` (`ngx_http_core_module.c`, 1957–1972), and
nginx closes an HTTP/1.1 connection without the last chunk and resets an HTTP/2
or HTTP/3 stream. The client can tell the response from a complete one (RFC
9112, section 8). An HTTP/1.0 client cannot, and neither can one of a location
with `chunked_transfer_encoding off`: the response ends with the connection in
both cases. In a subrequest the same return ends the main request.

For cases 1 and 2 of section 3.4, the header filter returns 502 before the
header is sent, as nginx's image filter returns 415 for a response that is too
large (`ngx_http_image_filter_module.c`, 266–271). Before that it clears the
header of the response with `ngx_http_clean_header`, as
`ngx_http_filter_finalize_request` does for the filters of nginx
(`ngx_http_special_response.c`): the error page has none of the headers of the
upstream, and none that a handler set before. It sets `u->cacheable = 0`, so
that `proxy_cache_valid 502` does not store the refusal.

No body of a refused response passes: the client gets the page that takes its
place or, when a handler wrote the response, no response. This also holds for a
handler that relays the response of a `sub_request` or writes a page of
`error_page`. nginx closes an HTTP/1.1 connection and resets an HTTP/2 or HTTP/3
stream, and `error_page` does not apply. In a subrequest (a part of an SSI page,
the location of a `sub_request`), the client's own response ends there, as an
incomplete one when its header was sent. `$mruby_event_end` is `error`, and
`$status` is not 502.

The page of nginx for the 502 is not `text/event-stream`, so the filter does not
read it. A page of `error_page` is a response like any other: when it is a stream
and its location has a filter with `change`, the filter reads it, or refuses it,
and nginx sends its own page, or closes the connection when a handler wrote it.

### 4.6 The response header

With `change`, the header filter clears `Content-Length`, `Last-Modified` and
`ETag`, as `sub_filter` does by default, because the body may differ from what
they describe. It also clears `Accept-Ranges`, so that nginx cuts no range out of
the changed stream: a client that asks for a range of a file, of the output of a
handler or of an upstream with `proxy_force_ranges on` gets the whole changed
stream with status 200. A header that describes the body in another way, such as
`Content-Digest`, is left to the operator (`proxy_hide_header`). The filter
cannot take the length from the events, because the header goes out first.

`gzip on` for `text/event-stream` works, because nginx compresses after this
filter. For the same reason a `Content-Encoding` that `add_header` sets is not
seen here, and not refused. `gunzip on` does not help with a compressed upstream: that filter also
runs after this one.

The header goes out with the first buffer that nginx flushes, also when the first
event is not complete yet.

A response to HEAD, a 204 and a 304 have no body, and no code runs; the filter
refuses none of them, also with a `Content-Encoding`. An error
response of the upstream is usually JSON and passes (section 3.5); one that is
`text/event-stream` is filtered, whatever its status.

### 4.7 Logs and usage

- The variable `$mruby_event_end` is `finish` after `#finish` and `error`
  after a failure that stopped the response, and is not found otherwise.
  `$status` stays that of the header that was sent, usually 200.
- `$mruby_event_count` and `$mruby_event_last` count and name the events of the
  upstream, also those that were removed, and not those that the code added.
- `$upstream_response_length` has the bytes that nginx read until the end.
- The APIs send the usage in their last events, so after `#finish` it does not
  come. The description of Chat Completions says so for an interrupted stream.
  What the provider bills is for the provider to say; a ledger has to count
  what it saw or an estimate.
- `mruby_output_body_reader` of the same location reads the bytes of the
  upstream, before this filter, up to the point where the stream ended.

### 4.8 The design principles of `AGENTS.md`

- One `mrb_state` per worker: the state of the filter is in the module context
  of the request, as today. The configuration gets two flags, set while nginx
  reads it.
- No blocking: the filter has no wait of its own, and `Nginx::Async` stays
  refused.
- Nothing fixed is prepared per request.
- The existing performance: without `change`, the header filter and the body
  filter test one flag, and the scan stays as it is. Section 9 has the scenarios
  that measure it.

With `change`, each listed event costs a run of the code before it goes on. The
plan measured about 2,700 instructions for a call of Ruby without the GC, before
any work of the code, and 398 for one more event that nginx relays. A filter on
every delta therefore costs several times the relaying of the stream, and the
cost grows with its length. This is an estimate from those numbers, not a
measurement. The copies that `change` adds are the incomplete event at the end
of a read, the joined data (as today for a listed event), and what the code
writes, once when it calls the method and once into the output.

## 5. Choices and the reasons for them

### 5.1 What other implementations do

| | Changing a chunk or an event | Ending midway | When the check fails |
|---|---|---|---|
| OpenResty, `body_filter_by_lua` | Lua replaces the chunk in `ngx.arg[1]`; a chunk is what nginx read, not an event | `ngx.arg[2] = true` ends the response normally; later input is dropped, and nginx goes on reading the upstream | `return ngx.ERROR` cuts the response |
| njs, `js_body_filter` | `r.sendBuffer()` sends what the code gives; a chunk, synchronous code only | no documented way; the code can stop sending chunks | an exception ends the response with an error |
| Envoy, `ext_proc` | `STREAMED` and `FULL_DUPLEX_STREAMED` send the body to an external server; in the second, the server may join and split chunks | An immediate response after the start of the response is sent as it is or resets the stream | `failure_mode_allow` is off by default: an error response |
| Kong | The open source gateway rewrites SSE frames for its AI proxy; its prompt guard checks requests only. The AWS guardrail policy checks a stream in windows of text | The last chunk has a `finish_reason` of its own | `stop_on_error` is on by default. A held answer is released after 1 MB or at the timeout of the check |
| LiteLLM | A hook gets the stream and gives another; guardrails hold back text or the whole answer | It continues the format of the API: for Messages it closes the open block, adds its text and sends `message_delta` and `message_stop` | An `error` event in the format of the API |

What this design takes from them: the unit is an event and not a chunk, which
the C code of `next` already frames; the end is a complete response in the
format of the API; and a failure stops the response by default, as in Envoy and
in Kong's policy. Unlike OpenResty, the end also closes the connection to the
upstream, so that nginx does not go on receiving what it will not send.

### 5.2 A parameter of the existing directive

The alternatives: a directive of its own (`mruby_output_event_edit`), or
methods that work in every event filter.

`change` keeps one directive for one thing: which events, which size, which
code. It is a bare word like `cache` and like `evict` of `mruby_shared_dict`.
Methods that work everywhere would make every filter hold its events and lose
the byte for byte relaying of today, because C cannot know before the run
whether the code will change something. A second directive would need its own
rules for a location that has both.

### 5.3 A failure stops the response by default

`stop` is the default, because the filter with `change` is there so that nothing
unchecked reaches the client. The operator also finds out that a guardrail does
not work. With `pass`, a provider that starts to compress its stream, or
a script that meets an event that it does not expect, turns the guardrail off,
and only the log shows it. The cost of `stop`: a mistake in the code cuts answers
that were fine, for example `#json` on the `[DONE]` of Chat Completions or on the
empty first event of an MCP stream. The samples of the guide meet both.
An operator who wants the answer to go on without the check writes
`on_error=pass`.

### 5.4 `#insert` and `#finish` take whole events

`#finish` takes several events because the formats need them: three for
Messages, two for Chat Completions. The filter knows no API, so it adds nothing
to them.

`#insert` exists for checks across events. Code that holds text back has to
send it later, before an event that must follow it, such as
`content_block_stop`. Without `#insert`, the code would have to join the text
into the next event and change its type.

### 5.5 Checks across events are the work of the code

A phrase or a number can be split over several deltas, so checks across events
are in scope, with `#delete`, `#insert` and `Nginx::Request#store` (the third
sample of section 3.3). A window in C (`window=N` events or bytes) is not
proposed: the text to compare is in a JSON field whose place depends on the API,
and the rule for what may go on depends on the check. C would hold events
without knowing what they mean. The consequence is that `max_size` does not
bound what the code keeps, and the guide says so.

### 5.6 CR and LF: split in the data, refused in a name

The data of an event may have several lines by the standard, and splitting is
its way to write them, so nothing is lost but the kind of line end. A name has
one line: a CR or LF in it is a mistake or a value from outside, and leaving it
out would name another event. So it raises, as the design of the options of
`sub_request` does for a header.

## 6. What it leaves out

- A check by an external service inside the filter. A body filter cannot
  suspend the response and go on later without holding the stream, and
  `Nginx::Async` stays refused there. A handler can check the request before it
  goes upstream.
- Formats other than `text/event-stream`: JSON bodies, `application/x-ndjson`,
  the event stream format of AWS.
- Decompression of the upstream's stream.
- `events=*`. A filter lists what it checks. It can be added later without a
  change of a configuration.
- Changing the request body, which item 20 of section 7 of the plan leaves out.
- The stream module (TCP and UDP): it has no HTTP response to frame.
- The reference proxy, which goes on forwarding every event unchanged, and v2,
  which takes no new features.

## 7. What the implementation found

Where the implementation differs from the design as it was agreed, or found
something that the design did not have. Sections 3 and 4 already have the
differences.

- **The end of a failure waits.** The design returned `NGX_ERROR` at once. In
  nginx that closes the connection with bytes of earlier events still waiting in
  the filters after this one, for a slow client or with `sendfile_max_chunk`, so
  the client would miss events that were checked. Now the upstream stops at once,
  and `NGX_ERROR` follows when the bytes are gone (section 4.5).
- **`Fiber.yield` in the code counts as a failure.** The code runs in a fiber, and
  a `Fiber.yield` ended the run as if the code had finished. For a check, that is
  an event that nobody checked, so it is case 3 of section 3.4. The status of
  the response stays that of the header, as after an exception; before, `$status`
  was 500 then, also in a filter without `change`.
- **The refusal clears the whole header** (section 4.5), and not only
  `Content-Encoding`. A `Cache-Control` or `Set-Cookie` of the upstream would
  belong to a response that the client does not get, and its status line gave
  the 502 the reason phrase of the upstream's status.
- **No body of a refused response passes** (section 4.5). The body filter checks
  this itself, so the rule holds for every response of the location, whatever
  wrote it.
- **The end of the upstream is not always the end of the response**: with
  buffering, nginx marks the end of the connection (`upstream_eof`) also when it
  came in the middle of the response, so the filter looks at the length as well
  (section 4.4).
- **A HEAD, a 204 and a 304 are never refused**, also with a `Content-Encoding`:
  no event of theirs reaches the client.
- **The size check waits for the line.** An event without a name so far that
  reaches `max_size` in the middle of its `event` line is judged at the end of
  that line, when its name is known.
- **The header is not held back.** nginx sends it with the first buffer that it
  flushes, which the filter passes on empty when the first event is not complete.
- **A part of the response in a file** ends the response also with
  `on_error=pass`, because the filter cannot frame what follows. The filter asks
  nginx for the body in memory (`filter_need_in_memory`), and no test reaches the
  case.
- **HTTP/3 may drop delivered bytes.** The reset after a failure lets the client's
  QUIC library discard what the client had not read yet.
- **A 206 with several ranges** has the media type `multipart/byteranges`, and
  that of the stream only in its body. The filter does not read the body to find
  out: it refuses the response, also when its parts are not those of a stream.
- **`mruby_output_body_filter` of the same location** passes the stream on unread,
  as every response without `Content-Length`.
- **A `sub_request` to a location with `change`** gets a response without
  `Content-Length`, so nginx collects it up to `subrequest_output_buffer_size`.

## 8. Acceptance tests

`test/t/cases/event_change.rb` runs them, with
`test/conf/conf.d/114-event-change.conf` and the raw upstream of
`test/t/cases/_event_change_client.rb`, which writes given bytes at given times
and records whether its connection was closed or used again. Every test compares
the whole body.

1. A stream with CR LF, LF and CR line ends, a byte order mark, comments, `id`,
   `retry`, several `data` lines and events without data, split between two
   writes at every byte: code that calls no method gives the same bytes.
2. `#data=`, `#delete`, `#insert` and each of their combinations, at the same
   splits. The replaced event keeps `id` and `retry`.
3. Data with CR, LF, CR LF, an empty line and `event: x` in it arrives as the
   data of one event. A name with CR, LF or NUL raises, and nothing of it is
   sent.
4. `#finish` with `proxy_buffering` on and off: the client gets the last events
   and the last chunk and sends a second request on its connection; the upstream
   sees its connection closed, and the next request opens a new one with
   `keepalive` in the `upstream` block.
5. `#finish` in the same read as the end of the upstream's response, with two
   listed events after it in one read (the code does not run for them), and
   without an upstream. An upstream that closes or resets its connection in the
   middle of the response, right after the event with `#finish`: the response of
   the client is complete. With `proxy_pass_trailers on`, it does not wait for
   trailers that do not end.
6. The same over HTTP/2, and over HTTP/3 where the build has it.
7. A client that reads slowly: the filter does not read the whole stream of the
   upstream into memory, `#finish` waits for the bytes before it, and all of
   them arrive. The second of two streams in an SSI page does not go into memory
   either while the first one runs.
8. `proxy_cache`: a stream that ended with `#finish` or with a failure before the
   upstream ended, or that the upstream cut, is not stored; one that nginx read
   to its end before is, also one that ends with its connection, and a hit runs
   the filter again. A refused stream (502) is not stored with
   `proxy_cache_valid 502`.
9. Each case of section 3.4 with `on_error=stop` and `pass`: the status, no
   header of the response on the 502, the bytes before the failure, the missing last
   chunk, the reset over HTTP/2, the line in the log. Case 6 needs a failed
   allocation, which the suite cannot make. It was checked by hand with a build
   that fails one allocation of a request, given by its number: each of them in
   turn, with every method, gave the result of section 3.4.
10. An unlisted event larger than `max_size` goes on, and its first bytes arrive
    before its end.
11. HEAD, 204, 304, a JSON answer and a JSON error go on without the code.
12. A location that an SSI page includes, and the location of a `sub_request`:
    `#finish` ends the part and not the page. Cases 1 and 2 of section 3.4 for the
    output of a content and an access handler, for a handler that relays the
    response of a `sub_request`, and for the output of a handler in an SSI page
    and in the location of a `sub_request`: the client gets no byte, and the
    connection closes. For a content handler over HTTP/2 and HTTP/3: the stream
    is reset.
13. The inheritance from `server` and `http`, `error_page` to a named location and
    to a page that is a stream, which its filter changes or refuses, the 502 page
    in a location whose `mruby_output_body_filter` holds its header back,
    and `nginx -t` with `on_error` without `change`, a wrong value, and a
    parameter given twice.
14. The new methods raise a `RuntimeError` in a filter without `change` and
    outside a filter.
15. The existing cases of the event filter pass unchanged, and the suite passes
    under valgrind and under AddressSanitizer and UndefinedBehaviorSanitizer
    without a report.

## 9. Documentation and measurement

- The reference: `docs/directives/README.md` (the two parameters, sections 3.4 and
  3.5, the variable) and `docs/class_and_method/README.md` (the methods and the
  table of the handlers). `docs/guides/event-filter.md` and
  `docs/concepts/filters.md` say that the event filter does not change a stream,
  and name the exception.
- The guide [Apply a guardrail to a streamed response](../../guides/event-guardrail.md)
  has the samples of section 3.3 and the table of section 3.6.
- [The ledger of uses](../edge-control.md#streamed-response-guardrails) has the
  use.
- [The release notes of v3.0.0](../../releases/v3.0.0.md) have the feature. A
  configuration without `change` works as before, except one that defines a
  variable `$mruby_event_end` of its own.
- The performance comparison: `event_plain_*`, `event_scan_*`, `event_filter_*` and
  `responses_event_filter_50` measure the filter without `change`. The new
  scenarios have 50 deltas: `event_change_pass_50` (Ruby reads the text of every
  delta, none changed) and `event_change_data_50` (every delta replaced). "SSE
  event filter scenarios in the comparison" in
  [docs/test/README.md](../../test/README.md) describes them.
- The soak test: `agent_event_change` and `agent_event_change_slow` end every
  response with `#finish` in the middle of a stream, the second while output waits
  in the filters.

## 10. Sources

Read on 2026-12-22, and again for the guide on 2026-12-23 where noted.

The format and the protocol:

- HTML Standard, Server-sent events:
  <https://html.spec.whatwg.org/multipage/server-sent-events.html>
- RFC 9112, HTTP/1.1, section 8:
  <https://www.rfc-editor.org/rfc/rfc9112.html#section-8>
- MCP, Streamable HTTP:
  <https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http>
  and
  <https://modelcontextprotocol.io/specification/2025-11-25/basic/transports>
  (both also on 2026-12-23), and the client of the TypeScript library:
  <https://github.com/modelcontextprotocol/typescript-sdk/blob/main/packages/client/src/client/streamableHttp.ts>

The model APIs:

- OpenAI, the API description (Chat Completions and Responses):
  <https://github.com/openai/openai-openapi>, and the stream reader of the Python
  library:
  <https://github.com/openai/openai-python/blob/main/src/openai/_streaming.py>
- Anthropic, streaming:
  <https://platform.claude.com/docs/en/build-with-claude/streaming>, streaming
  refusals:
  <https://platform.claude.com/docs/en/test-and-evaluate/strengthen-guardrails/handle-streaming-refusals>
  (also on 2026-12-23), and the stream reader of the Python library:
  <https://github.com/anthropics/anthropic-sdk-python/blob/main/src/anthropic/_streaming.py>
- Google, generateContent:
  <https://aistudio.google.com/api-reference/generate-content>, and the client of
  the JavaScript library, which uses `alt=sse`:
  <https://github.com/googleapis/js-genai/blob/main/src/_api_client.ts>

Other implementations:

- OpenResty: <https://github.com/openresty/lua-nginx-module#body_filter_by_lua_block>
  and
  <https://github.com/openresty/lua-nginx-module/blob/master/src/ngx_http_lua_bodyfilterby.c>
- njs: <https://nginx.org/en/docs/http/ngx_http_js_module.html#js_body_filter>,
  <https://nginx.org/en/docs/njs/reference.html> and
  <https://github.com/nginx/njs/blob/master/nginx/ngx_http_js_module.c>
- Envoy:
  <https://github.com/envoyproxy/envoy/blob/main/api/envoy/extensions/filters/http/ext_proc/v3/processing_mode.proto>,
  <https://github.com/envoyproxy/envoy/blob/main/api/envoy/extensions/filters/http/ext_proc/v3/ext_proc.proto>
  and
  <https://github.com/envoyproxy/envoy/blob/main/api/envoy/service/ext_proc/v3/external_processor.proto>
- Kong:
  <https://github.com/Kong/kong/blob/master/kong/llm/plugin/shared-filters/normalize-sse-chunk.lua>
  and
  <https://developer.konghq.com/ai-gateway/policies/ai-aws-guardrails/reference/>
- LiteLLM:
  <https://docs.litellm.ai/docs/proxy/guardrails/custom_guardrail>,
  <https://docs.litellm.ai/docs/proxy/guardrails/bedrock> and
  <https://github.com/BerriAI/litellm/blob/main/litellm/llms/anthropic/chat/guardrail_translation/handler.py>

nginx 1.31.11 and 1.30.9: <https://github.com/nginx/nginx/tree/release-1.31.11>
and <https://github.com/nginx/nginx/tree/release-1.30.9>.

What the sources did not settle:

- Whether the client libraries accept every form of section 3.6, because none was
  run.
- How Gemini marks the end of a stream, apart from `finishReason`.
- Whether and when a provider stops generating and billing after the gateway
  closes the connection.
- What Envoy does in each body mode when the external server wants to end a
  response early with last bytes of its own.
