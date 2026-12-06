# SSE event filter

Status: designed and implemented on 2026-12-06 for the SSE event filter of
part (b) of step 7 of [the plan](../v3-plan.md) (section 6), after the JSON
body read of the same part ([json-body-read.md](json-body-read.md)).
The specification is in
[the directives](../../directives/README.md#mruby_output_event_filter-and-mruby_output_event_filter_code) and
[Nginx::Filter::Event](../../class_and_method/README.md#nginxfilterevent-class).
This document keeps the reasons for the choices and the measurements.

## 1. What it is for

An agent proxy reads the usage of a streamed answer of an LLM API: the
`message_start` and `message_delta` events of the Anthropic Messages API,
and the terminal `response.completed`, `response.incomplete` or
`response.failed` event of the OpenAI Responses API. Before this change
the only Ruby filter of a response was `mruby_output_body_filter`, which
reads a response of known length as one buffer and passes a stream on
unread. A filter that ran Ruby for every buffer would cost a Ruby call
(3,349 Ir, section 4 of the plan) per event, about 8 times what nginx
spends to relay one (398 Ir), and the cost of a stream would grow with its
length.

The event filter frames the stream in C and runs Ruby once for each event
that the configuration lists. Every byte still goes on to the client
unchanged and when it arrives (section 7, item 13 of the plan): the filter
only reads.

```nginx
location /v1/messages {
    proxy_pass https://api.anthropic.com;
    proxy_buffering off;
    mruby_output_event_filter_code '
      e = Nginx::Filter::Event.new
      Nginx::Request.new.store[:output] = e.json("usage", "output_tokens")
    ' events=message_start,message_delta;
    access_log logs/llm.log llm;
}
```

## 2. The directive

```
mruby_output_event_filter PATH [cache] events=NAME[,NAME...] [max_size=SIZE];
mruby_output_event_filter_code CODE events=NAME[,NAME...] [max_size=SIZE];
```

- Context `http`, `server`, `location`, `if` in location, as the other
  filters. A location without the directive takes the one of the level
  above it, its code and its parameters together (the merge of Pillar B,
  #835), so a filter given at server level runs in the named location of an
  `error_page` fallback.
- The parameters come after the code, as `cache` does. `events=` is
  required: a filter without listed events would scan for nothing. A name
  is 1 to 256 bytes; the event field of a stream can be longer, and such an
  event is never listed.
- `max_size` defaults to 1m (section 5).
- It applies to the responses whose media type is `text/event-stream`
  (compared without case, without parameters), whatever the status; other
  responses and responses without a body (`HEAD`, 204, 304) pass without a
  state.

The filter is an output filter of its own, in front of
`mruby_output_header_filter` and `mruby_output_body_filter`, which keep
their behavior. A location may have all three; the body filter of the same
location does not see a stream anyway (it passes buffers of unknown length
on unread).

## 3. Framing

The filter follows "Interpreting an event stream" of the HTML Standard
(Server-sent events): a UTF-8 byte order mark at the start is skipped; a
line ends with CR, LF or CR LF; a line that starts with `:` is a comment; a
line is a field name and a value after the first `:`, with one leading
space removed, or the whole line as the name and an empty value; `event`
sets the name of the event, `data` appends its value and a LF to the data;
an empty line ends the event, which is dispatched when its data is not
empty, without the last LF of the data, with the name `message` when it has
no name. `id`, `retry` and unknown fields change nothing that the filter
gives. An event that the stream does not end with an empty line is not
dispatched, as in a browser.

| Choice | Why |
|---|---|
| A state machine in C, over the buffers as nginx has them | The buffers are not copied to find the lines. The state (where in a line, whether the last byte was a CR, the partial field name, the partial byte order mark) lives across buffers, so a split anywhere, inside a CR LF or the byte order mark included, gives the same events. |
| The value of a line is searched 8 bytes at a time for CR and LF | The data of an event is most of the stream; a word-at-a-time search (the bit trick that finds a zero byte) reads it at a fraction of a byte loop. The field names are short and are read byte by byte. |
| Bytes, not characters | The names are compared as bytes and the data is given as bytes. A browser decodes the stream as UTF-8 and replaces invalid sequences; a proxy that reads usage gains nothing from it, and a String of the data in Ruby has the bytes that arrived. |
| Only `event` and `data` are read | The usage that the proxy reads is in the data, and the name picks the event. `id` and `retry` concern a browser's reconnection, which a proxy does not do. |

## 4. What is copied

The data of an event is copied only when the event can be a listed one: an
event whose name is listed, and an event that has no `event` field yet (its
name may still come, after the data lines, and `message` may be listed).
For the others the filter only finds the line ends. The copy goes into a
buffer of the request pool, reused for the next listed events when it is
64 KiB or less and freed after the event otherwise.

An event whose `event` field comes after a data line that was not copied
(the event had an unlisted name, then a listed one) is not given to Ruby:
its first data lines were not kept. It is logged at the `info` level. No
API of section 4 of the plan sends a second `event` field.

## 5. When Ruby runs

The filter scans the buffers of a call, passes them on to the next filter
unchanged, and only then runs the code once for each listed event that the
call completed, in their order. The code runs after the next filter took
the bytes of its events, not after the client got them: the write filter
may still hold them for a slow client or `limit_rate`. A slow Ruby call
does not delay bytes that nginx has already passed on, and Ruby is not
called for a buffer that completes no listed event.

| Case | What happens |
|---|---|
| The code raises | The exception is logged as for the other handlers, and the stream goes on; the next event runs the code again. |
| The next filter returns an error (the client went away) | The code still runs for the events of the call, so that a log handler sees every event that nginx passed on, whether the client got it or not. |
| The data of a listed event is larger than `max_size` | The copy stops at the limit, the event is not given to Ruby, `$mruby_event_oversize` names it, and an `info` line says so. The bytes go on unchanged. |
| A buffer of the call is in a file only | Not reached: the filter sets `r->filter_need_in_memory`, so the copy filter reads such a buffer into memory. If it happened, the filter would log an error and pass the rest of the response unread. |
| A buffer for the data cannot be allocated | The same: an error line, and the rest passes unread. |

`max_size` defaults to 1 MiB. The events of section 4 of the plan are
small, except the terminal events of the Responses API, which carry the
whole `Response` object with its output; a Responses proxy sets the limit
above the responses it expects, and the access log names an event past it
instead of the code failing on it.

The code runs as a filter: `Nginx::Var`, `Nginx::Request` (its `store`
included), `Nginx::Request#body_json` and the other methods of a request
work; `Nginx.rputs`, the methods that change the response head, and
`Nginx::Async` raise, as in `mruby_output_body_filter`.

`Nginx::Filter::Event.new` reads the event that the code runs for:
`#name` (a String), `#data` (a String, the lines joined with LF) and
`#json(*path)`, which reads one value of the data as JSON with the reader of
`Nginx::Request#body_json` (the same path forms, values, limits and
errors, with "the event data" in the messages in place of "the request
body"). The first `#json` of an event checks its data once and, as the
first `body_json` of a request does, records the offsets of the top-level
members, so that a call reads only the member that its path starts with;
the later calls of the same event reuse that check. The record of a
response is allocated once, with buffers for 64 names that the later events
reuse, so the check takes no memory from the request pool per event.

## 6. Variables

| Variable | Value |
|---|---|
| `$mruby_event_count` | The events dispatched so far, listed or not; 0 when the response is a stream without events. |
| `$mruby_event_last` | The name of the last dispatched event (256 bytes at most). |
| `$mruby_event_first_time` | Seconds with milliseconds from the start of the upstream attempt that served the response (`u->start_time`, set for each attempt) to the dispatch of its first event; not found without an upstream. |
| `$mruby_event_oversize` | The name of the last listed event that was larger than `max_size`. |

All four are not found for a response that the filter did not read. They
are not cached, so a log handler and `access_log` see the values at the
end.

## 7. Not in this PR

The plan's row also lists C-side measures of named JSON fields and a count
of the characters of text deltas. They stay in the row as remaining work:

- A C-side measure needs a configuration of its own: which event and which
  path, whether it sums or keeps the last value, and what it does with a
  value that is not a number. The usage of section 4 of the plan comes in
  two events per Messages stream and one per Responses stream, so the
  number of Ruby calls is already fixed per request with `#json` (section 8),
  and what a C-side measure would save is about one Ruby call per listed
  event.
- The count of text-delta characters is for estimating the output of a cut
  stream. It needs a decision on what to count (bytes, UTF-8 characters or
  UTF-16 units, the text of which fields of which API) and reads every
  `content_block_delta` and `response.output_text.delta`, so it is a JSON
  read in C of every event, which the measurements of the plan's section 8
  have to cover first.

Both are built on the framing and the JSON read of the event data of this
PR, without changing them.

## 8. Measurement

Measured on 2026-12-06 with `sh test/perf/compare.sh`, nginx 1.31.8,
Ubuntu 22.04, gcc 11, valgrind 3.18.1, in a container on aarch64. The head
is the filter with the changes of the review (one fiber record and one
result slot for the runs of a response, data buffers outside the request
pool, and `#json` reading only the member that the path starts with); the
base is the filter before them (`b8425044d`), so the existing scenarios
compare the same code and the `event_*` rows show what the changes saved.
The 1000-delta scenarios ran on the head alone. The scenarios and the
table are in "SSE event filter scenarios in the comparison" of
[docs/test/README.md](../../test/README.md). Ir per request without the
GC:

- The C-side scan (`event_scan_*` minus `event_plain_*`): 7.97 Ir per byte
  on the 50-delta stream (6,667 bytes, 55 events) and 7.63 on the
  1000-delta stream (121,619 bytes, 1005 events), about 920 to 970 per
  event; on the x86-64 runner of the CI `perf` job, 8.78 at 50 deltas. The
  method is the one of section 3: field names and the event name byte by
  byte, the value of a line 8 bytes at a time for CR and LF. The mock's
  events are short (about 121 bytes), so the work per line dominates; a
  stream of longer `data` lines costs less per byte. The plan's section 8
  sets the target from these numbers, for the runner of the `perf` job.
- The Ruby share (`event_filter_*` minus `event_scan_*`, two listed
  events): 39,689 Ir at 50 deltas and 46,288 at 1000, 3.3 H and 3.9 H with
  the plan's H of 11,856 Ir; before the changes of the review it was
  44,642 and 51,399. `responses_event_filter_50`, whose terminal event
  carries 1,184 bytes of data, went from 224,583 to 202,284 Ir (-9.9%),
  because `#json` no longer reads the whole data to check it. The share
  still misses the plan's target of 1 H. What remains is the two runs of
  Ruby (about 2,700 Ir each), the handler's Ruby
  (`Nginx::Filter::Event.new`, the `case`, the Hash that `#json` returns
  for `usage`, and the two variables set through `Nginx::Var`), and the
  JSON reader, most of whose cost is the read of each string (about 135 Ir
  per string). Reaching 1 H with two listed events needs the C-side
  measures of the plan's row: the filter counts the named fields of the
  listed events in C and gives them to `access_log` as variables, so a
  location that only logs the usage runs no Ruby. A cheaper string read in
  the JSON reader lowers the rest, but does not reach 1 H alone.
- `ruby_calls` (the calls of `ngx_mrb_start_fiber`) was 2.00 per request at
  50 and at 1000 deltas before the changes of the review, which meets the
  plan's condition that the number of Ruby calls does not depend on the
  length of the stream. With the reused fiber record, callgrind on aarch64
  records 3.00 at both lengths: an entry `ngx_mrb_start_fiber'2` of about
  1,040 Ir once per request, entered from the `memset` of the record,
  while `ngx_mrb_fiber_init` and `mrb_fiber_new` are still called twice per
  request. The Ruby runs are two per request.
- The existing scenarios stay `ok` against the base. The largest change is
  `peer_hook_stream_50`, +2.39% (52,420 to 53,671), from 1.29 more relay
  calls per request (`non_buffered_calls`), which the report attributes to
  when the response arrived; neither `src/` change touches its path. A
  location without the filter pays nothing per byte: the header filter
  returns at once when the location has no event filter.

## 9. Tests

- `test/t/cases/event_filter.rb` with `test/conf/conf.d/99-event-filter.conf`
  (ports 18208 and 18209) and a raw SSE upstream in
  `test/t/cases/_event_filter_client.rb` (port 18213), which writes each
  piece of a stream as one HTTP chunk, so that nginx's buffers end where the
  pieces end. The client compares the bytes that it gets with the bytes that
  the upstream sent, through a location with the filter and one without, and
  the events that Ruby saw (written to an access log with `escape=json`)
  with the events of a reference parser in CRuby.
  - Messages and Responses streams of the mock LLM (`test/soak/mock_llm.rb`),
    usage read with `#json`.
  - Every split of a stream with CR, LF and CR LF line ends, a byte order
    mark, comments, `id` and `retry`, fields without a colon and data lines
    without the event field, into two pieces at each byte and into pieces of
    one byte.
  - A fuzz run of random streams and random splits with a fixed seed
    (`EVENT_FILTER_FUZZ` sets the number of streams).
  - A terminal Responses event larger than `max_size`, which reaches the
    client unchanged while `$mruby_event_oversize` names it.
  - A client that closes the connection in the middle of a stream, and an
    upstream that resets it.
  - The variables, an exception in the code, an event named after an
    uncopied data line, the inheritance from server level into a named
    location, and the errors of the directive.
- The performance comparison: the `event_*` scenarios (section 8).
- The soak test: `agent_event_filter` and `agent_event_oversize`.
- The fuzz run under AddressSanitizer and UndefinedBehaviorSanitizer, on the
  build of the sanitizer cell of CI.

## 10. What was not chosen

- Running Ruby for every buffer, or for every event: the cost of a stream
  would grow with its length (section 1).
- Giving Ruby the bytes of a buffer and letting it frame the events: the
  same cost, and the framing across buffers in Ruby.
- Holding the buffers until an event is complete, or until Ruby ran: the
  client would get the bytes later than the upstream sent them, and the
  memory of a request would grow with the event.
- A filter that changes the stream (removes or rewrites events): section 7,
  item 13 of the plan keeps v3.0 at pass-through.
- Decoding the stream as UTF-8 as a browser does: section 3.
