# Read the usage of a streamed response

New in v3.0.0; you can try it in the pre-releases since v3.0.0-beta.1. A
model API streams its answer as server-sent events (SSE),
and the usage of the answer, such as the number of output tokens, comes in
one of those events. A gateway records it in the access log or counts it
against a budget. On v2, the only Ruby filter of a response body is
`mruby_output_body_filter`, which reads a response of known length as one
buffer and passes a stream on unread, so Ruby cannot see the usage of a
streamed answer.

[`mruby_output_event_filter`](../directives/README.md#mruby_output_event_filter-and-mruby_output_event_filter_code)
reads a response whose media type is `text/event-stream` as events, and
runs its code once for each event whose name `events=` lists. The code
reads the event with
[`Nginx::Filter::Event`](../class_and_method/README.md#nginxfilterevent-class).
The filter of this guide only reads: every byte goes on to the client
unchanged and as soon as nginx has it. A filter that masks, removes or stops
what the client gets has the parameter `change`:
[Apply a guardrail to a streamed response](event-guardrail.md).

## The sample

The location relays the stream of the Messages API. The filter runs for
`message_start`, whose data holds the input tokens, and for
`message_delta`, whose data holds the output tokens of the whole message.
It assigns them to two variables that `mruby_variable` declares, and
`access_log` writes them with the number of events that the filter counted.
In the test, a second server answers in place of the model API with four
events.

```sample
label: development
case: test/t/cases/guides.rb
conf: test/conf/conf.d/85-guide-event-filter.conf
script: test/html/guide_event_filter.rb
compared: test/html/guide_event_filter.expected
```

The case sends one request, checks that the client gets the four events of
the stand-in unchanged, and compares the line that nginx appended to the
access log with the line above.

## What to keep in mind

- The code runs after nginx's next filter took the bytes of its event. That
  filter may still hold them, for a slow client or `limit_rate`, so the
  code cannot change or hold back the event; with the parameter
  [`change`](event-guardrail.md) it can. To limit a key by its usage,
  add the usage to a counter of a shared dictionary in the filter, and let
  an access handler refuse the next request of the key.
- `max_size=` bounds the data of an event that the code gets, 1 MiB by
  default. The code does not run for a larger event, and
  `$mruby_event_oversize` names it. The terminal events of the OpenAI
  Responses API carry the whole answer, so a location that lists them sets
  a larger size.
- Each read and each assignment of `Nginx::Var` takes memory of the request
  that nginx gives back at its end. For an event that comes many times in a
  stream, keep the running value in `Nginx::Request#store` and assign the
  variable once, at the last event.
- Give `cache` (or `mruby_cache on`) to the file form: without it, nginx
  reads and compiles the script for every listed event.
- The filter does not decode `Content-Encoding`. A compressed stream gives
  the code no event, and nothing about it reaches the error log. In front
  of a provider that compresses its stream for a client that accepts gzip,
  clear the header with `proxy_set_header Accept-Encoding "";`.
- [The directive reference](../directives/README.md#mruby_output_event_filter-and-mruby_output_event_filter_code)
  has how the filter frames a stream, the variables that it sets and what
  the code may call.
