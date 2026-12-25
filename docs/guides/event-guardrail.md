# Apply a guardrail to a streamed response

New in v3.0.0; you can try it in the pre-releases since v3.0.0-rc.5. A
model API streams its answer, and an MCP server the result of a tool, as
server-sent events (SSE). A gateway that has to mask a number in such a
response, or to stop an answer with a refused word, must act before the
client has the event.

On v2, Ruby cannot do this: `mruby_output_body_filter` passes a stream on
unread. On v3,
[`mruby_output_event_filter`](../directives/README.md#mruby_output_event_filter-and-mruby_output_event_filter_code)
reads a stream event by event, and with its parameter
[`change`](../directives/README.md#the-parameter-change) it runs its code
before the event goes on. The code can replace the data of the event
(`#data=`), leave the event out (`#delete`), send events before it
(`#insert`), or send last events and end the response (`#finish`).

## What passes without a check

A guardrail is as good as what it sees. The event filter does not see:

- **A response that is not a stream.** A model API answers a request without
  `"stream": true` with one JSON body, and an MCP server may answer any
  request with one. Such a response goes to the client unchecked. The
  second and the third sample refuse a request that does not ask for a
  stream, with this access handler:

  ```ruby
  stream = begin
             Nginx::Request.new.body_json("stream", reject_case_variants: true)
           rescue Nginx::JSONError
             nil
           end
  Nginx.return Nginx::HTTP_BAD_REQUEST unless stream == true
  ```

  With `reject_case_variants: true`, it also refuses a body that has the name
  in another case, `"Stream"`, which an API that ignores the case of names
  would read.

  For an MCP server, no request says which of the two forms the answer has.
  [`mruby_output_body_filter`](body-filter.md) of the same location can
  change a JSON answer, when its header gives its length.
- **An event that `events=` does not list.** An API can send the same text
  again under another name: the Responses API repeats the text of its deltas
  in `response.output_text.done`, `response.content_part.done`,
  `response.output_item.done` and `response.completed`. A check of the text
  lists all of them.
- **What the code does not look at**, such as the arguments of a tool call,
  when the code reads the text of the answer only.

When the filter sees a stream but cannot check it, it stops the response:
see [below](#when-a-check-is-not-possible).

## Mask a value

An MCP server sends each message of its stream as an event without a name,
which the filter lists as `message`. The code replaces the card numbers in
it. An event without one goes on as it came.

```sample
label: development
case: test/t/cases/guides.rb
conf: test/conf/conf.d/115-guide-event-mask.conf
script: test/html/guide_event_mask.rb
request: test/html/guide_event_mask.request
response: test/html/guide_event_mask.response
```

The code reads the text of the JSON, not its values. A server that writes a
digit as an escape (`\u0031`) gets past it; a check that has to see every
form reads the values with `JSON.parse`. The first event, with an `id` and
empty data, is the one with which a server of revision 2025-11-25 lets a
client reconnect.

## Stop an answer at a word

The Chat Completions API sends the text in pieces, and a word can come in
two of them. The code keeps the end of the text in `Nginx::Request#store`
and looks for the word in it and the new piece together. When the word is
there, the code sends a last chunk with the `finish_reason`
`content_filter`, and `[DONE]`. The client gets a complete response, and
nginx closes the connection to the model API without reading the rest.

```sample
label: development
case: test/t/cases/guides.rb
conf: test/conf/conf.d/116-guide-event-stop.conf
script: test/html/guide_event_one_choice.rb
script: test/html/guide_event_stop.rb
request: test/html/guide_event_stop.request
response: test/html/guide_event_stop.response
```

The client got the start of the word, `Blue`, because it came in a piece
before. The next sample keeps that back as well. `[DONE]` is not JSON, so
the code skips it: `#json` would raise for it, and an exception stops the
response. The code reads the first choice of each chunk. With `n` above 1, the
chunks of several choices come in turn, so the access handler refuses such a
request; a gateway that allows it keeps the end of the text of each choice.

## Hold text back until it is checked

To keep a whole phrase from the client, the code holds the pieces of the
text back. It leaves each one out with `#delete`, keeps its data in the
store, and sends it with `#insert` once as much text as the phrase has came
after it. The event `content_block_stop` ends the text, so the code sends
the held pieces before it. A delta of another type, such as
`citations_delta`, can come between two pieces: the code holds it as a piece
without text, so that the order stays and the phrase is found around it.

```sample
label: development
case: test/t/cases/guides.rb
conf: test/conf/conf.d/117-guide-event-phrase.conf
script: test/html/guide_event_stream_only.rb
script: test/html/guide_event_phrase.rb
request: test/html/guide_event_phrase.request
response: test/html/guide_event_phrase.response
```

The pieces that are still held when the phrase appears are not sent, so the
client can miss a few words in front of it. The client gets the text later
than the model API sends it, by as many characters as the phrase has. The
code checks each content block by itself, so it does not find a phrase that
starts in one block and ends in the next. An answer
[with citations](https://platform.claude.com/docs/en/build-with-claude/citations)
has several text blocks; a gateway that allows them has to hold the text back
across the blocks as well.

In the test, stand-ins answer for the MCP server and the model APIs. They
send the text of the request back, split at each `|`. The case compares the
responses with the ones above, and also checks that a text without the word
or the phrase arrives whole and in order, that the word and the phrase are
found however they are split, also with a `citations_delta` between the
pieces, and that a request without `"stream": true`, or for more than one
choice, gets 400. No test runs a real model API or MCP server.

## The last events of each API

`#finish` ends the HTTP response; the events before the end tell the client
of the API that the answer is over. The filter knows no API, so the code
gives them. The table has what the documentation of each API and the source
of its client library say, as read on 2026-12-22 and 2026-12-23. No client
library was run with them, so test yours.

| API | Last events | What the source says |
|---|---|---|
| Chat Completions | A chunk with the `finish_reason` `content_filter` for each open choice, then `[DONE]` | [The API description](https://github.com/openai/openai-openapi) has `content_filter` for content that was left out, and `[DONE]` as the end of the stream. |
| Responses | `response.incomplete`, whose `response` has the `status` `incomplete` and the `incomplete_details` `{"reason": "content_filter"}` | [The API description](https://github.com/openai/openai-openapi) gives each event a `sequence_number`, and this one a whole `response` object. The code can keep the object of `response.created` in the store. |
| Messages | `content_block_stop` for the open block, `message_delta` with a `stop_reason`, `message_stop` | A refusal of the API itself ends in this way, with the `stop_reason` `refusal` and its `stop_details` ([streaming refusals](https://platform.claude.com/docs/en/test-and-evaluate/strengthen-guardrails/handle-streaming-refusals)). |
| `streamGenerateContent` of the Gemini API, with `alt=sse` | A chunk whose candidate has a `finishReason`, such as `SAFETY` | [The reference](https://aistudio.google.com/api-reference/generate-content) says that the model has not stopped while `finishReason` is empty. It names no event that ends the stream. |
| MCP, Streamable HTTP | The JSON-RPC response of the request, a result or an error, with its `id` | The stream should end after the response (revisions [2025-11-25](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports) and [2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http)). |

- A client may act on the reason. After a `refusal`, a client of the Messages
  API can ask another model by itself, when its library is set up for
  [the fallback](https://platform.claude.com/docs/en/build-with-claude/refusals-and-fallback/client-side-fallback).
- An MCP client of revision 2025-11-25 that did not get the response of its
  request may resume the stream with a GET and `Last-Event-ID`, and the
  server may send the refused event again. So give `#finish` a response or an
  error for the request, and let the filter cover the GET as well.
- The connection to the upstream is closed after `#finish`. A server of MCP
  revision 2026-07-28 takes that as the cancellation of the request. In
  revision 2025-11-25 it should not, so a tool may go on running.

## When a check is not possible

The filter cannot check a compressed stream, a part of a stream (status 206),
a response with several ranges (status 206 with the media type
`multipart/byteranges`), or an event larger than `max_size=` (1 MiB by
default), and it cannot rely on code that raised an exception. By default (`on_error=stop`), it lets nothing
unchecked pass:

- Before the header of the response, the client gets 502, without the headers of
  the response, from a handler as from the upstream, and `error_page` can handle
  it.
- After it, the client gets the events before the one in question, and then an
  incomplete response: the connection of HTTP/1.1 closes without the last
  chunk, and the stream of HTTP/2 or HTTP/3 is reset. A client of HTTP/1.0, or of
  a location with `chunked_transfer_encoding off`, cannot tell such a response
  from a complete one.

nginx writes the reason to the error log at the `error` level, and
`$mruby_event_end` is `error` in the access log (after `#finish` it is
`finish`). With `on_error=pass`, the event or the response goes on as it
came, and only the log shows that the guardrail did not run.

So a mistake in the code cuts answers that are fine. Code that should end the
answer normally instead rescues its exceptions and calls `#finish` itself.

## What to keep in mind

- Set `proxy_set_header Accept-Encoding "";`, as the samples do. Without it, an
  upstream may compress its stream for a client that accepts it, and the client
  gets 502.
- Set `proxy_set_header Range "";` and `proxy_set_header If-Range "";` as well.
  With them, a client that asks for a part of a response gets the whole one.
  Without them, the client gets 502 when the upstream sends a part of a stream,
  or several ranges of any response: the header of such a response does not say
  what the ranges are parts of, so the filter refuses it also when it is not a
  stream.
- Set `proxy_buffering off`, so that events reach the client as they come.
- The usage of an answer comes in its last events, which do not come after
  `#finish`. The third sample sends 0 output tokens. A ledger counts what it
  saw, or an estimate; what the provider bills is for the provider to say.
- `max_size=` does not bound what the code keeps in the store. The samples keep
  about as much text as the word or the phrase has.
- The code runs for each listed event, before the event goes on. A list of the
  deltas costs a run of Ruby for each piece of the text, and the worker does
  nothing else meanwhile. Give the file form `cache`.
- The filter cannot ask another service: `Nginx::Async` raises in it. A handler
  can, before the request goes upstream
  ([Call an HTTP API from a handler](http-api.md)).
- [The directive reference](../directives/README.md#the-parameter-change) has
  the rules of the filter: what it holds, what it does to the header, a cache
  and a subrequest, and each case of `on_error=`.
  [The method reference](../class_and_method/README.md#nginxfilterevent-class)
  has the forms of the events that the methods take.
