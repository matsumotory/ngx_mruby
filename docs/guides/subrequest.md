# Answer from the response of a subrequest

New in v3.0.0; you can try it in v3.0.0-alpha.5. A handler sometimes needs the answer of another location, such
as a stock service or a policy check, before it writes its own response.
On v2, `Nginx::Async::HTTP.sub_request` returned `nil`, the response was
only in `Nginx::Async::HTTP.last_response`, and the use in a content
handler was not documented: after `Nginx::Async.sleep` it raised.

On v3, `sub_request` waits for the subrequest without blocking the worker
and returns its response, with the status, the headers and the body. A
content handler can build its own response from it.

## The sample

The content handler of `/orders/42` asks the internal location
`/internal/stock` for the stock of the item, and answers with a JSON body
that says whether the order is available. When the subrequest does not
answer 200, the handler answers 503.

```sample
label: development
case: test/t/cases/guides.rb
conf: test/conf/conf.d/81-guide-subrequest.conf
script: test/html/guide_subrequest.rb
request: test/html/guide_subrequest.request
response: test/html/guide_subrequest.response
```

`internal` keeps clients from requesting `/internal/stock` themselves; the
subrequest reaches it.

## What to keep in mind

- `sub_request` works in the post_read, server rewrite, rewrite, access and
  content handlers. It raises a `RuntimeError` in an `mruby_set` handler, a
  log handler and the output filters, where nginx cannot wait.
- When the subrequest ends before a response header, for example because
  the upstream of the location did not answer, `status` is the status that
  nginx ended it with and the body is empty. Check `status` before you read
  the body.
- The body of the subrequest is held in memory. Use it for small answers,
  not to relay a large response.
- This call is a GET with the headers of the client's request.
  [Call an HTTP API from a handler](http-api.md) sends a method, a body and
  headers of its own instead.
- [Waiting without blocking](../concepts/async.md) explains how the handler
  waits and is resumed.
