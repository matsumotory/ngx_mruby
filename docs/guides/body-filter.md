# Change a response body

A body filter runs while nginx sends a response, whichever handler or
upstream produced it. With
[`mruby_output_body_filter`](../directives/README.md#mruby_output_body_filter-mruby_output_body_filter_code-mruby_output_header_filter-and-mruby_output_header_filter_code),
a Ruby script reads the body through `Nginx::Filter#body` and replaces it
with `Nginx::Filter#body=`. A header filter
(`mruby_output_header_filter`) runs before it and can change the response
headers.

## The sample

The location sends a text file from disk. The header filter sets the
content type to `text/html`, and the body filter escapes `&`, `<` and `>`
and wraps the text in an HTML page.

```sample
case: test/t/cases/guides.rb
conf: test/conf/conf.d/76-guide-body-filter.conf
script: test/html/guide_body_filter.rb
request: test/html/guide_body_filter.request
response: test/html/guide_body_filter.response
```

## When the filter raises

When the code ends with an exception that it does not rescue, the client
gets 500, and nothing of the response that the filter ran on: a filter that
removes a value from a response does not send the value because something
else in the body made its code fail. The exception is in `error.log`, and
`error_page` can give the page of the 500
([A filter that raises](../directives/README.md#a-filter-that-raises)).

A filter that only adds something to a response can let it go on instead,
with a `rescue`. This one adds a field to a JSON object. The body of the
request below is not JSON, so it goes on as it came:

```sample
case: test/t/cases/guides.rb
conf: test/conf/conf.d/141-guide-filter-rescue.conf
script: test/html/guide_filter_rescue.rb
request: test/html/guide_filter_rescue.request
response: test/html/guide_filter_rescue.response
```

The response goes on with what the code changed before the exception, so
the code assigns the body last.

## What to keep in mind

- The body filter reads a response of known length, such as a file from
  disk, as one buffer. nginx passes a response without `Content-Length`
  on without the filter reading it
  ([Nginx::Filter](../class_and_method/README.md#nginxfilter-class)).
- ngx_mruby sends the length of the new body in `Content-Length`.
- A request with a `Range` header for a file, a cached response or the
  response of an upstream gets the whole new body with 200, because nginx
  cannot cut a range out of a body that the filter makes. nginx asks the
  upstream for the whole response, also when the client wants a few bytes of
  a large file. A location without a body filter answers with the range. Do
  not send the header on with `proxy_set_header Range $http_range;` in a
  location whose filter hides or checks something in the body: the filter
  then sees only the part for which the client asks. The same holds for an
  upstream that takes the range from a header with another name, or from an
  argument of the URI: remove these there.
- With `slice`, the filter runs once, on the whole body, when nginx has all
  the parts. A range that starts after the first part gets 416, because nginx
  asks the upstream only for the parts from there on. When one of the
  further parts does not come, the connection closes without a response,
  also in a location with `error_page`.
- For the response to HEAD, a 204 or a 304 of an upstream, nginx has no body:
  the filter runs, and `Nginx::Filter#body` is an empty String.
- When the filter sets the body, the response to HEAD of an upstream has no
  `Content-Length`, because nobody knows the length that the new body of GET
  has.
- `Nginx::Filter#body` raises an `ArgumentError` for a body of 10485760
  bytes or more (10 MB, `MRB_STR_LENGTH_MAX` of `build_config.rb`), and the
  client gets 500. Send such files from a location without a body filter, or
  rescue the exception as above, so that they go on unchanged.
- The use case "Output filter converting Markdown to HTML" of
  [Use cases](../use_case/README.md) converts Markdown in the same place,
  with the gem mruby-discount, which does not build at present.
