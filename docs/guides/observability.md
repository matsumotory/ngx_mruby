# Trace requests with OpenTelemetry

New in v3.0.0; you can try it in the pre-releases since v3.0.0-beta.1. A
gateway in front of a model API sends a trace of each request to a
collector, and the trace is most useful when it says what the request
used: the input and output tokens of the answer. nginx's
[`ngx_otel_module`](https://nginx.org/en/docs/ngx_otel_module.html)
exports a span for each request over OTLP/gRPC, and `otel_span_attr` adds
attributes whose values it reads from variables when the request ends.

On v2, Ruby cannot put the usage of a streamed answer into those
variables. The only Ruby filter of a response body is
`mruby_output_body_filter`, which passes a stream on unread, so no Ruby
code sees the events that carry the usage. The mruby log handlers ran
after the log handlers of the modules that nginx initialized before
ngx_mruby, so whether a span attribute saw what a log handler assigned
also depended on the order in which the modules were loaded.

On v3, three parts work together:

- [`mruby_output_event_filter`](../directives/README.md#mruby_output_event_filter-and-mruby_output_event_filter_code)
  runs Ruby for the events of a `text/event-stream` response that it
  lists, and passes every byte on unchanged
  ([the event filter guide](event-filter.md)).
- [`Nginx::Request#store`](../class_and_method/README.md#nginxrequeststore---hash)
  keeps what the filter read until the end of the request.
- The mruby log handlers run first in the log phase, before the log
  handler of `ngx_otel_module`, which computes the span attributes. A log
  handler therefore assigns the variables of the attributes once, at the
  end of the request
  ([the release notes](../releases/v3.0.0.md#access_log-writes-the-variables-that-mruby-log-handlers-set-and-the-status-that-was-sent-770)).

## The sample

The location relays the stream of a model API that reports the usage in
the events `message_start` and `message_delta`, and traces each request;
[the agent proxy guide](agent-proxy.md) has the APIs that the reference
proxy relays, with their sources. The event filter keeps the input tokens of `message_start` and
the output tokens of `message_delta` in the store; the log handler
assigns them to the two variables that the span attributes read. A stream
that ended before one of the events keeps the default `-` of its
variable. `X-Trace-Id` gives the client the id of the trace
(`$otel_trace_id`). In the test, the server of the event filter guide on
port 18226 answers in place of the model API, and a receiver of the test
listens on port 18229 in place of a collector.

```sample
label: development
case: test/t/cases/guide_observability.rb
conf: test/conf/conf.d/101-guide-observability.conf
script: test/html/guide_observability_events.rb
script: test/html/guide_observability_log.rb
compared: test/html/guide_observability.expected
ci: full-matrix
```

The case sends one request, checks that the client gets the four events
of the stand-in unchanged, takes the trace id from `X-Trace-Id`, waits for
the span of that trace at the receiver, and compares the values above.
`service.name` comes from `otel_service_name`, and `http.status_code` is
one of the attributes that the module adds to every span. This test needs
the module, which is not part of ngx_mruby: CI runs it only in the runs
that build every cell of the matrix (the nightly run and the check before
a release), not in the run of each pull request
([OpenTelemetry](../test/README.md#opentelemetry) in the test
documentation).

## Build the module for your nginx

`ngx_otel_module` comes from [nginx-otel](https://github.com/nginx/nginx-otel)
(Apache License 2.0). It is a dynamic module, and nginx loads it only when
it was built against the `objs` directory of the nginx source that the
loading nginx was built from, on the same operating system: build it next
to the nginx with ngx_mruby. The steps below follow the README of
nginx-otel on Ubuntu 22.04, with the nginx source configured by `build.sh`
or by your own `./configure` in `/path/to/nginx-1.30.9`:

```sh
sudo apt-get install cmake build-essential pkg-config libc-ares-dev libre2-dev libssl-dev zlib1g-dev
git clone https://github.com/nginx/nginx-otel
cd nginx-otel && git checkout e3b6c98b1556e4c82cec39acc7be91a62449fa84
mkdir build && cd build
cmake -DNGX_OTEL_NGINX_BUILD_DIR=/path/to/nginx-1.30.9/objs ..
make -j4 ngx_otel_module
sudo cp ngx_otel_module.so /path/to/nginx/modules/
```

The commit is the one that the test of this repository builds. Its
`CMakeLists.txt` fetches gRPC v1.49.4 and opentelemetry-cpp v1.23.0 from
GitHub during `cmake`, about 630 MB. Then load the module at the top of
`nginx.conf`. When ngx_mruby is a dynamic module too, the order of the two
`load_module` lines does not matter: ngx_mruby moves its log handlers to
the front of the log phase when nginx reads the configuration, so they run
before the log handler of `ngx_otel_module` in either order.

```nginx
load_module modules/ngx_otel_module.so;
```

`otel_exporter` takes the address of an OTLP/gRPC collector, such as the
OpenTelemetry Collector on its default port 4317. The sample exports every
second (`interval 1s`) so that the test ends quickly; the default is 5
seconds.

## What to keep in mind

- The module exports over OTLP/gRPC only, not over OTLP/HTTP. Each worker
  runs one thread that sends the batches to the collector.
- When every batch of a worker is full or still being sent (`batch_size`
  spans in each of `batch_count` batches, 512 and 4 by default), the
  module drops the span of the next request. It writes `OTel dropped
  records:` with the count since the worker started to the error log at the
  level `notice`, at most once a second; nothing else counts the dropped
  spans. Raise the two values for a server whose collector is slow or far
  away. nginx writes the `OTel dropped records:` line only when the level of `error_log` is
  `notice`, `info` or `debug`; the default level, `error`, leaves it out.
- `otel_span_attr` sends each value as a string: the token counts reach
  the collector as `"25"`, not as the integer that the semantic conventions
  of generative AI describe.
- The variables of the attributes are read once, when the request ends.
  A value that a handler assigns earlier, such as `$agent_model` of the
  access phase in the [agent proxy guide](agent-proxy.md#trace-requests-with-opentelemetry),
  reaches the span as well.
- The module is not part of ngx_mruby or of its images. The images of
  v3.0.0 do not contain it, and no image variant with it is published: build
  it against the nginx that loads it, as above. nginx.org packages it as
  `nginx-module-otel` for its own nginx packages, which do not contain
  ngx_mruby.
- gRPC v1.49.4, which the pinned commit uses, does not build with
  OpenSSL 4.1.1. Build nginx and the module against OpenSSL 3.x.
- Do not build nginx with `--with-openssl-src` when it loads the module:
  nginx then links the OpenSSL that it built, and the module the OpenSSL of
  the system, so that one process loads two OpenSSL libraries.
