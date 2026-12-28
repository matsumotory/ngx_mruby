# The sample of the guide "Trace requests with OpenTelemetry"
# (docs/guides/observability.md, "Samples" in site/README.md).
# Config: test/conf/conf.d/101-guide-observability.conf (port 18228; the
# stand-in of the model API is the server on 18226 of
# 85-guide-event-filter.conf). ngx_otel_module exports the span of each
# request to the OTLP receiver that test.sh starts on 18229
# (test/t/cases/_otel_receiver.py), which writes the spans to the file
# TEST_SH_OTEL_SPANS.
#
# The case runs only with TEST_SH_OTEL=1, with which test.sh builds and loads
# ngx_otel_module; without it, test.sh leaves the fragment out and the case
# prints that it did not run ("OpenTelemetry" in docs/test/README.md). It
# sends one streamed request whose answer reports 100 input tokens read from
# the cache beside the 25 of input_tokens, reads the trace id from the
# X-Trace-Id header of the response ($otel_trace_id), waits for the span of
# that trace, and compares its name, its resource's service name, its status
# and its gen_ai.* attributes with test/html/guide_observability.expected.
# Further requests get other messages in message_start (X-Mock-Message of the
# stand-in): a count that the answer does not have stays "-", and a value that
# cannot be read does not lose the ones that can.

require 'json'

t = SimpleTest.new 'ngx_mruby test: the sample of the observability guide (ngx_otel_module)'

# The upper bound, in seconds, of the wait for the span. ngx_otel_module
# exports every second (interval 1s of the fragment); the bound leaves room
# for nginx under valgrind.
OTEL_SPAN_WAIT = 60

# The complete lines of the spans file whose trace id is trace_id.
def otel_spans(trace_id)
  text = File.exist?(ENV['TEST_SH_OTEL_SPANS']) ? File.open(ENV['TEST_SH_OTEL_SPANS']) { |f| f.read } : ''
  complete = text.end_with?("\n") ? text : text.sub(/[^\n]*\z/, '')
  complete.split("\n").map { |l| JSON.parse(l) }.select { |s| s['trace_id'] == trace_id }
end

if ENV['TEST_SH_OTEL'].to_s.empty?
  puts 'guide_observability: not run, because TEST_SH_OTEL is not set ("OpenTelemetry" in docs/test/README.md)'
else
  # Sends a request with these header lines; checks the response, and
  # returns the trace id of X-Trace-Id and the span of that trace.
  observe = lambda do |headers|
    request = '{"model":"mock-claude-large","stream":true,"max_tokens":64,"messages":[{"role":"user","content":"Hi"}]}'
    status, raw = tcp_client(18228, "POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:18228\r\nContent-Type: application/json\r\n#{headers}Content-Length: #{request.bytesize}\r\nConnection: close\r\n\r\n#{request}")
    head, body = raw.split("\r\n\r\n", 2)
    lines = head.to_s.split("\r\n")
    fields = {}
    lines[1..-1].to_a.each do |l|
      name, value = l.split(':', 2)
      fields[name.downcase] = value.to_s.strip
    end
    t.assert_equal 'EOF', status
    t.assert_equal 'HTTP/1.1 200 OK', lines[0]
    t.assert_equal 'text/event-stream', fields['content-type']
    t.assert_equal %w[message_start content_block_delta message_delta message_stop], body.to_s.scan(/^event: (.*)$/).flatten

    trace_id = fields['x-trace-id'].to_s
    t.assert_true trace_id.match?(/\A[0-9a-f]{32}\z/), "X-Trace-Id is a trace id: #{trace_id.inspect}"
    deadline = Time.now + OTEL_SPAN_WAIT
    spans = otel_spans(trace_id)
    while spans.empty? && Time.now < deadline
      sleep 0.1
      spans = otel_spans(trace_id)
    end
    t.assert_equal 1, spans.size, "one span of the trace #{trace_id} within #{OTEL_SPAN_WAIT} seconds"
    [trace_id, spans.first || { 'attributes' => {}, 'resource' => {} }]
  end

  t.assert('guide: observability', 'the span of a streamed request with the models and the usage that the handlers set') do
    trace_id, span = observe.call("X-Mock-Cache-Read: 100\r\n")
    a = span['attributes']
    got = <<~VALUES
      span: #{span['name']}
      service.name: #{span['resource']['service.name']}
      http.status_code: #{a['http.status_code']}
      gen_ai.operation.name: #{a['gen_ai.operation.name']}
      gen_ai.provider.name: #{a['gen_ai.provider.name']}
      gen_ai.request.model: #{a['gen_ai.request.model']}
      gen_ai.request.stream: #{a['gen_ai.request.stream']}
      gen_ai.response.model: #{a['gen_ai.response.model']}
      gen_ai.usage.input_tokens: #{a['gen_ai.usage.input_tokens']}
      gen_ai.usage.output_tokens: #{a['gen_ai.usage.output_tokens']}
      trace id: #{span['trace_id'] == trace_id ? 'the X-Trace-Id header of the response' : span['trace_id']}
    VALUES
    t.assert_equal File.open(html_path('guide_observability.expected')) { |f| f.read }, got
  end

  # The message of message_start, the input tokens and the model of the span.
  [
    ['no input_tokens', '{"model":"m","usage":{"output_tokens":1}}', '-', 'm'],
    ['input_tokens is null', '{"model":"m","usage":{"input_tokens":null,"cache_read_input_tokens":100}}', '-', 'm'],
    ['no usage', '{"model":"m"}', '-', 'm'],
    ['a cache count that is no number', '{"model":"m","usage":{"input_tokens":25,"cache_creation_input_tokens":true,"cache_read_input_tokens":100}}', '125', 'm'],
    ['another member of usage twice', '{"model":"m","usage":{"input_tokens":25,"tier":1,"tier":2}}', '25', 'm'],
    ['the model twice', '{"model":"m","model":"n","usage":{"input_tokens":25,"cache_read_input_tokens":100}}', '125', '-'],
  ].each do |name, message, input_tokens, model|
    t.assert('guide: observability', "message_start: #{name}") do
      _, span = observe.call("X-Mock-Message: #{message}\r\n")
      a = span['attributes']
      t.assert_equal [input_tokens, model, '12'],
                     [a['gen_ai.usage.input_tokens'], a['gen_ai.response.model'], a['gen_ai.usage.output_tokens']]
    end
  end
end

t.report
