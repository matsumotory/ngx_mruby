# The stand-in of the model API (test/conf/conf.d/85-guide-event-filter.conf):
# the events of a short streamed answer of the Messages API. A request with
# X-Mock-Cache-Read: N gets N as the tokens read from the cache, which the
# API counts beside input_tokens. A request with X-Mock-Message: JSON gets
# that text as the message of message_start.

r = Nginx::Request.new
cache_read = r.headers_in["X-Mock-Cache-Read"]
cache = cache_read ? %Q(,"cache_read_input_tokens":#{cache_read.to_i}) : ""
message = r.headers_in["X-Mock-Message"] ||
          %Q({"model":"claude-opus-5-5","usage":{"input_tokens":25,"output_tokens":1#{cache}}})
events = [
  ["message_start", %Q({"type":"message_start","message":#{message}})],
  ["content_block_delta", '{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Hello"}}'],
  ["message_delta", '{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":12}}'],
  ["message_stop", '{"type":"message_stop"}'],
]
r.content_type = "text/event-stream"
events.each { |name, data| Nginx.rputs "event: #{name}\ndata: #{data}\n\n" }
