# The stand-in of the model API (test/conf/conf.d/85-guide-event-filter.conf):
# the events of a short streamed answer of the Messages API.

events = [
  ["message_start", '{"type":"message_start","message":{"model":"claude-opus-5-5","usage":{"input_tokens":25,"output_tokens":1}}}'],
  ["content_block_delta", '{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Hello"}}'],
  ["message_delta", '{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":12}}'],
  ["message_stop", '{"type":"message_stop"}'],
]
Nginx::Request.new.content_type = "text/event-stream"
events.each { |name, data| Nginx.rputs "event: #{name}\ndata: #{data}\n\n" }
