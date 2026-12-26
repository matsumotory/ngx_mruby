# The event filter of /v1/messages (test/conf/conf.d/101-guide-observability.conf).
# nginx runs it for the message_start and message_delta events of the
# stream; it keeps the model and the usage in the store of the request for
# the log handler. The bytes of every event go on to the client unchanged.

e = Nginx::Filter::Event.new
store = Nginx::Request.new.store
case e.name
when "message_start"
  # A value that cannot be read ends the code with an exception, which nginx
  # logs; the store keeps the values that were read before it.
  store[:input_tokens] = e.json("message", "usage", "input_tokens")
  # This API counts the tokens written to the cache and read from it beside
  # input_tokens; gen_ai.usage.input_tokens is the sum of the three.
  if store[:input_tokens].is_a?(Integer)
    ["cache_creation_input_tokens", "cache_read_input_tokens"].each do |name|
      count = e.json("message", "usage", name)
      store[:input_tokens] += count if count.is_a?(Integer)
    end
  end
  store[:response_model] = e.json("message", "model")
when "message_delta"
  # The usage of message_delta counts the output of the whole message.
  store[:output_tokens] = e.json("usage", "output_tokens")
end
