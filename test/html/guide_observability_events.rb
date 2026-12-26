# The event filter of /v1/messages (test/conf/conf.d/101-guide-observability.conf).
# nginx runs it for the message_start and message_delta events of the
# stream; it keeps the model and the usage in the store of the request for
# the log handler. The bytes of every event go on to the client unchanged.

e = Nginx::Filter::Event.new
store = Nginx::Request.new.store
case e.name
when "message_start"
  store[:response_model] = e.json("message", "model")
  # This API counts the tokens written to the cache and read from it beside
  # input_tokens; gen_ai.usage.input_tokens is the sum of the three.
  if (usage = e.json("message", "usage"))
    store[:input_tokens] = usage["input_tokens"].to_i +
                           usage["cache_creation_input_tokens"].to_i +
                           usage["cache_read_input_tokens"].to_i
  end
when "message_delta"
  # The usage of message_delta counts the output of the whole message.
  store[:output_tokens] = e.json("usage", "output_tokens")
end
