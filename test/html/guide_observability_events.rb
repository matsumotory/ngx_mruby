# The event filter of /v1/messages (test/conf/conf.d/101-guide-observability.conf).
# nginx runs it for the message_start and message_delta events of the
# stream; it keeps the usage in the store of the request for the log
# handler. The bytes of every event go on to the client unchanged.

e = Nginx::Filter::Event.new
store = Nginx::Request.new.store
case e.name
when "message_start"
  store[:input_tokens] = e.json("message", "usage", "input_tokens")
when "message_delta"
  # The usage of message_delta counts the output of the whole message.
  store[:output_tokens] = e.json("usage", "output_tokens")
end
