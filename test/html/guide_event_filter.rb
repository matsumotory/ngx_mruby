# The event filter of /v1/messages (test/conf/conf.d/85-guide-event-filter.conf).
# nginx runs it for each message_start and message_delta event of the
# response. The bytes of every event go on to the client unchanged.

e = Nginx::Filter::Event.new
v = Nginx::Var.new
case e.name
when "message_start"
  v.input_tokens = e.json("message", "usage", "input_tokens").to_s
when "message_delta"
  # The usage of message_delta counts the output of the whole message.
  v.output_tokens = e.json("usage", "output_tokens").to_s
end
