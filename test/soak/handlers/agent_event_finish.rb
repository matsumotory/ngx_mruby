# Event filter of agent_event_change and agent_event_change_slow
# (test/soak/nginx.event_change.conf): replaces the data of each
# content_block_delta event, and ends the response at the 20th with the last
# events of a Messages stream. AGENT_EVENT_CHANGE_BODY of
# test/soak/scenarios.rb is what the client gets.
e = Nginx::Filter::Event.new
store = Nginx::Request.new.store
n = store[:deltas] = (store[:deltas] || 0) + 1
if n == 20
  e.finish ['content_block_stop', '{"type":"content_block_stop","index":0}'],
           ['message_delta', '{"type":"message_delta","delta":{"stop_reason":"refusal","stop_sequence":null}}'],
           ['message_stop', '{"type":"message_stop"}']
else
  e.data = e.data.sub('hello', 'HELLO')
end
