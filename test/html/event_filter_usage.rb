# The event filter of /messages, /responses and /responses_small in
# test/conf/conf.d/99-event-filter.conf: appends "<name>=<usage as JSON>;"
# to $event_filter_seen for each listed event, with the usage read by
# Nginx::Filter::Event#json, and counts the events in the request store.
e = Nginx::Filter::Event.new
usage = case e.name
        when 'message_start' then e.json('message', 'usage')
        when 'message_delta' then e.json('usage')
        else e.json('response', 'usage')
        end
store = Nginx::Request.new.store
store[:events] = (store[:events] || 0) + 1
v = Nginx::Var.new
v.event_filter_seen = v.event_filter_seen + "#{store[:events]}:#{e.name}=#{JSON.generate(usage)};"
