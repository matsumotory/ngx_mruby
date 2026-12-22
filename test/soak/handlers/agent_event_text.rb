# Event filter of event_change_pass_50 (test/soak/nginx.event_change.conf):
# reads the text of a content_block_delta event, as a check would, and
# changes nothing.
Nginx::Filter::Event.new.json('delta', 'text')
