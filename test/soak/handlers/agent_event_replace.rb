# Event filter of event_change_data_50 (test/soak/nginx.event_change.conf):
# replaces the data of a content_block_delta event.
e = Nginx::Filter::Event.new
e.data = e.data.sub('hello', 'HELLO')
