# The event filter of /calls in test/conf/conf.d/99-event-filter.conf:
# appends "<what>=<result>,...;" to $event_filter_seen for the first event,
# with "ok" or the class of the exception for the calls that a filter may
# or may not make.
r = Nginx::Request.new
v = Nginx::Var.new
out = []
[
  ['rputs', -> { Nginx.rputs 'x' }],
  ['header', -> { r.headers_out['X-Event-Filter'] = 'set' }],
  ['async', -> { Nginx::Async.sleep 1 }],
  ['body', -> { Nginx::Filter.new.body }],
  ['redirect', -> { Nginx.redirect 'http://example.com/' }],
  ['return', -> { Nginx.return 500 }],
  ['uri', -> { r.uri }],
  ['var', -> { v.request_method }],
].each do |what, call|
  begin
    value = call.call
    out << "#{what}=#{value.is_a?(String) ? value : 'ok'}"
  rescue => e
    out << "#{what}=#{e.class}"
  end
end
v.event_filter_seen = v.event_filter_seen + out.join(',') + ';' if v.event_filter_seen.empty?
