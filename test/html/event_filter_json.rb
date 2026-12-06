# The event filter of /json in test/conf/conf.d/99-event-filter.conf: reads
# the paths of the request header X-Json-Path (a JSON array of paths, each
# an array of path arguments) from the event with Nginx::Filter::Event#json
# and appends "<class>:<value as JSON>" or "!<exception class>:<message>"
# for each, joined with "|", and ";" to $event_filter_seen.
e = Nginx::Filter::Event.new
r = Nginx::Request.new
paths = JSON.parse(r.headers_in['X-Json-Path'])
out = paths.map do |path|
  begin
    value = e.json(*path)
    "#{value.class}:#{JSON.generate([value])}"
  rescue => ex
    "!#{ex.class}:#{ex.message}"
  end
end
v = Nginx::Var.new
v.event_filter_seen = v.event_filter_seen + out.join('|') + ';'
