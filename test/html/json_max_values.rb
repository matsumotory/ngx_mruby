# The number of the values that body_json and #json make
# (test/conf/conf.d/99-body-json.conf): reads the member "a", with max_values:
# when the request header X-Max-Values has a value, a JSON array of one
# element, and gives "<class>:<size, or value>" or
# "<exception class>:<message>". It is a content handler that reads the
# request body (/values), an event filter (/values_event) or a body reader
# (/values_reader), and gives its answer as each of them can.
r = Nginx::Request.new
given = r.headers_in["X-Max-Values"]
options = given ? { max_values: JSON.parse(given)[0] } : {}
kind = r.uri
answer = begin
  v = case kind
      when "/values_event" then Nginx::Filter::Event.new.json("a", **options)
      when "/values_reader" then Nginx::Filter::Body.new.json("a", **options)
      when "/values_members" then r.body_json_members([], %w[a b]).map { |m| m.size }.inspect
      when "/values_text" then Nginx.read_json(r.body)
      else r.body_json("a", **options)
      end
  "#{v.class}:#{v.is_a?(Array) || v.is_a?(Hash) ? v.size : v}"
rescue => e
  "#{e.class}:#{e.message}"
end
case kind
when "/values_event" then Nginx::Filter::Event.new.data = answer
when "/values_reader" then Nginx::Var.new.body_json_seen = answer
else Nginx.rputs answer
end
