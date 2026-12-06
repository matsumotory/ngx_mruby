# Content handler of test/conf/conf.d/99-body-json.conf: one line for each
# path of the JSON array in the request header X-Paths.
r = Nginx::Request.new
lines = []
lines << "file" unless r.var.request_body_file.to_s.empty?
JSON.parse(r.headers_in["X-Paths"]).each do |path|
  begin
    v = r.body_json(*path)
    lines << (v.is_a?(String) ? "String:#{v.unpack1("H*")}" : "#{v.class}:#{v.inspect}")
  rescue => e
    lines << "#{e.class}:#{e.message}"
  end
end
Nginx.rputs lines.join("\n")
