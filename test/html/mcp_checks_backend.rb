# The stand-in of the MCP servers of test/conf/conf.d/130-mcp-checks.conf. The
# header X-Backend names the server. It counts each request of a server in the
# shared dictionary mcp_checks_backend under "count SERVER METHOD".
#
# It answers tools/list with the bytes under "list SERVER", in which ID stands
# for the id of the request, with the type under "type SERVER"
# (application/json without one) and the status under "status SERVER" (200
# without one). The case sets them. As some servers do on a POST, it answers a
# request with Range with the first 11 bytes and 206, and one with
# Accept-Charset: utf-16le in that charset; it keeps the last value of these
# headers and of If-Range under "header SERVER NAME". It answers any other
# method with an empty result.
r = Nginx::Request.new
dict = Nginx::SharedDict["mcp_checks_backend"]
server = r.headers_in["X-Backend"].to_s
method = r.body_json("method").to_s
id = JSON.generate([r.body_json("id")])[1..-2]
dict.incr "count #{server} #{method}"

r.content_type = "application/json"
if method == "tools/list"
  r.content_type = (dict.get("type #{server}") || "application/json").to_s
  before, after = dict.get("list #{server}").to_s.split("ID", 2)
  answer = after.nil? ? before.to_s : before + id + after
  status = (dict.get("status #{server}") || 200).to_i
  %w[Range If-Range Accept-Charset].each do |name|
    value = r.headers_in[name]
    dict.set("header #{server} #{name}", value) if value
  end
  if r.headers_in["Accept-Charset"] == "utf-16le"
    r.content_type = "application/json; charset=utf-16le"
    answer = answer.bytes.map { |b| [b, 0].pack("CC") }.join
  end
  if r.headers_in["Range"]
    r.headers_out["Content-Range"] = "bytes 0-10/#{answer.bytesize}"
    answer = answer.byteslice(0, 11)
    status = 206
  end
  Nginx.rputs answer
  Nginx.return status
else
  Nginx.rputs '{"jsonrpc":"2.0","id":' + id + ',"result":{"resultType":"complete","content":[]}}'
end
