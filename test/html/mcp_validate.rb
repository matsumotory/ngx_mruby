# /_validate (test/conf/conf.d/104-mcp-gateway.conf) stands in for the
# validation of a token by the authorization server. The case makes its
# tokens at run time as NAME.RANDOM; this stand-in answers as an
# introspection endpoint would, with the subject NAME. It validates nothing.
token = Nginx::Request.new.headers_in["Authorization"].to_s.sub("Bearer ", "")
name, random = token.split(".", 2)
Nginx::Request.new.content_type = "application/json"
if name.to_s.empty? || random.to_s.size < 16
  Nginx.rputs JSON.generate({ "active" => false })
else
  Nginx.rputs JSON.generate({ "active" => true, "sub" => name })
end
