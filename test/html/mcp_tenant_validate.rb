# /_validate (test/conf/conf.d/111-mcp-tool-authorization.conf) stands in for
# the validation of a token by the authorization server. The case makes its
# tokens at run time as PROFILE.TENANT.RANDOM; this stand-in answers as an
# introspection endpoint would: a reader gets the scope mcp:read, a writer
# mcp:read and mcp:write, and the profile none no scope. It validates
# nothing: a deployment checks the signature or asks the authorization
# server, and checks that the token was issued for this gateway (its
# audience), which this stand-in skips.
token = Nginx::Request.new.headers_in["Authorization"].to_s.sub("Bearer ", "")
profile, tenant, random = token.split(".", 3)
scopes = { "reader" => "mcp:read", "writer" => "mcp:read mcp:write", "none" => "" }
Nginx::Request.new.content_type = "application/json"
if !scopes.key?(profile) || tenant.to_s.empty? || random.to_s.size < 16
  Nginx.rputs JSON.generate({ "active" => false })
else
  Nginx.rputs JSON.generate({ "active" => true, "sub" => "#{profile}-agent", "tenant" => tenant, "scope" => scopes[profile] })
end
