# The access handler of /mcp (test/conf/conf.d/104-mcp-gateway.conf). Each
# step answers a request that it refuses and returns false; the request goes
# on to the MCP service when every step returns true, unless the cache
# answers it.
r = Nginx::Request.new
mcp = Nginx::MCP::Request.current

# The headers agree with the JSON-RPC body, and the version is accepted.
ok = mcp.check(["2026-07-28"])

# The principal: the subject of the token, which /_validate answers as the
# introspection endpoint of an authorization server does.
if ok
  res = Nginx::Async::HTTP.sub_request "/_validate"
  info = res.status == 200 ? JSON.parse(res.body) : {}
  principal = info["active"] == true ? info["sub"].to_s : ""
  if principal.empty?
    r.headers_out["WWW-Authenticate"] = "Bearer"
    Nginx.return Nginx::HTTP_UNAUTHORIZED
    ok = false
  end
end

# 5 requests per principal and tool in each hour, and the same tools/call
# with the same arguments twice in each minute, in all workers.
ok = ok && Nginx::MCP::Limit.new("mcp_limits", 5, 3600).check(principal, mcp)
ok = ok && Nginx::MCP::Repeat.new("mcp_repeats", 2, 60).check(principal, mcp)

# server/discover and tools/list from the cache, while an answer is fresh.
Nginx::MCP::Cache.new("mcp_cache").serve(mcp, r.headers_in["Authorization"]) if ok
