# The access handler of /mcp (test/conf/conf.d/111-mcp-tool-authorization.conf),
# a gateway in front of the MCP servers of two tenants. Each step answers a
# request that it refuses and returns false; the request goes on to the
# server of its tenant when every step returns true. The handler holds no
# setting: the rules of the endpoint are in MCP_ENDPOINTS, which the server
# block fills.
r = Nginx::Request.new
v = Nginx::Var.new
mcp = Nginx::MCP::Request.current
endpoint = MCP_ENDPOINTS.fetch("#{v.mcp_gateway}#{r.uri}")

# The headers agree with the body, and the endpoint serves the method.
ok = mcp.check(["2026-07-28"])
methods = %w[server/discover tools/list tools/call]
ok = ok && (methods.include?(mcp.rpc_method) || Nginx::MCP.method_not_found)

# The access token, its tenant and its scopes. verify checks the signature with
# the keys of the authorization server, and that the token is an access token
# for this endpoint that has not expired.
if ok
  begin
    claims = endpoint[:tokens].verify(Nginx::Signature::JWT.bearer(r.headers_in["Authorization"]))
    scopes = claims["scope"].to_s.split(" ")
    tenant = claims["tenant"].to_s
    if !scopes.include?("mcp:read")
      ok = Nginx::MCP.insufficient_scope("mcp:read", endpoint[:metadata])
    elsif !endpoint[:servers].key?(tenant)
      ok = Nginx::MCP.answer(403, Nginx::MCP::TOOL_NOT_ALLOWED, "The tenant has no MCP server")
    end
  rescue Nginx::Signature::Unavailable
    # No keys: nothing is known about the token, so the answer is not 401.
    ok = Nginx::MCP.unavailable(503)
  rescue Nginx::Signature::Error => e
    Nginx.log Nginx::LOG_INFO, "token refused: #{e.reason}"
    ok = Nginx::MCP.unauthorized(endpoint[:metadata], "mcp:read")
  end
end

# The profile may call the tool: a reader that calls a tool of the writers
# gets the scope that it lacks, so that its client can ask for it. No
# argument or header names another tenant, and the tool is pinned with the
# headers Mcp-Param-* of its marks.
profile = scopes.include?("mcp:write") ? "writer" : "reader" if ok
tools = endpoint[:tools]
if ok && mcp.tool_call? && profile == "reader" && !tools.allow?("reader", mcp.name) && tools.allow?("writer", mcp.name)
  ok = Nginx::MCP.insufficient_scope("mcp:read mcp:write", endpoint[:metadata])
end
ok = ok && tools.check(profile, mcp)
ok = ok && mcp.check_tenant(tenant, ["arguments", "tenant"], "Mcp-Param-Tenant")
ok = ok && endpoint[:pins][tenant].check(mcp)

# server/discover from the cache of the tenant, and tools/list once the
# pinning has read it.
ok = ok && !endpoint[:caches][tenant].serve(mcp, r.headers_in["Authorization"])

# The server of the tenant, with the token of the gateway for it.
if ok
  v.set "mcp_backend_path", endpoint[:servers][tenant]
  v.set "mcp_backend_token", Nginx::SharedDict["mcp_backend_tokens"].get(tenant).to_s
end
