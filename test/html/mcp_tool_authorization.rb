# The access handler of /mcp (test/conf/conf.d/111-mcp-tool-authorization.conf),
# a gateway in front of the MCP servers of two tenants. Each step answers a
# request that it refuses and returns false; the request goes on to the
# server of its tenant when every step returns true.
r = Nginx::Request.new
mcp = Nginx::MCP::Request.current
metadata = "http://127.0.0.1:18270/.well-known/oauth-protected-resource/mcp"

# Built once per worker: the tools of each profile, the MCP server of each
# tenant, and the pinning and the cache of tools/list of each tenant.
$mcp_tool_policy ||= Nginx::MCP::Policy.new(
  "reader" => ["search_documents"],
  "writer" => ["search_documents", "write_note", "archive_notes", "export_notes"],
)
$mcp_servers ||= { "tenant-a" => "/backend/tenant-a", "tenant-b" => "/backend/tenant-b" }
$mcp_pins ||= $mcp_servers.map { |t, _| [t, Nginx::MCP::Pin.new("mcp_pins", t)] }.to_h
$mcp_caches ||= $mcp_servers.map { |t, _| [t, Nginx::MCP::Cache.new("mcp_tool_cache", 65536, t)] }.to_h

# The headers agree with the body, and the endpoint serves the method.
ok = mcp.check(["2026-07-28"])
ok = ok && (%w[tools/list tools/call].include?(mcp.rpc_method) || Nginx::MCP.method_not_found)

# The access token, its tenant and its scopes. MCP_TOKENS verifies the
# signature with the keys of the authorization server, and that the token is an
# access token for this gateway that has not expired.
if ok
  begin
    claims = MCP_TOKENS.verify(Nginx::Signature::JWT.bearer(r.headers_in["Authorization"]))
    scopes = claims["scope"].to_s.split(" ")
    tenant = claims["tenant"].to_s
    if !scopes.include?("mcp:read")
      ok = Nginx::MCP.insufficient_scope("mcp:read", metadata)
    elsif !$mcp_servers.key?(tenant)
      ok = Nginx::MCP.answer(403, Nginx::MCP::TOOL_NOT_ALLOWED, "The tenant has no MCP server")
    end
  rescue Nginx::Signature::Unavailable
    # No keys: nothing is known about the token, so the answer is not 401.
    ok = Nginx::MCP.unavailable(503)
  rescue Nginx::Signature::Error => e
    Nginx.log Nginx::LOG_INFO, "token refused: #{e.reason}"
    ok = Nginx::MCP.unauthorized(metadata, "mcp:read")
  end
end

# The profile may call the tool: a reader that calls a tool of the writers
# gets the scope that it lacks, so that its client can ask for it. No
# argument or header names another tenant, and the tool is pinned with the
# headers Mcp-Param-* of its marks.
profile = scopes.include?("mcp:write") ? "writer" : "reader" if ok
if ok && mcp.tool_call? && profile == "reader" && !$mcp_tool_policy.allow?("reader", mcp.name) && $mcp_tool_policy.allow?("writer", mcp.name)
  ok = Nginx::MCP.insufficient_scope("mcp:read mcp:write", metadata)
end
ok = ok && $mcp_tool_policy.check(profile, mcp)
ok = ok && mcp.check_tenant(tenant, ["arguments", "tenant"], "Mcp-Param-Tenant")
ok = ok && $mcp_pins[tenant].check(mcp)

# tools/list from the cache of the tenant, once the pinning has read it.
ok = ok && !$mcp_caches[tenant].serve(mcp, r.headers_in["Authorization"])

# The server of the tenant, with the token of the gateway for it.
if ok
  v = Nginx::Var.new
  v.set "mcp_backend_path", $mcp_servers[tenant]
  v.set "mcp_backend_token", Nginx::SharedDict["mcp_backend_tokens"].get(tenant).to_s
end
