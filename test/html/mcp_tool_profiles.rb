# The access handler of /mcp and /mcp/PROFILE of a gateway that shows
# each client the tools of its profile
# (test/conf/conf.d/122-mcp-tool-profiles.conf). A step that refuses
# the request answers it and returns false. The gateway answers
# server/discover and tools/list itself; only a call of a tool of the
# profile goes on to the service.
r = Nginx::Request.new
mcp = Nginx::MCP::Request.current

# Built once per worker: the tools of each profile, for the list and
# for the calls, and the profile of each client at /mcp.
$mcp_profiles ||= Nginx::MCP::Policy.new(
  "search" => %w[search fetch],
  "documents" => %w[search_documents get_document list_versions],
)
$mcp_client_profiles ||= {
  "research-app" => "search",
  "desk-agent" => "documents",
}

# The headers agree with the body, and the path is an endpoint.
ok = mcp.check(["2026-07-28"])
tokens = MCP_ENDPOINT_TOKENS[r.uri]
if ok && tokens.nil?
  ok = Nginx::MCP.answer(404, Nginx::MCP::TOOL_NOT_ALLOWED,
    "There is no such tool profile")
end

# The token was issued for this endpoint. At /mcp, the client that it
# names has a profile; any other endpoint names the profile itself.
if ok
  begin
    claims = tokens.verify(
      Nginx::Signature::JWT.bearer(r.headers_in["Authorization"]))
    profile = r.uri.split("/")[2] ||
      $mcp_client_profiles[claims["client_id"]]
    if profile.nil?
      ok = Nginx::MCP.answer(403, Nginx::MCP::TOOL_NOT_ALLOWED,
        "The client has no tool profile")
    end
  rescue Nginx::Signature::Error => e
    Nginx.log Nginx::LOG_INFO, "token refused: #{e.reason}"
    ok = Nginx::MCP.unauthorized("http://127.0.0.1:18245" \
      "/.well-known/oauth-protected-resource#{r.uri}")
  end
end

result = nil
if !ok
  # answered above
elsif mcp.tool_call?
  # A call of a tool outside the profile is refused here.
  $mcp_profiles.check(profile, mcp)
elsif mcp.rpc_method == "server/discover"
  # Not the answer of the service, whose instructions can name tools
  # of other profiles.
  server = { "name" => "documents", "version" => "1.0.0" }
  result = {
    "resultType" => "complete",
    "supportedVersions" => ["2026-07-28"],
    "capabilities" => { "tools" => {} },
    "ttlMs" => 3600000, "cacheScope" => "public",
    "_meta" => { "io.modelcontextprotocol/serverInfo" => server },
  }
elsif mcp.rpc_method == "tools/list"
  # Ask the service, with the page that the client asked for.
  names = %w[Authorization Origin Content-Type Accept
             MCP-Protocol-Version Mcp-Method]
  res = Nginx::Async::HTTP.sub_request("/_tools",
    method: "POST",
    headers: names.map { |name| [name, r.headers_in[name]] }.to_h,
    body: JSON.generate(
      "jsonrpc" => "2.0", "id" => mcp.id, "method" => "tools/list",
      "params" => {
        "cursor" => mcp.cursor,
        "_meta" => r.body_json("params", "_meta"),
      }.compact))

  # The response to this request, in JSON or in an SSE stream.
  message = JSON.parse(res.body) rescue
    Nginx::MCP.sse_message(res.body, mcp.id)
  unless message.is_a?(Hash) && message["id"] == mcp.id
    message = {}
  end
  list, error = message["result"], message["error"]
  tools = list["tools"] if list.is_a?(Hash)

  if res.status == 200 && tools.is_a?(Array)
    # The tools of the profile, in the order of the service. The
    # list depends on the token, so it is private to this client.
    tools = tools.select do |tool|
      tool.is_a?(Hash) &&
        $mcp_profiles.allow?(profile, tool["name"])
    end
    result = list.merge(
      "tools" => tools, "cacheScope" => "private")
  elsif error.is_a?(Hash) && error["code"].is_a?(Integer)
    # The service refused the request, for example its cursor.
    headers = %w[WWW-Authenticate Retry-After].map do |name|
      [name, res.headers[name]]
    end
    Nginx::MCP.answer(res.status, error["code"], error["message"],
      error["data"], headers.to_h.compact)
  elsif [502, 503, 504].include?(res.status)
    Nginx::MCP.unavailable(res.status)
  else
    Nginx.log Nginx::LOG_ERR,
      "tools/list: an answer that cannot be read (#{res.status})"
    Nginx::MCP.answer(502, Nginx::MCP::SERVICE_UNAVAILABLE,
      "The answer of the MCP service cannot be read")
  end
else
  Nginx::MCP.method_not_found
end

if result
  Nginx::MCP.reply(200, JSON.generate(
    "jsonrpc" => "2.0", "id" => mcp.id, "result" => result), "ok")
end
