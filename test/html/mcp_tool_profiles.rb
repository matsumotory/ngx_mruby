# The access handler of an MCP gateway that shows each client the tools
# of its profile. It holds no setting: the rules of each endpoint are
# in MCP_ENDPOINTS, which the server block fills
# (test/conf/conf.d/122-mcp-tool-profiles.conf). The gateway answers
# server/discover and tools/list itself; only a call of a tool of the
# profile goes on to the service.
r = Nginx::Request.new
v = Nginx::Var.new
endpoint = MCP_ENDPOINTS["#{v.mcp_gateway}#{r.uri}"]

# A browser names the page that sends a request in Origin.
origin = r.headers_in["Origin"]
if origin && !(endpoint && endpoint[:origins].include?(origin))
  return Nginx::MCP.answer(403, Nginx::MCP::INVALID_REQUEST,
    "The origin is not allowed")
end
if r.method != "POST"
  return Nginx::MCP.answer(405, Nginx::MCP::INVALID_REQUEST,
    "The endpoint takes POST only", nil, { "Allow" => "POST" })
end

# A request of this revision, whose headers agree with its body.
mcp = Nginx::MCP::Request.current
return unless mcp.check(["2026-07-28"])
if mcp.id.nil?
  return Nginx::MCP.answer(400, Nginx::MCP::INVALID_REQUEST,
    "The request has no id")
end
if endpoint.nil?
  return Nginx::MCP.answer(404, Nginx::MCP::TOOL_NOT_ALLOWED,
    "There is no such tool profile")
end

# The token was issued for this endpoint. The route has a profile,
# or else the client that the token names.
begin
  claims = endpoint[:tokens].verify(
    Nginx::Signature::JWT.bearer(r.headers_in["Authorization"]))
rescue Nginx::Signature::Error => e
  Nginx.log Nginx::LOG_INFO, "token refused: #{e.reason}"
  return Nginx::MCP.unauthorized(endpoint[:metadata])
end
profile = endpoint[:profile] ||
  endpoint[:clients][claims["client_id"]]
if profile.nil?
  return Nginx::MCP.answer(403, Nginx::MCP::TOOL_NOT_ALLOWED,
    "The client has no tool profile")
end

# A call of a tool of the profile goes on to the service, and any
# other call is refused here.
return endpoint[:tools].check(profile, mcp) if mcp.tool_call?

if mcp.rpc_method == "server/discover"
  # Not the answer of the service, whose instructions can name
  # tools of other profiles.
  result = {
    "resultType" => "complete",
    "supportedVersions" => ["2026-07-28"],
    "capabilities" => { "tools" => {} },
    "ttlMs" => 3600000, "cacheScope" => "public",
    "_meta" => {
      "io.modelcontextprotocol/serverInfo" => endpoint[:server] },
  }
  return Nginx::MCP.reply(200, JSON.generate(
    "jsonrpc" => "2.0", "id" => mcp.id, "result" => result), "ok")
end
if mcp.rpc_method != "tools/list"
  return Nginx::MCP.method_not_found
end

# Ask the service, with the page that the client asked for.
names = %w[Authorization Origin Content-Type Accept
           MCP-Protocol-Version Mcp-Method]
begin
  res = Nginx::Async::HTTP.sub_request(v.mcp_tools,
    method: "POST",
    headers: names.map { |name| [name, r.headers_in[name]] }.to_h,
    body: JSON.generate(
      "jsonrpc" => "2.0", "id" => mcp.id, "method" => "tools/list",
      "params" => {
        "cursor" => mcp.cursor,
        "_meta" => r.body_json("params", "_meta"),
      }.compact))
rescue ArgumentError => e
  # A header of the client has a control character. The message has
  # its name, and not its value.
  return Nginx::MCP.answer(400, Nginx::MCP::INVALID_REQUEST,
    "Invalid Request: #{e.message}")
rescue Nginx::JSONError, JSON::GeneratorError
  # _meta or the cursor has a value that cannot be written again, such
  # as 1e400, or a name that comes twice.
  return Nginx::MCP.answer(400, Nginx::MCP::PARSE_ERROR, "Parse error")
end

# The response to this request, in JSON or in an SSE stream.
message = JSON.parse(res.body) rescue
  Nginx::MCP.sse_message(res.body, mcp.id)
unless message.is_a?(Hash) && message["id"] == mcp.id
  message = {}
end
list, error = message["result"], message["error"]
tools = list["tools"] if list.is_a?(Hash)

if res.status == 200 && tools.is_a?(Array)
  # The tools of the profile, in the order of the service. The list
  # depends on the token, so it is private to this client. A result
  # needs ttlMs: without one of the service, the list is not kept.
  tools = tools.select do |tool|
    tool.is_a?(Hash) &&
      endpoint[:tools].allow?(profile, tool["name"])
  end
  result = { "resultType" => "complete", "ttlMs" => 0 }.merge(list)
    .merge("tools" => tools, "cacheScope" => "private")
  return Nginx::MCP.reply(200, JSON.generate(
    "jsonrpc" => "2.0", "id" => mcp.id, "result" => result), "ok")
end

# No list. A refusal of the service, for example of the cursor or
# the token, goes on with its status and these headers, and with
# its message when the body is a JSON-RPC error.
headers = res.headers.select do |name, _|
  %w[www-authenticate retry-after].include?(name.downcase)
end
if error.is_a?(Hash) && error["code"].is_a?(Integer)
  Nginx::MCP.answer(res.status, error["code"], error["message"],
    error["data"], headers)
elsif [401, 403].include?(res.status)
  Nginx::MCP.answer(res.status, Nginx::MCP::AUTHORIZATION_REQUIRED,
    "The MCP service refused the request", nil, headers)
elsif [502, 503, 504].include?(res.status)
  Nginx::MCP.unavailable(res.status)
else
  Nginx.log Nginx::LOG_ERR,
    "tools/list: an answer that cannot be read (#{res.status})"
  Nginx::MCP.answer(502, Nginx::MCP::SERVICE_UNAVAILABLE,
    "The answer of the MCP service cannot be read")
end
