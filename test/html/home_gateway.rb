# An example of an AI gateway that has its rules in one Ruby file: which model
# API gets a request, how many tokens a key may use, and which MCP tools a
# client sees and may call. nginx runs the file as the access handler of
# test/conf/conf.d/165-home-gateway.conf, and reads it for every request, so a
# changed line decides from the next request on, without a reload.
#
# To change it, write a new file and rename it over this one with mv. A file that
# is written in place is empty or cut for a moment, and requests can fail until
# it is whole.

# Model => the upstream block of the model API that gets its requests.
models = {
  "model-a" => "api_a",
  "model-b" => "api_b",
}

# What each key may use in a period of so many seconds. The period starts with
# the first tokens of the key, and one that has begun keeps its length when the
# line changes. A request is refused when the answers before it have used that
# much, so requests that are under way together can go past the limit.
limits = {
  "tokens" => 200,
  "period" => 86400,
}

# Client => the tools of the MCP server that it sees and may call.
tools = {
  "reader" => %w[search fetch],
  "writer" => %w[search fetch write],
}

# SHA-256 of a key => the client that has the key.
clients = {
  "<SHA-256 of the key of reader>" => "reader",
  "<SHA-256 of the key of writer>" => "writer",
}

r = Nginx::Request.new
scheme, key = r.headers_in["Authorization"].to_s.split(" ", 2)
digest = Digest::SHA256.hexdigest(key.to_s)
client = clients[digest] if scheme == "Bearer"
if client.nil?
  r.headers_out["WWW-Authenticate"] = "Bearer"
  return Nginx.return(Nginx::HTTP_UNAUTHORIZED)
end

# A request to a model API. The filters of its location add the tokens of the
# answer to the count of the key. To let a request pass, the script names its
# upstream block at the end, here and for the MCP server.
if r.uri != "/mcp"
  count = "tokens:#{digest}"
  if Nginx::SharedDict["home_gateway"].get(count).to_i >= limits["tokens"]
    return Nginx.return(Nginx::HTTP_TOO_MANY_REQUESTS)
  end

  model = r.body_json("model", reject_case_variants: true) rescue nil
  return Nginx.return(Nginx::HTTP_FORBIDDEN) if models[model].nil?

  raise ArgumentError, "the period is a number of seconds" unless limits["period"] > 0

  r.store[:count] = [count, limits["period"]]
  Nginx::Var.new.upstream = models[model]
  return
end

# A request to the MCP server, whose headers agree with its body.
mcp = Nginx::MCP::Request.current
return unless mcp.check

# A call of a tool that the client does not have ends here, with 403. Any
# other call goes on to the server. The policy is made for each request,
# because the table may have changed since the last one.
policy = Nginx::MCP::Policy.new(tools)
if %w[tools/call server/discover].include?(mcp.rpc_method)
  Nginx::Var.new.upstream = "mcp_server" if policy.check(client, mcp)
  return
elsif mcp.rpc_method != "tools/list"
  return Nginx::MCP.method_not_found
end

# The list of tools: ask the server, in JSON or in an SSE stream, and answer
# with the tools of the client. The list depends on the key, so it is private.
names = %w[Content-Type Accept MCP-Protocol-Version Mcp-Method]
res = Nginx::Async::HTTP.sub_request("/_tools",
  method: "POST",
  headers: names.map { |name| [name, r.headers_in[name]] }.to_h,
  body: r.body)
answer = JSON.parse(res.body) rescue
  Nginx::MCP.sse_message(res.body, mcp.id)
list = answer["result"] if answer.is_a?(Hash)
unless list.is_a?(Hash) && list["tools"].is_a?(Array)
  return Nginx::MCP.answer(502, Nginx::MCP::SERVICE_UNAVAILABLE,
    "The MCP server gave no list of tools")
end
list["tools"] = list["tools"].select do |tool|
  policy.allow?(client, tool["name"])
end
list["cacheScope"] = "private"
Nginx::MCP.reply(200, JSON.generate(
  "jsonrpc" => "2.0", "id" => mcp.id, "result" => list), "ok")
