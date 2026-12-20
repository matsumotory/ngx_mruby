# The stand-in of an MCP service (test/conf/conf.d/104-mcp-gateway.conf):
# a document service with a read tool, search_documents, and a write tool,
# write_note. It counts each request under "PATH METHOD", or "PATH METHOD
# CURSOR" for a request with a cursor, in the shared dictionary mcp_backend.
#
# /mcp answers tools/list with cacheScope "public", /mcp/private with
# "private", /mcp/sse in an SSE stream after a notification, and /mcp/slow
# waits 5 seconds before it answers. The cursor "input-required" gets an
# interim result, and the cursor "large" a list of more than 64 KiB.
r = Nginx::Request.new
id = r.body_json("id")
method = r.body_json("method")
cursor = r.body_json("params", "cursor")
Nginx::SharedDict["mcp_backend"].incr(cursor ? "#{r.uri} #{method} #{cursor}" : "#{r.uri} #{method}")

Nginx::Async.sleep 5000 if r.uri == "/mcp/slow"

tools = [
  { "name" => "search_documents", "description" => "Search the documents",
    "inputSchema" => { "type" => "object", "properties" => { "query" => { "type" => "string" } } } },
  { "name" => "write_note", "description" => "Write a note",
    "inputSchema" => { "type" => "object", "properties" => { "text" => { "type" => "string" } } } },
]
tools = [tools[0].merge("description" => "x" * 70000)] if cursor == "large"
result = case method
         when "tools/list"
           if cursor == "input-required"
             { "resultType" => "input_required", "inputRequests" => { "confirm" => { "method" => "elicitation/create", "params" => {} } },
               "ttlMs" => 60000, "cacheScope" => "public" }
           else
             { "resultType" => "complete", "tools" => tools, "ttlMs" => 60000,
               "cacheScope" => r.uri == "/mcp/private" ? "private" : "public" }
           end
         when "server/discover"
           { "resultType" => "complete", "supportedVersions" => ["2026-07-28"], "ttlMs" => 60000, "cacheScope" => "public" }
         when "tools/call"
           { "resultType" => "complete", "content" => [{ "type" => "text", "text" => "2 documents" }] }
         end

if result.nil?
  r.content_type = "application/json"
  Nginx.rputs JSON.generate({ "jsonrpc" => "2.0", "id" => id, "error" => { "code" => -32601, "message" => "Method not found" } })
  Nginx.return Nginx::HTTP_NOT_FOUND
elsif r.uri == "/mcp/sse"
  r.content_type = "text/event-stream"
  progress = { "jsonrpc" => "2.0", "method" => "notifications/progress", "params" => { "progress" => 1 } }
  Nginx.rputs "event: message\ndata: #{JSON.generate(progress)}\n\n"
  Nginx.rputs "event: message\ndata: #{JSON.generate({ "jsonrpc" => "2.0", "id" => id, "result" => result })}\n\n"
else
  r.content_type = "application/json"
  Nginx.rputs JSON.generate({ "jsonrpc" => "2.0", "id" => id, "result" => result })
end
