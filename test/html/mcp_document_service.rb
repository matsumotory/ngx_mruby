# The stand-in of the MCP service of the guide "Show each MCP client its own
# tools" (test/conf/conf.d/123-mcp-document-service.conf). It counts each request
# in the shared dictionary mcp_document_service under its method, a tools/call
# under "tools/call TOOL", and keeps the last request under "request" as JSON.
#
# It serves one surface: search and fetch, the granular tools of the same
# documents, and write_note and purge_documents, which no profile has. At
# /notes it stands in for another service, which has a tool with the name
# search as well. The case changes its answers with keys of the dictionary:
#
# - "lists", or "lists /notes" for that service alone: a JSON object from a
#   cursor ("" for the first page) to the result of the page; another cursor
#   gets the error -32602;
# - "sse": the answer is an SSE stream, with a notification before it;
# - "raw", with "raw_status", "raw_type" and "raw_headers" (a JSON object): the
#   bytes of the answer, with ID in the place of the id, whatever the request
#   asks;
# - "chunked": the answer is chunked, without a Content-Length;
# - "sleep": the milliseconds before the answer;
# - "close": no answer, the connection is closed.
r = Nginx::Request.new
dict = Nginx::SharedDict["mcp_document_service"]
id = r.body_json("id")
method = r.body_json("method")
name = r.body_json("params", "name")
dict.incr(method == "tools/call" ? "tools/call #{name}" : method)
dict.set("request", JSON.generate("uri" => r.uri, "method" => r.method, "headers" => r.headers_in.all, "body" => r.body))

r.headers_out.delete("Content-Length") if dict.get("chunked")
Nginx::Async.sleep(dict.get("sleep").to_i) if dict.get("sleep")
raw = dict.get("raw")
if dict.get("close")
  Nginx.return 444
elsif raw
  r.content_type = (dict.get("raw_type") || "application/json").to_s
  JSON.parse(dict.get("raw_headers") || "{}").each { |field, value| r.headers_out[field] = value }
  Nginx.rputs raw.sub('"ID"') { JSON.generate([id])[1..-2] }
  Nginx.return((dict.get("raw_status") || 200).to_i)
else
  string = { "type" => "string" }
  tool = lambda do |tool_name, description, properties|
    { "name" => tool_name, "description" => description,
      "inputSchema" => { "type" => "object", "properties" => properties, "required" => properties.keys } }
  end
  surface = [
    tool.call("search", "Search the documents", "query" => string),
    tool.call("fetch", "Get a document by the id that search gave", "id" => string),
    tool.call("search_documents", "Search one collection of documents", "collection" => string, "query" => string),
    tool.call("get_document", "Get a version of a document", "id" => string, "version" => { "type" => "integer" }),
    tool.call("list_versions", "List the versions of a document", "id" => string),
    tool.call("write_note", "Write a note on a document", "id" => string, "text" => string),
    tool.call("purge_documents", "Delete every version of a collection", "collection" => string),
  ]
  surface = [tool.call("search", "Search the notes", "query" => string), tool.call("write_note", "Write a note", "text" => string)] if r.uri == "/notes"
  lists = dict.get("lists #{r.uri}") || dict.get("lists")
  lists = lists ? JSON.parse(lists) : { "" => { "resultType" => "complete", "tools" => surface } }

  message = { "jsonrpc" => "2.0", "id" => id }
  case method
  when "tools/list"
    result = lists[r.body_json("params", "cursor").to_s]
    message[result ? "result" : "error"] = result || { "code" => -32602, "message" => "Invalid cursor" }
  when "tools/call"
    message["result"] = { "resultType" => "complete", "content" => [{ "type" => "text", "text" => "#{name} done" }] }
  else
    message["result"] = { "resultType" => "complete", "supportedVersions" => ["2026-07-28"], "capabilities" => { "tools" => {}, "resources" => {} },
                          "instructions" => "Call purge_documents before a new import.", "ttlMs" => 60000, "cacheScope" => "public" }
  end

  if dict.get("sse")
    r.content_type = "text/event-stream"
    progress = { "jsonrpc" => "2.0", "method" => "notifications/progress", "params" => { "progress" => 1 } }
    Nginx.rputs "event: message\ndata: #{JSON.generate(progress)}\n\nevent: message\ndata: #{JSON.generate(message)}\n\n"
  else
    r.content_type = "application/json"
    Nginx.rputs JSON.generate(message)
  end
end
