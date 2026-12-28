# A stand-in for an MCP server with three tools. It does nothing but answer.
r = Nginx::Request.new
question = JSON.parse(r.body)
result = case question["method"]
         when "tools/list"
           tools = %w[search fetch write].map { |name| { "name" => name, "inputSchema" => { "type" => "object" } } }
           { "resultType" => "complete", "ttlMs" => 60000, "cacheScope" => "public", "tools" => tools }
         when "tools/call"
           text = "#{question["params"]["name"]} done"
           { "resultType" => "complete", "content" => [{ "type" => "text", "text" => text }] }
         else
           { "resultType" => "complete", "supportedVersions" => ["2026-07-28"], "capabilities" => { "tools" => {} },
             "ttlMs" => 60000, "cacheScope" => "public" }
         end
r.headers_out["Content-Type"] = "application/json"
Nginx.rputs JSON.generate("jsonrpc" => "2.0", "id" => question["id"], "result" => result)
