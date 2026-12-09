# The stand-in of the MCP server (test/conf/conf.d/103-guide-body-reader.conf):
# the answer to tools/list, sent chunked without a Content-Length.

r = Nginx::Request.new
r.content_type = "application/json"
r.headers_out.delete("Content-Length")
Nginx.rputs '{"jsonrpc":"2.0","id":1,"result":{"tools":['
Nginx.rputs '{"name":"search","description":"Search the documents","inputSchema":{"type":"object"}},'
Nginx.rputs '{"name":"fetch","description":"Fetch one document","inputSchema":{"type":"object"}}]}}'
