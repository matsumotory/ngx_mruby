# The body reader of /mcp (test/conf/conf.d/103-guide-body-reader.conf).
# nginx runs it once, at the end of each response. The bytes of the
# response go on to the client unchanged.

b = Nginx::Filter::Body.new
v = Nginx::Var.new
if b.truncated?
  v.mcp_tools = "truncated"
else
  begin
    tools = b.json("result", "tools")
    v.mcp_tools = tools.map { |t| t["name"] }.join(",") if tools.is_a?(Array)
  rescue Nginx::JSONError
    v.mcp_tools = "not-json"
  end
end
