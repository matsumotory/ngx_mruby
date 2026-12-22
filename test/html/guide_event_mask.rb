# Masks card numbers in the messages of an MCP server.
e = Nginx::Filter::Event.new
masked = e.data.gsub(/\d{4}-\d{4}-\d{4}-(\d{4})/, '****-****-****-\1')
e.data = masked if masked != e.data
