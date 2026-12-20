# The mode "mcp_limit" of test/t/cases/_workers.rb, which loads this file:
# 40 tools/call requests of one principal to one tool, sent eight at a time
# from as many connections, to the four workers of
# test/conf/workers/mcp_limit.conf. Case: test/t/cases/mcp_gateway.rb.
#
# Each request prints "answer=STATUS|WORKER|RATELIMIT-POLICY", WORKER being
# the pid of the worker that answered. The limit counts in windows of an
# hour: when the requests ran across the end of a window, the mode sends
# them again with another principal, once.
require 'json'
require 'securerandom'

def mcp_limit_call(port, principal)
  body = JSON.generate('jsonrpc' => '2.0', 'id' => 1, 'method' => 'tools/call',
                       'params' => { 'name' => 'search_documents', 'arguments' => { 'query' => SecureRandom.hex(4) },
                                     '_meta' => { 'io.modelcontextprotocol/protocolVersion' => '2026-07-28' } })
  raw = exchange(port, "POST /mcp HTTP/1.0\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n" \
                       "MCP-Protocol-Version: 2026-07-28\r\nMcp-Method: tools/call\r\nMcp-Name: search_documents\r\n" \
                       "X-Principal: #{principal}\r\nContent-Length: #{body.bytesize}\r\n\r\n#{body}")
  head = raw.split("\r\n\r\n", 2)[0].to_s.split("\r\n")
  field = ->(name) { (head.find { |l| l.downcase.start_with?("#{name}:") } || '').split(':', 2)[1].to_s.strip }
  "#{head[0].to_s.split(' ')[1]}|#{field.call('x-worker')}|#{field.call('ratelimit-policy')}"
end

def run_mcp_limit(nginx)
  port = MODES['mcp_limit'][:http][0]
  out 'workers', nginx.start(1).join(',')
  answers = nil
  2.times do
    window = Time.now.to_i / 3600
    principal = "agent-#{SecureRandom.hex(4)}"
    answers = Array.new(8) { Thread.new { Array.new(5) { mcp_limit_call(port, principal) } } }.flat_map(&:value)
    break if Time.now.to_i / 3600 == window
  end
  answers.each { |a| out 'answer', a }
end
