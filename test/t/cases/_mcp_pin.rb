# The mode "mcp_pin" of test/t/cases/_workers.rb, which loads this file: answers
# of tools/list that reach the four workers of test/conf/workers/mcp_pin.conf at
# the same time, with tools that have no record yet. Case:
# test/t/cases/mcp_pin_workers.rb. The keys that it prints:
#
#   same_servers    how many servers sent four answers at once that are the same
#   same_lists      the statuses of these tools/list requests, as "COUNT*STATUS"
#   same_workers    how many workers answered them
#   same_calls      the statuses of a call of each tool of each of these servers
#                   after them
#   other_servers, other_lists, other_workers, other_calls  the same for servers
#                   that sent two answers at once, which have the same names of
#                   tools with other descriptions
#
# The stand-in of the servers keeps the answers of tools/list until all the
# requests that were sent at once have arrived, and then sends them one right
# after the other, so that the workers read them at the same time.
require 'json'

MCP_PIN_PORT = MODES['mcp_pin'][:http][0]
MCP_PIN_TOOLS = Array.new(30) { |i| format('tool-%02d', i) }.freeze
# The most servers of each kind, and the seconds after which no other one
# starts once two workers have answered: under valgrind the lists of one server
# take longer than that.
MCP_PIN_SERVERS = 20
MCP_PIN_SECONDS = 10

class McpPinBackend
  attr_reader :port

  def initialize
    @server = TCPServer.new('127.0.0.1', 0)
    @port = @server.addr[1]
    @mutex = Mutex.new
    @together = 1
    @kept = []
    Thread.new { loop { Thread.new(@server.accept) { |sock| serve(sock) } } }
  end

  # The number of tools/list requests that are answered together.
  def together(count)
    @mutex.synchronize { @together = count }
  end

  private

  def serve(sock)
    head = ''.b
    head << sock.readline until head.end_with?("\r\n\r\n")
    request = JSON.parse(sock.read(head[/^content-length: (\d+)/i, 1].to_i))
    list = request['method'] == 'tools/list'
    result = list ? { 'tools' => tools(head[/^x-description: (.*)\r$/i, 1]) } : { 'content' => [] }
    body = JSON.generate('jsonrpc' => '2.0', 'id' => request['id'], 'result' => { 'resultType' => 'complete' }.merge(result))
    answer = "HTTP/1.0 200 OK\r\nContent-Type: application/json\r\nContent-Length: #{body.bytesize}\r\n\r\n#{body}"
    @mutex.synchronize do
      @kept << [sock, answer]
      return if list && @kept.size < @together

      @kept.each { |to, text| to.write(text) }
      @kept.each { |to, _| to.close }.clear
    end
  end

  def tools(description)
    MCP_PIN_TOOLS.map { |name| { 'name' => name, 'description' => description, 'inputSchema' => { 'type' => 'object' } } }
  end
end

# "STATUS|WORKER" of a request.
def mcp_pin_request(backend, method, params = {}, headers = {})
  body = JSON.generate('jsonrpc' => '2.0', 'id' => 1, 'method' => method,
                       'params' => params.merge('_meta' => { 'io.modelcontextprotocol/protocolVersion' => '2026-07-28' }))
  fields = { 'Host' => '127.0.0.1', 'Content-Type' => 'application/json', 'MCP-Protocol-Version' => '2026-07-28',
             'Mcp-Method' => method, 'X-Backend' => backend, 'Content-Length' => body.bytesize }.merge(headers)
  raw = exchange(MCP_PIN_PORT, "POST /mcp HTTP/1.0\r\n#{fields.map { |name, value| "#{name}: #{value}\r\n" }.join}\r\n#{body}")
  "#{raw[/\AHTTP\S+ (\d+)/, 1]}|#{raw[/^X-Worker: (\d+)/i, 1]}"
end

# A tools/list for each of the descriptions, at the same time.
def mcp_pin_lists(server, backend, descriptions)
  server.together(descriptions.size)
  descriptions.map { |text| Thread.new { mcp_pin_request(backend, 'tools/list', {}, 'X-Description' => text) } }.map(&:value)
end

def mcp_pin_calls(backend)
  MCP_PIN_TOOLS.map { |name| mcp_pin_request(backend, 'tools/call', { 'name' => name, 'arguments' => {} }, 'Mcp-Name' => name) }
end

def mcp_pin_tally(answers)
  answers.map { |a| a.split('|')[0] }.tally.sort.map { |status, n| "#{n}*#{status}" }.join(' ')
end

def mcp_pin_servers(server, kind, descriptions)
  deadline = now + MCP_PIN_SECONDS
  lists = []
  backends = []
  workers = []
  while backends.size < MCP_PIN_SERVERS && (now < deadline || workers.size < 2)
    backends << "#{kind}-#{backends.size}"
    lists.concat(mcp_pin_lists(server, backends.last, descriptions))
    workers = lists.map { |a| a.split('|')[1] }.uniq
  end
  out "#{kind}_servers", backends.size
  out "#{kind}_lists", mcp_pin_tally(lists)
  out "#{kind}_workers", workers.size
  out "#{kind}_calls", mcp_pin_tally(backends.flat_map { |backend| mcp_pin_calls(backend) })
end

def run_mcp_pin(nginx)
  server = McpPinBackend.new
  nginx.values = { '__BACKEND__' => server.port }
  out 'workers', nginx.start(1).join(',')

  mcp_pin_servers(server, 'same', ['the one definition'] * 4)
  mcp_pin_servers(server, 'other', ['one definition', 'another definition'])
end
