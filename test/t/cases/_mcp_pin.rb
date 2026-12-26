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
#   room_servers, room_lists, room_workers, room_calls  the same for servers
#                   that sent two answers up to 90 ms apart, which have the same
#                   names of tools: in the first, the record of each tool is
#                   larger than the max_size, and in the second each has room
#   room_lines      how many lines of the error log say that a server has tools
#                   without a record
#
# The stand-in of the servers keeps the answers of tools/list until all the
# requests that were sent at once have arrived, and then sends them one right
# after the other, so that the workers read them at the same time.
require 'json'

MCP_PIN_PORT = MODES['mcp_pin'][:http][0]
MCP_PIN_TOOLS = Array.new(30) { |i| format('tool-%02d', i) }.freeze
# A worker reads each property of a tool between its look for the record and the
# record that it writes, which gives the other workers time for the same tool.
MCP_PIN_PROPERTIES = Array.new(8) { |i| [format('property-%d', i), { 'type' => 'string' }] }.to_h.freeze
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
    @apart = 0
    @kept = []
    Thread.new { loop { Thread.new(@server.accept) { |sock| serve(sock) } } }
  end

  # The number of tools/list requests that are answered together, and the
  # seconds from one answer to the next. An answer with a longer mark goes first.
  def together(count, apart)
    @mutex.synchronize { @together, @apart = count, apart }
  end

  private

  def serve(sock)
    head = ''.b
    head << sock.readline until head.end_with?("\r\n\r\n")
    request = JSON.parse(sock.read(head[/^content-length: (\d+)/i, 1].to_i))
    list = request['method'] == 'tools/list'
    mark_length = head[/^x-mark-length: (\d+)/i, 1].to_i
    result = list ? { 'tools' => tools(head[/^x-description: (.*)\r$/i, 1], mark_length) } : { 'content' => [] }
    body = JSON.generate('jsonrpc' => '2.0', 'id' => request['id'], 'result' => { 'resultType' => 'complete' }.merge(result))
    answer = "HTTP/1.0 200 OK\r\nContent-Type: application/json\r\nContent-Length: #{body.bytesize}\r\n\r\n#{body}"
    @mutex.synchronize do
      @kept << [sock, answer, mark_length]
      return if list && @kept.size < @together

      @kept.sort_by { |kept| -kept[2] }.each_with_index do |(to, text), i|
        sleep @apart if i > 0 && @apart > 0
        to.write(text)
      end
      @kept.each { |kept| kept[0].close }.clear
    end
  end

  # mark_length is the length of the name of a property with an x-mcp-header
  # mark, which the record of a tool has; 0 for a tool without a mark.
  def tools(description, mark_length)
    properties = MCP_PIN_PROPERTIES
    properties = properties.merge('q' * mark_length => { 'type' => 'string', 'x-mcp-header' => 'Q' }) if mark_length > 0
    schema = { 'type' => 'object', 'properties' => properties }
    MCP_PIN_TOOLS.map { |name| { 'name' => name, 'description' => description, 'inputSchema' => schema } }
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

# A tools/list for each of the answers, a description and the length of the name
# with a mark, at the same time.
def mcp_pin_lists(server, backend, answers, apart)
  server.together(answers.size, apart)
  answers.map do |text, mark_length|
    Thread.new { mcp_pin_request(backend, 'tools/list', {}, 'X-Description' => text, 'X-Mark-Length' => mark_length.to_i) }
  end.map(&:value)
end

def mcp_pin_calls(backend)
  MCP_PIN_TOOLS.map { |name| mcp_pin_request(backend, 'tools/call', { 'name' => name, 'arguments' => {} }, 'Mcp-Name' => name) }
end

def mcp_pin_tally(answers)
  answers.map { |a| a.split('|')[0] }.tally.sort.map { |status, n| "#{n}*#{status}" }.join(' ')
end

# The answers of the servers are 0, 1, 2 to 9 times apart seconds from each
# other.
def mcp_pin_servers(server, kind, answers, apart = 0)
  deadline = now + MCP_PIN_SECONDS
  lists = []
  backends = []
  workers = []
  while backends.size < MCP_PIN_SERVERS && (now < deadline || workers.size < 2)
    backends << "#{kind}-#{backends.size}"
    lists.concat(mcp_pin_lists(server, backends.last, answers, (backends.size - 1) % 10 * apart))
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
  mcp_pin_servers(server, 'room', [['a definition with a large record', 4000], 'a definition with a small one'], 0.01)
  out 'room_lines', nginx.log.grep(/\[error\].* have no record: /).size
end
