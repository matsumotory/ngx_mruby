# The last match with a regular expression ($~, $1, $& and the like, and
# Regexp.last_match) and the status of the last child process ($?) belong to
# the request. A request starts without them, a handler has those that it had
# before a wait after the wait, while other requests of the worker ran, and a
# later handler of the request reads those of the handler before it.
# Config: test/conf/conf.d/105-match-state.conf (port 18258) with
# test/html/match_state.rb, and test/conf/conf.d/stream/54-match-state.conf
# (ports 18259 to 18262), and the modes http_frozen_regexp and
# http_removed_regexp of test/t/cases/_second_instance.rb (port 18116).

t = SimpleTest.new 'ngx_mruby test: the last match belongs to the request'

MATCH_STATE_NONE = '[nil, nil, nil, nil]'

def match_state_of(id)
  [%(id=#{id}), id, %(id=#{id}), id].inspect
end

def match_state_request(path, args = nil)
  target = path.start_with?('/') ? path : "/match_state/#{path}"
  target += "?#{args}" if args
  "GET #{target} HTTP/1.0\r\nHost: localhost\r\n\r\n"
end

# [status, status code, body] of the reply of tcp_client
def match_state_reply(status, raw)
  head, body = raw.split("\r\n\r\n", 2)
  [status, head.to_s.split("\r\n")[0].to_s.split(' ')[1], body.to_s]
end

# [status, status code, body] of one request
def match_state(path, args = nil)
  match_state_reply(*tcp_client(18258, match_state_request(path, args)))
end

# The replies of two clients of test/t/cases/_tcp_client.rb that the shell
# starts at the same time, so that the handlers of both wait at the same
# time: the mruby that runs the cases has no threads. Each argument is
# [port, payload].
def match_state_together(first, second)
  logs = File.join(ENV['NGINX_INSTALL_DIR'], 'logs')
  files = [File.join(logs, 'match_state_first.out'), File.join(logs, 'match_state_second.out')]
  commands = [first, second].each_with_index.map do |(port, payload), i|
    "ruby test/t/cases/_tcp_client.rb #{port} #{payload.unpack('H*')[0]} > #{files[i]}"
  end
  `#{commands[0]} & #{commands[1]} & wait`
  files.map do |f|
    status, hex = File.read(f).split(':', 2)
    [status, [hex.to_s.strip].pack('H*')]
  end
end

# match_state_together for two requests to port 18258
def match_state_two(first, second)
  match_state_together([18258, match_state_request(*first)], [18258, match_state_request(*second)]).map do |reply|
    match_state_reply(*reply)
  end
end

def match_state_ok(body)
  ['EOF', '200', body]
end

def match_state_error_log_path
  File.join(ENV['NGINX_INSTALL_DIR'], 'logs', 'error.log')
end

# What nginx appended to error.log after offset. The whole file of a debug
# build can be longer than the longest String of the mruby of the cases.
def match_state_error_log(offset)
  File.open(match_state_error_log_path) do |f|
    f.seek(offset)
    f.read.to_s
  end
end

t.assert('last match', 'two requests that wait at the same time each read their own match after the wait') do
  match_state('reset')
  first, second = match_state_two(%w[first id=one], %w[second id=two])
  t.assert_equal match_state_ok("start=#{MATCH_STATE_NONE} after the wait=#{match_state_of('one')}"), first
  t.assert_equal match_state_ok("start=#{MATCH_STATE_NONE} after the wait=#{match_state_of('two')}"), second
end

t.assert('last match', 'a request without a match reads nil after a wait in which another request matched') do
  match_state('reset')
  first, second = match_state_two(%w[no_match_before_the_wait id=one], %w[second id=two])
  t.assert_equal match_state_ok("after the wait=#{MATCH_STATE_NONE} after a match and a wait=#{match_state_of('one')}"),
                 first
  t.assert_equal match_state_ok("start=#{MATCH_STATE_NONE} after the wait=#{match_state_of('two')}"), second
end

t.assert('last match', 'a handler that runs a subrequest reads its own match after it, and the subrequest starts without one') do
  t.assert_equal match_state_ok("child=#{match_state_of('child')} parent=#{match_state_of('main')}"),
                 match_state('parent', 'match&id=main')
  t.assert_equal match_state_ok("child=#{MATCH_STATE_NONE} parent=#{match_state_of('main')}"),
                 match_state('parent', 'fresh&id=main')
end

t.assert('last match', 'a request reads nil before its first match, after a request that matched') do
  t.assert_equal match_state_ok(match_state_of('earlier')), match_state('match', 'id=earlier')
  t.assert_equal match_state_ok(MATCH_STATE_NONE), match_state('fresh')
end

t.assert('last match', 'a match of each method stays with the request, also after a wait') do
  ways = %w[regexp_match regexp_eqq string_match string_eq_tilde string_index string_aref]
  %w[gsub sub scan split].each { |m| ways << m << "onig_regexp_#{m}" }
  ways.each do |way|
    t.assert_equal match_state_ok('["id=", "id"]'), match_state('way', way), way
    t.assert_equal match_state_ok(MATCH_STATE_NONE), match_state('fresh'), "after #{way}"
  end
end

t.assert('last match', 'a match that fails leaves nil, also after a wait') do
  t.assert_equal match_state_ok(MATCH_STATE_NONE), match_state('failed_match', 'id=one')
end

t.assert('last match', 'a request that raises leaves no match to the next request') do
  offset = File.size(match_state_error_log_path)
  %w[raise raise_after_wait].each do |path|
    t.assert_equal '500', match_state(path, 'id=raised')[1]
    t.assert_equal match_state_ok(MATCH_STATE_NONE), match_state('fresh')
  end
  t.assert_include match_state_error_log(offset), 'raised after a match and a wait: raised'
end

t.assert('last match', 'a request that ends while its handler waits leaves no match to the next request') do
  socket = TCPSocket.new('127.0.0.1', 18258)
  socket.write "GET /left_by_the_client?id=left HTTP/1.1\r\nHost: localhost\r\n\r\n"
  500.times { break if match_state('mirrored_state')[2] == 'mirrored=waits' }
  t.assert_equal match_state_ok(MATCH_STATE_NONE), match_state('fresh')
  socket.close
  sleep 0.5
  t.assert_equal match_state_ok('mirrored=waits'), match_state('mirrored_state')
  t.assert_equal match_state_ok(MATCH_STATE_NONE), match_state('fresh')
end

t.assert('last match', 'a later handler or filter of a request reads the match of the one before it') do
  status, raw = tcp_client(18258, "GET /phases?id=one HTTP/1.0\r\nHost: localhost\r\n\r\n")
  head, body = raw.split("\r\n\r\n", 2)
  t.assert_equal 'EOF', status
  t.assert_equal 'set=one access="one" id content="id" phases body filter="filter"', body
  t.assert_include head.split("\r\n"), 'X-Header-Filter: "phases"'
  t.assert_equal match_state_ok('log after the filters: "body"'), match_state('log_read')
  t.assert_equal match_state_ok(MATCH_STATE_NONE), match_state('fresh')
end

t.assert('last match', 'the log handler reads the match of the content handler that answered with Nginx.rputs') do
  t.assert_equal match_state_ok('content'), match_state('/log_after_rputs', 'id=logged')
  t.assert_equal match_state_ok('log after rputs: "logged"'), match_state('log_read')
  t.assert_equal match_state_ok(MATCH_STATE_NONE), match_state('fresh')
end

t.assert('last match', 'the values of the requests of a location with an output filter are freed') do
  # a build that keeps the record of a request in the module context keeps
  # about six objects for each request
  10.times { |i| match_state('/match_with_a_filter', "id=warm#{i}") }
  before = match_state('live_objects')[2].to_i
  replies = (0...60).map { |i| match_state('/match_with_a_filter', "id=n#{i}") }
  t.assert_equal [match_state_ok('n0'), match_state_ok('n59')], [replies.first, replies.last]
  after = match_state('live_objects')[2].to_i
  t.assert_true before > 0, "live objects: #{before}"
  t.assert_true after - before < 120, "live objects before and after 60 requests: #{before}, #{after}"
end

t.assert('last match', 'the location that Nginx.redirect runs starts without the match, and the caller keeps it') do
  offset = File.size(match_state_error_log_path)
  t.assert_equal match_state_ok(MATCH_STATE_NONE), match_state('/redirect_after_match', 'id=caller')
  t.assert_include match_state_error_log(offset), 'match_state: after Nginx.redirect: [caller]'
  t.assert_equal match_state_ok(MATCH_STATE_NONE), match_state('fresh')
end

t.assert('last match', 'a match in a method that the handler calls is the last match of the request') do
  t.assert_equal match_state_ok(match_state_of('method')), match_state('method', 'id=method')
end

t.assert('last match', '$~ and Regexp.last_match that the script assigns or clears stay with the request') do
  t.assert_equal match_state_ok(%(nil=[nil, nil, ["a", "b"]] a match=#{match_state_of('one')})), match_state('assigned', 'id=one')
  t.assert_equal match_state_ok(MATCH_STATE_NONE), match_state('fresh')
  t.assert_equal match_state_ok("cleared=[nil, nil] matched=#{match_state_of('one')} " \
                                "removed=[nil, nil] matched=#{match_state_of('one')}"),
                 match_state('cleared', 'id=one')
  t.assert_equal match_state_ok(MATCH_STATE_NONE), match_state('fresh')
end

t.assert('last match', 'Regexp.last_match with Regexp.set_global_variables = false') do
  begin
    t.assert_equal match_state_ok("start=#{MATCH_STATE_NONE} after the wait=[nil, nil, nil, \"one\"]"),
                   match_state('only_last_match', 'id=one')
    t.assert_equal match_state_ok(MATCH_STATE_NONE), match_state('fresh')
    t.assert_equal match_state_ok('child=[nil, nil, nil, "child"] parent=[nil, nil, nil, "main"]'),
                   match_state('only_last_match_parent', 'id=main')
    t.assert_equal match_state_ok(MATCH_STATE_NONE), match_state('fresh')
  ensure
    t.assert_equal match_state_ok('true'), match_state('set_global_variables')
  end
  t.assert_equal match_state_ok(match_state_of('again')), match_state('match', 'id=again')
  t.assert_equal match_state_ok(MATCH_STATE_NONE), match_state('fresh')
end

t.assert('last match', 'a script that freezes Regexp keeps its last match, and the worker goes on') do
  r = second_instance('http_frozen_regexp')
  unless r['exit'] == 'exited 0' && r['error'].nil? && r['sanitizer'].nil?
    puts File.read(File.join(ENV['NGINX_INSTALL_DIR'], 'second_instance', 'http_frozen_regexp', 'error.log'))
  end
  t.assert_equal nil, r['error']
  t.assert_equal nil, r['sanitizer']
  t.assert_equal 'HTTP/1.1 200 OK|["id=frozen", "frozen", "id=frozen"]', r['frozen']
  t.assert_equal 'HTTP/1.1 200 OK|[nil, nil, nil]', r['fresh']
  t.assert_equal 'HTTP/1.1 200 OK|FrozenError', r['match']
  t.assert_equal 'exited 0', r['exit']
end

t.assert('last match', 'a script that removes the constants of Regexp keeps its last match, and the worker goes on') do
  r = second_instance('http_removed_regexp')
  unless r['exit'] == 'exited 0' && r['error'].nil? && r['sanitizer'].nil?
    puts File.read(File.join(ENV['NGINX_INSTALL_DIR'], 'second_instance', 'http_removed_regexp', 'error.log'))
  end
  t.assert_equal nil, r['error']
  t.assert_equal nil, r['sanitizer']
  t.assert_equal 'HTTP/1.1 200 OK|["id=removed", "removed"]', r['removed']
  t.assert_equal 'HTTP/1.1 200 OK|a+b', r['string']
  t.assert_equal 'HTTP/1.1 200 OK|[nil, nil]', r['fresh']
  t.assert_equal 'HTTP/1.1 200 OK|NameError', r['match']
  t.assert_equal 'exited 0', r['exit']
end

t.assert('status of the last child process', '$? is that of the request, after a subrequest and for the next request') do
  t.assert_equal match_state_ok('child=4 before the wait=3 after the wait=3'), match_state('command', '3')
  t.assert_equal match_state_ok('nil'), match_state('command_fresh')
end

t.assert('last match', 'two stream sessions that wait at the same time each read their own match after the wait') do
  first, second = match_state_together([18259, ''], [18260, ''])
  t.assert_equal ['EOF', 'first has its own match'], first
  t.assert_equal ['EOF', 'second has its own match'], second
end

t.assert('last match', 'a stream session starts without a match, also after one that raised after its match') do
  t.assert_equal ['EOF', 'no match'], tcp_client(18261)
  t.assert_equal ['EOF', ''], tcp_client(18262)
  t.assert_equal ['EOF', 'no match'], tcp_client(18261)
end

t.report
