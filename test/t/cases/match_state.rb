# The last match with a regular expression ($~, $1, $& and the like, and
# Regexp.last_match) and the status of the last child process ($?) belong to
# the run of a handler. A run starts without them, and after a wait it has
# those that it had before the wait, while other handlers of the worker ran.
# Config: test/conf/conf.d/105-match-state.conf (port 18250) with
# test/html/match_state.rb, and test/conf/conf.d/stream/54-match-state.conf
# (ports 18251 to 18254), and the modes http_frozen_regexp and
# http_removed_regexp of test/t/cases/_second_instance.rb (port 18116).

t = SimpleTest.new 'ngx_mruby test: the last match belongs to the run of a handler'

MATCH_STATE_NONE = '[nil, nil, nil, nil]'

def match_state_of(id)
  [%(id=#{id}), id, %(id=#{id}), id].inspect
end

# [status code, body] of one request. tcp_client runs a process of its own,
# so that two requests can wait at the same time.
def match_state(path, args = nil)
  target = path.start_with?('/phases') ? path : "/match_state/#{path}"
  target += "?#{args}" if args
  status, raw = tcp_client(18250, "GET #{target} HTTP/1.0\r\nHost: localhost\r\n\r\n")
  head, body = raw.split("\r\n\r\n", 2)
  [status, head.to_s.split("\r\n")[0].to_s.split(' ')[1], body.to_s]
end

def match_state_ok(body)
  ['EOF', '200', body]
end

t.assert('last match', 'two requests that wait at the same time each read their own match after the wait') do
  match_state('reset')
  first = Thread.new { match_state('first', 'id=one') }
  second = Thread.new { match_state('second', 'id=two') }
  t.assert_equal match_state_ok("start=#{MATCH_STATE_NONE} after the wait=#{match_state_of('one')}"), first.value
  t.assert_equal match_state_ok("start=#{MATCH_STATE_NONE} after the wait=#{match_state_of('two')}"), second.value
end

t.assert('last match', 'a run without a match reads nil after a wait in which another request matched') do
  match_state('reset')
  first = Thread.new { match_state('no_match_before_the_wait', 'id=one') }
  second = Thread.new { match_state('second', 'id=two') }
  t.assert_equal match_state_ok("after the wait=#{MATCH_STATE_NONE} after a match and a wait=#{match_state_of('one')}"),
                 first.value
  t.assert_equal match_state_ok("start=#{MATCH_STATE_NONE} after the wait=#{match_state_of('two')}"), second.value
end

t.assert('last match', 'a handler that runs a subrequest reads its own match after it, and the subrequest starts without one') do
  t.assert_equal match_state_ok("child=#{match_state_of('child')} parent=#{match_state_of('main')} " \
                                "second child=#{MATCH_STATE_NONE} parent=#{match_state_of('main')}"),
                 match_state('parent', 'id=main')
end

t.assert('last match', 'a run reads nil before its first match, after a request that matched') do
  t.assert_equal match_state_ok(match_state_of('earlier')), match_state('match', 'id=earlier')
  t.assert_equal match_state_ok(MATCH_STATE_NONE), match_state('fresh')
end

t.assert('last match', 'a match of each method stays with the run, also after a wait') do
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

t.assert('last match', 'a run after a run that raised starts without a match') do
  %w[raise raise_after_wait].each do |path|
    t.assert_equal '500', match_state(path, 'id=raised')[1]
    t.assert_equal match_state_ok(MATCH_STATE_NONE), match_state('fresh')
  end
  log = File.read(File.join(ENV['NGINX_INSTALL_DIR'], 'logs', 'error.log'))
  t.assert_include log, 'raised after a match and a wait: raised'
end

t.assert('last match', 'a run after a run that ended while it waited starts without a match, and the GC root holder has as many objects as before') do
  root = match_state('stats')[2][/gc_root=(\d+)/, 1]
  socket = TCPSocket.new('127.0.0.1', 18250)
  socket.write "GET /left_by_the_client?id=left HTTP/1.1\r\nHost: localhost\r\n\r\n"
  500.times { break if match_state('stats')[2].start_with?('mirrored=waits') }
  t.assert_equal match_state_ok(MATCH_STATE_NONE), match_state('fresh')
  socket.close
  stats = nil
  100.times do
    stats = match_state('stats')[2]
    break if stats == "mirrored=waits gc_root=#{root}"
    sleep 0.1
  end
  t.assert_equal "mirrored=waits gc_root=#{root}", stats
  t.assert_equal match_state_ok(MATCH_STATE_NONE), match_state('fresh')
end

t.assert('last match', 'each handler and filter of a request starts without a match') do
  status, raw = tcp_client(18250, "GET /phases?id=one HTTP/1.0\r\nHost: localhost\r\n\r\n")
  head, body = raw.split("\r\n\r\n", 2)
  none = '[nil, nil, nil]'
  t.assert_equal 'EOF', status
  t.assert_equal "set=one rewrite=#{none} id content=#{none} phases body filter=#{none}", body
  t.assert_include head.split("\r\n"), "X-Header-Filter: #{none}"
end

t.assert('last match', 'a match in a method that the handler calls is the last match of the handler') do
  t.assert_equal match_state_ok(match_state_of('method')), match_state('method', 'id=method')
end

t.assert('last match', '$~ and Regexp.last_match that the script assigns or clears stay with the run') do
  t.assert_equal match_state_ok(%(nil=[nil, nil, ["a", "b"]] a match=#{match_state_of('one')})), match_state('assigned', 'id=one')
  t.assert_equal match_state_ok(MATCH_STATE_NONE), match_state('fresh')
  t.assert_equal match_state_ok("cleared=[nil, nil] matched=#{match_state_of('one')} " \
                                "removed=[nil, nil] matched=#{match_state_of('one')}"),
                 match_state('cleared', 'id=one')
  t.assert_equal match_state_ok(MATCH_STATE_NONE), match_state('fresh')
end

t.assert('last match', 'Regexp.last_match with Regexp.set_global_variables = false') do
  t.assert_equal match_state_ok("start=#{MATCH_STATE_NONE} after the wait=[nil, nil, nil, \"one\"]"),
                 match_state('only_last_match', 'id=one')
  t.assert_equal match_state_ok(MATCH_STATE_NONE), match_state('fresh')
  t.assert_equal match_state_ok('child=[nil, nil, nil, "child"] parent=[nil, nil, nil, "main"]'),
                 match_state('only_last_match_parent', 'id=main')
  t.assert_equal match_state_ok(MATCH_STATE_NONE), match_state('fresh')
  t.assert_equal match_state_ok('true'), match_state('set_global_variables')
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

t.assert('status of the last child process', '$? is that of the run, after a subrequest and for the next request') do
  t.assert_equal match_state_ok('child=4 before the wait=3 after the wait=3'), match_state('command', '3')
  t.assert_equal match_state_ok('nil'), match_state('command_fresh')
end

t.assert('last match', 'two stream sessions that wait at the same time each read their own match after the wait') do
  first = Thread.new { tcp_client(18251) }
  second = Thread.new { tcp_client(18252) }
  t.assert_equal ['EOF', 'first has its own match'], first.value
  t.assert_equal ['EOF', 'second has its own match'], second.value
end

t.assert('last match', 'a stream session starts without a match, also after one that raised after its match') do
  t.assert_equal ['EOF', 'no match'], tcp_client(18253)
  t.assert_equal ['EOF', ''], tcp_client(18254)
  t.assert_equal ['EOF', 'no match'], tcp_client(18253)
end

t.report
