# UDP sessions whose code waits in Nginx::Stream::Async.sleep while nginx
# reloads its configuration. A worker that shuts down has closed its
# listening sockets, and a UDP session has no socket of its own, so the
# client of such a session gets no reply. The code and the later phases run
# as they do without the reload. _udp_wait_reload.rb runs an nginx of its own with CRuby on
# ports 12393-12396.
t = SimpleTest.new 'ngx_mruby test: waiting UDP session and reload'
result = JSON.parse(`ruby #{suite_path('test/t/cases/_udp_wait_reload.rb')}`)
one = result['one']
two = result['two']

t.assert('stream', 'the code of a UDP session goes on after a reload, and its client gets no reply') do
  t.assert_equal nil, one['error']
  t.assert_equal [2, 1], one['resumed']
  t.assert_equal 'nothing', one['waiting']
  t.assert_equal 'nothing', one['proxied']
  t.assert_equal 'nothing', one['proxied_to_upstream']
  t.assert_equal ['12393 UDP 200 0 -', '12393 UDP 200 23 -', '12394 UDP 200 0 127.0.0.1:12396'], one['sessions']
end

t.assert('stream', 'the TCP sessions of the same worker carry their own bytes only') do
  t.assert_equal nil, one['error']
  t.assert_equal (0..7).map { |i| "request #{i}\n" }, one['tcp_requests']
  t.assert_equal (0..7).map { |i| "reply to request #{i}\n" }, one['tcp_replies'].sort
end

t.assert('stream', 'the new worker answers a UDP session') do
  t.assert_equal nil, one['error']
  t.assert_equal 'text of the UDP session', one['after']
end

t.assert('stream', 'the workers exit after a reload with waiting UDP sessions, without an error in error.log') do
  t.assert_equal [], one['errors']
  t.assert_equal ['exited with code 0'], one['worker_exits']
  t.assert_equal 0, one['exit_status']
end

t.assert('stream', 'waiting UDP sessions of two workers over two reloads: only those of the current workers get a reply') do
  t.assert_equal nil, two['error']
  t.assert_equal [['nothing'], ['nothing'], ['declined', 'ok', 'nothing']], two['received']
  t.assert_equal 6, two['sessions']['12393 UDP 200 0 -']
  t.assert_equal 6, two['sessions']['12394 UDP 200 0 -']
  t.assert_equal 3, two['sessions']['12393 UDP 200 8 -']
  t.assert_equal 3, two['sessions']['12394 UDP 200 2 -']
end

t.assert('stream', 'the status that the code of a waiting UDP session sets after a reload ends the session') do
  t.assert_equal nil, two['error']
  t.assert_equal 9, two['sessions']['12395 UDP 403 0 -']
end

t.assert('stream', 'the workers exit after two reloads with waiting UDP sessions, without an error in error.log') do
  t.assert_equal [], two['errors']
  t.assert_equal ['exited with code 0'], two['worker_exits']
  t.assert_equal 0, two['exit_status']
end
t.report
