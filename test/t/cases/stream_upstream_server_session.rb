# Each session goes to the server that it set with
# Nginx::Stream::Connection#upstream_server=, also when another session sets
# another server for the same upstream while it waits. A session that sets no
# server goes to the one that the worker set last. Config:
# test/conf/conf.d/stream/60-upstream-server-session.conf (ports 18345 to
# 18348). The sessions and the upstream servers are in
# test/t/cases/_upstream_server_session.rb, which lists its output.

t = SimpleTest.new "ngx_mruby test: the server that a stream session sets for an upstream"

out = `ruby #{suite_path('test/t/cases/_upstream_server_session.rb')}`
upsses = {}
out.split("\n").each do |line|
  key, value = line.split('=', 2)
  upsses[key] = value
end

t.assert('stream upstream server session', 'every session ended') do
  t.assert_equal nil, upsses['error']
end

t.assert('stream upstream server session', 'a session goes to its server, and reads it, after its code waited') do
  t.assert_equal 'two', upsses['other']
  t.assert_equal 'one', upsses['wait']
  t.assert_equal 'one', upsses['wait_read']
end

t.assert('stream upstream server session', 'a session that sets no server goes to the one that the worker set last') do
  t.assert_equal 'one', upsses['unset_one']
  t.assert_equal 'two', upsses['unset_two']
end

t.assert('stream upstream server session', 'the access log has the server that the session went to') do
  t.assert_equal 'one', upsses['logged_set']
  t.assert_equal 'one', upsses['logged_unset']
end

t.report
