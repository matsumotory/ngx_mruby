# Each request goes to the server that it set with Nginx::Upstream#server=,
# also when another request sets another server for the same upstream while it
# waits, and nginx keeps an upstream connection as one to the server that it
# leads to. A request that sets no server goes to the one that the worker set
# last. Config: test/conf/conf.d/125-upstream-server-request.conf (port 18340).
# The requests and the upstream servers are in
# test/t/cases/_upstream_server_request.rb, which lists its output.

t = SimpleTest.new "ngx_mruby test: the server that a request sets for an upstream"

out = `ruby #{suite_path('test/t/cases/_upstream_server_request.rb')}`
upsreq = {}
out.split("\n").each do |line|
  key, value = line.split('=', 2)
  upsreq[key] = value
end

# "a conn=1 GET /x via a" without the number of the connection
def upsreq_without_conn(value)
  server, _conn, rest = value.to_s.split(' ', 3)
  "#{server} #{rest}"
end

# "conn=1"
def upsreq_conn(value)
  value.to_s.split(' ', 3)[1]
end

t.assert('upstream server request', 'every request got its response') do
  t.assert_equal nil, upsreq['error']
end

['plain', 'keepalive', 'mruby'].each do |name|
  t.assert('upstream server request', "#{name}: a request goes to its server, and the response names it") do
    t.assert_equal "b GET /#{name}/other?to=b via b", upsreq_without_conn(upsreq["#{name}_other"])
    t.assert_equal "a GET /#{name}/hold?to=a via a", upsreq_without_conn(upsreq["#{name}_hold"])
  end

  t.assert('upstream server request', "#{name}: the next request goes to its server after requests to two servers overlapped") do
    t.assert_equal "b GET /#{name}/next?to=b via b", upsreq_without_conn(upsreq["#{name}_next"])
    t.assert_equal "a GET /#{name}/back?to=a via a", upsreq_without_conn(upsreq["#{name}_back"])
  end
end

['keepalive', 'mruby'].each do |name|
  t.assert('upstream server request', "#{name}: nginx uses the connection that it kept to each server again") do
    t.assert_true !upsreq_conn(upsreq["#{name}_hold"]).nil?
    t.assert_equal upsreq_conn(upsreq["#{name}_hold"]), upsreq_conn(upsreq["#{name}_back"])
    t.assert_equal upsreq_conn(upsreq["#{name}_other"]), upsreq_conn(upsreq["#{name}_next"])
  end
end

t.assert('upstream server request', 'a request that sets no server goes to the one that the worker set last') do
  t.assert_equal 'b GET /unset/plain/one via b', upsreq_without_conn(upsreq['unset_plain_b'])
  t.assert_equal 'a GET /unset/plain/two via a', upsreq_without_conn(upsreq['unset_plain_a'])
end

t.assert('upstream server request', 'the connection of a request that set no server is kept as one to the server that it went to') do
  t.assert_equal 'a GET /unset/mruby/hold via a', upsreq_without_conn(upsreq['unset_mruby_hold'])
  t.assert_equal 'b GET /mruby/other?to=b via b', upsreq_without_conn(upsreq['unset_mruby_other'])
  t.assert_equal 'b GET /mruby/next?to=b via b', upsreq_without_conn(upsreq['unset_mruby_next'])
end

t.assert('upstream server request', 'a request goes to its server after nginx has read its body') do
  t.assert_equal 'b GET /wait/body/other?to=b via b', upsreq_without_conn(upsreq['wait_body_other'])
  t.assert_equal 'a POST /wait/body/first?to=a body via a', upsreq_without_conn(upsreq['wait_body'])
end

t.assert('upstream server request', 'a request goes to its server from the named location that it was redirected to') do
  t.assert_equal 'a POST /wait/named/first?to=a body via a', upsreq_without_conn(upsreq['wait_named'])
end

t.assert('upstream server request', 'a request goes to its server, and reads it, after its handler waited') do
  t.assert_equal 'a GET /wait/sleep/first?to=a via a read a', upsreq_without_conn(upsreq['wait_sleep'])
end

t.assert('upstream server request', 'a subrequest that sets no server goes to the one of its request') do
  value = upsreq['wait_subrequest'].to_s
  t.assert_equal 'done read a', value.split(' conn=', 2)[0]
  t.assert_equal 'GET /unset/wait/subrequest', value.split(' ', 5)[4]
end

t.assert('upstream server request', 'a request goes to its server after a subrequest has set another one') do
  value, read = upsreq['both'].to_s.split(' read ', 2)
  t.assert_equal 'a GET /both/one via a', upsreq_without_conn(value)
  t.assert_equal 'b GET /set/subrequest', upsreq_without_conn(read)
end

t.assert('upstream server request', 'a subrequest that sets no server goes to the one of its request, not to that of another subrequest') do
  t.assert_equal 'a GET /unset/page/before', upsreq_without_conn(upsreq['page_before'])
  t.assert_equal 'a GET /unset/page/after', upsreq_without_conn(upsreq['page_after'])
end

t.assert('upstream server request', 'a subrequest of a subrequest goes to the server of the nearest request that set one') do
  t.assert_equal 'b GET /unset/page/in_set', upsreq_without_conn(upsreq['page_in_set'])
  t.assert_equal 'a GET /unset/page/in_unset', upsreq_without_conn(upsreq['page_in_unset'])
end

t.assert('upstream server request', 'a subrequest that sets no server reads the one of its request') do
  t.assert_equal 'a', upsreq['page_read']
end

t.assert('upstream server request', 'nginx goes on to the backup server when the server that the request set refuses the connection') do
  t.assert_equal 'b GET /backup/one via closed, b', upsreq_without_conn(upsreq['backup'])
end

t.report
