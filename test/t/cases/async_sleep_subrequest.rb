# Writing the response (Nginx.rputs / Nginx.echo) after
# Nginx::Async::HTTP.sub_request that follows Nginx::Async.sleep in a rewrite or
# access handler raises a RuntimeError. Not rescued, the request gets 500;
# rescued, the handler can let a later phase answer (Nginx.return
# Nginx::DECLINED). A single subrequest, and a sleep with no later subrequest,
# still write the response.
# Config: test/conf/conf.d/87-async-sleep-subrequest.conf (port 18212).
#
# Before the fix the handler does not raise: nginx runs it again and again and
# the response never finishes, so a client reads until it gives up. The raw TCP
# client below bounds that wait and reports TIMEOUT, where a clean run ends
# with EOF. (A handler that declines after the subrequest, rather than writing
# the response, still answers; test/t/cases/async_sub_request_after_sleep.rb.)
t = SimpleTest.new "ngx_mruby test: writing the response after a sub_request that follows Nginx::Async.sleep raises"

def sleep_sub_request_resp(path)
  status, raw = tcp_client(18212, "GET #{path} HTTP/1.0\r\nHost: localhost\r\n\r\n")
  head, body = raw.split("\r\n\r\n", 2)
  [status, head.to_s.split("\r\n")[0].to_s, body.to_s]
end

[
  ['/rw_sleep_sub', 'a rewrite handler'],
  ['/ac_sleep_sub', 'an access handler'],
].each do |path, where|
  t.assert('async sleep sub_request', "#{where} that writes the response after the subrequest gets 500") do
    status, line, = sleep_sub_request_resp(path)
    t.assert_equal 'EOF', status
    t.assert_equal 'HTTP/1.1 500 Internal Server Error', line
  end
end

t.assert('async sleep sub_request', 'a handler that rescues the error and declines lets a later phase answer') do
  status, line, body = sleep_sub_request_resp('/rw_sleep_sub_rescue')
  t.assert_equal 'EOF', status
  t.assert_equal 'HTTP/1.1 200 OK', line
  t.assert_equal 'recovered', body
end

t.assert('async sleep sub_request', 'a single sub_request with no sleep writes the response') do
  status, line, body = sleep_sub_request_resp('/rw_sub_only')
  t.assert_equal 'EOF', status
  t.assert_equal 'HTTP/1.1 200 OK', line
  t.assert_equal 'ok:200', body
end

t.assert('async sleep sub_request', 'a sleep with no later sub_request writes the response') do
  status, line, body = sleep_sub_request_resp('/rw_sleep_only')
  t.assert_equal 'EOF', status
  t.assert_equal 'HTTP/1.1 200 OK', line
  t.assert_equal 'slept', body
end

t.report
