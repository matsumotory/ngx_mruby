# Writing the response (Nginx.rputs) after Nginx::Async::HTTP.sub_request that
# follows Nginx::Async.sleep in a rewrite or access handler answers on next
# (v3): the request gets the output, with the body of the subrequest. 2.7.18
# raises a RuntimeError at the write instead (the case of the same name on
# master). A single subrequest, and a sleep with no later subrequest, write
# the response as well.
# Config: test/conf/conf.d/87-async-sleep-subrequest.conf (port 18212).
#
# The raw TCP client reports TIMEOUT where the response does not end, and EOF
# where it does.
t = SimpleTest.new "ngx_mruby test: writing the response after a sub_request that follows Nginx::Async.sleep"

def sleep_sub_request_resp(path)
  status, raw = tcp_client(18212, "GET #{path} HTTP/1.0\r\nHost: localhost\r\n\r\n")
  head, body = raw.split("\r\n\r\n", 2)
  [status, head.to_s.split("\r\n")[0].to_s, body.to_s]
end

[
  ['/rw_sleep_sub', 'a rewrite handler'],
  ['/ac_sleep_sub', 'an access handler'],
].each do |path, where|
  t.assert('async sleep sub_request', "#{where} that writes the response after the subrequest answers with it") do
    status, line, body = sleep_sub_request_resp(path)
    t.assert_equal 'EOF', status
    t.assert_equal 'HTTP/1.1 200 OK', line
    t.assert_equal 'wrote:leaf', body
  end
end

t.assert('async sleep sub_request', 'a handler with a rescue that declines answers itself, because nothing raises') do
  status, line, body = sleep_sub_request_resp('/rw_sleep_sub_rescue')
  t.assert_equal 'EOF', status
  t.assert_equal 'HTTP/1.1 200 OK', line
  t.assert_equal 'wrote', body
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
