# A handler that ends without output and without a status after
# Nginx::Async::HTTP.sub_request resumed it runs its code once, and nginx
# takes that end as it does without the subrequest: the request goes on after
# an access or post_read handler.
# Config: test/conf/conf.d/126-async-sub-request-result.conf (ports 18327 and
# 18328).

t = SimpleTest.new "ngx_mruby test: a handler that ends without a result after a subrequest"

def async_sub_request_result_get(port, path)
  status, raw = tcp_client(port, "GET #{path} HTTP/1.0\r\nHost: localhost\r\n\r\n")
  head, body = raw.to_s.split("\r\n\r\n", 2)
  [status, head.to_s.split("\r\n")[0].to_s, body.to_s]
end

def async_sub_request_result_runs
  HttpRequest.new.get(base(18327) + '/runs')['body']
end

[
  ['an access handler', 18327, '/none', 'content'],
  ['an access handler that returns Nginx::OK', 18327, '/ok', 'content'],
  ['an access handler with satisfy any and deny all', 18327, '/satisfy_any', 'content'],
  ['an access handler that waited in Nginx::Async.sleep before', 18327, '/after_sleep', 'content'],
  ['an access handler before a content handler that waits', 18327, '/next_handler', 'slept'],
  ['a post_read handler', 18328, '/post_read', 'content']
].each do |name, port, path, body|
  t.assert('async sub_request result', "#{name} lets the request go on") do
    async_sub_request_result_runs
    t.assert_equal ['EOF', 'HTTP/1.1 200 OK', body], async_sub_request_result_get(port, path)
    t.assert_equal '1', async_sub_request_result_runs
  end
end

t.assert('async sub_request result', 'an access handler that returns 403 after the subrequest refuses the request') do
  status, line, = async_sub_request_result_get(18327, '/refused')
  t.assert_equal ['EOF', 'HTTP/1.1 403 Forbidden'], [status, line]
end

# In 2.x a rewrite handler that sets no result ends the request without a
# response.
t.assert('async sub_request result', 'a rewrite handler that waited ends the request as without the waits') do
  %w[/rewrite_without_wait /rewrite_after_sleep].each do |path|
    async_sub_request_result_runs
    t.assert_equal ['EOF', '', ''], async_sub_request_result_get(18327, path), path
    t.assert_equal '1', async_sub_request_result_runs, path
  end
end

t.report
