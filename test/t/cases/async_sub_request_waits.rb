# A handler that waits in Nginx::Async::HTTP.sub_request after another handler
# of the request waited runs its code once, and the result of an auth_request
# after it decides whether the request goes on.
# Config: test/conf/conf.d/127-async-sub-request-waits.conf (ports 18329 to
# 18331).

t = SimpleTest.new "ngx_mruby test: a handler that waits for a subrequest after another handler waited"

def async_sub_request_waits_get(port, path)
  status, raw = tcp_client(port, "GET #{path} HTTP/1.0\r\nHost: localhost\r\n\r\n")
  head, body = raw.to_s.split("\r\n\r\n", 2)
  [status, head.to_s.split("\r\n")[0].to_s, body.to_s]
end

def async_sub_request_waits_counts
  HttpRequest.new.get(base(18331) + '/counts')['body']
end

[
  ['a rewrite and an access handler', 18329, 'rewrite_and_access', '1 1'],
  ['a post_read and an access handler', 18330, 'post_read_and_access', '1 1'],
  ['a rewrite handler', 18329, 'rewrite', '1 0']
].each do |name, port, path, runs|
  t.assert('async sub_request waits', "auth_request refuses the request after #{name}") do
    async_sub_request_waits_counts
    status, line, = async_sub_request_waits_get(port, "/refused/#{path}")
    t.assert_equal ['EOF', 'HTTP/1.1 403 Forbidden'], [status, line]
    t.assert_equal "#{runs} 0", async_sub_request_waits_counts
  end

  t.assert('async sub_request waits', "auth_request allows the request after #{name}") do
    async_sub_request_waits_counts
    t.assert_equal ['EOF', 'HTTP/1.1 200 OK', 'upstream'], async_sub_request_waits_get(port, "/allowed/#{path}")
    t.assert_equal "#{runs} 1", async_sub_request_waits_counts
  end
end

t.assert('async sub_request waits', 'auth_request refuses the request after an access handler without a result') do
  async_sub_request_waits_counts
  status, line, = async_sub_request_waits_get(18329, '/refused/no_result')
  t.assert_equal ['EOF', 'HTTP/1.1 403 Forbidden'], [status, line]
  t.assert_equal '1 1 0', async_sub_request_waits_counts
end

t.report
