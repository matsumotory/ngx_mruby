# The end of an mruby_set handler that waited in Nginx::Async moves the request
# on only when nginx waits for that handler: a handler of a later phase that
# waits goes on waiting, runs its code once, and decides about the request and
# about its own output.
# Config: test/conf/conf.d/128-async-set-waits.conf (ports 18332 and 18333).

t = SimpleTest.new "ngx_mruby test: mruby_set handlers that wait beside other handlers"

def async_set_waits_get(path)
  status, raw = tcp_client(18332, "GET #{path} HTTP/1.0\r\nHost: localhost\r\n\r\n")
  head, body = raw.to_s.split("\r\n\r\n", 2)
  [status, head.to_s.split("\r\n")[0].to_s, body.to_s]
end

def async_set_waits_counts
  HttpRequest.new.get(base(18333) + '/counts')['body']
end

[
  ['an access handler sleeps while the subrequest of mruby_set runs', 'access', '1 1'],
  ['a rewrite handler declined before the subrequest of mruby_set', 'declined', '1 0'],
  ['two mruby_set handlers sleep', 'two_sleeps', '2 0'],
  ['mruby_set waits for a subrequest after its sleep', 'sleep_and_sub_request', '1 0']
].each do |name, path, runs|
  t.assert('async set waits', "auth_request refuses the request when #{name}") do
    async_set_waits_counts
    status, line, = async_set_waits_get("/refused/#{path}")
    t.assert_equal ['EOF', 'HTTP/1.1 403 Forbidden'], [status, line]
    t.assert_equal "#{runs} 0 status=", async_set_waits_counts
  end

  t.assert('async set waits', "auth_request allows the request when #{name}") do
    async_set_waits_counts
    t.assert_equal ['EOF', 'HTTP/1.1 200 OK', 'upstream'], async_set_waits_get("/allowed/#{path}")
    t.assert_equal "#{runs} 1 status=", async_set_waits_counts
  end
end

t.assert('async set waits', 'deny refuses the request while the subrequest of mruby_set runs') do
  async_set_waits_counts
  status, line, = async_set_waits_get('/refused/denied')
  t.assert_equal ['EOF', 'HTTP/1.1 403 Forbidden'], [status, line]
  t.assert_equal '1 0 0 status=', async_set_waits_counts
end

t.assert('async set waits', 'mruby_set that ends with a value after a sleep and a subrequest ends as after a sleep') do
  %w[/value_after_a_sleep /value_after_a_sleep_and_a_sub_request].each do |path|
    async_set_waits_counts
    t.assert_equal ['EOF', '', ''], async_set_waits_get(path), path
    t.assert_equal '1 0 0 status=', async_set_waits_counts, path
  end
end

t.assert('async set waits', 'mruby_set that yields its fiber after a subrequest leaves the request as it is') do
  t.assert_equal ['EOF', 'HTTP/1.1 200 OK', 'answered'], async_set_waits_get('/yield')
end

[
  ['the subrequest of mruby_set ends', 'sub_request'],
  ['mruby_set declines after its subrequest', 'declined'],
  ['the second of two mruby_set handlers ends its sleep', 'two_sleeps'],
  ['the subrequest of mruby_set ends before its own', 'content_sub_request']
].each do |name, path|
  t.assert('async set waits', "a content handler goes on with its output when #{name}") do
    status, raw = tcp_client(18332, "GET /output/#{path} HTTP/1.0\r\nHost: localhost\r\n\r\n")
    head, body = raw.to_s.split("\r\n\r\n", 2)
    t.assert_equal ['EOF', 'one two'], [status, body]
    t.assert_equal true, head.to_s.include?("\r\nContent-Length: 7"), head
  end
end

t.assert('async set waits', 'the output of an access handler is the response when mruby_set declines') do
  async_set_waits_counts
  t.assert_equal ['EOF', 'HTTP/1.1 200 OK', 'access'], async_set_waits_get('/output/access')
  t.assert_equal '0 0 0 status=', async_set_waits_counts
end

%w[refused_sub_request refused_two_sleeps].each do |path|
  t.assert('async set waits', "an access handler refuses the request after a part of its output, #{path}") do
    async_set_waits_counts
    status, line, body = async_set_waits_get("/output/#{path}")
    t.assert_equal ['EOF', 'HTTP/1.1 403 Forbidden', false], [status, line, body.include?('one')]
    t.assert_equal '0 0 0 status=', async_set_waits_counts
  end
end

t.assert('async set waits', 'the end of the subrequest of mruby_set leaves the status of the response') do
  async_set_waits_counts
  t.assert_equal ['EOF', 'HTTP/1.1 200 OK', 'answered'], async_set_waits_get('/status')
  t.assert_equal '0 0 0 status=200', async_set_waits_counts
end

%w[rewrite content access].each do |kind|
  t.assert('async set waits', "a handler that yields its fiber after a subrequest answers 500, #{kind}") do
    async_set_waits_counts
    status, line, = async_set_waits_get("/yield/#{kind}")
    t.assert_equal ['EOF', 'HTTP/1.1 500 Internal Server Error'], [status, line]
    t.assert_equal '0 0 0 status=', async_set_waits_counts
  end
end

t.report
