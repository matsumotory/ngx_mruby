# Handlers whose Fiber.yield raises after Nginx::Async::HTTP.sub_request has
# posted its subrequest or Nginx::Async.sleep has armed its timer: the end of
# the subrequest or the timer resumes the handler only while the handler waits
# for that subrequest or timer.
# Config: test/conf/conf.d/106-async-yield-raises.conf (port 18266) and
# test/conf/conf.d/stream/55-async-yield-raises.conf (ports 18263 and 18264).

t = SimpleTest.new "ngx_mruby test: the end of a subrequest after the handler has ended"

def async_yield_raises_split(raw)
  head, body = raw.split("\r\n\r\n", 2)
  [head.to_s.split("\r\n")[0].to_s, body.to_s]
end

def async_yield_raises_count(text, part)
  text.split(part, -1).size - 1
end

t.assert('async', 'a subrequest that ends after the handler raised in Fiber.yield resumes nothing') do
  path = File.join(ENV['NGINX_INSTALL_DIR'], 'logs', 'error.log')
  offset = File.size(path)
  3.times do
    status, raw = tcp_client(18266, "GET /sub_request_in_a_block HTTP/1.0\r\nHost: localhost\r\n\r\n")
    line, _body = async_yield_raises_split(raw)
    t.assert_equal 'EOF', status
    t.assert_equal 'HTTP/1.1 500 Internal Server Error', line
  end
  # what nginx appended: the whole file of a debug build can be longer than
  # the longest String of the mruby of the cases
  log = File.open(path) { |f| f.seek(offset); f.read.to_s }
  t.assert_include log, "can't cross C function boundary"
  t.assert_equal 3, async_yield_raises_count(log, 'the handler ended before its subrequest, nothing to resume'),
                 'the notice of the end of each subrequest'
  res = HttpRequest.new.get base(18266) + '/alive'
  t.assert_equal 200, res['code']
  t.assert_equal 'alive', res['body']
end

t.assert('async', 'the timer of a sleep whose Fiber.yield raised does not resume the later sleep of the handler') do
  started = Time.now
  status, raw = tcp_client(18266, "GET /sleep_after_a_failed_sleep HTTP/1.0\r\nHost: localhost\r\n\r\n")
  elapsed = Time.now - started
  line, body = async_yield_raises_split(raw)
  t.assert_equal ['EOF', 'HTTP/1.1 200 OK', 'slept'], [status, line, body]
  t.assert_true elapsed >= 0.39, "the request took #{elapsed} s, less than the second sleep"
end

t.assert('async', 'the timer of a sleep whose Fiber.yield raised does not resume the wait for a later subrequest') do
  res = HttpRequest.new.get base(18266) + '/sub_request_after_a_failed_sleep'
  t.assert_equal 200, res['code']
  t.assert_equal 'status=200 body=slow leaf', res['body']
end

t.assert('async', 'the end of a subrequest whose Fiber.yield raised does not resume the later sleep of the handler') do
  %w[/sleep_after_a_failed_sub_request /content_sleep_after_a_failed_sub_request].each do |path|
    started = Time.now
    status, raw = tcp_client(18266, "GET #{path} HTTP/1.0\r\nHost: localhost\r\n\r\n")
    elapsed = Time.now - started
    line, body = async_yield_raises_split(raw)
    t.assert_equal ['EOF', 'HTTP/1.1 200 OK', 'slept'], [status, line, body], path
    t.assert_true elapsed >= 0.29, "#{path} took #{elapsed} s, less than the sleep"
  end
end

t.assert('async', 'the end of a subrequest whose Fiber.yield raised leaves the request to the later subrequest') do
  {
    '/sub_request_after_a_failed_sub_request' => 'status=200 body=slow leaf',
    '/sub_request_after_two_failed_sub_requests' => 'status=200 body=slow leaf',
    '/fast_sub_request_after_a_failed_slow_sub_request' => 'status=200 body=leaf'
  }.each do |path, expected|
    status, raw = tcp_client(18266, "GET #{path} HTTP/1.0\r\nHost: localhost\r\n\r\n")
    line, body = async_yield_raises_split(raw)
    t.assert_equal ['EOF', 'HTTP/1.1 200 OK', expected], [status, line, body], path
  end
end

t.assert('async', 'a content handler writes its response after a subrequest that follows a sleep whose Fiber.yield raised') do
  status, raw = tcp_client(18266, "GET /content_sub_request_after_a_failed_sleep HTTP/1.0\r\nHost: localhost\r\n\r\n")
  line, body = async_yield_raises_split(raw)
  t.assert_equal ['EOF', 'HTTP/1.1 200 OK', 'status=200 body=slow leaf'], [status, line, body]
end

t.assert('async', 'the timer of a stream handler that rescued the exception of Fiber.yield resumes nothing') do
  path = File.join(ENV['NGINX_INSTALL_DIR'], 'logs', 'error.log')
  offset = File.size(path)
  t.assert_equal ['EOF', 'slow upstream'], tcp_client(18263)
  log = File.open(path) { |f| f.seek(offset); f.read.to_s }
  t.assert_include log, "async_yield_raises: the stream handler rescued can't cross C function boundary"
  t.assert_equal ['EOF', 'slow upstream'], tcp_client(18263)
  res = HttpRequest.new.get base(18266) + '/alive'
  t.assert_equal 200, res['code']
end

t.report
