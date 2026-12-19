# A handler whose wait could not begin, because Fiber.yield raised in a block
# that a method written in C calls, rescues the exception and waits again: the
# second wait ends when it is over.
# Config: test/conf/conf.d/106-async-failed-wait.conf (port 18256) and
# test/conf/conf.d/stream/55-async-failed-wait.conf (port 18257).
t = SimpleTest.new 'ngx_mruby test: a wait after a wait whose Fiber.yield raised'

def failed_wait(path)
  status, raw = tcp_client(18256, "GET #{path} HTTP/1.0\r\nHost: localhost\r\n\r\n")
  head, body = raw.split("\r\n\r\n", 2)
  [status, head.to_s.split("\r\n")[0].to_s, body.to_s]
end

t.assert('failed wait', 'a sleep after a sleep whose Fiber.yield raised lasts its own time') do
  t.assert_equal ['EOF', 'HTTP/1.1 200 OK', 'slept'], failed_wait('/sleep_then_sleep')
end

t.assert('failed wait', 'a sub_request after a sleep whose Fiber.yield raised returns the response of the subrequest') do
  t.assert_equal ['EOF', 'HTTP/1.1 200 OK', '200 slow'], failed_wait('/sleep_then_sub_request')
end

t.assert('failed wait', 'a sleep after a sub_request whose Fiber.yield raised lasts its own time') do
  t.assert_equal ['EOF', 'HTTP/1.1 200 OK', 'slept'], failed_wait('/sub_request_then_sleep')
end

t.assert('failed wait', 'a sleep whose Fiber.yield raised deletes its timer before its handler ends') do
  log_path = File.join(ENV['NGINX_INSTALL_DIR'], 'logs', 'error.log')
  before = File.size(log_path)
  t.assert_equal ['EOF', 'HTTP/1.1 200 OK', 'ended'], failed_wait('/sleep_then_end')
  log = File.open(log_path, 'rb') { |f| f.seek(before); f.read }
  t.assert_equal [], log.lines.grep(/the timer fired for a fiber that does not wait/)
end

t.assert('failed wait', 'a rewrite handler that does not rescue the FiberError of sub_request answers 500 and logs the FiberError') do
  log_path = File.join(ENV['NGINX_INSTALL_DIR'], 'logs', 'error.log')
  before = File.size(log_path)
  3.times do
    status, line, _body = failed_wait('/sub_request_raises')
    t.assert_equal ['EOF', 'HTTP/1.1 500 Internal Server Error'], [status, line]
  end
  log = File.open(log_path, 'rb') { |f| f.seek(before); f.read }
  t.assert_include log, "can't cross C function boundary"
  t.assert_equal [], log.lines.grep(/no handler of it is ready to resume|the handler of the request has ended|the fiber is not resumed/)
  t.assert_equal ['EOF', 'HTTP/1.1 200 OK', 'alive'], failed_wait('/alive')
end

t.assert('failed wait', 'a sub_request after a sub_request whose Fiber.yield raised returns the response of its own subrequest') do
  {
    '/sub_request_then_sub_request' => '200 slow',
    '/rewrite_sub_request_then_sub_request' => '200 slow',
    '/two_sub_requests_then_sub_request' => '200 slow',
    '/slow_sub_request_then_fast_sub_request' => '200 fast',
    '/rewrite_slow_sub_request_then_fast_sub_request' => '200 fast',
    '/rewrite_sleep_then_sub_request' => '200 slow',
    '/rewrite_sleep_then_sub_request_return' => '200 slow'
  }.each do |path, expected|
    t.assert_equal ['EOF', 'HTTP/1.1 200 OK', expected], failed_wait(path), path
  end
end

t.assert('failed wait', 'a handler that ends while the subrequest whose Fiber.yield raised runs answers with its response') do
  %w[/sub_request_then_end /rewrite_sub_request_then_end].each do |path|
    t.assert_equal ['EOF', 'HTTP/1.1 200 OK', 'ended'], failed_wait(path), path
  end
end

t.assert('failed wait', 'a sleep after a sub_request whose Fiber.yield raised lasts its own time while that subrequest ends') do
  %w[/slow_sub_request_then_sleep /rewrite_sub_request_then_sleep
     /rewrite_slow_sub_request_then_sleep].each do |path|
    t.assert_equal ['EOF', 'HTTP/1.1 200 OK', 'slept'], failed_wait(path), path
  end
end

t.assert('failed wait', 'a Fiber.yield outside a wait after a wait whose Fiber.yield raised is handled as one without that wait') do
  %w[/sleep_then_yield /sub_request_then_yield].each do |path|
    t.assert_equal ['EOF', '', ''], failed_wait(path), path
  end
  t.assert_equal ['EOF', 'HTTP/1.1 200 OK', 'alive'], failed_wait('/alive')
end

t.assert('failed wait', 'a stream sleep after a sleep whose Fiber.yield raised lasts its own time') do
  t.assert_equal ['EOF', 'slept'], tcp_client(18257)
end

t.report
