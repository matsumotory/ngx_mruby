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

t.assert('failed wait', 'a stream sleep after a sleep whose Fiber.yield raised lasts its own time') do
  t.assert_equal ['EOF', 'slept'], tcp_client(18257)
end

t.report
