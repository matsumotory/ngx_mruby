# A handler that calls instance_eval or instance_exec on an Integer, a Float
# or a Symbol goes on after the block, and the request gets the response of
# the handler.
# Config: test/conf/conf.d/141-instance-eval-number.conf (port 18311).
#
# A request is sent with HTTP/1.0, and tcp_client returns when nginx has
# closed the connection after the response (status 'EOF').

t = SimpleTest.new "ngx_mruby test: instance_eval on an Integer, a Float and a Symbol"

# Sends GET path with HTTP/1.0 and returns [tcp_client status, status line, body].
def instance_eval_number_get(path)
  status, raw = tcp_client(18311, "GET #{path} HTTP/1.0\r\nHost: localhost\r\n\r\n")
  head, body = raw.to_s.split("\r\n\r\n", 2)
  line = head.to_s.split("\r\n")[0].to_s
  [status, line, body.to_s]
end

[
  ['/content', 'a content handler', 'HTTP/1.1 200 OK', 'after:7,3.5,sym'],
  ['/wait', 'a content handler that waits after the block', 'HTTP/1.1 200 OK', 'after-wait:7,8'],
  ['/set', 'mruby_set_code', 'HTTP/1.1 200 OK', 'set-after'],
  ['/body_filter', 'an output body filter', 'HTTP/1.1 200 OK', 'file:filtered'],
].each do |path, what, expected_line, expected|
  t.assert('instance-eval-number', "#{what} goes on after the block") do
    status, line, body = instance_eval_number_get(path)
    t.assert_equal 'EOF', status
    t.assert_equal expected_line, line
    t.assert_equal expected, body
  end
end

[['/access', 'an access handler'], ['/rewrite', 'a rewrite handler']].each do |path, what|
  t.assert('instance-eval-number', "the status that #{what} returns after the block is sent") do
    status, line, body = instance_eval_number_get(path)
    t.assert_equal 'EOF', status
    t.assert_equal 'HTTP/1.1 403 Forbidden', line
    t.assert_false body.include?('not reached')
  end
end

t.report
