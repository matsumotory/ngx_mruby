# A content handler that leaves the block of a method with break or return,
# and then waits with Nginx::Async.sleep, answers with its response after the
# wait: for String#scan and Array#sort, methods written in C, and for
# Array#each, a method written in Ruby.
# Config: test/conf/conf.d/108-break-wait.conf (port 18238).
#
# A request is sent with HTTP/1.0, and tcp_client returns when nginx has
# closed the connection after the response (status 'EOF').

t = SimpleTest.new "ngx_mruby test: break or return out of a block, then Nginx::Async.sleep"

# Sends GET path with HTTP/1.0 and returns [tcp_client status, status line, body].
def break_wait_get(path)
  status, raw = tcp_client(18238, "GET #{path} HTTP/1.0\r\nHost: localhost\r\n\r\n")
  head, body = raw.to_s.split("\r\n\r\n", 2)
  line = head.to_s.split("\r\n")[0].to_s
  [status, line, body.to_s]
end

[
  ['/break_wait', 'break out of String#scan, then a wait', 'break-wait-ok'],
  ['/return_wait', 'return out of String#scan in a method, then a wait', 'return-wait-ok'],
  ['/sort_break_wait', 'break out of Array#sort, then a wait', 'sort-break-wait-ok'],
  ['/each_break_wait', 'break out of Array#each, then a wait', 'each-break-wait-ok'],
].each do |path, what, expected|
  t.assert('break-wait', "#{what}: the handler answers after the wait") do
    status, line, body = break_wait_get(path)
    t.assert_equal 'EOF', status
    t.assert_equal 'HTTP/1.1 200 OK', line
    t.assert_equal expected, body
  end
end

t.report
