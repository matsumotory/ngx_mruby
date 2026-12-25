# A content or rewrite handler that waits for a subrequest, after a handler of
# an earlier phase of the same request waited for one, writes the response.
# Config: test/conf/conf.d/129-async-later-sub-request.conf (port 18334).

t = SimpleTest.new "ngx_mruby test: a subrequest of a later handler of the same request"

[
  ['an access and a content handler', '/access_and_content', 'content slow'],
  ['a rewrite and a content handler', '/rewrite_and_content', 'content slow'],
  ['a rewrite, an access and a content handler', '/rewrite_access_and_content', 'content slow'],
  ['mruby_set and a content handler', '/set_and_content', 'content slow'],
  ['a server rewrite and a rewrite handler', '/server_rewrite_and_rewrite', 'rewrite slow']
].each do |name, path, expected|
  t.assert('async later sub_request', name) do
    status, raw = tcp_client(18334, "GET #{path} HTTP/1.0\r\nHost: localhost\r\n\r\n")
    head, body = raw.to_s.split("\r\n\r\n", 2)
    t.assert_equal ['EOF', 'HTTP/1.1 200 OK', expected], [status, head.to_s.split("\r\n")[0].to_s, body.to_s]
  end
end

# The subrequest of the later handler ends before nginx goes back to the
# request.
[
  ['an access and a content handler', '/access_and_content', 'content leaf'],
  ['a rewrite and a content handler', '/rewrite_and_content', 'content leaf'],
  ['a rewrite, an access and a content handler', '/rewrite_access_and_content', 'content leaf'],
  ['mruby_set and a content handler', '/set_and_content', 'content leaf'],
  ['a server rewrite and a rewrite handler', '/server_rewrite_and_rewrite', 'rewrite leaf']
].each do |name, path, expected|
  t.assert('async later sub_request', "#{name}, for subrequests that end at once") do
    status, raw = tcp_client(18334, "GET /at_once#{path} HTTP/1.0\r\nHost: localhost\r\n\r\n")
    head, body = raw.to_s.split("\r\n\r\n", 2)
    t.assert_equal ['EOF', 'HTTP/1.1 200 OK', expected], [status, head.to_s.split("\r\n")[0].to_s, body.to_s]
  end
end

t.assert('async later sub_request', 'a large response, for subrequests that end at once') do
  status, raw = tcp_client(18334, "GET /at_once/large HTTP/1.0\r\nHost: localhost\r\n\r\n")
  head, body = raw.to_s.split("\r\n\r\n", 2)
  t.assert_equal ['EOF', 'HTTP/1.1 200 OK', 2400000],
                 [status, head.to_s.split("\r\n")[0].to_s, body.to_s.bytesize]
end

t.assert('async later sub_request', 'a HEAD request, for subrequests that end at once') do
  status, raw = tcp_client(18334, "HEAD /at_once/access_and_content HTTP/1.0\r\nHost: localhost\r\n\r\n")
  head, body = raw.to_s.split("\r\n\r\n", 2)
  t.assert_equal ['EOF', 'HTTP/1.1 200 OK', ''], [status, head.to_s.split("\r\n")[0].to_s, body.to_s]
end

t.assert('async later sub_request', 'the next request of the connection, for subrequests that end at once') do
  first = "GET /at_once/access_and_content HTTP/1.1\r\nHost: localhost\r\n\r\n"
  second = "GET /leaf HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
  status, raw = tcp_client(18334, first, second)
  t.assert_equal 'EOF', status
  t.assert_equal ['content leaf', 'leaf'], raw.to_s.split("HTTP/1.1 200 OK\r\n").drop(1).map { |x| x.split("\r\n\r\n", 2)[1] }
end

t.report
