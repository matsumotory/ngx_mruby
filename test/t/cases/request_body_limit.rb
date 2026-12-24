# client_max_body_size for the handlers that run before nginx selects the
# location, a post-read and a server rewrite handler, with
# mruby_enable_read_request_body on.
# Config: test/conf/conf.d/156-request-body-limit.conf (port 18343).

t = SimpleTest.new "ngx_mruby test: client_max_body_size before a location is selected"

REQUEST_BODY_LIMIT_TOO_LARGE = 'HTTP/1.1 413 Request Entity Too Large'

# Sends the header of a POST with "fields", and "body" after it; returns the
# status of the connection, and the status line and the body of the response.
def request_body_limit_post(host, path, fields, body = '')
  head = "POST #{path} HTTP/1.1\r\nHost: #{host}.body-limit.test\r\nConnection: close\r\n#{fields}\r\n\r\n"
  status, response = tcp_client(18343, head + body)
  header, content = response.split("\r\n\r\n", 2)
  [status, header.to_s.split("\r\n")[0].to_s, content.to_s]
end

# "URI=SIZE" of each request that a handler ran for since the last call.
def request_body_limit_seen
  _, response = tcp_client(18343, "GET / HTTP/1.0\r\nHost: seen.body-limit.test\r\n\r\n")
  response.split("\r\n\r\n", 2)[1].to_s
end

[['post-read', 'a post-read handler'], ['server-rewrite', 'a server rewrite handler']].each do |host, handler|
  # The request sends no byte of its body, so an nginx that waits for the
  # body closes the connection after client_body_timeout, without a response.
  t.assert('request body limit', "#{handler}: a Content-Length over the limit gets 413 before nginx reads the body") do
    request_body_limit_seen
    status, line, = request_body_limit_post(host, '/', 'Content-Length: 4097')
    t.assert_equal 'EOF', status
    t.assert_equal REQUEST_BODY_LIMIT_TOO_LARGE, line
    t.assert_equal 'seen:', request_body_limit_seen, 'the handler runs for no request'
  end

  # nginx does not ask for a body that it refuses: the first line of the
  # answer is not "HTTP/1.1 100 Continue".
  t.assert('request body limit', "#{handler}: a client that waits for 100 Continue gets 413 instead") do
    request_body_limit_seen
    status, line, = request_body_limit_post(host, '/', "Content-Length: 4097\r\nExpect: 100-continue")
    t.assert_equal 'EOF', status
    t.assert_equal REQUEST_BODY_LIMIT_TOO_LARGE, line
    t.assert_equal 'seen:', request_body_limit_seen, 'the handler runs for no request'
  end

  t.assert('request body limit', "#{handler}: a body as long as the limit is read") do
    request_body_limit_seen
    status, line, body = request_body_limit_post(host, '/', 'Content-Length: 4096', 'x' * 4096)
    t.assert_equal 'EOF', status
    t.assert_equal 'HTTP/1.1 200 OK', line
    t.assert_equal 'ok', body
    t.assert_equal 'seen: /=4096', request_body_limit_seen
  end

  # nginx applies the limit of the server while it reads a body without a
  # Content-Length: here, to the size of the first chunk (4097 bytes), of
  # which one byte arrives.
  t.assert('request body limit', "#{handler}: a chunked body over the limit gets 413 while nginx reads it") do
    request_body_limit_seen
    status, line, = request_body_limit_post(host, '/', 'Transfer-Encoding: chunked', "1001\r\nx")
    t.assert_equal 'EOF', status
    t.assert_equal REQUEST_BODY_LIMIT_TOO_LARGE, line
    t.assert_equal 'seen:', request_body_limit_seen, 'the handler runs for no request'
  end

  # The handler runs before the location is known, so a body that one of the
  # locations takes is read, and the limit of the location that nginx then
  # selects applies.
  t.assert('request body limit', "#{handler}: a location with a larger limit gets its body") do
    [['/larger', 8192, 'larger'], ['/larger/most', 12_288, 'most']].each do |path, size, answer|
      request_body_limit_seen
      status, line, body = request_body_limit_post("#{host}-larger", path, "Content-Length: #{size}", 'x' * size)
      t.assert_equal 'EOF', status
      t.assert_equal 'HTTP/1.1 200 OK', line, "POST #{path}"
      t.assert_equal answer, body
      t.assert_equal "seen: #{path}=#{size}", request_body_limit_seen
    end
    [['/', 8192], ['/larger', 12_288]].each do |path, size|
      status, line, = request_body_limit_post("#{host}-larger", path, "Content-Length: #{size}", 'x' * size)
      t.assert_equal 'EOF', status
      t.assert_equal REQUEST_BODY_LIMIT_TOO_LARGE, line, "POST #{path}"
    end
  end

  t.assert('request body limit', "#{handler}: a Content-Length over every limit of the server gets 413 before nginx reads the body") do
    request_body_limit_seen
    ['/', '/larger/most'].each do |path|
      status, line, = request_body_limit_post("#{host}-larger", path, 'Content-Length: 12289')
      t.assert_equal 'EOF', status
      t.assert_equal REQUEST_BODY_LIMIT_TOO_LARGE, line, "POST #{path}"
    end
    t.assert_equal 'seen:', request_body_limit_seen, 'the handler runs for no request'
  end
end

t.assert('request body limit', 'a location without a limit gets a body of any size') do
  request_body_limit_seen
  status, line, body = request_body_limit_post('no-limit', '/any', 'Content-Length: 20000', 'x' * 20_000)
  t.assert_equal 'EOF', status
  t.assert_equal 'HTTP/1.1 200 OK', line
  t.assert_equal 'any', body
  t.assert_equal 'seen: /any=20000', request_body_limit_seen
end

# nginx goes to the location of the error page with the body discarded, and
# the handler runs for that request.
t.assert('request body limit', 'error_page gives the page of the 413') do
  request_body_limit_seen
  status, line, body = request_body_limit_post('error-page', '/', 'Content-Length: 4097')
  t.assert_equal 'EOF', status
  t.assert_equal REQUEST_BODY_LIMIT_TOO_LARGE, line
  t.assert_equal 'page for a body that is too large', body
  t.assert_equal 'seen: GET /too_large', request_body_limit_seen, 'the handler runs for the page only'
end

# Neither a "return" of the server block nor a named location has a limit of
# its own that nginx compares the length with.
[['server-return', 'the return of the server block', 'server'],
 ['status-page', 'the named location of an error_page', 'named']].each do |host, what, answer|
  t.assert('request body limit', "a request for #{what} has the limit too") do
    request_body_limit_seen
    status, line, = request_body_limit_post(host, '/', 'Content-Length: 4097')
    t.assert_equal 'EOF', status
    t.assert_equal REQUEST_BODY_LIMIT_TOO_LARGE, line
    t.assert_equal 'seen:', request_body_limit_seen, 'the handler runs for no request'
    status, line, body = request_body_limit_post(host, '/', 'Content-Length: 4096', 'x' * 4096)
    t.assert_equal 'EOF', status
    t.assert_equal 'HTTP/1.1 200 OK', line
    t.assert_equal answer, body
    t.assert_equal 'seen: /=4096', request_body_limit_seen
  end
end

# nginx has not selected a location when the length is over the limit of the
# server, and has when it is over the one of the location only.
t.assert('request body limit', 'the 413 before a location is selected has the error_page of the server') do
  [['4097', '', 'page of the server'], ['4096', 'x' * 4096, 'page of the location']].each do |length, sent, page|
    status, line, body = request_body_limit_post('server-page', '/', "Content-Length: #{length}", sent)
    t.assert_equal 'EOF', status
    t.assert_equal REQUEST_BODY_LIMIT_TOO_LARGE, line, "Content-Length: #{length}"
    t.assert_equal page, body, "Content-Length: #{length}"
  end
end

t.report
