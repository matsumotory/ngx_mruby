# What the client gets when the code of an output filter raises: the response
# as it was, with the status 500, or, when the filter rescues the exception,
# the body that it sets. /profile/ is the example of "A filter that raises" in
# docs/directives/README.md.
# Config: test/conf/conf.d/142-filter-exception.conf (port 18305).
#
# v3 answers 500 without the response where the filter does not rescue the
# exception.

t = SimpleTest.new "ngx_mruby test: output filters that raise"

# Returns how the connection ended, the status line, the header fields (names
# in lower case) and the body.
def filter_exception_get(path, header = '', method = 'GET')
  status, raw = tcp_client(18305, "#{method} #{path} HTTP/1.1\r\nHost: filter-exception.test\r\n#{header}Connection: close\r\n\r\n")
  head, body = raw.split("\r\n\r\n", 2)
  lines = head.to_s.split("\r\n")
  fields = {}
  lines[1..-1].to_a.each do |line|
    name, value = line.split(':', 2)
    fields[name.downcase] = value.to_s.strip
  end
  [status, lines[0].to_s, fields, body.to_s]
end

FILTER_EXCEPTION_TEXT = 'name=ada email=ada@example.test'

t.assert('filter exception', 'the body filter of the example, on a body that it can read') do
  status, line, fields, body = filter_exception_get('/profile/json')
  t.assert_equal ['EOF', 'HTTP/1.1 200 OK'], [status, line]
  t.assert_equal '{"name":"ada"}', body
  t.assert_equal body.bytesize.to_s, fields['content-length']
  t.assert_equal nil, fields['x-account']
end

t.assert('filter exception', 'the body filter of the example, on a body that it cannot read') do
  status, line, fields, body = filter_exception_get('/profile/text')
  t.assert_equal ['EOF', 'HTTP/1.1 500 Internal Server Error'], [status, line]
  t.assert_equal '{"error":"the response cannot be checked"}', body
  t.assert_equal body.bytesize.to_s, fields['content-length']
  t.assert_equal nil, fields['x-account']
end

t.assert('filter exception', 'the example, on the response to HEAD') do
  status, line, fields, body = filter_exception_get('/profile/json', '', 'HEAD')
  t.assert_equal ['EOF', 'HTTP/1.1 200 OK', ''], [status, line, body]
  t.assert_equal nil, fields['x-account']
end

t.assert('filter exception', 'the example, on a request for a range') do
  status, line, fields, body = filter_exception_get('/profile/file', "Range: bytes=22-39\r\n")
  t.assert_equal ['EOF', 'HTTP/1.1 200 OK'], [status, line]
  t.assert_equal '{"name":"ada"}', body
  t.assert_equal nil, fields['x-account']
end

# The body filter does not run for the responses without Content-Length, and
# the header filter does.
t.assert('filter exception', 'the example, on a 304') do
  status, line, fields, body = filter_exception_get('/profile/file', "If-None-Match: *\r\n")
  t.assert_equal ['EOF', 'HTTP/1.1 304 Not Modified', ''], [status, line, body]
  t.assert_equal nil, fields['x-account']
end

t.assert('filter exception', 'the example, on a response without Content-Length') do
  status, line, fields, body = filter_exception_get('/profile/no_length')
  t.assert_equal ['EOF', 'HTTP/1.1 200 OK'], [status, line]
  t.assert_include body, '{"name":"ada","email":"ada@example.test"}'
  t.assert_equal nil, fields['content-length']
  t.assert_equal nil, fields['x-account']
end

t.assert('filter exception', 'a filter that answers with an empty body') do
  status, line, fields, body = filter_exception_get('/static')
  t.assert_equal ['EOF', 'HTTP/1.1 500 Internal Server Error'], [status, line]
  t.assert_equal ['0', ''], [fields['content-length'], body]
end

['/profile_raises/text', '/header_filter_raises/text'].each do |path|
  t.assert('filter exception', "#{path}: a filter that does not rescue the exception") do
    status, line, fields, body = filter_exception_get(path)
    t.assert_equal ['EOF', 'HTTP/1.1 500 Internal Server Error'], [status, line]
    t.assert_equal FILTER_EXCEPTION_TEXT, body
    t.assert_equal body.bytesize.to_s, fields['content-length']
    t.assert_equal 'a-1', fields['x-account']
  end
end

t.report
