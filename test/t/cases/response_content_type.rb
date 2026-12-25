t = SimpleTest.new "ngx_mruby test: response Content-Type (test/conf/conf.d/131-response-content-type.conf)"

RESPONSE_CONTENT_TYPE_PORT = 18382

# The status line, and the values of Content-Type and Content-Encoding of a
# response to a client that accepts gzip.
def response_content_type(path)
  _, raw = tcp_client(RESPONSE_CONTENT_TYPE_PORT,
                      "GET #{path} HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n")
  lines = raw.split("\r\n\r\n", 2)[0].to_s.split("\r\n")
  values = ['Content-Type: ', 'Content-Encoding: '].map do |name|
    lines.select { |line| line.start_with?(name) }.map { |line| line[name.size, line.size] }
  end
  [lines[0]] + values
end

t.assert('response Content-Type', 'the filters of nginx test the type that a header filter set') do
  expected = ['HTTP/1.1 200 OK', ['text/css'], ['gzip']]
  t.assert_equal expected, response_content_type('/filter/long_type')
  t.assert_equal expected, response_content_type('/filter/type_with_charset')
  t.assert_equal expected, response_content_type('/page.txt')
end

t.assert('response Content-Type', 'the filters of nginx test the type that a content handler set') do
  t.assert_equal ['HTTP/1.1 200 OK', ['text/css'], ['gzip']], response_content_type('/content')
end

t.assert('response Content-Type', 'the filters of nginx test the type without its charset parameter') do
  t.assert_equal ['HTTP/1.1 200 OK', ['text/css; charset="utf-8"'], ['gzip']], response_content_type('/parameter')
  t.assert_equal ['HTTP/1.1 200 OK', ['text/css; profile=a;'], []], response_content_type('/other_parameter')
end

t.assert('response Content-Type', 'the charset directive adds a charset to a type without one') do
  expected = ['HTTP/1.1 200 OK', ['text/html; charset=utf-8'], ['gzip']]
  t.assert_equal expected, response_content_type('/charset/type_with_charset')
  t.assert_equal expected, response_content_type('/charset/long_type')
  t.assert_equal ['HTTP/1.1 200 OK', ['text/plain; charset=utf-8'], []], response_content_type('/charset_content')
  t.assert_equal ['HTTP/1.1 200 OK', ['text/plain; charset=iso-8859-1'], []], response_content_type('/charset_other')
end

t.assert('response Content-Type', 'ssi reads the output of a content handler with the type text/html') do
  t.assert_equal 'GET', HttpRequest.new.get(base(RESPONSE_CONTENT_TYPE_PORT) + '/ssi/on')['body']
  t.assert_equal '<!--# echo var="request_method" -->',
                 HttpRequest.new.get(base(RESPONSE_CONTENT_TYPE_PORT) + '/ssi/off/x')['body']
end

t.assert('response Content-Type', 'a content handler replaces the type that the response has') do
  t.assert_equal ['HTTP/1.1 200 OK', ['text/css'], ['gzip']], response_content_type('/accel/internal_content')
end

t.assert('response Content-Type', 'the output of a handler has the charset of its type') do
  own = ['HTTP/1.1 200 OK', ['text/css; charset=iso-8859-1'], ['gzip']]
  t.assert_equal own, response_content_type('/access/plain_type?answer=own')
  t.assert_equal own, response_content_type('/access_headers/plain_type?answer=own')
  html = ['HTTP/1.1 200 OK', ['text/html; charset=iso-8859-1'], ['gzip']]
  t.assert_equal html, response_content_type('/content_charset')
  t.assert_equal html, response_content_type('/access_and_content')
  t.assert_equal html, response_content_type('/access_file')
end

t.assert('response Content-Type', 'the charset of a handler is not left in the response of nginx or of an upstream') do
  ['/access/plain_type', '/access_headers/plain_type'].each do |path|
    t.assert_equal ['HTTP/1.1 200 OK', ['text/html'], ['gzip']], response_content_type(path)
    t.assert_equal ['HTTP/1.1 403 Forbidden', ['text/html'], ['gzip']], response_content_type(path + '?answer=nginx')
  end
  t.assert_equal ['HTTP/1.1 200 OK', ['text/html'], ['gzip']], response_content_type('/accel/internal_proxy')
  t.assert_equal ['HTTP/1.1 404 Not Found', ['text/html'], ['gzip']], response_content_type('/access_missing/x')
  t.assert_equal ['HTTP/1.1 404 Not Found', ['text/html'], ['gzip']], response_content_type('/content_error')
end

t.report
