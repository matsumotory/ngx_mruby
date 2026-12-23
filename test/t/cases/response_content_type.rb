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

t.report
