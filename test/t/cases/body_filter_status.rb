# A filter of nginx answers with a status instead of sending the header of a
# response, as the image filter does with 415 for an image larger than
# image_filter_buffer, and the location has an mruby body filter: the client
# gets the response for that status, as without the body filter.
# Config: test/conf/conf.d/66-body-filter-status.conf (port 18150, by name).
# The module of test_status_filter is in test/nginx_module/.

t = SimpleTest.new "ngx_mruby test: a status of an nginx filter after a body filter"

# Sends a request and then GET /next on one connection. Returns [status line,
# header fields (names in lower case), body] of the first response, and the
# body of the second one, nil when there is none.
def body_filter_status(method, path)
  host = "Host: body-filter-status.test\r\n"
  _, raw = tcp_client(18150, "#{method} #{path} HTTP/1.1\r\n#{host}\r\n" \
                             "GET /next HTTP/1.1\r\n#{host}Connection: close\r\n\r\n")
  head, rest = raw.split("\r\n\r\n", 2)
  lines = head.to_s.split("\r\n")
  fields = {}
  lines[1..-1].to_a.each do |line|
    name, value = line.split(':', 2)
    fields[name.downcase] = value.to_s.strip
  end
  rest = rest.to_s
  if fields['transfer-encoding'] == 'chunked'
    body, after = rest.split("\r\n0\r\n\r\n", 2)
  else
    length = method == 'HEAD' ? 0 : fields['content-length'].to_i
    body = rest.byteslice(0, length).to_s
    after = rest.byteslice(length, rest.bytesize).to_s
  end
  second = after.to_s.split("\r\n\r\n", 2)
  [lines[0].to_s, fields, body, second[1]]
end

%w[/static /both_filters /rputs /access_rputs /upstream].each do |path|
  t.assert('body filter status', "#{path}: the client gets 415, and the connection stays") do
    line, fields, body, following = body_filter_status('GET', path)
    t.assert_equal 'HTTP/1.1 415 Unsupported Media Type', line
    t.assert_equal 'text/html', fields['content-type']
    # the page of nginx, through the body filter of the location
    t.assert_include body, '<h1>415 Unsupported Media Type</h1>'
    t.assert_equal '!', body.byteslice(-1, 1)
    t.assert_equal body.bytesize.to_s, fields['content-length']
    t.assert_equal nil, fields['etag']
    t.assert_equal nil, fields['last-modified']
    t.assert_equal (path == '/both_filters' ? 'ran' : nil), fields['x-header-filter']
    t.assert_equal 'next', following
  end
end

t.assert('body filter status', 'the response to HEAD') do
  line, _, _, following = body_filter_status('HEAD', '/static')
  t.assert_equal 'HTTP/1.1 415 Unsupported Media Type', line
  t.assert_equal 'next', following
end

t.assert('body filter status', 'error_page with a page of nginx') do
  line, _, body, following = body_filter_status('GET', '/error_page')
  t.assert_equal ['HTTP/1.1 415 Unsupported Media Type', 'page', 'next'], [line, body, following]
end

t.assert('body filter status', 'error_page with a page that comes later from an upstream') do
  line, _, body, following = body_filter_status('GET', '/error_page_upstream')
  t.assert_equal ['HTTP/1.1 200 OK', 'fallback', 'next'], [line, body, following]
end

t.assert('body filter status', 'an SSI include') do
  line, _, body, following = body_filter_status('GET', '/include')
  t.assert_equal 'HTTP/1.1 200 OK', line
  t.assert_include body, 'before '
  t.assert_include body, '<h1>415 Unsupported Media Type</h1>'
  t.assert_include body, ' after'
  t.assert_equal 'next', following
end

t.assert('body filter status', 'a body filter that raises on the response for the status') do
  line, _, body, = body_filter_status('GET', '/raise')
  t.assert_equal 'HTTP/1.1 500 Internal Server Error', line
  t.assert_include body, '<h1>500 Internal Server Error</h1>'
end

t.assert('body filter status', 'a status for the response of nginx as well ends the request') do
  line, = body_filter_status('GET', '/always')
  t.assert_equal '', line
  t.assert_equal 'HTTP/1.1 200 OK', body_filter_status('GET', '/next')[0]
end

t.report
