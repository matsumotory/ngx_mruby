# The header of a response and the bytes that follow it agree when an mruby
# handler or output filter decides one of them: the client can read the
# response by the rules of HTTP/1.1, and the next response on the same
# connection starts right after it.
# Config: test/conf/conf.d/130-response-framing.conf (port 18300, upstreams
# on 18301 and 18319, a proxy in front of it on 18316) and
# 131-response-framing-tunnel.conf (port 18317). Client:
# test/t/cases/_response_framing_client.rb.

t = SimpleTest.new "ngx_mruby test: the framing of responses"

# Sends the requests ([method, path, header lines, body]) and then GET /next on one
# connection, all at once. Returns how the connection ended, the milliseconds
# until then, the bytes that nginx sent, and the methods of the requests.
def framing_exchange(*requests)
  payload = requests.map { |method, path, headers, body|
    "#{method} #{path} HTTP/1.1\r\nHost: localhost\r\n#{headers}\r\n#{body}"
  }.join
  payload += "GET /next HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
  out = `ruby ./test/t/cases/_response_framing_client.rb #{payload.unpack('H*')[0]}`.chomp
  status, ms, hex = out.split(':', 3)
  [status, ms.to_i, [hex.to_s].pack('H*'), requests.map { |r| r[0] } + ['GET']]
end

# Splits what nginx sent into the responses to the methods, by the rules of
# HTTP/1.1. Returns [status line, header fields (names in lower case), body]
# for each response, and the bytes after the last one.
def framing_split(raw, methods)
  rest = raw
  responses = methods.map do |method|
    head, after = rest.split("\r\n\r\n", 2)
    after = after.to_s
    lines = head.to_s.split("\r\n")
    fields = {}
    lines[1..-1].to_a.each do |line|
      name, value = line.split(':', 2)
      fields[name.downcase] = value.to_s.strip
    end
    code = lines[0].to_s.split(' ')[1]
    body = ''
    if method == 'HEAD' || code == '204' || code == '304'
      rest = after
    elsif fields['transfer-encoding'] == 'chunked'
      loop do
        size, after = after.split("\r\n", 2)
        size = size.to_s.to_i(16)
        after = after.to_s
        body += after.byteslice(0, size).to_s
        after = after.byteslice(size + 2, after.bytesize).to_s
        break if size == 0
      end
      rest = after
    elsif fields['content-length']
      length = fields['content-length'].to_i
      body = after.byteslice(0, length).to_s
      rest = after.byteslice(length, after.bytesize).to_s
    else
      body = after
      rest = ''
    end
    [lines[0], fields, body]
  end
  [responses, rest]
end

# One request, then GET /next. The connection stays open for the second
# request, whose response starts right after the first one and is complete.
# Returns the first response.
def framing_first(t, method, path, headers = '', request_body = '')
  status, _ms, raw, methods = framing_exchange([method, path, headers, request_body])
  responses, rest = framing_split(raw, methods)
  first, second = responses
  t.assert_equal 'EOF', status
  t.assert_equal 'HTTP/1.1 200 OK', second[0]
  t.assert_equal 'next response', second[2]
  t.assert_equal '', rest
  first
end

# Sends the requests one after the other through a proxy that keeps one
# connection to the server for all of them, each from a client of its own.
# Returns [status line, header fields, body] and the rest for each.
def framing_front(*requests)
  payloads = requests.map { |method, path, headers, body|
    "#{method} #{path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n#{headers}\r\n#{body}".unpack('H*')[0]
  }
  out = `ruby ./test/t/cases/_response_framing_client.rb #{payloads.join(',')} front`
  out.split("\n").zip(requests).map do |line, request|
    raw = [line.split(':', 3)[2].to_s].pack('H*')
    responses, rest = framing_split(raw, [request[0]])
    responses[0] + [rest]
  end
end

# The request that follows one through the proxy gets its own response, on the
# same connection to the server when the server keeps it, and on a new one
# otherwise: X-Requests counts the requests of a connection.
def framing_next_through_front(t, path, headers = '', method = 'GET', request_body = '', kept = true)
  first, second = framing_front([method, path, headers, request_body], ['GET', '/next', ''])
  t.assert_equal 'HTTP/1.1 200 OK', second[0]
  t.assert_equal 'next response', second[2]
  t.assert_equal '', second[3]
  t.assert_equal kept ? first[1]['x-requests'].to_i + 1 : 1, second[1]['x-requests'].to_i
  first
end

# The value of a header field in the text before the empty line.
def framing_field(head, name)
  line = head.to_s.split("\r\n").find { |l| l.downcase.start_with?("#{name}: ") }
  line && line.split(': ', 2)[1]
end

FRAMING_UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ\n!"

# A body filter makes a new body, and nginx cuts no range out of the old one:
# the client gets the whole new body with 200, as it does when nginx does not
# support ranges for a resource.
['/range/static', '/range/cached'].each do |path|
  ['bytes=0-0', 'bytes=0-0,2-2', 'bytes=-3', 'bytes=900-'].each do |range|
    t.assert('response framing', "#{path} through a body filter, with Range: #{range}") do
      line, fields, body = framing_first(t, 'GET', path, "Range: #{range}\r\n")
      t.assert_equal 'HTTP/1.1 200 OK', line
      t.assert_equal FRAMING_UPPER.bytesize.to_s, fields['content-length']
      t.assert_equal nil, fields['content-range']
      t.assert_equal nil, fields['accept-ranges']
      t.assert_equal FRAMING_UPPER, body
    end
  end

  t.assert('response framing', "#{path} through a body filter, without Range") do
    line, fields, body = framing_first(t, 'GET', path)
    t.assert_equal 'HTTP/1.1 200 OK', line
    t.assert_equal FRAMING_UPPER.bytesize.to_s, fields['content-length']
    t.assert_equal nil, fields['accept-ranges']
    t.assert_equal FRAMING_UPPER, body
  end
end

t.assert('response framing', 'a range through a header filter alone') do
  line, fields, body = framing_first(t, 'GET', '/range/header_filter', "Range: bytes=2-4\r\n")
  t.assert_equal 'HTTP/1.1 206 Partial Content', line
  t.assert_equal 'bytes 2-4/27', fields['content-range']
  t.assert_equal '3', fields['content-length']
  t.assert_equal 'ran', fields['x-header-filter']
  t.assert_equal 'cde', body
end

# An output filter sets a status: the status line, the body and the length go
# together, whether nginx made the status line itself or got it from an
# upstream. A value below 200 (Nginx::OK, Nginx::DECLINED) is no status of a
# response, which keeps its own. nginx reads no body for the 204 and the 304
# of an upstream, so another status has an empty body. A 304 that nginx makes
# itself after an error of the upstream ("return 304 text" in the location of
# an error_page) has its body.
# [path, X-Status, status line, Content-Length, Transfer-Encoding, body]
[
  ['/status/header_filter/ok', nil, 'HTTP/1.1 200 OK', '9', nil, 'upstream!'],
  ['/status/header_filter/ok', '200', 'HTTP/1.1 200 OK', '9', nil, 'upstream!'],
  ['/status/header_filter/ok', '403', 'HTTP/1.1 403 Forbidden', '9', nil, 'upstream!'],
  ['/status/header_filter/ok', 'raise', 'HTTP/1.1 500 Internal Server Error', '9', nil, 'upstream!'],
  ['/status/header_filter/ok', 'redirect', 'HTTP/1.1 302 Moved Temporarily', '9', nil, 'upstream!'],
  ['/status/header_filter/ok', '0', 'HTTP/1.1 200 OK', '9', nil, 'upstream!'],
  ['/status/header_filter/ok', '-5', 'HTTP/1.1 200 OK', '9', nil, 'upstream!'],
  ['/status/header_filter/ok', '204', 'HTTP/1.1 204 No Content', nil, nil, ''],
  ['/status/header_filter/ok', '304', 'HTTP/1.1 304 Not Modified', '9', nil, ''],
  ['/status/header_filter/chunked', '403', 'HTTP/1.1 403 Forbidden', nil, 'chunked', 'upstream!'],
  ['/status/header_filter/chunked', '0', 'HTTP/1.1 200 OK', nil, 'chunked', 'upstream!'],
  ['/status/header_filter/chunked', '-5', 'HTTP/1.1 200 OK', nil, 'chunked', 'upstream!'],
  ['/status/header_filter/not_found', nil, 'HTTP/1.1 404 Nothing Here', '9', nil, 'upstream!'],
  ['/status/header_filter/no_content', nil, 'HTTP/1.1 204 No Content', nil, nil, ''],
  ['/status/header_filter/no_content', '404', 'HTTP/1.1 404 Not Found', nil, 'chunked', ''],
  ['/status/header_filter/no_content', 'raise', 'HTTP/1.1 500 Internal Server Error', nil, 'chunked', ''],
  ['/status/header_filter/not_modified', '404', 'HTTP/1.1 404 Not Found', nil, 'chunked', ''],
  ['/status/header_filter/not_modified_length', '404', 'HTTP/1.1 404 Not Found', '0', nil, ''],
  ['/status/header_filter_static', '200', 'HTTP/1.1 200 OK', '27', nil, "abcdefghijklmnopqrstuvwxyz\n"],
  ['/status/header_filter_static', '403', 'HTTP/1.1 403 Forbidden', '27', nil, "abcdefghijklmnopqrstuvwxyz\n"],
  ['/status/header_filter_static', '0', 'HTTP/1.1 200 OK', '27', nil, "abcdefghijklmnopqrstuvwxyz\n"],
  ['/status/header_filter_static', '-5', 'HTTP/1.1 200 OK', '27', nil, "abcdefghijklmnopqrstuvwxyz\n"],
  ['/status/body_filter/ok', '403', 'HTTP/1.1 403 Forbidden', '7', nil, 'blocked'],
  ['/status/body_filter/ok', '200', 'HTTP/1.1 200 OK', '7', nil, 'blocked'],
  ['/status/body_filter/ok', 'raise', 'HTTP/1.1 500 Internal Server Error', '9', nil, 'upstream!'],
  ['/status/body_filter/not_found', nil, 'HTTP/1.1 404 Nothing Here', '9', nil, 'upstream!'],
  ['/status/body_filter/not_found', 'text', 'HTTP/1.1 404 Nothing Here', '9', nil, 'upstream!'],
  ['/status/body_filter_text', nil, 'HTTP/1.1 404 Not Found', '8', nil, 'not here'],
  ['/status/body_filter_text', '403', 'HTTP/1.1 403 Forbidden', '8', nil, 'not here'],
  ['/status/error_page/not_found', nil, 'HTTP/1.1 304 Not Modified', '10', nil, ''],
  ['/status/error_page/not_found', '200', 'HTTP/1.1 200 OK', '10', nil, 'error page'],
  ['/status/error_page/not_found', 'raise', 'HTTP/1.1 500 Internal Server Error', '10', nil, 'error page'],
  ['/status/error_page_body/not_found', nil, 'HTTP/1.1 304 Not Modified', '7', nil, ''],
  ['/status/scgi', nil, 'HTTP/1.1 304 Not Modified', '9', nil, ''],
  ['/status/scgi', '404', 'HTTP/1.1 404 Not Found', '0', nil, ''],
].each do |path, set, expected_line, length, encoding, expected_body|
  t.assert('response framing', "#{path} with #{set ? "the status #{set}" : 'no status'} from the filter") do
    line, fields, body = framing_first(t, 'GET', path, set ? "X-Status: #{set}\r\n" : '')
    t.assert_equal expected_line, line
    t.assert_equal length, fields['content-length']
    t.assert_equal encoding, fields['transfer-encoding']
    t.assert_equal expected_body, body
    t.assert_equal set == 'redirect' ? 'http://localhost/elsewhere' : nil, fields['location']
  end
end

t.assert('response framing', 'a header filter that sets a status in the subrequest of an SSI include') do
  line, fields, body = framing_first(t, 'GET', '/status/subrequest')
  t.assert_equal 'HTTP/1.1 200 OK', line
  t.assert_equal 'chunked', fields['transfer-encoding']
  t.assert_equal 'before middle after', body
end

# A body filter on a response without the body that its Content-Length names:
# the filter sees an empty body, no byte follows the header, and a body that
# the filter sets leaves the length of the whole response unknown. A filter
# that leaves the body as it is leaves the Content-Length as well.
# [method, path, status line, Content-Length, X-Body-Size, body]
[
  ['GET', '/body/add/ok', 'HTTP/1.1 200 OK', '14', '9', 'upstream!ADDED'],
  ['GET', '/body/add/empty', 'HTTP/1.1 200 OK', '5', '0', 'ADDED'],
  ['GET', '/body/add/not_modified_length', 'HTTP/1.1 304 Not Modified', nil, '0', ''],
  ['GET', '/body/read/not_modified_length', 'HTTP/1.1 304 Not Modified', '9', '0', ''],
  ['GET', '/body/add/not_modified', 'HTTP/1.1 304 Not Modified', nil, nil, ''],
  ['GET', '/body/add/no_content_length', 'HTTP/1.1 204 No Content', nil, '0', ''],
  ['GET', '/body/read/no_content_length', 'HTTP/1.1 204 No Content', '0', '0', ''],
  ['GET', '/body/add/no_content', 'HTTP/1.1 204 No Content', nil, nil, ''],
  ['HEAD', '/body/add/ok', 'HTTP/1.1 200 OK', nil, '0', ''],
  ['HEAD', '/body/read/ok', 'HTTP/1.1 200 OK', '9', '0', ''],
  ['HEAD', '/body/add_static', 'HTTP/1.1 200 OK', '32', '27', ''],
  ['GET', '/body/add_static', 'HTTP/1.1 200 OK', '32', '27', "abcdefghijklmnopqrstuvwxyz\nADDED"],
].each do |method, path, expected_line, length, size, expected_body|
  t.assert('response framing', "#{method} #{path}") do
    line, fields, body = framing_first(t, method, path)
    t.assert_equal expected_line, line
    t.assert_equal length, fields['content-length']
    t.assert_equal nil, fields['transfer-encoding']
    t.assert_equal size, fields['x-body-size']
    t.assert_equal expected_body, body
  end
end

# A body filter that answers with another status, or writes text with
# Nginx.rputs, on such a response.
# [path, X-Status, status line, Content-Length, body]
[
  ['/status/body_filter/not_modified_length', '200', 'HTTP/1.1 200 OK', '7', 'blocked'],
  ['/status/body_filter/not_modified_length', 'raise', 'HTTP/1.1 500 Internal Server Error', '0', ''],
  ['/status/body_filter/not_modified_length', 'text', 'HTTP/1.1 304 Not Modified', '9', ''],
  ['/status/body_filter/ok', '204', 'HTTP/1.1 204 No Content', nil, ''],
  ['/status/body_filter/ok', '304', 'HTTP/1.1 304 Not Modified', '7', ''],
  ['/status/body_filter/empty', 'text', 'HTTP/1.1 200 OK', '0', ''],
].each do |path, set, expected_line, length, expected_body|
  t.assert('response framing', "#{path} with the status #{set} from the filter") do
    line, fields, body = framing_first(t, 'GET', path, "X-Status: #{set}\r\n")
    t.assert_equal expected_line, line
    t.assert_equal length, fields['content-length']
    t.assert_equal nil, fields['transfer-encoding']
    t.assert_equal expected_body, body
  end
end

# The body filter keeps the body in memory as it arrives, in a buffer that
# grows with it.
t.assert('response framing', 'a body filter on a body that arrives in many buffers') do
  line, fields, body = framing_first(t, 'GET', '/body/add/long')
  t.assert_equal 'HTTP/1.1 200 OK', line
  t.assert_equal '200005', fields['content-length']
  t.assert_equal '200000', fields['x-body-size']
  t.assert_true body == '0123456789' * 20000 + 'ADDED'
end

# A Content-Length of 200 MB with three bytes of the body, and without the
# body in the response to HEAD: the memory is that of the bytes that came.
['GET', 'HEAD'].each do |method|
  t.assert('response framing', "the memory for a Content-Length of 200 MB without that body, #{method}") do
    payload = "#{method} /body/add/huge HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    out = `ruby ./test/t/cases/_response_framing_client.rb #{payload.unpack('H*')[0]} rss`.chomp
    status, _ms, _hex, kilobytes = out.split(':', 4)
    t.assert_equal 'EOF', status
    t.assert_true kilobytes.to_i < 50000, "#{kilobytes} kB more"
  end
end

# nginx closes the connection after a 500.
t.assert('response framing', '/dropped/raise_after_sleep') do
  status, _ms, raw, _methods = framing_exchange(['GET', '/dropped/raise_after_sleep', ''])
  responses, rest = framing_split(raw, ['GET'])
  line, fields, body = responses[0]
  t.assert_equal 'EOF', status
  t.assert_equal 'HTTP/1.1 500 Internal Server Error', line
  t.assert_equal '10', fields['content-length']
  t.assert_equal 'error page', body
  t.assert_equal '', rest
end

# Text of Nginx.rputs that is not in the response does not count in its
# length. [path, status line, body]
[
  ['/dropped/rack', 'HTTP/1.1 401 Unauthorized', 'error page'],
  ['/dropped/content', 'HTTP/1.1 403 Forbidden', 'error page'],
  ['/dropped/access', 'HTTP/1.1 403 Forbidden', 'error page'],
  ['/dropped/declined', 'HTTP/1.1 403 Forbidden', 'error page'],
  ['/dropped/redirect', 'HTTP/1.1 200 OK', 'target'],
  ['/dropped/header_filter', 'HTTP/1.1 200 OK', "abcdefghijklmnopqrstuvwxyz\n"],
  ['/kept/declined', 'HTTP/1.1 200 OK', 'one two'],
  ['/kept/declined_filtered', 'HTTP/1.1 200 OK', 'one two!'],
  ['/kept/status_between', 'HTTP/1.1 200 OK', 'one two!'],
  ['/kept/header_filter_filtered', 'HTTP/1.1 200 OK', 'one two!'],
  ['/kept/header_filter_raise', 'HTTP/1.1 500 Internal Server Error', 'one!'],
  ['/kept/set', 'HTTP/1.1 200 OK', 'one two'],
  ['/kept/header_filter', 'HTTP/1.1 200 OK', 'one two'],
].each do |path, expected_line, expected_body|
  t.assert('response framing', path) do
    line, fields, body = framing_first(t, 'GET', path)
    t.assert_equal expected_line, line
    t.assert_equal expected_body.bytesize.to_s, fields['content-length']
    t.assert_equal expected_body, body
  end
end

['/dropped/listing_declined/', '/dropped/listing_set/', '/dropped/listing_set_sub_request/'].each do |path|
  t.assert('response framing', path) do
    line, fields, body = framing_first(t, 'GET', path)
    t.assert_equal 'HTTP/1.1 200 OK', line
    t.assert_equal nil, fields['content-length']
    t.assert_equal 'chunked', fields['transfer-encoding']
    t.assert_true body.include?('</html>')
  end
end

# A body filter on a response without a length: the header filters of nginx
# run once for the response, not for each piece of its body.
t.assert('response framing', 'a response without a length in pieces through a body filter') do
  log = File.join(ENV['NGINX_INSTALL_DIR'], 'logs', 'error.log')
  count = "grep -c 'http script copy: \"header filters of ' #{log}"
  before = `#{count}`.to_i
  line, fields, body = framing_first(t, 'GET', '/passes/pieces')
  t.assert_equal 'HTTP/1.1 200 OK', line
  t.assert_equal 'chunked', fields['transfer-encoding']
  t.assert_equal 'header filters of /passes/pieces', fields['x-pass']
  t.assert_equal 'piece' * 20, body
  t.assert_equal 1, `#{count}`.to_i - before
end

# An upstream that ends before its Content-Length: the body filter does not
# get the whole body and has not sent the header, so the client gets no
# response, and the connection closes when the upstream has ended, not after
# send_timeout (20 seconds). In an SSI include, the page goes on without it.
def framing_no_response(t, path)
  status, ms, raw, _methods = framing_exchange(['GET', path, ''])
  t.assert_equal 'EOF', status
  t.assert_equal '', raw
  t.assert_true ms < 10000, "#{ms} ms"
end

def framing_page_without_include(t, path)
  status, ms, raw, methods = framing_exchange(['GET', path, ''])
  responses, rest = framing_split(raw, methods)
  t.assert_equal 'EOF', status
  t.assert_equal 'HTTP/1.1 200 OK', responses[0][0]
  t.assert_equal 'before  after', responses[0][2]
  t.assert_equal 'next response', responses[1][2]
  t.assert_equal '', rest
  t.assert_true ms < 10000, "#{ms} ms"
end

['/short/buffered/short', '/short/unbuffered/short'].each do |path|
  t.assert('response framing', "#{path}, a body that ends early") { framing_no_response(t, path) }
end

t.assert('response framing', 'an SSI include whose body ends early') do
  framing_page_without_include(t, '/short/include')
end

# The same for a FastCGI server that closes the connection in the middle of
# the response, and for one that ends the response too early.
FRAMING_FASTCGI = ['/short/fastcgi/plain', '/short/fastcgi/unbuffered', '/short/fastcgi/keep_conn',
                   '/short/fastcgi/keep_conn_unbuffered']

['fastcgi_cut', 'fastcgi_short'].each do |answer|
  FRAMING_FASTCGI.each do |path|
    t.assert('response framing', "#{path}, a body that ends early: #{answer}") do
      framing_no_response(t, "#{path}?answer=#{answer}")
    end
  end

  t.assert('response framing', "an SSI include of a FastCGI server whose body ends early: #{answer}") do
    framing_page_without_include(t, "/short/include_fastcgi?answer=#{answer}")
  end
end

# nginx keeps such a response in its cache when the FastCGI server has ended
# it. The upstream would answer the second request with the whole body.
t.assert('response framing', 'a body that ends early from the cache of a FastCGI server') do
  _status, _ms, raw, _methods = framing_exchange(['GET', '/short/fastcgi_fill_cache', ''])
  t.assert_equal '100', framing_field(raw, 'content-length')
  framing_no_response(t, '/short/fastcgi/cache?answer=fastcgi')
end

# A response of a FastCGI server that has its whole body, or none: to a HEAD
# request, some servers send the header alone, and some the body as well.
FRAMING_FASTCGI.each do |path|
  t.assert('response framing', "#{path}, a whole body, and responses without one") do
    line, fields, body = framing_first(t, 'GET', "#{path}?answer=fastcgi")
    t.assert_equal ['HTTP/1.1 200 OK', '8', 'replaced'], [line, fields['content-length'], body]
    ['fastcgi', 'fastcgi_header'].each do |answer|
      line, _fields, body = framing_first(t, 'HEAD', "#{path}?answer=#{answer}")
      t.assert_equal ['HTTP/1.1 200 OK', ''], [line, body]
    end
    line, _fields, body = framing_first(t, 'GET', "#{path}?answer=fastcgi_not_modified")
    t.assert_equal ['HTTP/1.1 304 Not Modified', ''], [line, body]
  end
end

# An upstream that nginx asks with HEAD for a GET of the client (proxy_method):
# the response has no body, and the client gets the one of the body filter.
['/head/buffered', '/head/unbuffered'].each do |path|
  [['ok', 'HTTP/1.1 200 OK'], ['long', 'HTTP/1.1 200 OK'], ['not_found', 'HTTP/1.1 404 Nothing Here']].each do |answer, expected|
    t.assert('response framing', "#{path}/#{answer}, a HEAD to the upstream for the GET of the client") do
      line, fields, body = framing_first(t, 'GET', "#{path}/#{answer}")
      t.assert_equal [expected, '8', 'replaced'], [line, fields['content-length'], body]
    end
  end
end

# A range past the end of a file through a header filter alone: nginx answers
# 416, with the size of the file, as it does without the filter, and the
# filter runs for that response too.
t.assert('response framing', 'a range past the end through a header filter alone') do
  line, fields, body = framing_first(t, 'GET', '/range/header_filter', "Range: bytes=900-\r\n")
  t.assert_equal 'HTTP/1.1 416 Requested Range Not Satisfiable', line
  t.assert_equal 'bytes */27', fields['content-range']
  t.assert_equal 'ran', fields['x-header-filter']
  t.assert_true body.include?('416 Requested Range Not Satisfiable')
end

# The end of a response of an upstream that has a body filter and that a later
# filter of nginx sends in chunks: one last chunk, also when the upstream ends
# the response after its body (the FastCGI server) and when the addition
# filter adds a part to it.
# [path, headers, body; nil for a body in the gzip format]
[
  ['/last/gzip/typed', "Accept-Encoding: gzip\r\n", nil],
  ['/last/gunzip/gzipped', '', 'upstream!'],
  ['/last/charset/typed', '', 'upstream!!'],
  ['/last/ssi/typed', '', 'upstream!!'],
  ['/last/sub/typed', '', 'UPstream!!'],
  ['/last/addition/typed', '', '[part]upstream!![part]'],
  ['/last/after_text/typed', "Accept-Encoding: gzip\r\n", nil],
  ['/last/fastcgi/gzip', "Accept-Encoding: gzip\r\n", nil],
  ['/last/fastcgi/addition', '', 'upstream!![part]'],
].each do |path, headers, expected_body|
  t.assert('response framing', "the last chunk of #{path}") do
    [framing_first(t, 'GET', path, headers), framing_next_through_front(t, path, headers)].each do |line, fields, body|
      t.assert_equal 'HTTP/1.1 200 OK', line
      t.assert_equal 'chunked', fields['transfer-encoding']
      if expected_body
        t.assert_equal expected_body, body
      else
        t.assert_equal 'gzip', fields['content-encoding']
        t.assert_equal '1f8b', body.unpack('H4')[0]
      end
    end
  end
end

t.assert('response framing', 'a FastCGI server that ends the response after its body') do
  [framing_first(t, 'GET', '/last/fastcgi/plain'), framing_next_through_front(t, '/last/fastcgi/plain')].each do |line, fields, body|
    t.assert_equal 'HTTP/1.1 200 OK', line
    t.assert_equal '10', fields['content-length']
    t.assert_equal 'upstream!!', body
  end
end

# The dav module sends the header of the response to a PUT and no body, for
# which a body filter would run: the header goes out at once.
t.assert('response framing', 'PUT through a body filter') do
  framing_first(t, 'DELETE', '/dav/file')
  [['/dav/file', 'HTTP/1.1 201 Created', nil], ['/dav/file', 'HTTP/1.1 204 No Content', nil],
   ['/dav/both/file', 'HTTP/1.1 204 No Content', 'ran']].each do |path, expected_line, header_filter|
    line, fields, body = framing_first(t, 'PUT', path, "Content-Length: 4\r\n", 'text')
    t.assert_equal expected_line, line
    t.assert_equal header_filter, fields['x-header-filter']
    t.assert_equal '', body
  end
  line, _fields, body = framing_next_through_front(t, '/dav/file', "Content-Length: 5\r\n", 'PUT', 'other')
  t.assert_equal 'HTTP/1.1 204 No Content', line
  t.assert_equal '', body
  _line, _fields, body = framing_first(t, 'GET', '/dav/file')
  t.assert_equal 'other!', body
  line, _fields, _body = framing_first(t, 'DELETE', '/dav/file')
  t.assert_equal 'HTTP/1.1 204 No Content', line
end

# After a 101, nginx passes the bytes of the client and of the upstream
# between the two connections: the header goes out first, also through a body
# filter and with a Content-Length, and the body filter does not run.
FRAMING_UPGRADE = "Connection: upgrade\r\nUpgrade: x\r\n"

[
  ['/status/header_filter/switch', nil],
  ['/status/header_filter/switch_length', nil],
  ['/body/add/switch', nil],
  ['/body/add/switch_length', nil],
  ['/status/body_filter/switch_length', nil],
  ['/switch/both/switch', 'ran'],
  ['/switch/both/switch_length', 'ran'],
].each do |path, header_filter|
  t.assert('response framing', "#{path}, a 101 of the upstream") do
    status, _ms, raw, _methods = framing_exchange(['GET', path, FRAMING_UPGRADE])
    head, after = raw.split("\r\n\r\n", 2)
    t.assert_equal 'EOF', status
    t.assert_equal 'HTTP/1.1 101 Switching Protocols', head.to_s.split("\r\n")[0]
    t.assert_equal header_filter, framing_field(head, 'x-header-filter')
    t.assert_equal nil, framing_field(head, 'x-body-size')
    t.assert_equal "0\r\n\r\ngot GET /next HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", after

    first = framing_next_through_front(t, path, "Upgrade: x\r\n", 'GET', '', false)
    t.assert_equal 'HTTP/1.1 101 Switching Protocols', first[0]
  end
end

# A header filter that sets another status in place of the 101: the response
# with that status is complete, the connection closes after it, and nothing of
# the upstream follows. A value below 200 is no status of a response.
[
  ['/status/header_filter/switch', '403', 'HTTP/1.1 403 Forbidden'],
  ['/status/header_filter/switch', '200', 'HTTP/1.1 200 OK'],
  ['/status/header_filter/switch', '204', 'HTTP/1.1 204 No Content'],
  ['/status/header_filter/switch', 'redirect', 'HTTP/1.1 302 Moved Temporarily'],
  ['/status/header_filter/switch_length', '403', 'HTTP/1.1 403 Forbidden'],
  ['/switch/both/switch', '403', 'HTTP/1.1 403 Forbidden'],
  ['/switch/both/switch_length', '403', 'HTTP/1.1 403 Forbidden'],
].each do |path, set, expected_line|
  t.assert('response framing', "#{path} with the status #{set} from the header filter") do
    status, _ms, raw, _methods = framing_exchange(['GET', path, "#{FRAMING_UPGRADE}X-Status: #{set}\r\n"])
    responses, rest = framing_split(raw, ['GET'])
    line, fields, body = responses[0]
    t.assert_equal 'EOF', status
    t.assert_equal expected_line, line
    t.assert_equal set == '204' ? nil : '0', fields['content-length']
    t.assert_equal nil, fields['transfer-encoding']
    t.assert_equal 'close', fields['connection']
    t.assert_equal set == 'redirect' ? 'http://localhost/elsewhere' : nil, fields['location']
    t.assert_equal '', body
    t.assert_equal '', rest

    first = framing_next_through_front(t, path, "Upgrade: x\r\nX-Status: #{set}\r\n", 'GET', '', false)
    t.assert_equal expected_line, first[0]
    t.assert_equal '', first[2]
  end
end

# A header filter that sends the request to another location in place of the
# 101: the client gets the response of that location with its own status line,
# and the connection closes after it, as after a status of the filter.
[
  ['/status/target/return', '', 'HTTP/1.1 200 OK', 'target'],
  ['/status/target/denied', '', 'HTTP/1.1 403 Forbidden', 'denied'],
  ['/status/target/handler', '', 'HTTP/1.1 200 OK', 'target'],
  ['/status/target/upstream', '', 'HTTP/1.1 200 OK', 'upstream!'],
  ['/status/target/denied', "X-Status: 0\r\n", 'HTTP/1.1 403 Forbidden', 'denied'],
].each do |target, set, expected_line, expected_body|
  ['/status/header_filter/switch', '/status/header_filter/switch_length'].each do |path|
    t.assert('response framing', "#{path} with a redirect to #{target}#{' after Nginx::OK' unless set.empty?}") do
      headers = "#{set}X-Target: #{target}\r\n"
      status, _ms, raw, _methods = framing_exchange(['GET', path, FRAMING_UPGRADE + headers])
      responses, rest = framing_split(raw, ['GET'])
      line, fields, body = responses[0]
      t.assert_equal 'EOF', status
      t.assert_equal expected_line, line
      t.assert_equal expected_body.bytesize.to_s, fields['content-length']
      t.assert_equal 'close', fields['connection']
      t.assert_equal expected_body, body
      t.assert_equal '', rest

      first = framing_next_through_front(t, path, "Upgrade: x\r\n" + headers, 'GET', '', false)
      t.assert_equal expected_line, first[0]
      t.assert_equal expected_body, first[2]
    end
  end
end

# A value below 200 before the redirect is no status, and the status line of a
# response without a body does not stay for the one of the other location.
['no_content', 'not_modified', 'not_modified_length'].each do |from|
  ['', "X-Status: 0\r\n", "X-Status: -5\r\n"].each do |set|
    t.assert('response framing', "a redirect in place of /#{from}#{", after #{set.strip}" unless set.empty?}") do
      line, fields, body = framing_first(t, 'GET', "/status/header_filter/#{from}", "#{set}X-Target: /status/target/return\r\n")
      t.assert_equal 'HTTP/1.1 200 OK', line
      t.assert_equal '6', fields['content-length']
      t.assert_equal 'target', body
    end
  end
end

t.assert('response framing', 'an exception in the header filter for a 101') do
  headers = "X-Status: raise\r\n"
  status, _ms, raw, _methods = framing_exchange(['GET', '/status/header_filter/switch', FRAMING_UPGRADE + headers])
  responses, rest = framing_split(raw, ['GET'])
  t.assert_equal 'EOF', status
  t.assert_equal 'HTTP/1.1 500 Internal Server Error', responses[0][0]
  t.assert_equal 'close', responses[0][1]['connection']
  t.assert_equal '', rest
  t.assert_false raw.include?('got GET')

  first = framing_next_through_front(t, '/status/header_filter/switch', "Upgrade: x\r\n" + headers, 'GET', '', false)
  t.assert_equal 'HTTP/1.1 500 Internal Server Error', first[0]
end

['0', '101', '-5'].each do |set|
  t.assert('response framing', "a 101 with the value #{set} from the header filter") do
    _status, _ms, raw, _methods = framing_exchange(['GET', '/status/header_filter/switch', "#{FRAMING_UPGRADE}X-Status: #{set}\r\n"])
    head, after = raw.split("\r\n\r\n", 2)
    t.assert_equal 'HTTP/1.1 101 Switching Protocols', head.to_s.split("\r\n")[0]
    t.assert_true after.to_s.start_with?("0\r\n\r\ngot GET /next")
  end
end

# The same for the 200 to CONNECT, with an nginx that has tunnel_pass.
if File.exist?(File.join(ENV['NGINX_INSTALL_DIR'], 'conf', 'conf.d', '131-response-framing-tunnel.conf'))
  [[nil, 'HTTP/1.1 200 OK', "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nupstream!"],
   ['X-Status: 403', 'HTTP/1.1 403 Forbidden', ''],
   ['X-Target: /target/denied', 'HTTP/1.1 403 Forbidden', 'denied']].each do |set, expected_line, expected_after|
    t.assert('response framing', "CONNECT with #{set || 'no status'} for the header filter") do
      payload = "CONNECT localhost:443 HTTP/1.1\r\nHost: localhost:443\r\n#{"#{set}\r\n" if set}\r\n" \
                "GET /ok HTTP/1.1\r\nHost: localhost\r\n\r\n"
      out = `ruby ./test/t/cases/_response_framing_client.rb #{payload.unpack('H*')[0]} tunnel`.chomp
      status, _ms, hex = out.split(':', 3)
      head, after = [hex.to_s].pack('H*').split("\r\n\r\n", 2)
      t.assert_equal 'EOF', status
      t.assert_equal expected_line, head.to_s.split("\r\n")[0]
      t.assert_equal expected_after, after
      t.assert_equal set ? expected_after.bytesize.to_s : nil, framing_field(head, 'content-length')
      t.assert_true set.nil? || framing_field(head, 'connection') == 'close'
    end
  end
end

# The slice module asks the upstream for a response in parts, each further one
# in a subrequest. The body filter runs once, on the whole body, and the
# header goes out before the body.
['/slice/letters', '/slice_unbuffered/letters', '/slice_cached/letters', '/slice_cached/letters',
 '/slice_one/letters'].each do |path|
  t.assert('response framing', "#{path}, a response in parts through a body filter") do
    ['', "Range: bytes=3-5\r\n", "Range: bytes=-3\r\n"].each do |headers|
      [framing_first(t, 'GET', path, headers), framing_next_through_front(t, path, headers)].each do |line, fields, body|
        t.assert_equal 'HTTP/1.1 200 OK', line
        t.assert_equal FRAMING_UPPER.bytesize.to_s, fields['content-length']
        t.assert_equal nil, fields['content-range']
        t.assert_equal nil, fields['accept-ranges']
        t.assert_equal FRAMING_UPPER, body
      end
    end
  end
end

t.assert('response framing', 'a response in parts through both output filters and gzip') do
  line, fields, body = framing_first(t, 'GET', '/slice_both/letters')
  t.assert_equal 'HTTP/1.1 200 OK', line
  t.assert_equal 'ran', fields['x-header-filter']
  t.assert_equal FRAMING_UPPER, body
  _line, fields, body = framing_first(t, 'GET', '/slice_both/letters', "Accept-Encoding: gzip\r\n")
  t.assert_equal 'gzip', fields['content-encoding']
  t.assert_equal '1f8b', body.unpack('H4')[0]
end

# The parts before the range are not there for the body filter, which needs
# the whole body: the range is refused, as nginx refuses one past the end.
t.assert('response framing', 'a range after the first part of a response in parts through a body filter') do
  ["Range: bytes=12-\r\n", "Range: bytes=25-25\r\n"].each do |headers|
    [framing_first(t, 'GET', '/slice/letters', headers), framing_next_through_front(t, '/slice/letters', headers)].each do |line, fields, _body|
      t.assert_equal 'HTTP/1.1 416 Requested Range Not Satisfiable', line
      t.assert_equal 'bytes */27', fields['content-range']
    end
  end
  line, _fields, _body = framing_first(t, 'HEAD', '/slice/letters', "Range: bytes=12-\r\n")
  t.assert_equal 'HTTP/1.1 416 Requested Range Not Satisfiable', line
  # an access handler that removes the header
  line, _fields, body = framing_first(t, 'GET', '/slice_without_range/letters', "Range: bytes=12-\r\n")
  t.assert_equal 'HTTP/1.1 200 OK', line
  t.assert_equal FRAMING_UPPER, body
end

t.assert('response framing', 'a range of a response in parts through a header filter alone') do
  line, fields, body = framing_first(t, 'GET', '/slice_header_filter/letters', "Range: bytes=8-21\r\n")
  t.assert_equal 'HTTP/1.1 206 Partial Content', line
  t.assert_equal 'bytes 8-21/27', fields['content-range']
  t.assert_equal 'ran', fields['x-header-filter']
  t.assert_equal 'ijklmnopqrstuv', body
end

# No body, and no length that the body filter would change.
t.assert('response framing', 'a response in parts without a body through a body filter') do
  [framing_first(t, 'HEAD', '/slice/letters'), framing_next_through_front(t, '/slice/letters', '', 'HEAD')].each do |line, fields, _body|
    t.assert_equal 'HTTP/1.1 200 OK', line
    t.assert_equal nil, fields['content-length']
    t.assert_equal nil, fields['transfer-encoding']
  end
  ['/slice/letters', '/slice_both/letters', '/slice_one/letters'].each do |path|
    line, _fields, _body = framing_first(t, 'GET', path, "If-None-Match: *\r\n")
    t.assert_equal 'HTTP/1.1 304 Not Modified', line
  end
end

t.assert('response framing', 'parts that arrive in pieces') do
  line, _fields, body = framing_first(t, 'GET', '/slice_parts/parts')
  t.assert_equal 'HTTP/1.1 200 OK', line
  t.assert_equal '0123456789ABCDEFGHIJABCDEFGHIJ!', body
end

# A part that does not come, or not to its end: the body filter does not get
# the whole body, and the connection closes without a response.
['/slice_parts/parts_short', '/slice_parts/parts_less', '/slice_parts/parts_error'].each do |path|
  t.assert('response framing', "#{path}, a response in parts without one of them") do
    status, ms, raw, _methods = framing_exchange(['GET', path, ''])
    t.assert_true ['EOF', 'RESET'].include?(status), status
    t.assert_equal '', raw
    t.assert_true ms < 10000, "#{ms} ms"
  end
end

# A part that is longer than its range is not the one that nginx asked for: the
# connection closes without a response.
['/slice_parts/parts_long_first', '/slice_parts/parts_long_second', '/slice_parts/gzip/parts_long_first',
 '/slice_parts/unbuffered/parts_long_first'].each do |path|
  t.assert('response framing', "#{path}, a part that is longer than its range") do
    status, _ms, raw, _methods = framing_exchange(['GET', path, "Accept-Encoding: gzip\r\n"])
    t.assert_true ['EOF', 'RESET'].include?(status), status
    t.assert_equal '', raw
    first = framing_next_through_front(t, path, "Accept-Encoding: gzip\r\n", 'GET', '', false)
    t.assert_equal 'HTTP/1.1 502 Bad Gateway', first[0]
  end
end

# A part for which nginx goes to another location: the response of that
# location is no part of the body, and nothing of it reaches the client, whose
# response has not begun. The next request through the proxy gets its own.
['/slice_elsewhere/parts_close', '/slice_elsewhere/parts_not_found', '/slice_elsewhere/parts_error',
 '/slice_elsewhere/parts_accel', '/slice_elsewhere/parts_accel_filtered',
 '/slice_elsewhere/redirect/parts', '/slice_elsewhere/redirect_filtered/parts'].each do |path|
  t.assert('response framing', "#{path}, a part that comes from another location") do
    status, _ms, raw, _methods = framing_exchange(['GET', path, ''])
    t.assert_true ['EOF', 'RESET'].include?(status), status
    t.assert_equal '', raw
    first = framing_next_through_front(t, path, '', 'GET', '', false)
    t.assert_equal 'HTTP/1.1 502 Bad Gateway', first[0]
  end
end

# The response to the first part is that of the request, and error_page applies
# to it.
t.assert('response framing', 'an error_page for the first part') do
  line, _fields, body = framing_first(t, 'GET', '/slice_elsewhere/parts_none')
  t.assert_equal 'HTTP/1.1 502 Bad Gateway', line
  t.assert_equal 'the page of another location', body
end

# The first part gives way to another location as well: its response is a whole
# body, and the body filter of that location runs on it.
t.assert('response framing', 'a page in place of a response in parts') do
  line, fields, body = framing_first(t, 'GET', '/slice_elsewhere/redirect_first/letters')
  t.assert_equal 'HTTP/1.1 200 OK', line
  t.assert_equal nil, fields['transfer-encoding']
  t.assert_equal 'THE PAGE OF ANOTHER LOCATION!', body
end

# The Content-Range of each part has the length of the whole body.
FRAMING_PARTS = '0123456789ABCDEFGHIJABCDE!'

t.assert('response framing', 'parts of a body that keeps its length') do
  ['/slice_parts/parts_length/25/25', '/slice_parts/unbuffered/parts_length/25/25'].each do |path|
    line, fields, body = framing_first(t, 'GET', path)
    t.assert_equal 'HTTP/1.1 200 OK', line
    t.assert_equal FRAMING_PARTS.bytesize.to_s, fields['content-length']
    t.assert_equal FRAMING_PARTS, body
  end
end

# A body whose length is another one when nginx asks for the second part: the
# parts are not those of one body, and the connection closes without a
# response.
['/slice_parts/parts_length/25/26', '/slice_parts/parts_length/25/75', '/slice_parts/parts_length/30/75',
 '/slice_parts/unbuffered/parts_length/25/75', '/slice_parts/gzip/parts_length/25/75',
 '/slice_parts/parts_length/75/25', '/slice_parts/parts_length/30/15', '/slice_parts/parts_length/30/10',
 '/slice_parts/parts_length/25/none'].each do |path|
  t.assert('response framing', "#{path}, parts of a body whose length changes") do
    status, _ms, raw, _methods = framing_exchange(['GET', path, "Accept-Encoding: gzip\r\n"])
    t.assert_true ['EOF', 'RESET'].include?(status), status
    t.assert_equal '', raw
    first = framing_next_through_front(t, path, "Accept-Encoding: gzip\r\n", 'GET', '', false)
    t.assert_equal 'HTTP/1.1 502 Bad Gateway', first[0]
  end
end

# The same when the first part comes from the cache: it has the length that
# the body had when nginx stored it.
t.assert('response framing', 'a first part from the cache, with the other parts of a longer body') do
  ['/slice_parts/cached/parts_length/25/25', '/slice_parts/cached/parts_length/75/25'].each do |path|
    line, _fields, body = framing_first(t, 'GET', path)
    t.assert_equal 'HTTP/1.1 200 OK', line
    t.assert_equal FRAMING_PARTS, body
  end
  status, _ms, raw, _methods = framing_exchange(['GET', '/slice_parts/cached/parts_length/75/75', ''])
  t.assert_true ['EOF', 'RESET'].include?(status), status
  t.assert_equal '', raw
  line, _fields, body = framing_first(t, 'GET', '/slice_parts/cached/parts_length/25/25')
  t.assert_equal 'HTTP/1.1 200 OK', line
  t.assert_equal FRAMING_PARTS, body
end

t.report
