t = SimpleTest.new "ngx_mruby test: the env of a Rack application (test/conf/conf.d/146-rack-env.conf)"

# The body of the response to a request with these header lines and this body.
# later arrives after the headers.
def rack_env(method, path, headers = [], body = '', port = 18355, later = nil)
  _, raw = tcp_client(port, (["#{method} #{path} HTTP/1.1", 'Host: localhost', 'Connection: close'] + headers).join("\r\n") + "\r\n\r\n" + body, later)
  head, rest = raw.split("\r\n\r\n", 2)
  # a chunked response of one chunk
  rest = rest.to_s.split("\r\n")[1] if head.to_s.downcase.include?("\r\ntransfer-encoding: chunked")
  "#{head.to_s.split("\r\n")[0].to_s.split(' ')[1]} #{rest}"
end

# The body of the response to a request over HTTP/2 without a Content-Length.
# The request ends with its headers when body is nil. keepalive_requests 1 of
# the server makes nginx close the connection after the response.
def http2_frame(type, flags, stream, payload)
  [payload.length].pack("N")[1, 3] + [type, flags, stream].pack("CCN") + payload
end

def rack_env_http2(method, path, body = nil)
  # header fields without indexing (RFC 7541, 6.2.2), whose names are in the
  # static table: 2 is :method, 4 is :path and 1 is :authority; 0x86 is
  # ":scheme: http"
  fields = "\x02" + [method.length].pack("C") + method + "\x04" + [path.length].pack("C") + path +
           "\x86\x01\x09localhost"
  request = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + http2_frame(4, 0, 0, "") + http2_frame(1, body ? 4 : 5, 1, fields)
  request += http2_frame(0, 1, 1, body) if body
  _, raw = tcp_client(18355, request)

  response = ""
  while raw.length >= 9
    length = ("\0" + raw[0, 3]).unpack("N")[0]
    type, _, stream = raw[3, 6].unpack("CCN")
    response += raw[9, length] if type == 0 && stream == 1
    raw = raw[(9 + length)..-1].to_s
  end
  response
end

LENGTH_3 = ['Content-Length: 3']
CHUNKED = ['Transfer-Encoding: chunked']
UNREAD = 'RuntimeError: rack.input: nginx has not read the request body (mruby_enable_read_request_body on)'

t.assert('Rack env', 'rack.input has the body of any method') do
  %w[POST PUT PATCH DELETE GET].each do |method|
    t.assert_equal '200 nil nil "3" "a=1"', rack_env(method, '/env', LENGTH_3, 'a=1')
    t.assert_equal '200 nil nil nil "a=1"', rack_env(method, '/env', CHUNKED, "3\r\na=1\r\n0\r\n\r\n")
  end
end

t.assert('Rack env', 'rack.input of a request without a body is empty') do
  %w[POST PUT PATCH DELETE GET].each do |method|
    t.assert_equal '200 nil nil nil ""', rack_env(method, '/env')
    t.assert_equal '200 nil nil "0" ""', rack_env(method, '/env', ['Content-Length: 0'])
    t.assert_equal '200 nil nil nil ""', rack_env(method, '/env', CHUNKED, "0\r\n\r\n")
    t.assert_equal '200 ""', rack_env(method, '/unread')
  end
end

t.assert('Rack env', 'rack.input raises for a body that nginx keeps in a file') do
  %w[POST PUT PATCH DELETE GET].each do |method|
    t.assert_equal '200 "12345678"', rack_env(method, '/file', ['Content-Length: 8'], '12345678')
    t.assert_equal '200 RuntimeError: rack.input: the request body is larger than client_body_buffer_size, and nginx keeps it in a file',
                   rack_env(method, '/file', ['Content-Length: 2000'], 'a' * 2000)
    t.assert_equal '200 length=2000', rack_env(method, '/ignored', ['Content-Length: 2000'], 'a' * 2000)
  end
end

t.assert('Rack env', 'rack.input raises for a body that nginx has not read') do
  %w[POST PUT PATCH DELETE GET].each do |method|
    t.assert_equal "200 #{UNREAD}", rack_env(method, '/unread', LENGTH_3, 'a=1')
    t.assert_equal "200 #{UNREAD}", rack_env(method, '/unread', CHUNKED, "3\r\na=1\r\n0\r\n\r\n")
  end
end

t.assert('Rack env', 'rack.input over HTTP/2, where a request without a body does not say so in a header') do
  %w[POST PUT PATCH DELETE GET].each do |method|
    t.assert_equal 'nil nil nil "a=1"', rack_env_http2(method, '/env', 'a=1')
    t.assert_equal 'nil nil nil ""', rack_env_http2(method, '/env')
    t.assert_equal '""', rack_env_http2(method, '/unread')
    t.assert_equal UNREAD, rack_env_http2(method, '/unread', 'a=1')
  end
end

t.assert('Rack env', 'rack.input over HTTP/3, where a request without a body does not say so in a header') do
  %w[POST PUT PATCH DELETE GET].each do |method|
    t.assert_equal 'nil nil nil "a=1"', HttpVersions.request('3', 18355, '/env', method: method, body: 'a=1').body
    t.assert_equal 'nil nil nil ""', HttpVersions.request('3', 18355, '/env', method: method).body
    t.assert_equal '""', HttpVersions.request('3', 18355, '/unread', method: method).body
    t.assert_equal UNREAD, HttpVersions.request('3', 18355, '/unread', method: method, body: 'a=1').body
  end
end

t.assert('Rack env', 'rack.input is empty in the subrequest of auth_request') do
  %w[POST GET].each do |method|
    t.assert_equal '200 ""', rack_env(method, '/auth_request', LENGTH_3, 'a=1')
    t.assert_equal '200 ""', rack_env(method, '/auth_request', CHUNKED, "3\r\na=1\r\n0\r\n\r\n")
    t.assert_equal '200 ""', rack_env(method, '/auth_request')
    t.assert_equal '200 "" "a=1"', rack_env(method, '/auth_request_body', LENGTH_3, 'a=1')
    t.assert_equal '200 "" "a=1"', rack_env(method, '/auth_request_body', CHUNKED, "3\r\na=1\r\n0\r\n\r\n")
  end
end

t.assert('Rack env', 'rack.input raises for a body of which nginx has read a part only') do
  t.assert_equal '200 "a=1"', rack_env('POST', '/too_large', LENGTH_3, 'a=1')
  t.assert_equal "200 #{UNREAD}", rack_env('POST', '/too_large', CHUNKED, "3\r\na=1\r\n7d0\r\n#{'a' * 2000}\r\n0\r\n\r\n")
end

t.assert('Rack env', 'rack.input raises for a body that nginx has discarded or passed on') do
  t.assert_equal "200 #{UNREAD}", rack_env('GET', '/discarded', LENGTH_3, 'a=1')
  t.assert_equal '200 ""', rack_env('GET', '/discarded')
  t.assert_equal "200 #{UNREAD}", rack_env('POST', '/passed_on', LENGTH_3, '', 18355, 'a=1')
end

t.assert('Rack env', 'the headers of one name are one value') do
  t.assert_equal '200 "a, b, c" "x=1; y=2" nil ""',
                 rack_env('GET', '/env', ['X-Role: a', 'Cookie: x=1', 'x-role: b', 'Cookie: y=2', 'X-Role: c'])
  t.assert_equal '200 "a" "x=1" nil ""', rack_env('GET', '/env', ['X-Role: a', 'Cookie: x=1'])
  t.assert_equal '200 "a, b, c"', rack_env('GET', '/env', ['X-Role: a', 'X_Role: c', 'X-Role: b'], '', 18356)
end

t.report
