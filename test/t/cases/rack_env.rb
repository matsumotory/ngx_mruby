t = SimpleTest.new "ngx_mruby test: the env of a Rack application (test/conf/conf.d/146-rack-env.conf)"

# The body of the response to a request with these header lines and this body.
def rack_env(method, path, headers = [], body = '', port = 18355)
  _, raw = tcp_client(port, (["#{method} #{path} HTTP/1.1", 'Host: localhost', 'Connection: close'] + headers).join("\r\n") + "\r\n\r\n" + body)
  head, rest = raw.split("\r\n\r\n", 2)
  # a chunked response of one chunk
  rest = rest.to_s.split("\r\n")[1] if head.to_s.downcase.include?("\r\ntransfer-encoding: chunked")
  "#{head.to_s.split("\r\n")[0].to_s.split(' ')[1]} #{rest}"
end

LENGTH_3 = ['Content-Length: 3']
CHUNKED = ['Transfer-Encoding: chunked']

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
    message = '200 RuntimeError: rack.input: nginx has not read the request body (mruby_enable_read_request_body on)'
    t.assert_equal message, rack_env(method, '/unread', LENGTH_3, 'a=1')
    t.assert_equal message, rack_env(method, '/unread', CHUNKED, "3\r\na=1\r\n0\r\n\r\n")
  end
end

t.assert('Rack env', 'the headers of one name are one value') do
  t.assert_equal '200 "a, b, c" "x=1; y=2" nil ""',
                 rack_env('GET', '/env', ['X-Role: a', 'Cookie: x=1', 'x-role: b', 'Cookie: y=2', 'X-Role: c'])
  t.assert_equal '200 "a" "x=1" nil ""', rack_env('GET', '/env', ['X-Role: a', 'Cookie: x=1'])
  t.assert_equal '200 "a, c, b"', rack_env('GET', '/env', ['X-Role: a', 'X_Role: c', 'X-Role: b'], '', 18356)
end

t.report
