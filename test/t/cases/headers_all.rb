t = SimpleTest.new "ngx_mruby test: Hashes of several headers of one name (test/conf/conf.d/146-rack-env.conf)"

def headers_all(port, *lines)
  _, raw = tcp_client(port, (['GET /all HTTP/1.0'] + lines).join("\r\n") + "\r\n\r\n")
  raw.split("\r\n\r\n", 2)[1]
end

RESPONSE_HEADERS = '{"Set-Cookie" => ["a=1", "b=2"], "X-One" => "1"}'

t.assert('headers all', 'the values of the headers of one name are an Array, under the first name') do
  t.assert_equal %([{"Host" => "localhost", "X-Role" => ["a", "b", "c"], "x-one" => "1", "Cookie" => ["x=1", "y=2"]}, #{RESPONSE_HEADERS}]),
                 headers_all(18355, 'Host: localhost', 'X-Role: a', 'x-one: 1', 'Cookie: x=1', 'x-role: b', 'Cookie: y=2', 'X-ROLE: c')
end

t.assert('headers all', 'a header that the request has once is a String') do
  t.assert_equal %([{"Host" => "localhost", "X-Role" => "a"}, #{RESPONSE_HEADERS}]), headers_all(18355, 'Host: localhost', 'X-Role: a')
  t.assert_equal %([{}, #{RESPONSE_HEADERS}]), headers_all(18355)
end

t.assert('headers all', 'names that differ in more than the case are two headers') do
  t.assert_equal '{"X_Role" => "a", "X-Role" => ["b", "c"]}', headers_all(18356, 'X_Role: a', 'X-Role: b', 'x-role: c')
end

t.assert('headers all', 'many headers') do
  names = (1..450).map { |i| "X-Name-#{i}" }
  t.assert_equal '{' + names.map { |name| "\"#{name}\" => [\"1\", \"2\"]" }.join(', ') + '}',
                 headers_all(18356, *(names.map { |name| "#{name}: 1" } + names.map { |name| "#{name.downcase}: 2" }))
end

t.assert('headers all', 'the headers of the response of a subrequest have every value of a name') do
  _, raw = tcp_client(18355, "GET /response_headers HTTP/1.0\r\n\r\n")
  t.assert_equal '{"Set-Cookie" => ["a=1", "b=2"], "X-Role" => ["a", "b"], "X-One" => "1"}', raw.split("\r\n\r\n", 2)[1]
end

t.report
