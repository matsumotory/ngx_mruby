t = SimpleTest.new "ngx_mruby test: request URI and location (test/conf/conf.d/130-request-uri-location.conf)"

REQUEST_URI_PORT = 18380

# The status line and the body of the answer to a request target that is sent
# as it is.
def request_uri_get(path)
  status, raw = tcp_client(REQUEST_URI_PORT, "GET #{path} HTTP/1.0\r\nHost: localhost\r\n\r\n")
  head, body = raw.split("\r\n\r\n", 2)
  [status, head.to_s.split("\r\n")[0], body]
end

def request_uri_type(path)
  HttpRequest.new.get(base(REQUEST_URI_PORT) + path)["content-type"]
end

t.assert('request URI', 'an alias is not used for a URI that does not begin with the location') do
  ['/files/page.txt', '/files/abcdef../outside.txt', '/files/a', '/files/'].each do |path|
    mruby = request_uri_get(path)
    t.assert_equal 'HTTP/1.1 500 Internal Server Error', mruby[1]
    t.assert_equal mruby[1], request_uri_get('/ngx_' + path[1, path.size])[1]
  end
end

t.assert('request URI', 'proxy_pass sends a URI that does not begin with the location whole') do
  ['/px/page.txt', '/px/abc../page.txt', '/px/a', '/px/'].each do |path|
    res = request_uri_get(path)
    t.assert_equal 'HTTP/1.1 200 OK', res[1]
    t.assert_equal path.sub('/px', ''), res[2]
    t.assert_equal res[2], request_uri_get('/ngx_' + path[1, path.size])[2]
  end
  t.assert_equal '/longer/than/exact', request_uri_get('/exact')[2]
end

t.assert('request URI', 'the type of a file follows the extension of the new URI') do
  t.assert_equal 'text/plain', request_uri_type('/type/x.html')
  t.assert_equal 'text/plain', request_uri_type('/type/x')
  t.assert_equal 'text/plain', request_uri_type('/ngx_type/x.html')
  t.assert_equal 'application/x-no-extension', request_uri_type('/type_default/x.html')
end

t.assert('request URI', 'the location is cut off a URI that begins with it') do
  t.assert_equal ['EOF', 'HTTP/1.1 200 OK', "page in pub\n"], request_uri_get('/kept/v1/page.txt')
  t.assert_equal '/base/page.txt', request_uri_get('/kept_px/v1/page.txt')[2]
  t.assert_equal ['EOF', 'HTTP/1.1 200 OK', "page in pub\n"], request_uri_get('/twice/x')
end

t.assert('request URI', 'nginx selects the location of a URI after uri=') do
  t.assert_equal ['EOF', 'HTTP/1.1 200 OK', "page in pub\n"], request_uri_get('/server_rewrite')
  t.assert_equal ['EOF', 'HTTP/1.1 200 OK', "page in pub\n"], request_uri_get('/last/x')
  t.assert_equal '/base/page.txt', request_uri_get('/last_px/x')[2]
end

t.assert('request URI', 'the alias of a location with a regular expression does not depend on uri=') do
  t.assert_equal ['EOF', 'HTTP/1.1 200 OK', "page in pub\n"], request_uri_get('/regex/page.txt')
end

t.assert('request URI', 'an empty URI is the URI /') do
  t.assert_equal '["/", "/"]', request_uri_get('/empty_value')[2]
  t.assert_equal ['EOF', 'HTTP/1.1 200 OK', "index of pub\n"], request_uri_get('/empty')
  t.assert_equal ['EOF', 'HTTP/1.1 200 OK', "page in pub\n"], request_uri_get('/empty/page.txt')
  t.assert_equal '/base/users', request_uri_get('/v1/users')[2]
  t.assert_equal '/base/', request_uri_get('/v1')[2]
end

t.report
