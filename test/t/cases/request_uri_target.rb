t = SimpleTest.new "ngx_mruby test: request URI and target (test/conf/conf.d/134-request-uri-target.conf)"

# The head and the body of the answer to a request target that is sent as it is.
# The body is the request target that the upstream received.
def request_uri_target_get(target, header = '')
  _, raw = tcp_client(18389, "GET #{target} HTTP/1.0\r\nHost: localhost\r\n#{header}\r\n")
  raw.split("\r\n\r\n", 2)
end

def request_uri_target(target)
  request_uri_target_get(target)[1]
end

t.assert('request URI target', 'proxy_pass without a URI sends the path that a script set, with the query') do
  ['rewrite', 'access', 'ngx_rewrite', 'variable'].each do |name|
    t.assert_equal '/new/path?z=3', request_uri_target("/#{name}/a?z=3"), name
    t.assert_equal '/new/path', request_uri_target("/#{name}/a%2Fb"), name
  end
end

t.assert('request URI target', 'proxy_pass without a URI sends the path and the arguments that a script set') do
  t.assert_equal '/new/path?new=1', request_uri_target('/uri_args/a?old=1')
  t.assert_equal '/new/path?new=1', request_uri_target('/args_uri/a?old=1')
end

t.assert('request URI target', 'proxy_pass without a URI sends the target of the client when no script changed it') do
  t.assert_equal '/unchanged/a%2Fb/../c?old=1', request_uri_target('/unchanged/a%2Fb/../c?old=1')
end

t.assert('request URI target', 'the path is the one that nginx has decoded when a script sets it again') do
  t.assert_equal '/same/a/b%20c?z=1', request_uri_target('/same/a%2Fb%20c?z=1')
end

t.assert('request URI target', 'a server rewrite handler sets the path for the location and for the upstream') do
  t.assert_equal '/unchanged/from/server_rewrite?z=1', request_uri_target('/server_rewrite?z=1')
end

REQUEST_URI_TARGET_ENCODED = {
  'space' => 'a%20b', 'percent' => '100%25', 'encoded' => 'a%2520b', 'question' => 'a%3Fb=1', 'hash' => 'a%23b',
  'utf8' => '%E6%97%A5%E6%9C%AC', 'crlf' => 'a%0D%0Ab'
}

t.assert('request URI target', 'the path that a script set is encoded in the target') do
  REQUEST_URI_TARGET_ENCODED.each do |name, encoded|
    ['/encoded', '/encoded_with_uri'].each do |location|
      ['a', 'a%2D'].each do |path|
        t.assert_equal "/new/#{encoded}?n=#{name}", request_uri_target("#{location}/#{path}?n=#{name}"), location
      end
    end
  end
  t.assert_equal '/new/a%20b%25', request_uri_target('/ngx_encoded/a')
  t.assert_equal '/new/a%20b%25', request_uri_target('/encoded_as_ngx/a')
end

t.assert('request URI target', 'the later of uri= and unparsed_uri= counts') do
  t.assert_equal '/target?z=9', request_uri_target('/unparsed_uri_last/a?old=1')
  t.assert_equal '/new/path?old=1', request_uri_target('/uri_last/a?old=1')
  t.assert_equal '/keep_target/a%2Fb?old=1', request_uri_target('/keep_target/a%2Fb?old=1')
end

t.assert('request URI target', 'the path and unparsed_uri= count in a named location') do
  t.assert_equal '/new/path?old=1', request_uri_target('/named/a?old=1')
  t.assert_equal '/target?z=9', request_uri_target('/named_unparsed_uri/a?old=1')
end

t.assert('request URI target', '$request_uri and unparsed_uri stay what the client sent') do
  t.assert_equal '/client_target?z=1 /request_uri/a%2Fb?z=1 /request_uri/a%2Fb?z=1',
                 request_uri_target('/request_uri/a%2Fb?z=1')
end

t.assert('request URI target', 'grpc_pass sends the path that a script set') do
  t.assert_equal '/new/a%20b?z=1', request_uri_target('/grpc/a%2Fb?z=1')
  t.assert_equal '/grpc_unchanged/a%2Fb?z=1', request_uri_target('/grpc_unchanged/a%2Fb?z=1')
end

# A page of this run only: the cache of an earlier run can still be there.
t.assert('request URI target', 'a cache keeps the responses by the path that a script set') do
  run = Time.now.to_i.to_s
  [
    ['/cache/a', 'one', 'MISS'],
    ['/cache/a', 'two', 'MISS'],
    ['/cache/a', 'one', 'HIT'],
    ['/cache/b', 'two', 'HIT']
  ].each do |target, page, status|
    head, body = request_uri_target_get(target, "X-Page: #{page}-#{run}\r\n")
    t.assert_equal "/page/#{page}-#{run}", body
    t.assert_equal status, head.to_s.split("\r\n").find { |line| line.start_with?('X-Cache: ') }.to_s.split(' ')[1]
  end
end

t.report
