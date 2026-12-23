t = SimpleTest.new "ngx_mruby test: request arguments and target (test/conf/conf.d/133-request-args-target.conf)"

# The request target that the upstream received for a request target of a
# client.
def request_args_target(target)
  _, raw = tcp_client(18385, "GET #{target} HTTP/1.0\r\nHost: localhost\r\n\r\n")
  raw.split("\r\n\r\n", 2)[1]
end

t.assert('request arguments', 'proxy_pass without a URI sends the arguments that a script set') do
  ['args', 'uri_args', 'var_args', 'ngx_args'].each do |name|
    t.assert_equal "/#{name}/a?new=1", request_args_target("/#{name}/a?old=1&b=2")
    t.assert_equal "/#{name}/a%20b?new=1", request_args_target("/#{name}/a%20b")
  end
  t.assert_equal '/no_args/a', request_args_target('/no_args/a?old=1')
end

t.assert('request arguments', 'proxy_pass without a URI sends the target of the client when no script changed it') do
  t.assert_equal '/nil/a%2Fb/../c?old=1', request_args_target('/nil/a%2Fb/../c?old=1')
end

t.assert('request arguments', 'the later of args= and unparsed_uri= counts') do
  t.assert_equal '/target?z=9', request_args_target('/unparsed_uri_last/a?old=1')
  t.assert_equal '/args_last/a?new=1', request_args_target('/args_last/a?old=1')
end

t.assert('request arguments', 'the arguments and unparsed_uri= count in a named location') do
  t.assert_equal '/named/a?new=1', request_args_target('/named/a?old=1')
  t.assert_equal '/target?z=9', request_args_target('/named_unparsed_uri/a?old=1')
end

t.assert('request arguments', 'unparsed_uri= does not change the target that nginx has made of the URI') do
  t.assert_equal '/other/?old=1', request_args_target('/rewritten/a?old=1')
end

t.report
