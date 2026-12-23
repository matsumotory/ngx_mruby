t = SimpleTest.new "ngx_mruby test: request header Server (test/conf/conf.d/132-request-header-server.conf)"

# The Server headers and the body of a response.
def request_header_server(path)
  _, raw = tcp_client(18384, "GET #{path} HTTP/1.0\r\nHost: localhost\r\n\r\n")
  head, body = raw.split("\r\n\r\n", 2)
  [head.to_s.split("\r\n").select { |line| line.start_with?('Server: ') }, body]
end

t.assert('request header Server', 'the response keeps the Server header of nginx') do
  nginx = request_header_server('/no_header')
  t.assert_equal 1, nginx[0].size
  t.assert_true nginx[0][0].start_with?('Server: nginx')
  t.assert_equal [nginx[0], 'request value'], request_header_server('/request_header')
end

t.assert('request header Server', 'the response keeps the Server header that a script set') do
  t.assert_equal [['Server: response value'], 'request value'], request_header_server('/both_headers')
end

t.report
