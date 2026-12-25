# Request headers that a script adds with Nginx::Headers_in#[]= to a request
# that has none: one of HTTP/0.9, whose request is a single line, and one
# whose request line nginx cannot read, for which error_page runs a script.
# Config: test/conf/conf.d/58-header-fields.conf (port 18299).

t = SimpleTest.new "ngx_mruby test: request headers added to a request without headers"

# A response of HTTP/0.9 has no status line and no header: all of it is the
# body.
[
  ['/add', 'one header, read by nginx', 'added=[script]'],
  ['/add_several', 'headers added, replaced and deleted', '"5" ["2", "3"] nil'],
  ['/add_proxy', 'one header, sent to an upstream', 'received=[script]'],
  ['/add_subrequest', 'a header added in a subrequest and one in the request that made it',
   '[main=nil sub="sub"] main="main" sub=nil'],
  ['/add_in_call', 'a header in the call of a subrequest', 'received=[call]'],
].each do |path, what, expected|
  t.assert('request without headers', "GET #{path} of HTTP/0.9 on 18299: #{what}") do
    status, body = tcp_client(18299, "GET #{path}\r\n")
    t.assert_equal 'EOF', status
    t.assert_equal expected, body
  end
end

t.assert('request without headers', 'a request line that nginx cannot read, on 18299: one header, read by nginx') do
  status, raw = tcp_client(18299, "GET / HTTP/1.1x\r\nHost: localhost\r\n\r\n")
  head, body = raw.split("\r\n\r\n", 2)
  t.assert_equal 'EOF', status
  t.assert_equal 'HTTP/1.1 400 Bad Request', head.to_s.split("\r\n").first
  t.assert_equal 'added=[script]', body
end

t.report
