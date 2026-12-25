t = SimpleTest.new "ngx_mruby test: the address of the client (test/conf/conf.d/145-client-address.conf)"

def client_address(host, path)
  _, raw = tcp_client(18353, "GET #{path} HTTP/1.0\r\nHost: #{host}\r\nX-Forwarded-For: 203.0.113.9:4711\r\n\r\n")
  raw.split("\r\n\r\n", 2)[1]
end

t.assert('client address', 'a post_read handler and the handlers after it get the client') do
  t.assert_equal ['["203.0.113.9", true, "203.0.113.9", [203, 0, 113, 9], "127.0.0.1"]', '203.0.113.9:4711',
                  '203.0.113.9:4711', '203.0.113.9:4711', '[203, 0, 113, 9]'].join(' '), client_address('localhost', '/handlers')
end

t.assert('client address', 'both forms of the post_read handler run after the realip module') do
  t.assert_equal '["inline", "203.0.113.9", "file", "203.0.113.9"]', client_address('both.test', '/handlers')
  t.assert_equal '198.51.100.7 203.0.113.9', client_address('both.test', '/header')
end

t.assert('client address', '$remote_addr in a header for the upstream is the client') do
  t.assert_equal '203.0.113.9', client_address('localhost', '/upstream')
end

t.assert('client address', 'a post_read handler that waits and the handlers after it get the client') do
  t.assert_equal '["203.0.113.9", "203.0.113.9"] 203.0.113.9', client_address('wait.test', '/handlers')
end

t.assert('client address', 'the handlers after the rewrite phase get the client that the location takes from the header') do
  t.assert_equal '["127.0.0.1", "127.0.0.1", "203.0.113.9"] 127.0.0.1 203.0.113.9', client_address('location.test', '/handlers')
end

t.assert('client address', 'the location of a redirect gets the client after a handler that read the address of the peer') do
  %w[/client /rewrite /access /content /error_page /try_files].each do |path|
    t.assert_equal "#{path} 203.0.113.9 203.0.113.9 203.0.113.9", "#{path} #{client_address('redirect.test', path)}"
  end
end

t.report
