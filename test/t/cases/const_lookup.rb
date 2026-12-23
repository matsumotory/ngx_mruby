# The constant that a method reads is the one of the class or module that the
# method belongs to, also when nginx compiles the script of the handler for
# each request.
# Config: test/conf/conf.d/140-const-lookup.conf (port 18310).

t = SimpleTest.new "ngx_mruby test: the constants that a handler reads"

# Sends GET requests for the paths on one connection and returns the bytes
# received.
def const_lookup_get(paths)
  last = paths.size - 1
  payload = ''
  paths.each_with_index do |path, i|
    payload << "GET #{path} HTTP/1.1\r\nHost: localhost\r\n"
    payload << "Connection: close\r\n" if i == last
    payload << "\r\n"
  end
  tcp_client(18310, payload)
end

t.assert('const-lookup', 'the constants of the modules are defined') do
  status, raw = const_lookup_get(['/setup'])
  t.assert_equal 'EOF', status
  t.assert_true raw.include?('setup-ok')
end

t.assert('const-lookup', 'two script files that are compiled per request each read the constant of their own module') do
  paths = []
  300.times { paths << '/a' << '/b' }
  status, raw = const_lookup_get(paths)
  t.assert_equal 'EOF', status
  t.assert_equal 300, raw.split('a:level-a;', -1).size - 1
  t.assert_equal 300, raw.split('b:level-b;', -1).size - 1
  t.assert_equal 0, raw.split('a:level-b;', -1).size - 1
  t.assert_equal 0, raw.split('b:level-a;', -1).size - 1
end

t.report
