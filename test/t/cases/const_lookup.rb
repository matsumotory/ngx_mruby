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
  t.assert_equal 'setup-ok', raw.split("\r\n\r\n", 2)[1]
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

t.assert('const-lookup', 'a method body that two classes share reads the constant of the class it is called on') do
  status, raw = const_lookup_get(['/shared_body'])
  t.assert_equal 'EOF', status
  t.assert_equal '10,1000,10,1000,10,1000', raw.split("\r\n\r\n", 2)[1]
end

t.assert('const-lookup', 'a method body of classes that come and go reads the constant of the parent of its class') do
  status, raw = const_lookup_get(['/unnamed_classes'])
  t.assert_equal 'EOF', status
  t.assert_equal 'wrong=0', raw.split("\r\n\r\n", 2)[1]
end

t.assert('const-lookup', 'a method that has read a constant does not find it after remove_const') do
  status, raw = const_lookup_get(['/removed'])
  t.assert_equal 'EOF', status
  t.assert_equal 'item-0,NameError,item-1,NameError', raw.split("\r\n\r\n", 2)[1]
end

t.assert('const-lookup', 'const_missing is called for each read of a constant that is not defined') do
  2.times do
    status, raw = const_lookup_get(['/missing'])
    t.assert_equal 'EOF', status
    t.assert_equal 'UNSET-1,UNSET-2,UNSET-3,UNSET-4', raw.split("\r\n\r\n", 2)[1]
  end
end

t.report
