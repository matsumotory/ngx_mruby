# The port methods on a connection that a "listen unix:" accepted. Such a
# connection has no ports, and the methods return 0, as nginx's own
# ngx_inet_get_port does.
# The nginx is that of test/t/cases/_listen.rb, mode unix_ports.

t = SimpleTest.new "ngx_mruby test: the port methods on a UNIX-domain socket"

def listen_unix_ports
  result = {}
  `ruby #{suite_path('test/t/cases/_listen.rb')} unix_ports`.split("\n").each do |line|
    key, value = line.split('=', 2)
    result[key] = value
  end
  result
end

r = listen_unix_ports
puts r.inspect if r['error'] || r['sanitizer']

t.assert('listen unix', 'Nginx::Stream::Connection.remote_port and local_port are 0') do
  t.assert_equal 'unix session', r['reply']
  t.assert_equal '0,0|0,0|0,0', r['stream']
end

t.assert('listen unix', 'Nginx::SSL#local_port is 0') do
  t.assert_equal '0', r['ssl']
end

t.assert('listen unix', 'nginx stays until it is stopped') do
  t.assert_equal nil, r['error']
  t.assert_equal nil, r['sanitizer']
  t.assert_equal 'exited 0', r['exit']
end

t.report
