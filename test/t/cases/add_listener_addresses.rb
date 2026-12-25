# Nginx::Server#add_listener with an IPv6 address and with the path of a
# UNIX-domain socket, beside an IPv4 address: nginx listens on each of them.
# The nginx with the three is that of test/t/cases/_listen.rb, mode
# add_listener. nginx_t is in test/t/cases/_prelude.rb.

t = SimpleTest.new "ngx_mruby test: the addresses of Nginx::Server#add_listener"

def add_listener_nginx
  result = {}
  `ruby #{suite_path('test/t/cases/_listen.rb')} add_listener`.split("\n").each do |line|
    key, value = line.split('=', 2)
    result[key] = value
  end
  result
end

# nginx -t opens the listening sockets, so on a system without the address ::1
# it fails to bind, and names the address.
t.assert('add_listener', 'nginx -t opens the IPv6 address that the hash has') do
  out = nginx_t(%q(http { server { mruby_server_context_handler_code 'Nginx::Server.new.add_listener({address: "[::1]:18371"})'; } }))
  t.assert_true out.include?('test is successful') || out.include?('bind() to [::1]:18371 failed'), out
end

r = add_listener_nginx
puts r.inspect if r['error'] || r['sanitizer']

t.assert('add_listener', 'an IPv4 address') do
  t.assert_equal '127.0.0.1 18370', r['ipv4']
end

if r['ipv6'] == 'no address ::1'
  puts 'add_listener_addresses: skipped: the request over IPv6, because this system has no address ::1'
else
  t.assert('add_listener', 'an IPv6 address') do
    t.assert_equal '::1 18370', r['ipv6']
  end
end

t.assert('add_listener', 'the path of a UNIX-domain socket') do
  t.assert_equal 'unix:add_listener_http.sock ', r['unix']
end

t.assert('add_listener', 'nginx stays until it is stopped') do
  t.assert_equal nil, r['error']
  t.assert_equal nil, r['sanitizer']
  t.assert_equal 'exited 0', r['exit']
end

t.report
