# IPSocket.pton takes the whole String for the address: a String that goes on
# after an address is not an address, whatever byte comes next.
# Config: test/conf/conf.d/142-ip-address.conf (port 18312).

t = SimpleTest.new "ngx_mruby test: IPSocket.pton"

[
  ['an address', "192.0.2.1", '192.0.2.1'],
  ['an address and a letter', "192.0.2.1x", 'ArgumentError'],
  ['an address, a NUL and text', "192.0.2.1\0x", 'ArgumentError'],
  ['an address and a NUL', "192.0.2.1\0", 'ArgumentError'],
].each do |what, address, expected|
  t.assert('ip-address', "IPSocket.pton with #{what}") do
    hex = address.unpack('H*')[0]
    status, raw = tcp_client(18312, "GET /pton HTTP/1.0\r\nHost: localhost\r\nX-Address: #{hex}\r\n\r\n")
    t.assert_equal 'EOF', status
    t.assert_equal expected, raw.split("\r\n\r\n", 2)[1]
  end
end

t.report
