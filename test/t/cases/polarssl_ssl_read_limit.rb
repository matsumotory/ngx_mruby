# PolarSSL::SSL#read(limit) returns at most limit bytes for each call, at most
# one TLS record of data (16,384 bytes), and nil at the end of the data, for
# any limit above 0: also for a limit above the largest int of C (2**31 - 1).
# test/t/cases/_polarssl_ssl_read_limit.rb starts the TLS origin and drives the
# test nginx (test/conf/conf.d/110-polarssl-ssl-read-limit.conf, port 18268),
# which reads the whole answer of the origin, 20,042 bytes, with read(limit).

t = SimpleTest.new "ngx_mruby test: PolarSSL::SSL#read and its limit"

LIMITS = [3, 100_000, 2**31, 2**40]
out = {}
`ruby test/t/cases/_polarssl_ssl_read_limit.rb #{LIMITS.join(' ')}`.split("\n").each do |line|
  key, value = line.split('=', 2)
  out[key] = value
end
puts out.inspect if out['error']

LIMITS.each do |limit|
  max = limit < 16_384 ? limit : 16_384
  t.assert('polarssl_ssl_read_limit', "read(#{limit}) returns the whole answer in chunks of at most #{max} bytes") do
    t.assert_equal "total=20042|max=#{max}|head=HTTP/1.0 200 OK|tail=0123456789", out[limit.to_s]
  end
end

t.report
