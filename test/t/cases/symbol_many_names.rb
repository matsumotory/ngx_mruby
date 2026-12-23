# String#to_sym takes about the same time for each name, however many Symbols
# there are.
# Config: test/conf/conf.d/143-hash-many-names.conf (port 18313), script:
# test/html/symbol_many_names.rb.

t = SimpleTest.new "ngx_mruby test: Symbols of many names"

t.assert('symbol-many-names', 'a Symbol is found in about the same time after 4096 others are made') do
  status, raw = tcp_client(18313, "GET /symbols HTTP/1.0\r\nHost: localhost\r\n\r\n")
  t.assert_equal 'EOF', status
  few, many, again = raw.split("\r\n\r\n", 2)[1].to_s.split(',').map { |n| n.to_i }
  t.assert_equal 512, again
  # The limit leaves room for the noise of a busy machine.
  limit = few * 4 + 50
  t.assert_true many <= limit, "#{many} ms, limit #{limit} ms (before: #{few} ms)"
end

t.report
