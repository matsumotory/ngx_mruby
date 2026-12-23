# String#to_sym takes about the same time for each name, however many Symbols
# there are and whatever the names are.
# Config: test/conf/conf.d/143-hash-many-names.conf (port 18313), scripts:
# test/html/symbol_many_names.rb and symbol_two_groups.rb.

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

t.assert('symbol-many-names', 'Symbols take about the same time for two groups of names') do
  status, raw = tcp_client(18313, "GET /symbols_two_groups HTTP/1.0\r\nHost: localhost\r\n\r\n")
  t.assert_equal 'EOF', status
  others, same = raw.split("\r\n\r\n", 2)[1].to_s.split(';').map { |part| part.split(',').map { |n| n.to_i } }
  t.assert_equal [2048, 2048], [others[0], same[0]]
  limit = others[1] * 5 + 100
  t.assert_true same[1] <= limit, "#{same[1]} ms, limit #{limit} ms (other names: #{others[1]} ms)"
end

t.report
