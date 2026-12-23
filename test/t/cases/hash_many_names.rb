# A Hash takes about the same time for its String keys whatever the keys are.
# Config: test/conf/conf.d/143-hash-many-names.conf (port 18313), script:
# test/html/hash_many_names.rb.

t = SimpleTest.new "ngx_mruby test: a Hash with many String keys"

def hash_many_names_get(path)
  status, raw = tcp_client(18313, "GET #{path} HTTP/1.0\r\nHost: localhost\r\n\r\n")
  [status, raw.split("\r\n\r\n", 2)[1].to_s]
end

t.assert('hash-many-names', 'a Hash takes about the same time for two groups of names') do
  status, body = hash_many_names_get('/names')
  t.assert_equal 'EOF', status
  same, others = body.split(';').map { |part| part.split(',').map { |n| n.to_i } }
  # String#hash, names found in the Hash, names left by Array#uniq
  t.assert_equal [1, 8192, 8192], same[0, 3]
  t.assert_equal [8192, 8192], others[1, 2]
  # The two groups differ in their names only. The limit leaves room for the
  # noise of a busy machine.
  limit = others[3] * 5 + 100
  t.assert_true same[3] <= limit, "#{same[3]} ms, limit #{limit} ms (other names: #{others[3]} ms)"
end

t.assert('hash-many-names', 'String#hash gives the same value in every process') do
  status, body = hash_many_names_get('/value')
  t.assert_equal 'EOF', status
  t.assert_equal '2166136261,3826002220,2296574802', body
end

t.assert('hash-many-names', 'a Set of up to 224 elements gives them in the same order in every process') do
  status, body = hash_many_names_get('/set_order')
  t.assert_equal 'EOF', status
  five, twenty, most, arrays, size, found = body.split(';')
  t.assert_equal 'web2.example,web3.example,web4.example,web1.example,web5.example', five
  t.assert_equal %w[1208662581 1902011675 3769245337], [twenty, most, arrays]
  t.assert_equal %w[500 500], [size, found]
end

t.report
