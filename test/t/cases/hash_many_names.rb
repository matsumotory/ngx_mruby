# A Hash takes about the same time for its String keys, for keys that hold
# Strings and for numbers, whatever the Strings and the numbers are.
# Config: test/conf/private/hash-many-names.conf (a UNIX socket), scripts:
# test/html/hash_many_names.rb, hash_nested_keys.rb, hash_number_keys.rb,
# hash_symbol_keys.rb and hash_equal_keys.rb.

require suite_path('test/t/cases/_private_nginx.rb')
require 'shellwords'

# The large heap left by these requests dies with this nginx, so later cases
# do not traverse its empty slots at every full collection under valgrind.
config = File.read(suite_path('test/conf/private/hash-many-names.conf'))
config = config.gsub('build/nginx/html/', ENV.fetch('NGINX_INSTALL_DIR') + '/html/')
runner = Shellwords.split(ENV.fetch('NGINX_RUNNER', 'exec'))
runner = [] if runner == ['exec']
HASH_NAMES_NGINX = PrivateNginx.new('hash_many_names', "http { #{config} }", runner: runner)

t = SimpleTest.new "ngx_mruby test: a Hash with many String keys"

def hash_many_names_get(path)
  sock = HASH_NAMES_NGINX.unix('hash.sock')
  raw = +''
  status = nil
  begin
    sock.write("GET #{path} HTTP/1.0\r\nHost: localhost\r\n\r\n")
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 180
    loop do
      remaining = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
      raise 'hash response timed out' if remaining <= 0 || !IO.select([sock], nil, nil, remaining)
      raw << sock.readpartial(65536)
    end
  rescue EOFError
    status = 'EOF'
  rescue Errno::ECONNRESET
    status = 'RESET'
  ensure
    sock.close
  end
  [status, raw.split("\r\n\r\n", 2)[1].to_s]
end

begin
  HASH_NAMES_NGINX.start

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

%w[array pair struct hash].each_with_index do |kind, i|
  what = ['an Array', 'an Array in an Array', 'a Struct', 'a Hash'][i]
  t.assert('hash-many-names', "keys with a name in #{what} take about the same time for two groups of names") do
    status, body = hash_many_names_get("/nested?#{kind}")
    t.assert_equal 'EOF', status
    same, others = body.split(';').map { |part| part.split(',').map { |n| n.to_i } }
    # keys found in the Hash, keys left by Array#uniq
    t.assert_equal [2048, 2048], same[0, 2]
    t.assert_equal [2048, 2048], others[0, 2]
    limit = others[2] * 5 + 100
    t.assert_true same[2] <= limit, "#{same[2]} ms, limit #{limit} ms (other names: #{others[2]} ms)"
  end
end

{
  'multiple' => ['multiples of 2**32', 8192],
  'wide' => ['Integers of 63 bits', 8192],
  'float' => ['Floats', 2048],
  'nan' => ['Floats that are NaN', 4096],
  'nan_array' => ['Arrays of a NaN', 4096],
  'large' => ['Integers of more than 64 bits', 2048],
  'array' => ['Arrays of such an Integer', 2048],
}.each do |kind, (what, size)|
  t.assert('hash-many-names', "#{what} take about as long as other numbers") do
    status, body = hash_many_names_get("/numbers?#{kind}")
    t.assert_equal 'EOF', status
    same, others = body.split(';').map { |part| part.split(',').map { |n| n.to_i } }
    # keys found in the Hash, keys left by Array#uniq
    t.assert_equal [size, size], same[0, 2]
    t.assert_equal [size, size], others[0, 2]
    limit = others[2] * 5 + 100
    t.assert_true same[2] <= limit, "#{same[2]} ms, limit #{limit} ms (other numbers: #{others[2]} ms)"
  end
end

t.assert('hash-many-names', 'a number is found by a number that is equal to it, and by no other') do
  status, body = hash_many_names_get('/number_values')
  t.assert_equal 'EOF', status
  t.assert_equal '0,1,2,3,4,5,6,7,8,9,10,11,12,13;zero;915;14;true;915;false,false,false,false;14;3371865536,2122348292,206980928,4189603220', body
end

t.assert('hash-many-names', 'a NaN is found by itself, and by no other NaN') do
  status, body = hash_many_names_get('/nan_values')
  t.assert_equal 'EOF', status
  t.assert_equal '600;0;300;0;600;600;1', body
end

t.assert('hash-many-names', 'Symbol keys take as long as String keys') do
  status, body = hash_many_names_get('/symbol_keys')
  t.assert_equal 'EOF', status
  symbols, strings = body.split(';').map { |part| part.split(',').map { |n| n.to_i } }
  # keys found in the Hash, keys left by Array#uniq
  t.assert_equal [4096, 4096], symbols[0, 2]
  t.assert_equal [4096, 4096], strings[0, 2]
  limit = strings[2] * 5 + 100
  t.assert_true symbols[2] <= limit, "#{symbols[2]} ms, limit #{limit} ms (Strings: #{strings[2]} ms)"
end

t.assert('hash-many-names', 'a key is found by another key that is equal to it, and by no other') do
  status, body = hash_many_names_get('/equal')
  t.assert_equal 'EOF', status
  lines = body.split("\n")
  # Array#hash, Hash#hash and Struct#hash, the same in every process
  t.assert_equal 'values:2567716255,705962667,2567703972,2567716255', lines.pop
  # objects of two classes, and a Struct and an Array, that are equal
  t.assert_equal %w[object_struct:200,200 list_array:200,200], lines[-2, 2]
  kinds = %w[
    array nested flat numbers zero empty struct hash hash_moved object text array_hash array_each itself
    noted renewed
  ]
  t.assert_equal kinds.map { |kind| "#{kind}::found,true,nil,false" }, lines[0...-2]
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

ensure
  stopped = HASH_NAMES_NGINX.stop
end

t.assert('hash-many-names', 'the private nginx exits without a sanitizer report') do
  t.assert_equal 'exited 0', stopped
  t.assert_nil HASH_NAMES_NGINX.sanitizer
end

t.report
