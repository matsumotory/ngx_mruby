# rand with a limit of more than 32 bits gives numbers of the whole range below
# it.
# Config: test/conf/conf.d/146-random-limits.conf (port 18315).

t = SimpleTest.new "ngx_mruby test: random numbers with large limits"

status, raw = tcp_client(18315, "GET /rand HTTP/1.0\r\nHost: random.test\r\n\r\n")
checks = raw.split("\r\n\r\n", 2)[1].to_s.split(';')

['rand(2**62)', 'Random.rand(10**18)', 'Random.new(5).rand(2**40)'].each_with_index do |call, i|
  t.assert('random-limits', "#{call} is below the limit, and not always below 2**32") do
    t.assert_equal 'EOF', status
    t.assert_equal 'true,true', checks[i]
  end
end

t.assert('random-limits', 'a seed gives the same numbers for limits of up to 32 bits') do
  t.assert_equal '2131966645,3045727705,25,8,4', checks[3]
end

# A limit of 2**32 draws 64 bits for each number, as the larger ones do.
t.assert('random-limits', 'a seed gives these numbers for a limit of 2**32') do
  t.assert_equal '3045727705,106581468,3841390673', checks[4]
end

t.report
