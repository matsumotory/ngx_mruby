# The numbers of Kernel#rand in the workers of nginx, with the modes
# http_random and http_seeded_random of test/t/cases/_second_instance.rb: a
# master process with two workers, whose init_worker hooks log the numbers.

t = SimpleTest.new "ngx_mruby test: Kernel#rand in the workers"

t.assert('Kernel#rand', 'each worker has numbers of its own') do
  r = second_instance('http_random')
  t.assert_equal nil, r['error']
  t.assert_equal 'exited 0', r['exit']
  http = r['http'].to_s.split('|')
  stream = r['stream'].to_s.split('|')
  t.assert_equal [2, 2], [http.size, stream.size]
  t.assert_equal 4, (http + stream).uniq.size
end

t.assert('Kernel#rand', 'the seed that the init hook chose stays') do
  r = second_instance('http_seeded_random')
  t.assert_equal nil, r['error']
  t.assert_equal 'exited 0', r['exit']
  http = r['http'].to_s.split('|')
  stream = r['stream'].to_s.split('|')
  t.assert_equal [2, 2], [http.size, stream.size]
  t.assert_equal 1, (http + stream).uniq.size
end

t.report
