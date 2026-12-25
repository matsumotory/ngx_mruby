# A garbage collection takes a time in proportion to the objects that are
# alive, however many of them one Array holds.
# Config: test/conf/conf.d/144-gc-wide-arrays.conf (port 18314), script:
# test/html/gc_wide_arrays.rb.

t = SimpleTest.new "ngx_mruby test: the GC and Arrays that hold many objects"

t.assert('gc-wide-arrays', 'GC.start takes as long for wide Arrays as for narrow ones') do
  status, raw = tcp_client(18314, "GET /gc HTTP/1.0\r\nHost: localhost\r\n\r\n")
  t.assert_equal 'EOF', status
  narrow, wide = raw.split("\r\n\r\n", 2)[1].to_s.split(',').map { |n| n.to_i }
  # The number of objects is the same. The limit leaves room for the noise of
  # a busy machine.
  limit = narrow * 3 + 50
  t.assert_true wide <= limit, "#{wide} ms, limit #{limit} ms (narrow Arrays: #{narrow} ms)"
end

t.report
