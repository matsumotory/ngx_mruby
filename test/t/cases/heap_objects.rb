# What asks the GC whether an object is alive takes about the same time for
# each object, however many there are: ObjectSpace.each_object does so for
# every object, and the end of a fiber, as of a handler that waited, for the
# variables of its blocks.
# Config: test/conf/conf.d/144-gc-wide-arrays.conf (port 18314), script:
# test/html/heap_objects.rb.

t = SimpleTest.new "ngx_mruby test: an object among many others"

t.assert('heap-objects', 'each_object takes as long for each object among 524288 as among 32768') do
  status, raw = tcp_client(18314, "GET /objects HTTP/1.0\r\nHost: localhost\r\n\r\n")
  t.assert_equal 'EOF', status
  few, many, fibers, sum = raw.split("\r\n\r\n", 2)[1].to_s.split(',')
  t.assert_equal '32640', sum
  # The limit leaves room for the noise of a busy machine.
  limit = few.to_f * 4 + 5
  t.assert_true many.to_f <= limit, "#{many} ms, limit #{limit} ms (32768 objects: #{few} ms, 256 fibers: #{fibers} ms)"
end

t.report
