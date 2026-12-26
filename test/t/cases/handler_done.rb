# Handlers that end with Nginx::DONE. nginx reads it as "the handler goes on with the
# request by itself": in the phases before the content phase, the request stays, and
# the client gets nothing; the content phase ends the request, without a response.
# The value means the same after Nginx::Async.sleep and after a subrequest. A
# subrequest whose handler ends so after a subrequest of its own ends as well.
# The nginx is that of test/t/cases/_handler_done.rb (port 18370).

t = SimpleTest.new "ngx_mruby test: a handler that ends with Nginx::DONE"

r = {}
`ruby test/t/cases/_handler_done.rb`.split("\n").each do |line|
  key, value = line.split('=', 2)
  r[key] = value
end
puts r.inspect if r['error'] || r['sanitizer']

waits = {
  'none' => 'without a wait',
  'sleep' => 'after Nginx::Async.sleep',
  'sub_request' => 'after a subrequest',
  'sleep_sub_request' => 'after Nginx::Async.sleep and a subrequest'
}

{
  'post_read' => 'waiting',
  'server_rewrite' => 'waiting',
  'rewrite' => 'waiting',
  'access' => 'waiting',
  'set' => 'waiting',
  'content' => 'closed'
}.each do |handler, expected|
  waits.each do |wait, text|
    # an mruby_set handler for which nginx does not wait, and a subrequest of a
    # content handler that has slept
    next if handler == 'set' && ['none', 'sub_request'].include?(wait)
    next if handler == 'content' && wait == 'sleep_sub_request'

    t.assert('Nginx::DONE', "a #{handler} handler #{text}") do
      t.assert_equal expected, r["#{handler} #{wait}"]
    end
  end
end

{
  'include' => ['200, 200', 'an include'],
  'mirror' => ['200, 200', 'the copy of the mirror module'],
  # nginx closes the connection after a 500
  'auth_request' => ['500', 'the subrequest of auth_request, which allows nothing']
}.each do |path, (expected, name)|
  t.assert('Nginx::DONE', "a rewrite handler of #{name}, after a subrequest") do
    t.assert_equal expected, r["subrequest #{path}"]
  end
end

t.assert('Nginx::DONE', 'nginx goes on with other requests') do
  t.assert_equal 'HTTP/1.1 200 OK', r['next']
  t.assert_equal '0', r['alerts']
  t.assert_equal nil, r['error']
  t.assert_equal nil, r['sanitizer']
  t.assert_equal 'exited 0', r['exit']
end

t.report
