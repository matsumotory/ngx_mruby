# Handlers that end with Nginx::DONE. nginx reads it as "the handler goes on with the
# request by itself": in the phases before the content phase, the request stays, and
# the client gets nothing; the content phase ends the request, without a response.
# The value means the same after Nginx::Async.sleep and after a subrequest, and while a
# subrequest runs that the handler does not wait for: the handler does not run again. A
# subrequest whose content handler ends so ends as well, and one of another handler
# after a subrequest of its own. An mruby_set handler for which nginx does not wait can
# still answer the request then, when its subrequest has ended.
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
  'sleep_sub_request' => 'after Nginx::Async.sleep and a subrequest',
  'left' => 'while a subrequest that it does not wait for runs',
  'two_left' => 'while two subrequests that it does not wait for run',
  'left_sleep' => 'after Nginx::Async.sleep, while a subrequest that it does not wait for runs',
  'sleep_left' => 'while a subrequest that it does not wait for runs, made after Nginx::Async.sleep',
  'left_again' => 'with Nginx::AGAIN, while a subrequest that it does not wait for runs'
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
    next if handler == 'set' && !['sleep', 'sleep_sub_request', 'sleep_left'].include?(wait)
    next if handler == 'content' && ['sleep_sub_request', 'sleep_left'].include?(wait)
    # nginx ends the request after Nginx::AGAIN of the other handlers
    next if wait == 'left_again' && !['post_read', 'access'].include?(handler)

    t.assert('Nginx::DONE', "a #{handler} handler #{text}") do
      t.assert_equal expected, r["#{handler} #{wait}"]
      t.assert_equal '1', r["runs #{handler} #{wait}"], 'the code runs once'
    end
  end
end

{
  'include' => ['200, 200 next', 'an include'],
  'mirror' => ['200 text, 200 next', 'the copy of the mirror module'],
  # nginx closes the connection after a 500
  'auth_request' => ['500', 'the subrequest of auth_request, which allows nothing'],
  'sub_request' => ['200 text, 200 next', 'the subrequest of a content handler']
}.each do |request, (expected, name)|
  {
    'rewrite_sub_request' => 'a rewrite handler, after a subrequest',
    'rewrite_left_sleep' => 'a rewrite handler, after a subrequest that it does not wait for and Nginx::Async.sleep',
    'content_none' => 'a content handler, without a wait',
    'content_sleep' => 'a content handler, after Nginx::Async.sleep',
    'content_sub_request' => 'a content handler, after a subrequest'
  }.each do |handler, text|
    # the copy stays there, and with it the connection of the request
    next if request == 'mirror' && handler == 'rewrite_left_sleep'

    t.assert('Nginx::DONE', "#{name}: #{text}") do
      t.assert_equal expected, r["subrequest #{request} #{handler}"]
    end
  end
end

{
  'none' => 'Nginx::DONE without a wait',
  'sleep' => 'Nginx::DONE after Nginx::Async.sleep',
  'yield' => 'a direct Fiber.yield'
}.each do |content, text|
  {
    'nothing' => ['', 'ends without a response: nginx closes the connection'],
    'text' => ['200 set, 200 next', 'answers with a text'],
    'status' => ['403, 200 next', 'answers with a status'],
    'error_page' => ['200 other, 200 next', 'answers with a status and an error_page'],
    'redirect' => ['201 other, 200 next', 'answers, and an output filter redirects'],
    'include' => ['200 set, 200 next', 'answers in an include']
  }.each do |ending, (expected, name)|
    t.assert(text, "an mruby_set handler whose subrequest ends later #{name}") do
      t.assert_equal expected, r["set #{content} #{ending}"]
      later = r["set #{content} #{ending} later"]
      # nginx can close the connection when the rest of a body comes while an include waits
      expected = later if ending == 'include' && later == '200 set'
      t.assert_equal expected, later
    end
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
