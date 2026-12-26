# Handlers that end with Nginx::DONE. nginx reads it as "the handler goes on with the
# request by itself": in the phases before the content phase, the request stays, and
# the client gets nothing; the content phase ends the request, without a response. A
# content handler that calls Fiber.yield itself ends the request in the same way. A
# subrequest whose content handler ends so ends as well, and the request that made it
# goes on. A subrequest that the handler does not wait for does not change this: the
# handler does not run again, and a request that ends without a response does so after
# the subrequest. A response does not wait for it.
# An mruby_set handler that waits has ended before the content handler runs.
# The nginx is that of test/t/cases/_handler_done.rb (port 18370).

t = SimpleTest.new "ngx_mruby test: a handler that ends with Nginx::DONE"

r = {}
`ruby #{suite_path('test/t/cases/_handler_done.rb')}`.split("\n").each do |line|
  key, value = line.split('=', 2)
  r[key] = value
end
puts r.inspect if r['error'] || r['sanitizer']

waits = {
  'none' => 'without a wait',
  'sleep' => 'after Nginx::Async.sleep',
  'sub_request' => 'after a subrequest',
  'left' => 'while a subrequest that it does not wait for runs',
  'two_left' => 'while two subrequests that it does not wait for run',
  'two_left_sleep' => 'after Nginx::Async.sleep, when two subrequests that it does not wait for have ended'
}
ends = {
  'none' => 'Nginx::DONE without a wait',
  'sleep' => 'Nginx::DONE after Nginx::Async.sleep',
  'sub_request' => 'Nginx::DONE after a subrequest',
  'left' => 'Nginx::DONE while a subrequest that it does not wait for runs',
  'two_left' => 'Nginx::DONE while two subrequests that it does not wait for run',
  'two_left_sleep' => 'Nginx::DONE after Nginx::Async.sleep, when two subrequests that it does not wait for have ended',
  'text' => 'Nginx::DONE after a text',
  'yield' => 'a direct Fiber.yield',
  'sleep_yield' => 'a direct Fiber.yield after Nginx::Async.sleep'
}

%w[post_read server_rewrite rewrite access].each do |handler|
  waits.each do |wait, text|
    t.assert('Nginx::DONE', "a #{handler} handler #{text}: the request stays") do
      t.assert_equal 'waiting', r["phase #{handler} #{wait}"]
    end
  end
end

{
  'include' => ['200 text, 200 next', 'an include'],
  'mirror' => ['200 text, 200 next', 'the copy of the mirror module'],
  'post_action' => ['200 text, 200 next', 'the location of a post_action'],
  # nginx closes the connection after a 500
  'auth_request' => ['500', 'the subrequest of auth_request, which allows nothing'],
  'sub_request' => ['200 text, 200 next', 'the subrequest of a content handler']
}.each do |request, (expected, name)|
  ends.each do |ending, text|
    t.assert('Nginx::DONE in a subrequest', "#{name} ends with #{text}") do
      t.assert_equal expected, r["subrequest #{request} #{ending}"]
      # nginx closes the connection after the response when the rest of a body has not come
      later = r["subrequest #{request} #{ending} later"]
      t.assert_true [expected, expected.sub(', 200 next', '')].include?(later), "the rest of the body comes later: #{later}"
    end
  end
end

{
  'value' => 'waits and gives a value',
  'status' => 'waits and sets a status',
  'sub_request' => 'calls sub_request, which raises there, and rescues it'
}.each do |set, name|
  ends.each do |ending, text|
    t.assert('Nginx::DONE after mruby_set', "an mruby_set handler #{name}, and the content handler ends with #{text}") do
      t.assert_equal '', r["set #{set} #{ending}"]
      t.assert_equal '', r["set #{set} #{ending} later"], 'the rest of the body comes later'
    end
  end
end

{
  'rewrite 202' => 'a rewrite handler with the status 202, while two subrequests run',
  'access 202' => 'an access handler with the status 202, while two subrequests run',
  'content AGAIN' => 'a content handler with Nginx::AGAIN, while two subrequests run',
  'rewrite 202_waited' => 'a rewrite handler with the status 202, when two subrequests have ended',
  'rewrite AGAIN_waited' => 'a rewrite handler with Nginx::AGAIN, when two subrequests have ended',
  'access 202_waited' => 'an access handler with the status 202, when two subrequests have ended',
  'content AGAIN_waited' => 'a content handler with Nginx::AGAIN, when two subrequests have ended',
  'content DONE_waited' => 'a content handler with Nginx::DONE, when two subrequests have ended',
  'content yield_waited' => 'a content handler with a direct Fiber.yield, when two subrequests have ended'
}.each do |key, name|
  t.assert('an end without a response', name) do
    t.assert_equal '', r["status #{key}"]
    t.assert_equal '', r["status #{key} later"], 'the rest of the body comes later'
  end
end

# The response, and the next request of the connection, after a handler has made
# subrequests that it does not wait for.
{
  'text' => ['200 text', 'a content handler with a text'],
  '204' => ['204', 'a content handler with the status 204'],
  '304' => ['304', 'a content handler with the status 304'],
  '403' => ['403', 'a content handler with the status 403'],
  'head_text' => ['200', 'a content handler with a text, for a HEAD request'],
  'head_403' => ['403', 'a content handler with the status 403, for a HEAD request'],
  'post_action_nothing' => ['200 text', 'a post_action whose handler writes nothing'],
  'post_action_text' => ['200 text', 'a post_action whose handler writes a text'],
  'post_action_AGAIN' => ['200 text', 'a post_action whose handler ends with Nginx::AGAIN'],
  'proxy_pass' => ['200 leaf', 'proxy_pass, which reads the body of the request']
}.each do |name, (expected, text)|
  t.assert('subrequests that a handler does not wait for', text) do
    t.assert_equal "#{expected}, 200 next", r["left #{name}"]
    later = r["left #{name} later"]
    t.assert_true ["#{expected}, 200 next", expected].include?(later), "the rest of the body comes later: #{later}"
  end
end

# nginx closes the connection after a post_action that ends so
{ '202' => '202, which the response cannot have any more', '444' => '444' }.each do |status, text|
  t.assert('subrequests that a handler does not wait for', "a post_action whose handler ends with the status #{text}") do
    t.assert_equal '200 text', r["left post_action_#{status}"]
    t.assert_equal '200 text', r["left post_action_#{status} later"], 'the rest of the body comes later'
  end
end

t.assert('subrequests that a handler does not wait for', 'the response does not wait for them') do
  t.assert_equal 'HTTP/1.1 200 OK', r['early']
  t.assert_equal 'HTTP/1.1 200 OK', r['open']
end

t.assert('Nginx::DONE', 'nginx goes on with other requests') do
  t.assert_equal 'HTTP/1.1 200 OK', r['next']
  t.assert_equal '0', r['alerts']
  t.assert_equal nil, r['error']
  t.assert_equal nil, r['sanitizer']
  t.assert_equal 'exited 0', r['exit']
end

t.report
