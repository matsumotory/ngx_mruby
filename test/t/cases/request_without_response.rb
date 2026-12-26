# Handlers that end a request without a response, on a connection that the client
# keeps open: nginx closes the connection, and handles no other request on it. A
# request that a handler, a later handler or nginx answers leaves the connection
# open, and the next request on it gets its answer.
# The nginx is that of test/t/cases/_request_without_response.rb (port 18370).

t = SimpleTest.new "ngx_mruby test: a request that ends without a response"

r = {}
`ruby #{suite_path('test/t/cases/_request_without_response.rb')}`.split("\n").each do |line|
  key, value = line.split('=', 2)
  r[key] = value
end
puts r.inspect if r['error'] || r['sanitizer']

BODIES = {
  'none' => 'no body',
  'length' => 'a body',
  'chunked' => 'a chunked body',
  'later' => 'a body after the header',
  'halves' => 'a body in two parts',
  'large' => 'a large body'
}
CLOSED = 'closed'

waits = {
  '' => 'without a wait',
  'sleep_' => 'after Nginx::Async.sleep',
  'sub_request_' => 'after a subrequest',
  'sleep_sub_request_' => 'after Nginx::Async.sleep and a subrequest',
  'sleep_sleep_' => 'after two times Nginx::Async.sleep'
}
answers = {
  '204' => '204, 200 next, open',
  '403' => '403, 200 next, open',
  'text_202' => '202 text, 200 next, open',
  'redirect' => '200 other, 200 next, open',
  'raise' => '500 close, closed'
}
location = '200 location, 200 next, open'

%w[post_read server_rewrite rewrite access].each do |handler|
  waits.each do |wait, text|
    t.assert('request without a response', "a #{handler} handler with a status that nginx does not answer #{text}") do
      BODIES.each { |body, name| t.assert_equal CLOSED, r["#{handler} #{wait}202 #{body}"], name }
      t.assert_equal CLOSED, r["#{handler} #{wait}100 length"], 'the status 100'
    end

    if handler.end_with?('rewrite')
      t.assert('request without a response', "a #{handler} handler with a return code of nginx #{text}") do
        BODIES.each { |body, name| t.assert_equal CLOSED, r["#{handler} #{wait}again #{body}"], name }
        t.assert_equal CLOSED, r["#{handler} #{wait}text_ok length"], 'Nginx::OK after a text'
      end
    end

    t.assert('request with a response', "a #{handler} handler #{text}") do
      BODIES.each do |body, name|
        t.assert_equal location, r["#{handler} #{wait}nothing #{body}"], "no result, #{name}"
        t.assert_equal '200 text, 200 next, open', r["#{handler} #{wait}text #{body}"], "a text, #{name}"
      end
      %w[ok declined].each { |ending| t.assert_equal location, r["#{handler} #{wait}#{ending} length"], ending }
      answers.each { |ending, expected| t.assert_equal expected, r["#{handler} #{wait}#{ending} length"], ending }
    end
  end
end

# a content handler without output answers with its status, and 200 without one
waits.each do |wait, text|
  t.assert('request without a response', "a content handler with a return code of nginx #{text}") do
    BODIES.each { |body, name| t.assert_equal CLOSED, r["content #{wait}again #{body}"], name }
    t.assert_equal CLOSED, r["content #{wait}done length"], 'Nginx::DONE'
    t.assert_equal CLOSED, r["content #{wait}yield length"], 'Fiber.yield'
  end

  t.assert('request with a response', "a content handler #{text}") do
    BODIES.each do |body, name|
      t.assert_equal '202, 200 next, open', r["content #{wait}202 #{body}"], "the status 202, #{name}"
      t.assert_equal '200, 200 next, open', r["content #{wait}nothing #{body}"], "no result, #{name}"
      t.assert_equal '200 text, 200 next, open', r["content #{wait}text #{body}"], "a text, #{name}"
    end
    answers.each { |ending, expected| t.assert_equal expected, r["content #{wait}#{ending} length"], ending }
    t.assert_equal '200, 200 next, open', r["content #{wait}ok length"], 'ok'
    t.assert_equal '200 text, 200 next, open', r["content #{wait}text_ok length"], 'text_ok'
    t.assert_equal '500 close, closed', r["content #{wait}100 length"], 'the status 100'
    t.assert_equal '404, 200 next, open', r["content #{wait}declined length"], 'declined'
  end
end

{
  'more read_body' => 'a handler for which nginx has read the body',
  'more post_action' => 'a location with a post_action',
  'more post_action_error' => 'a location with a post_action, and Nginx::ERROR',
  'more post_action_408' => 'a location with a post_action, and the status 408',
  'more post_action_499' => 'a location with a post_action, and the status 499'
}.each do |key, name|
  t.assert('request without a response', name) do
    t.assert_equal CLOSED, r[key]
  end
end

{
  'more post_action_after_text' => ['200 text, 200 next, open', 'a handler without a response in the location of a post_action'],
  'more set' => ['200 value, 200 next, open', 'an mruby_set handler that sets a status'],
  'more include' => ['200 [], 200 next, open', 'an include without a response'],
  'more mirror' => ['200 text, 200 next, open', 'a copy of the request without a response']
}.each do |key, (expected, name)|
  t.assert('request with a response', name) do
    t.assert_equal expected, r[key]
  end
end

t.assert('request without a response', 'the next request on the connection of HTTP/2 gets its answer') do
  # the status of each response, 000 without one, and the connections that curl opened
  t.assert_equal '000 1, 200 0', r['http2 rewrite 202']
  t.assert_equal '000 1, 200 0', r['http2 access sleep_202']
  t.assert_equal '200 1, 200 0', r['http2 rewrite text']
end

t.assert('request without a response', 'the access log has only the requests that the client made') do
  t.assert_equal '0', r['leaf']
end

t.assert('request without a response', 'nginx stays until it is stopped') do
  t.assert_equal nil, r['error']
  t.assert_equal nil, r['sanitizer']
  t.assert_equal 'exited 0', r['exit']
end

t.report
