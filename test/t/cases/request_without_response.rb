# Handlers that end a request without a response, on a connection that the client
# keeps open: nginx closes the connection, and handles no other request on it. A
# request that a handler, a later handler or nginx answers leaves the connection
# open, and the next request on it gets its answer.
# The nginx is that of test/t/cases/_request_without_response.rb (port 18370).

t = SimpleTest.new "ngx_mruby test: a request that ends without a response"

r = {}
`ruby test/t/cases/_request_without_response.rb`.split("\n").each do |line|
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

# What the client gets for "nothing" and "ok" (no result and Nginx::OK): the
# post_read and access phases go on when nginx has called the handler for its
# result, and a content handler without output gets 500.
answered = '200 location, 200 next, open'
no_result = {
  'set' => {},
  'server_rewrite' => {},
  'rewrite' => {},
  'post_read' => { '' => answered, 'sub_request_' => answered, 'sleep_sub_request_' => answered },
  'access' => { '' => answered, 'sub_request_' => answered, 'sleep_sub_request_' => answered },
  'content' => { '' => '500 close, closed', 'sleep_' => '500 close, closed', 'sub_request_' => '500 close, closed',
                 'sleep_sleep_' => '500 close, closed' }
}

no_result.each do |handler, results|
  waits.each do |wait, text|
    next unless r.has_key?("#{handler} #{wait}nothing length")

    expected = results[wait] || CLOSED
    t.assert('request without a response', "a #{handler} handler without a result #{text}") do
      BODIES.each { |body, name| t.assert_equal expected, r["#{handler} #{wait}nothing #{body}"], name }
      t.assert_equal expected, r["#{handler} #{wait}ok length"], 'Nginx::OK'
    end

    # nginx answers 500 for a content handler with such a status, or sends its text
    # with it; it closes the connection after a 500
    t.assert('request without a response', "a #{handler} handler with the status 202 #{text}") do
      expected = handler == 'content' ? '500 close, closed' : CLOSED
      BODIES.each { |body, name| t.assert_equal expected, r["#{handler} #{wait}202 #{body}"], name }
      expected = handler == 'content' ? '202 text, 200 next, open' : CLOSED
      expected = '500 close, closed' if wait == 'sleep_sub_request_' # as below
      t.assert_equal expected, r["#{handler} #{wait}text_202 length"], 'after a text'
    end

    t.assert('request with a response', "a #{handler} handler #{text}") do
      # Nginx.rputs raises there (docs/class_and_method/README.md)
      text = wait == 'sleep_sub_request_' ? '500 close, closed' : '200 text, 200 next, open'
      BODIES.each { |body, name| t.assert_equal text, r["#{handler} #{wait}text #{body}"], name }
      {
        '204' => '204, 200 next, open',
        '403' => '403, 200 next, open',
        'redirect' => '200 other, 200 next, open',
        'raise' => '500 close, closed'
      }.each { |ending, answers| t.assert_equal answers, r["#{handler} #{wait}#{ending} length"], ending }
      expected = handler == 'content' ? '404, 200 next, open' : answered
      t.assert_equal expected, r["#{handler} #{wait}declined length"], 'Nginx::DECLINED'
    end
  end
end

{
  'content yield length' => 'a content handler that yields its fiber and waits for nothing',
  'more read_body' => 'a handler for which nginx has read the body',
  'more failed_sub_request' => 'a rewrite handler that waits for nothing when its subrequest ends',
  'more failed_sub_request_in_content' => 'a content handler that waits for nothing when its subrequest ends',
  'more post_action' => 'a location with a post_action',
  'more post_action_error' => 'a location with a post_action, and Nginx::ERROR'
}.each do |key, name|
  t.assert('request without a response', name) do
    t.assert_equal CLOSED, r[key]
  end
end

{
  'more set_answers' => ['200 other, 200 next, open', 'an mruby_set handler that answers after another handler has ended'],
  'more filter_redirect' => ['200 other, 200 next, open', 'the target of Nginx.redirect in an output filter'],
  'more post_action_after_text' => ['200 text, 200 next, open', 'a handler without a result in the location of a post_action'],
  'more include' => ['200 [], 200 next, open', 'an include without a response'],
  'more mirror' => ['200 text, 200 next, open', 'a copy of the request without a response']
}.each do |key, (expected, name)|
  t.assert('request with a response', name) do
    t.assert_equal expected, r[key]
  end
end

# The target of the redirect of an output filter answers once, also when a second
# handler ends the request before nginx has made the redirect. A status with which
# that handler ends the request is the status of the response.
{
  'set_text' => ['200 other', 'a text'],
  'set_text_202' => ['200 other', 'a text and the status 202'],
  'set_201' => ['201 other', 'the status 201'],
  'set_204' => ['204', 'the status 204'],
  'set_403' => ['403 other', 'the status 403'],
  'set_404' => ['404 other', 'the status 404'],
  'one_redirect' => ['403 other', 'a response that the filter does not redirect'],
  'error_page' => ['200 other', 'an error_page in a location without the filter'],
  'body_filter' => ['403 other', 'a status, after a redirect of a body filter'],
  'body_filter_page' => ['200 other', 'an error_page, after a redirect of a body filter'],
  'two_sleeps' => ['404 other', 'a status, at the same time as another handler']
}.each do |path, (answer, name)|
  t.assert('request with a response', "an mruby_set handler that ends a redirected request with #{name}") do
    ['none', 'length', 'later', 'large'].each do |body|
      t.assert_equal "#{answer}, 200 next, open", r["redirects #{path} #{body}"], BODIES[body]
    end
  end
end

t.assert('request with a response', 'nginx starts one response for each request') do
  t.assert_equal '0', r['second']
end

t.assert('request without a response', 'the next request on the connection of HTTP/2 gets its answer') do
  # the status of each response, 000 without one, and the connections that curl opened
  t.assert_equal '000 1, 200 0', r['http2 rewrite 202']
  t.assert_equal '000 1, 200 0', r['http2 rewrite sleep_nothing']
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
