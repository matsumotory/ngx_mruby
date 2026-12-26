# An mruby_set handler that waits in Nginx::Async::HTTP.sub_request, and a later
# handler that waits as well. nginx does not wait for the mruby_set handler: its
# value changes nothing in the response, and its text, a status or an exception of
# it ends the request, whichever of the two ends first. Then the client gets the
# response to the next request on the same connection.
# The nginx is that of test/t/cases/_async_next_request.rb with "set" (ports
# 18370 and 18371).

t = SimpleTest.new "ngx_mruby test: an mruby_set handler and a later handler that wait for subrequests"

r = {}
`ruby test/t/cases/_async_next_request.rb set`.split("\n").each do |line|
  key, value = line.split('=', 2)
  r[key] = value
end
puts r.inspect if r['error'] || r['sanitizer']

orders = {
  'first' => 'ends while the later one waits',
  'last' => 'ends after the later one'
}
# the response to a GET, and to a HEAD request
sets = {
  'value' => ['with a value', nil],
  'output' => ['with Nginx.rputs and a value', '200 text, 200, 200 file'],
  'output_with_200' => ['with Nginx.rputs and Nginx::HTTP_OK', '200 text, 200, 200 file'],
  'status' => ['with Nginx::HTTP_FORBIDDEN', '403 -, 403, 200 file'],
  'exception' => ['with an exception', '500 -, closed']
}
handlers = {
  'access_declined' => ['an access handler that returns Nginx::DECLINED', '200 file, 200, 200 file'],
  'access_without_result' => ['an access handler that ends without a result', '200 file, 200, 200 file'],
  'access_status' => ['an access handler that ends with Nginx::HTTP_NOT_FOUND', '404 -, 404, 200 file'],
  'access_redirect' => ['an access handler that calls Nginx.redirect with a path', '200 target, 200, 200 file'],
  'content_redirect' => ['a content handler that calls Nginx.redirect with a path', '200 target, 200, 200 file'],
  'content_url' => ['a content handler that calls Nginx.redirect with a URL', '302 -, 302, 200 file'],
  'content_output' => ['a content handler that writes the response', '200 handler, 200, 200 file'],
  'content_output_and_sleep' => ['a content handler that writes before and after a sleep', '200 handler, 200, 200 file']
}

{ 'fast' => 'at once', 'slow' => 'after 50 ms' }.each do |speed, time|
  orders.each do |order, when_it_ends|
    sets.each do |set, (how, ended)|
      handlers.each do |handler, (name, response)|
        next if order == 'last' && handler == 'content_output_and_sleep'
        # the location has answered then, and nginx closes the connection
        next if order == 'last' && handler == 'content_output' && ended

        t.assert("async next request - an mruby_set handler that #{when_it_ends}, #{how}",
                 "#{name}, for a first subrequest that ends #{time}") do
          t.assert_equal ended || response, r["#{speed}_#{order}_#{set}_#{handler}"]
        end
      end
    end
  end

  t.assert("async next request - an mruby_set handler, for a subrequest that ends #{time}", 'a delay of limit_req') do
    t.assert_equal '200 file, 200 file, 200, 200 file', r["#{speed}_limit_req"]
  end
  t.assert("async next request - an mruby_set handler, for a subrequest that ends #{time}", 'a delay of auth_delay') do
    t.assert_equal '401 -, 200 file', r["#{speed}_auth_delay"]
  end

  # the location answers before the handler ends, and nginx closes the connection
  # after a 412
  { 'condition' => ['an mruby_set handler', '412 -'],
    'condition_page' => ['an mruby_set handler, and an error_page for 412', '412 failed'],
    'condition_and_two' => ['two mruby_set handlers', '412 -'] }.each do |key, (name, get)|
    { 'match' => 'If-Match', 'since' => 'If-Unmodified-Since' }.each do |header, condition|
      t.assert("async next request - #{name}, for a first subrequest that ends #{time}", "#{condition} that fails") do
        t.assert_equal "#{get}, closed", r["#{speed}_#{key}_GET_#{header}_fails"]
        t.assert_equal '412, closed', r["#{speed}_#{key}_HEAD_#{header}_fails"]
      end
    end
  end
  { 'match' => 'If-Match with the ETag', 'any' => 'If-Match with *', 'since' => 'If-Unmodified-Since' }
    .each do |header, condition|
    t.assert("async next request - an mruby_set handler, for a subrequest that ends #{time}", "#{condition} that holds") do
      t.assert_equal '200 file, 200 file', r["#{speed}_condition_GET_#{header}_holds"]
    end
  end
  t.assert("async next request - an mruby_set handler, for a subrequest that ends #{time}",
           'If-Match, and a response from the cache') do
    t.assert_equal '200 file, 200 file, 412 -, closed', r["#{speed}_condition_cached"]
  end
  { 'match' => 'If-Match', 'since' => 'If-Unmodified-Since' }.each do |header, condition|
    t.assert("async next request - an mruby_set handler, for a subrequest that ends #{time}",
             "#{condition} that fails, and a response from its parts in the cache") do
      whole = "200 #{('a'..'y').to_a.join}"
      t.assert_equal "#{whole}, #{whole}, 412 -, closed", r["#{speed}_condition_parts_GET_#{header}_fails"]
      t.assert_equal "#{whole}, #{whole}, 412, closed", r["#{speed}_condition_parts_HEAD_#{header}_fails"]
    end
  end

  { 'body' => 'an mruby_set handler', 'body_and_two' => 'two mruby_set handlers',
    'body_and_sleep' => 'two mruby_set handlers and an access handler that sleeps' }.each do |key, name|
    t.assert("async next request - #{name}, for a first subrequest that ends #{time}",
             'a request body that arrives during a subrequest, and proxy_pass') do
      t.assert_equal '200 4 bytes, 200 file', r["#{speed}_#{key}"]
    end
  end
  %w[10 100].each do |msec|
    t.assert("async next request - two mruby_set handlers, for subrequests that end #{time}",
             "an access handler that sleeps for #{msec} ms") do
      t.assert_equal '200 file, 200, 200 file', r["#{speed}_two_and_sleep_#{msec}"]
    end
  end

  { 'refused' => ['an mruby_set handler, and one in the location of the error_page',
                  'auth_request that refuses at once', '403 -, 403, 200 file'],
    'two_and_auth_request' => ['two mruby_set handlers, and one in the location of auth_request',
                               'auth_request that allows', '200 file, 200, 200 file'],
    'two_and_refusal' => ['two mruby_set handlers, and one in the location of auth_request',
                          'auth_request that refuses', '403 -, 403, 200 file'],
    'two_and_set_sleep_30' => ['two mruby_set handlers, and one that sleeps', 'a sleep of 30 ms',
                               '200 file, 200, 200 file'],
    'two_and_set_sleep_250' => ['two mruby_set handlers, and one that sleeps', 'a sleep of 250 ms',
                                '200 file, 200, 200 file'],
    'three_sleeps' => ['three mruby_set handlers that sleep', 'two that end while auth_request waits',
                       '200 file, 200, 200 file'] }.each do |key, (name, how, response)|
    t.assert("async next request - #{name}, for a first subrequest that ends #{time}", how) do
      t.assert_equal response, r["#{speed}_#{key}"]
    end
  end
end

t.assert('async next request - an mruby_set handler and a later handler', 'nginx stays until it is stopped') do
  t.assert_equal nil, r['error']
  t.assert_equal nil, r['sanitizer']
  t.assert_equal 'exited 0', r['exit']
end

t.report
