# Handlers that wait in Nginx::Async::HTTP.sub_request and let the request go
# on: the client gets the response that it gets without them, also one without a
# body, and then the response to the next request on the same connection.
# The nginx is that of test/t/cases/_async_next_request.rb (ports 18370 and
# 18371).

t = SimpleTest.new "ngx_mruby test: the next request after a handler that waited for a subrequest"

r = {}
`ruby test/t/cases/_async_next_request.rb`.split("\n").each do |line|
  key, value = line.split('=', 2)
  r[key] = value
end
puts r.inspect if r['error'] || r['sanitizer']

handlers = {
  'server_rewrite_and_index' => 'a server rewrite handler, and index',
  'server_rewrite_and_try_files' => 'a server rewrite handler, and try_files',
  'server_rewrite_and_auth_request' => 'a server rewrite handler, and auth_request',
  'rewrite_and_access' => 'a rewrite and an access handler',
  'rewrite_and_auth_request' => 'a rewrite handler, and auth_request',
  'access_and_index' => 'an access handler, and index',
  'access_without_result_and_index' => 'an access handler that ends without a result, and index',
  'error_page' => 'an access handler that ends with a status, and the rewrite handler of its error_page',
  'redirect' => 'an access handler that calls Nginx.redirect, and the rewrite handler of the other location',
  'set' => 'two mruby_set handlers',
  'set_and_access' => 'an mruby_set and an access handler',
  'set_and_redirect' => 'an mruby_set handler, and an access handler that calls Nginx.redirect',
  'set_and_output' => 'an mruby_set handler, and an access handler that writes the response',
  'set_and_content' => 'an mruby_set, a rewrite and a content handler'
}
# a response of a handler has no Last-Modified, so a conditional GET gets it, and
# the error_page of a 403 keeps the status
other = { 'error_page' => ['403 -', '403', '403 -'], 'set_and_output' => ['200 file', '200', '200 file'],
          'set_and_content' => ['200 file', '200', '200 file'] }
single = {
  'rewrite' => 'a rewrite handler',
  'access' => 'an access handler',
  'access_without_result' => 'an access handler that ends without a result',
  'rewrite_and_access' => 'a rewrite and an access handler'
}

{ 'fast' => 'at once', 'slow' => 'after 50 ms' }.each do |speed, time|
  handlers.each do |key, name|
    first = other[key] || ['200 file', '200', '304']
    [%w[get GET], %w[head HEAD], ['304', 'a conditional GET']].each_with_index do |(suffix, request), i|
      t.assert("async next request - #{name}, for a subrequest that ends #{time}", request) do
        t.assert_equal "#{first[i]}, 200 file", r["#{speed}_#{key}_#{suffix}"]
      end
    end
  end

  { 'rewrite_and_access' => ['a rewrite and an access handler', '200 file', '200'],
    'rewrite_and_auth_request' => ['a rewrite handler, and auth_request', '200 file', '200'],
    'rewrite_and_refusal' => ['a rewrite handler, and auth_request that refuses', '403 -', '403'],
    'set_and_access' => ['an mruby_set and an access handler', '200 file', '200'],
    'three' => ['a rewrite, an access and a content handler', '200 file', '200'] }.each do |key, (name, get, head)|
    { 'close' => 'a last request with Connection: close', 'end' => 'a last request before the client ends sending' }
      .each do |how, last|
      t.assert("async next request - #{name}, for a subrequest that ends #{time}", last) do
        t.assert_equal "#{get}, closed", r["#{speed}_#{key}_last_GET_#{how}"]
        t.assert_equal "#{head}, closed", r["#{speed}_#{key}_last_HEAD_#{how}"]
      end
    end
  end

  single.each do |key, name|
    t.assert("async next request - #{name}, for a subrequest that ends #{time}", 'a GET with If-Match that fails') do
      t.assert_equal '412 -, closed', r["#{speed}_#{key}_412"]
    end
  end

  { 'rewrite_output' => 'a rewrite handler', 'access_output' => 'an access handler',
    'content_output' => 'a content handler' }.each do |key, name|
    t.assert("async next request - #{name} that writes the response, for a subrequest that ends #{time}",
             'a GET with If-Match that fails, and an error_page for 412') do
      t.assert_equal '412 failed, closed', r["#{speed}_#{key}_412"]
    end
  end

  { 'cached_parts' => 'a rewrite handler', 'set_cached_parts' => 'an mruby_set handler' }.each do |key, name|
    t.assert("async next request - #{name}, for a subrequest that ends #{time}", 'slice with a cache') do
      t.assert_equal (['200 abcdefghijklmnopqrstuvwxy'] * 3).join(', '), r["#{speed}_#{key}"]
    end
  end

  t.assert("async next request - a rewrite and an access handler, for a subrequest that ends #{time}",
           'an upstream that switches the protocol') do
    t.assert_equal 'HTTP/1.1 101 Switching Protocols | from the upstream'.inspect, r["#{speed}_socket"]
  end
end

t.assert('async next request', 'nginx stays until it is stopped') do
  t.assert_equal nil, r['error']
  t.assert_equal nil, r['sanitizer']
  t.assert_equal 'exited 0', r['exit']
end

t.report
