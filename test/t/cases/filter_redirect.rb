# Nginx.redirect with a path in an output filter: the client gets the whole
# response of the target location, nothing of the response that the filter ran
# on, and the next response of the connection right after it. The nginx, the
# upstream and the requests are in test/t/cases/_filter_redirect.rb (ports
# 18303 and 18304).

t = SimpleTest.new "ngx_mruby test: Nginx.redirect with a path in an output filter"

# The "key=value" lines of the helper, as a Hash.
r = {}
`ruby test/t/cases/_filter_redirect.rb`.split("\n").each do |line|
  key, value = line.split('=', 2)
  r[key] = value
end

if r['error'] || r['workers'] != '' || r['exit'] != 'exited 0' || r['sanitizer']
  puts r.inspect
  log = File.join(ENV['NGINX_INSTALL_DIR'], 'logs', 'filter_redirect.error.log')
  puts File.read(log) if File.exist?(log)
end

# The status line and the body of the target, and those of the next request
def filter_redirect_answer(line, body)
  "#{line}|#{body}|HTTP/1.1 200 OK|next response||EOF"
end

FILTER_REDIRECT_TARGETS = {
  'return' => ['HTTP/1.1 200 OK', 'target'],
  'no_content' => ['HTTP/1.1 204 No Content', ''],
  'long' => ['HTTP/1.1 200 OK', '200000 bytes'],
  'listing/' => ['HTTP/1.1 200 OK', 'a page'],
  'handler' => ['HTTP/1.1 200 OK', 'target'],
  'wait' => ['HTTP/1.1 200 OK', 'target'],
  # an access handler that sets no status, and a content handler
  'access' => ['HTTP/1.1 200 OK', 'target'],
  'upstream' => ['HTTP/1.1 200 OK', 'target'],
  'chunked' => ['HTTP/1.1 200 OK', 'target'],
}

['header', 'body'].each do |filter|
  # A static file, and the response of an upstream, whose status line stays
  # as it is unless it is that of a response without a body
  FILTER_REDIRECT_TARGETS.each do |to, answer|
    ['static', 'upstream'].each do |from|
      line, body = answer
      line = 'HTTP/1.1 200 OK' if from == 'upstream'
      t.assert('filter redirect', "#{filter} filter, #{from} to #{to}") do
        t.assert_equal filter_redirect_answer(line, body), r["#{filter} #{from} #{to}"]
      end
    end
  end

  ['long', 'handler', 'access', 'unbuffered', 'not_modified', 'to_cache', 'cached', 'uncached', 'fastcgi',
   'fastcgi_unbuffered'].each do |from|
    ['return', 'upstream', 'access'].each do |to|
      t.assert('filter redirect', "#{filter} filter, #{from} to #{to}") do
        t.assert_equal filter_redirect_answer('HTTP/1.1 200 OK', 'target'), r["#{filter} #{from} #{to}"]
      end
    end
  end

  t.assert('filter redirect', "#{filter} filter, the status line of an upstream") do
    t.assert_equal filter_redirect_answer('HTTP/1.1 404 Nothing Here', 'target'), r["#{filter} not_found return"]
    t.assert_equal filter_redirect_answer('HTTP/1.1 200 OK', 'target'), r["#{filter} not_found upstream"]
    t.assert_equal filter_redirect_answer('HTTP/1.1 404 Nothing Here', 'target'), r["#{filter} not_found access"]
  end

  # nginx answers 412 for a request whose If-Match does not hold, in place of
  # the response of the location. The filter runs on that answer, and the
  # target takes its place, with its status.
  ['static', 'handler', 'access', 'to_cache', 'cached', 'uncached'].each do |from|
    { 'return' => 'target', 'handler' => 'target', 'wait' => 'target', 'access' => 'target', 'upstream' => 'target',
      'long' => '200000 bytes' }.each do |to, body|
      t.assert('filter redirect', "#{filter} filter, #{from} to #{to}, If-Match does not hold") do
        t.assert_equal filter_redirect_answer('HTTP/1.1 412 Precondition Failed', body),
                       r["precondition #{filter} #{from} #{to}"]
      end
    end
  end

  # The target gets the body of the request that nginx had read for the first
  # upstream, from memory or from a file.
  ['upstream', 'unbuffered'].each do |from|
    ['1000', '200000'].each do |size|
      t.assert('filter redirect', "#{filter} filter, #{from} to an upstream, a request with a body of #{size} bytes") do
        t.assert_equal filter_redirect_answer('HTTP/1.1 200 OK', "POST #{size}"),
                       r["request_body #{filter} #{from} #{size}"]
      end
    end
  end

  # In the includes of a page, the output of the target takes the place of
  # the one of the location.
  t.assert('filter redirect', "#{filter} filter, two includes of a page") do
    t.assert_equal filter_redirect_answer('HTTP/1.1 200 OK', 'before target between target after'), r["page #{filter}"]
  end

  # What asked for the subrequest gets the answer of the target.
  t.assert('filter redirect', "#{filter} filter, auth_request and Nginx::Async::HTTP.sub_request") do
    t.assert_equal filter_redirect_answer('HTTP/1.1 200 OK', 'original'), r["auth #{filter}"]
    t.assert_equal filter_redirect_answer('HTTP/1.1 200 OK', 'target'), r["sub_request #{filter}"]
  end

  t.assert('filter redirect', "#{filter} filter, two more redirects after the call") do
    t.assert_equal filter_redirect_answer('HTTP/1.1 200 OK', 'target'), r["more #{filter}"]
  end

  # A filter that redirects its own location ends as a cycle of nginx's own
  # internal redirects does, with a 500 that closes the connection.
  t.assert('filter redirect', "#{filter} filter, a location that redirects to itself") do
    t.assert_equal 'HTTP/1.1 500 Internal Server Error|a page|none|||EOF', r["self #{filter}"]
  end
end

# A body filter does not run for a response without a length.
t.assert('filter redirect', 'a response without a length') do
  t.assert_equal filter_redirect_answer('HTTP/1.1 200 OK', 'target'), r['header chunked return']
  t.assert_equal filter_redirect_answer('HTTP/1.1 200 OK', 'target'), r['header chunked upstream']
  t.assert_equal filter_redirect_answer('HTTP/1.1 200 OK', 'original'), r['body chunked return']
end

t.assert('filter redirect', 'the worker stays until nginx is stopped') do
  t.assert_equal nil, r['error']
  t.assert_equal '', r['workers']
  t.assert_equal 'exited 0', r['exit']
  t.assert_equal nil, r['sanitizer']
end

t.report
