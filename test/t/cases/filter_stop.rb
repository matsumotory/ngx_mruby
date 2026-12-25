# An output filter whose code ends with an exception that it does not rescue:
# the client gets 500 in place of the response, with none of its headers and
# nothing of its body, whatever made the response. error_page can give the
# page of the 500. A filter that rescues the exception lets the response go on.
# Config: test/conf/conf.d/140-filter-stop.conf (port 18305 for HTTP/1.1,
# 18307 for HTTP/2 and HTTP/3, upstreams on 18306 and 18308). Client:
# test/t/cases/_filter_stop_client.rb.

t = SimpleTest.new "ngx_mruby test: output filters that raise"

# Sends the request and then GET /next on one connection, all at once.
# Returns how the connection ended and the bytes that nginx sent.
def filter_stop_exchange(method, path, headers = '', host = 'localhost')
  payload = "#{method} #{path} HTTP/1.1\r\nHost: #{host}\r\n#{headers}\r\n" \
            "GET /next HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
  out = `ruby #{suite_path('test/t/cases/_filter_stop_client.rb')} #{payload.unpack('H*')[0]}`.chomp
  status, hex = out.split(':', 2)
  [status, [hex.to_s].pack('H*')]
end

# Splits the first response off, by the rules of HTTP/1.1. Returns its status
# line, its header fields (names in lower case), its body, and the bytes after
# it.
def filter_stop_split(raw, method = 'GET')
  head, rest = raw.split("\r\n\r\n", 2)
  lines = head.to_s.split("\r\n")
  fields = {}
  lines[1..-1].to_a.each do |line|
    name, value = line.split(':', 2)
    fields[name.downcase] = value.to_s.strip
  end
  rest = rest.to_s
  body = ''
  return [lines[0], fields, body, rest] if method == 'HEAD'

  if fields['transfer-encoding'] == 'chunked'
    loop do
      size, rest = rest.split("\r\n", 2)
      size = size.to_s.to_i(16)
      body += rest.to_s.byteslice(0, size).to_s
      rest = rest.to_s.byteslice(size + 2, rest.to_s.bytesize).to_s
      break if size == 0
    end
  else
    length = fields['content-length'].to_i
    body = rest.byteslice(0, length).to_s
    rest = rest.byteslice(length, rest.bytesize).to_s
  end
  [lines[0], fields, body, rest]
end

# nginx's own page for the 500.
def filter_stop_page?(body)
  body.include?('<title>500 Internal Server Error</title>') && body.end_with?("</html>\r\n")
end

# The response is nginx's 500 alone: its own page with its length, none of
# the headers and nothing of the body of the response that the filter ran on.
# nginx closes the connection after a 500, so nothing follows.
def filter_stop_refused(t, method, path, headers = '', host = 'localhost')
  status, raw = filter_stop_exchange(method, path, headers, host)
  line, fields, body, rest = filter_stop_split(raw, method)
  t.assert_equal 'EOF', status
  t.assert_equal 'HTTP/1.1 500 Internal Server Error', line
  t.assert_equal %w[connection content-length content-type date server], (fields.keys - ['x-cache']).sort
  t.assert_equal 'text/html', fields['content-type']
  t.assert_equal 'close', fields['connection']
  if method == 'HEAD'
    t.assert_equal '', body
  else
    t.assert_equal fields['content-length'].to_i, body.bytesize
    t.assert_true filter_stop_page?(body), body
  end
  t.assert_equal '', rest
  t.assert_not_include raw, 'origin'
  fields
end

# The response goes on, with the status, and so does the connection: the
# response of /next follows.
def filter_stop_sent(t, method, path, headers = '')
  status, raw = filter_stop_exchange(method, path, headers)
  line, fields, body, rest = filter_stop_split(raw, method)
  next_line, _fields, next_body, after = filter_stop_split(rest)
  t.assert_equal 'EOF', status
  t.assert_equal 'HTTP/1.1 200 OK', next_line
  t.assert_equal 'next response', next_body
  t.assert_equal '', after
  [line, fields, body]
end

def filter_stop_log(offset)
  File.open(File.join(ENV['NGINX_INSTALL_DIR'], 'logs', 'error.log')) { |f| f.seek(offset); f.read.to_s.split("\n") }
end

def filter_stop_log_size
  File.size(File.join(ENV['NGINX_INSTALL_DIR'], 'logs', 'error.log'))
end

%w[static return not_found moved unauthorized unreachable proxy unbuffered fastcgi handler handler_empty handler_async
   rewrite access].each do |source|
  %w[header body].each do |filter|
    t.assert('filter stop', "a #{filter} filter that raises, on the response of #{source}") do
      offset = filter_stop_log_size
      filter_stop_refused(t, 'GET', "/#{filter}/#{source}")
      raised = filter_stop_log(offset).select { |l| l.include?('mrb_run failed') }
      # the filter does not run again on nginx's page
      t.assert_equal 1, raised.size
    end
  end
end

%w[long long_unbuffered].each do |source|
  t.assert('filter stop', "a body filter that raises, on the response of #{source}") do
    filter_stop_refused(t, 'GET', "/body/#{source}")
  end
end

%w[static proxy handler].each do |source|
  t.assert('filter stop', "a body filter that raises after a header filter, on the response of #{source}") do
    filter_stop_refused(t, 'GET', "/both/#{source}")
  end

  %w[header body].each do |filter|
    t.assert('filter stop', "a #{filter} filter that raises, on the response of #{source} to HEAD") do
      filter_stop_refused(t, 'HEAD', "/#{filter}/#{source}")
    end
  end
end

# A response that nginx cuts to a range, answers with 304 or replaces with 412
# before the filter runs on it.
[
  ['Range: bytes=1-2', '206 Partial Content'],
  ['If-None-Match: *', '304 Not Modified'],
  ['If-Match: "another"', '412 Precondition Failed'],
  ['If-Unmodified-Since: Sat, 01 Jan 2000 00:00:00 GMT', '412 Precondition Failed']
].each do |header, status|
  %w[header body].each do |filter|
    # a body filter does not run on the 304 of nginx, which has no
    # Content-Length
    next if filter == 'body' && status.start_with?('304')

    t.assert('filter stop', "a #{filter} filter that raises, on a #{status[0, 3]} (#{header.split(':')[0]})") do
      filter_stop_refused(t, 'GET', "/#{filter}/static", "#{header}\r\n")
    end
  end

  t.assert('filter stop', "the response without the exception is a #{status[0, 3]} (#{header.split(':')[0]})") do
    _end, raw = filter_stop_exchange('GET', '/rescued/header/static', "#{header}\r\n")
    line, fields, = filter_stop_split(raw)
    t.assert_equal ["HTTP/1.1 #{status}", 'rescued'], [line, fields['x-filter']]
  end
end

t.assert('filter stop', 'a 304 in a location with a body filter that raises') do
  line, _fields, body = filter_stop_sent(t, 'GET', '/body/static', "If-None-Match: *\r\n")
  t.assert_equal ['HTTP/1.1 304 Not Modified', ''], [line, body]
end

%w[static proxy handler].each do |source|
  %w[header body].each do |filter|
    t.assert('filter stop', "a #{filter} filter that rescues the exception, on the response of #{source}") do
      line, fields, body = filter_stop_sent(t, 'GET', "/rescued/#{filter}/#{source}")
      t.assert_equal 'HTTP/1.1 200 OK', line
      t.assert_equal 'rescued', fields['x-filter']
      t.assert_equal '6', fields['content-length']
      t.assert_equal 'origin', body
    end
  end
end

# The page of error_page: a file, the response of an upstream and of a
# handler, and one that nginx writes in parts. The client gets all of it.
%w[static proxy handler].each do |source|
  %w[header body].each do |filter|
    {
      '/page/static' => 'page of a file',
      '/page/proxy' => 'page of an upstream',
      '/page/handler' => 'page of a handler',
      '@page' => 'page of a named location',
      '/page/filtered' => 'PAGE',
      '/page/slow' => '0123456789' * 20_000
    }.each do |page, text|
      t.assert('filter stop', "error_page 500 #{page} for a #{filter} filter on the response of #{source}") do
        status, raw = filter_stop_exchange('GET', "/error_page/#{filter}/#{source}?page=#{page}")
        line, fields, body, rest = filter_stop_split(raw)
        t.assert_equal 'EOF', status
        t.assert_equal 'HTTP/1.1 500 Internal Server Error', line
        t.assert_equal text.bytesize.to_s, fields['content-length']
        t.assert_true body == text, "the page has #{body.bytesize} bytes"
        t.assert_nil fields['x-origin']
        t.assert_equal '', rest
      end
    end

    t.assert('filter stop', "error_page 500 with a URL for a #{filter} filter on the response of #{source}") do
      status, raw = filter_stop_exchange('GET', "/error_page/#{filter}/#{source}?page=http://localhost/error")
      line, fields, body, rest = filter_stop_split(raw)
      t.assert_equal 'EOF', status
      t.assert_equal 'HTTP/1.1 302 Moved Temporarily', line
      t.assert_equal 'http://localhost/error', fields['location']
      t.assert_include body, '<title>302 Found</title>'
      t.assert_equal '', rest
    end
  end
end

t.assert('filter stop', 'error_page with a status of its own') do
  status, raw = filter_stop_exchange('GET', '/error_page/status')
  line, _fields, body, rest = filter_stop_split(raw)
  t.assert_equal 'EOF', status
  t.assert_equal 'HTTP/1.1 200 OK', line
  t.assert_equal 'page of a handler', body
  t.assert_equal '', rest
end

# nginx uses error_page once for a request: a page that it made itself, such as
# a 404, counts, unless recursive_error_pages is on.
t.assert('filter stop', "error_page 500 for a body filter that raises on nginx's own page for a 404") do
  filter_stop_refused(t, 'GET', '/own_page/not_found')
  status, raw = filter_stop_exchange('GET', '/own_page/recursive')
  line, _fields, body, rest = filter_stop_split(raw)
  t.assert_equal ['EOF', 'HTTP/1.1 500 Internal Server Error', 'page of a file', ''], [status, line, body, rest]
end

# A filter of the server runs on the page of error_page as well, and raises
# there too: nginx answers with its own page, and the filter does not run on
# that one. With recursive_error_pages, nginx asks for the page again, up to
# its limit of internal redirects.
{ 'header' => 2, 'body' => 2, 'recursive' => 11 }.each do |name, runs|
  t.assert('filter stop', "a filter of the server that raises on the page of error_page too (#{name})") do
    offset = filter_stop_log_size
    filter_stop_refused(t, 'GET', '/', '', "#{name}.filter-stop.test")
    raised = filter_stop_log(offset).select { |l| l.include?('mrb_run failed') }
    t.assert_equal runs, raised.size
  end
end

t.assert('filter stop', 'a page of error_page with a filter of its own, in a server whose filter raises') do
  status, raw = filter_stop_exchange('GET', '/', '', 'own.filter-stop.test')
  line, _fields, body, rest = filter_stop_split(raw)
  t.assert_equal ['EOF', 'HTTP/1.1 500 Internal Server Error', 'page', ''], [status, line, body, rest]
end

# Subrequests: the page of nginx for the 500 of the subrequest takes the place
# of the include, and the rest of the page and the connection go on.
%w[static proxy fastcgi handler].each do |source|
  %w[header body].each do |filter|
    t.assert('filter stop', "an SSI include with a #{filter} filter that raises, on the response of #{source}") do
      line, _fields, body = filter_stop_sent(t, 'GET', "/ssi?part=/#{filter}/#{source}")
      t.assert_equal 'HTTP/1.1 200 OK', line
      before, after = body.split(' between ', 2)
      t.assert_equal 'before ', before[0, 7]
      t.assert_true filter_stop_page?(before[7..-1]), body
      t.assert_not_include before, 'origin'
      t.assert_equal 'origin after', after

      line, _fields, body = filter_stop_sent(t, 'GET', "/ssi_last?part=/#{filter}/#{source}")
      t.assert_equal 'HTTP/1.1 200 OK', line
      before, after = body.split(' between ', 2)
      t.assert_equal 'before origin', before
      t.assert_equal ' after', after.to_s[-6, 6]
      t.assert_true filter_stop_page?(after[0...-6]), body
      t.assert_not_include after, 'origin'
    end

    t.assert('filter stop', "Nginx::Async::HTTP.sub_request to a #{filter} filter that raises, on #{source}") do
      line, _fields, body = filter_stop_sent(t, 'GET', "/sub_request?part=/#{filter}/#{source}")
      t.assert_equal 'HTTP/1.1 200 OK', line
      t.assert_equal '500 "" []', body
    end
  end
end

t.assert('filter stop', 'auth_request with a header filter that raises') do
  filter_stop_refused(t, 'GET', '/auth')
end

# A cache keeps the response of the upstream, not the 500. It keeps none when
# the header filter refused the response before nginx read its body.
# The argument keeps the responses of an earlier run, which the cache can
# still have, out of the case.
FILTER_STOP_RUN = "run=#{Process.pid}.#{Time.now.to_f}"

t.assert('filter stop', 'the cache of a location with a body filter that raises') do
  fields = filter_stop_refused(t, 'GET', "/cache/body?#{FILTER_STOP_RUN}", "X-Fail: yes\r\n")
  t.assert_equal 'MISS', fields['x-cache']
  line, fields, body = filter_stop_sent(t, 'GET', "/cache/body?#{FILTER_STOP_RUN}")
  t.assert_equal ['HTTP/1.1 200 OK', 'HIT', 'yes'], [line, fields['x-cache'], fields['x-origin']]
  t.assert_equal fields['content-length'].to_i, body.bytesize
  t.assert_true body.to_f > 1, body
  fields = filter_stop_refused(t, 'GET', "/cache/body?#{FILTER_STOP_RUN}", "X-Fail: yes\r\n")
  t.assert_equal 'HIT', fields['x-cache']
  t.assert_equal ['HIT', body], filter_stop_sent(t, 'GET', "/cache/body?#{FILTER_STOP_RUN}").then { |_, f, b| [f['x-cache'], b] }
end

t.assert('filter stop', 'the cache of a location with a header filter that raises') do
  fields = filter_stop_refused(t, 'GET', "/cache/header?#{FILTER_STOP_RUN}", "X-Fail: yes\r\n")
  t.assert_equal 'MISS', fields['x-cache']
  _line, fields, body = filter_stop_sent(t, 'GET', "/cache/header?#{FILTER_STOP_RUN}")
  t.assert_equal 'MISS', fields['x-cache']
  fields = filter_stop_refused(t, 'GET', "/cache/header?#{FILTER_STOP_RUN}", "X-Fail: yes\r\n")
  t.assert_equal 'HIT', fields['x-cache']
  t.assert_equal ['HIT', body], filter_stop_sent(t, 'GET', "/cache/header?#{FILTER_STOP_RUN}").then { |_, f, b| [f['x-cache'], b] }
end

# nginx answers 412 itself to these requests for a cacheable response, while it
# has not read the body of the upstream, and the filter runs on the 412.
%w[header body].each do |filter|
  t.assert('filter stop', "a #{filter} filter that raises, on a 412 in place of the response of an upstream") do
    fields = filter_stop_refused(t, 'GET', "/cache/#{filter}?412.#{FILTER_STOP_RUN}", "X-Fail: yes\r\nIf-Match: \"another\"\r\n")
    t.assert_equal 'MISS', fields['x-cache']
  end
end

# The request in the background with which nginx updates the cache has the
# headers of the request of the client, and nobody gets its response.
t.assert('filter stop', 'the update of a cache in the background with a header filter that raises') do
  _line, fields, first = filter_stop_sent(t, 'GET', "/cache/background?#{FILTER_STOP_RUN}")
  t.assert_equal 'MISS', fields['x-cache']
  sleep 2.1
  fields = filter_stop_refused(t, 'GET', "/cache/background?#{FILTER_STOP_RUN}", "X-Fail: yes\r\n")
  t.assert_equal 'STALE', fields['x-cache']
  _line, fields, second = filter_stop_sent(t, 'GET', "/cache/background?#{FILTER_STOP_RUN}")
  t.assert_include %w[HIT STALE], fields['x-cache']
  t.assert_true second.to_f > first.to_f, "#{first} #{second}"
end

# nginx keeps the connection to the upstream after a response that a body
# filter refused, as after any other.
t.assert('filter stop', 'the connection to the upstream after a body filter that raises') do
  connection, requests = filter_stop_sent(t, 'GET', '/kept_upstream')[2].split(' ')
  filter_stop_refused(t, 'GET', '/kept_upstream', "X-Fail: yes\r\n")
  t.assert_equal "#{connection} #{requests.to_i + 2}", filter_stop_sent(t, 'GET', '/kept_upstream')[2]
end

# An event filter with "change" has read the header of the stream before the
# header filter raises. It does not take the page of nginx for the stream.
t.assert('filter stop', 'a header filter that raises on a stream of an event filter') do
  line, _fields, body = filter_stop_sent(t, 'GET', '/event')
  t.assert_equal ['HTTP/1.1 200 OK', "event: message\ndata: changed\n\n"], [line, body]
  filter_stop_refused(t, 'GET', '/event', "X-Fail: yes\r\n")
end

# mruby_output_body_reader comes before the body filter, so its code runs for
# the response that the body filter refused, and again for nginx's page. A
# header filter that raises keeps nginx from reading the body: the code runs
# for nginx's page only.
{ 'header' => [], 'body' => ['200 origin'] }.each do |filter, before|
  t.assert('filter stop', "a body reader before a #{filter} filter that raises") do
    offset = filter_stop_log_size
    filter_stop_refused(t, 'GET', "/reader/#{filter}")
    read = filter_stop_log(offset).map { |l| l[/filter stop reader: (\d+ (origin|<html>))/, 1] }.compact
    t.assert_equal before + ['500 <html>'], read
  end
end

# For the response to HEAD of an upstream, nginx has no body for the filter.
t.assert('filter stop', 'a body filter that raises for an empty body, on the response of an upstream to HEAD') do
  line, _fields, body = filter_stop_sent(t, 'GET', '/json')
  t.assert_equal ['HTTP/1.1 200 OK', '{"origin":1}'], [line, body]
  filter_stop_refused(t, 'HEAD', '/json')
end

# Nginx::Filter#body raises for a body above MRB_STR_LENGTH_MAX.
t.assert('filter stop', 'a body that is too large for Nginx::Filter#body') do
  path = html_path('filter_stop_large.txt')
  File.open(path, 'w') { |f| f.write 'a' * 10_485_761 }
  begin
    offset = filter_stop_log_size
    filter_stop_refused(t, 'GET', '/large')
    raised = filter_stop_log(offset).select { |l| l.include?('mrb_run failed') }
    t.assert_equal 1, raised.size
    t.assert_include raised[0].to_s, 'ArgumentError'

    line, fields, body = filter_stop_sent(t, 'GET', '/large_rescued')
    t.assert_equal ['HTTP/1.1 200 OK', 'too large', '10485761'], [line, fields['x-filter'], fields['content-length']]
    t.assert_true body == 'a' * 10_485_761, "#{body.bytesize} bytes"
  ensure
    File.unlink(path)
  end
end

# A script file without "cache" that nginx cannot load for a while: the filter
# does not run, and the client gets 500 in place of the response as well.
%w[header body].each do |filter|
  ['does not compile', 'is gone'].each do |state|
    t.assert('filter stop', "a #{filter} filter whose script file #{state}") do
      path = html_path('filter_stop_script.rb')
      script = File.open(path) { |f| f.read }
      line, fields, body = filter_stop_sent(t, 'GET', "/file/#{filter}")
      t.assert_equal ['HTTP/1.1 200 OK', 'ran', 'origin'], [line, fields['x-filter'], body]
      begin
        if state == 'is gone'
          File.unlink(path)
        else
          File.open(path, 'w') { |f| f.write "if true\n" }
        end
        filter_stop_refused(t, 'GET', "/file/#{filter}")
      ensure
        File.open(path, 'w') { |f| f.write script }
      end
      filter_stop_exchange('GET', '/file/content')
      line, fields, body = filter_stop_sent(t, 'GET', "/file/#{filter}")
      t.assert_equal ['HTTP/1.1 200 OK', 'ran', 'origin'], [line, fields['x-filter'], body]
    end
  end
end

%w[/header/static /header/proxy /body/static /body/proxy /body/handler].each do |path|
  HttpVersions::VERSIONS.each do |version|
    t.assert('filter stop', "#{path} over HTTP/#{version}") do
      res = HttpVersions.request(version, 18307, path)
      t.assert_equal [version, 500], [res.version, res.code]
      t.assert_true filter_stop_page?(res.body), res.body
      t.assert_nil res.headers['x-origin']
      t.assert_nil res.headers['etag']
    end
  end
end

# The filter runs on the 412 of nginx.
HttpVersions::VERSIONS.each do |version|
  %w[header body].each do |filter|
    t.assert('filter stop', "a #{filter} filter that raises, on a 412 (If-Match) over HTTP/#{version}") do
      res = HttpVersions.request(version, 18307, "/#{filter}/static", headers: { 'If-Match' => '"another"' })
      t.assert_equal [version, 500], [res.version, res.code]
      t.assert_true filter_stop_page?(res.body), res.body
    end
  end
end

HttpVersions::VERSIONS.each do |version|
  t.assert('filter stop', "a page of error_page that nginx writes in parts, over HTTP/#{version}") do
    res = HttpVersions.request(version, 18307, '/page')
    t.assert_equal [version, 500], [res.version, res.code]
    t.assert_true res.body == '0123456789' * 20_000, "the page has #{res.body.bytesize} bytes"
  end
end

t.assert('filter stop', 'two requests on one connection of HTTP/2') do
  out = `curl -sk --http2 --resolve localhost:18307:127.0.0.1 -w '|%{http_code} %{num_connects}|' https://localhost:18307/body/proxy https://localhost:18307/next`
  t.assert_true out =~ %r{</html>\r\n\|500 1\|next response\|200 0\|\z}, out
end

# The trailers of an upstream come after its body, when the body filter has
# refused the response. nginx logs each trailer that it writes at the debug
# level: the upstream, which is the same nginx, writes one.
t.assert('filter stop', 'the trailers of an upstream') do
  offset = filter_stop_log_size
  head = `curl -sk --http2 --resolve localhost:18307:127.0.0.1 -o /dev/null -D - https://localhost:18307/grpc/body`
  t.assert_include head, 'HTTP/2 500'
  t.assert_not_include head, 'x-origin'
  trailers = filter_stop_log(offset).select { |l| l.include?('http2 output trailer: "x-origin-trailer') }
  t.assert_equal 1, trailers.size
end

t.report
