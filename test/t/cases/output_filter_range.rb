# A request with Range in a location with an mruby body filter in front of an
# upstream: the filter reads the whole body, and the client gets the whole new
# body with 200. Config: test/conf/conf.d/163-output-filter-range.conf. Client,
# and the FastCGI, uwsgi and SCGI server:
# test/t/cases/_output_filter_range_client.rb.

t = SimpleTest.new "ngx_mruby test: Range with an output filter in front of an upstream"

LETTERS = "abcdefghijklmnopqrstuvwxyz\n"
UPPER = LETTERS.upcase + '!'
RANGE = "Range: bytes=2-4\r\n"

# Sends one request, whose body comes in the pieces of an Array, and returns
# [status, header fields (names in lower case), body]. The body has the length
# that the header announces.
def range_request(t, path, headers = RANGE, method = 'GET', pieces = [])
  head = "#{method} #{path} HTTP/1.1\r\nHost: output_filter_range\r\nX-First: 1\r\n#{headers}X-Last: 2\r\n" \
         "Connection: close\r\n"
  head += "Content-Length: #{pieces.join.bytesize}\r\n" unless pieces.empty?
  args = [head + "\r\n", *pieces].map { |piece| piece.unpack('H*')[0] }.join(' ')
  out = `ruby #{suite_path('test/t/cases/_output_filter_range_client.rb')} #{args}`.chomp
  ended, hex = out.split(':', 2)
  t.assert_equal 'EOF', ended
  head, body = [hex.to_s].pack('H*').split("\r\n\r\n", 2)
  line, *lines = head.to_s.split("\r\n")
  fields = {}
  lines.each do |l|
    name, value = l.split(':', 2)
    fields[name.downcase] = value.to_s.strip
  end
  t.assert_equal fields['content-length'], body.to_s.bytesize.to_s if fields['content-length']
  [line.to_s.split(' ')[1], fields, body]
end

# The whole new body, with nothing of a range in the header.
def assert_whole(t, expected, response)
  status, fields, body = response
  t.assert_equal '200', status
  t.assert_equal expected, body
  t.assert_equal expected.bytesize.to_s, fields['content-length']
  t.assert_equal nil, fields['content-range']
end

def assert_part(t, response)
  status, fields, body = response
  t.assert_equal '206', status
  t.assert_equal 'cde', body
  t.assert_equal 'bytes 2-4/27', fields['content-range']
end

['buffered', 'unbuffered', 'request_unbuffered', 'cached', 'cached', 'cached_offset', 'outer'].each do |name|
  t.assert('output filter range', "/#{name}/, a part of the body") do
    [RANGE, "Range: bytes=0-0,2-2\r\n", "Range: bytes=-3\r\n", "Range: bytes=900-\r\n", ''].each do |headers|
      assert_whole t, UPPER, range_request(t, "/#{name}/letters", headers)
    end
  end
end

# The other headers go to the upstream as before, If-Range included, also those
# of a request with so many that nginx keeps them in several pieces.
t.assert('output filter range', 'the headers of the request to the upstream') do
  many = Array.new(45) { |i| "X-Filler-#{i}: #{i}\r\n" }
  if_range = "If-Range: \"x\"\r\n"
  [
    [RANGE],
    [if_range, RANGE],
    [RANGE, if_range, "range: bytes=0-0\r\n"],
    [*many, RANGE, *many],
    [RANGE, *many, if_range]
  ].each do |headers|
    body = "RANGE= IF_RANGE=#{headers.include?(if_range) ? '"X"' : ''} FIRST=1 LAST=2 GIVEN=!"
    ['buffered/asked', 'variables/', 'grpc/asked'].each do |path|
      assert_whole t, body, range_request(t, "/#{path}", headers.join)
    end
  end
end

# nginx makes the request to the upstream when it has the body of the request,
# or before that.
t.assert('output filter range', 'a request with a body') do
  %w[buffered request_unbuffered cached grpc].each do |name|
    [['body'], ['bo', 'dy'], ['b' * 5000, 'd' * 50_000]].each do |pieces|
      response = range_request(t, "/#{name}/asked", RANGE, 'POST', pieces)
      assert_whole t, 'RANGE= IF_RANGE= FIRST=1 LAST=2 GIVEN=!', response
    end
  end
end

t.assert('output filter range', 'FastCGI, uwsgi and SCGI') do
  {
    "#{RANGE}If-Range: \"x\"\r\n" => 'HTTP_IF_RANGE HTTP_X_FIRST HTTP_X_LAST!',
    "#{RANGE}X-First: 3\r\n" => 'HTTP_X_FIRST HTTP_X_LAST!',
    '' => 'HTTP_X_FIRST HTTP_X_LAST!'
  }.each do |headers, body|
    %w[fastcgi fastcgi_params uwsgi scgi].each do |name|
      assert_whole t, body, range_request(t, "/#{name}/", headers)
    end
  end
end

# What nginx and the scripts read is the header of the client.
t.assert('output filter range', 'the header of the client') do
  _status, fields, body = range_request(t, '/values/asked')
  t.assert_equal 'RANGE= IF_RANGE= FIRST=1 LAST=2 GIVEN=BYTES=2-4!', body
  t.assert_equal 'bytes=2-4', fields['x-range']
  t.assert_equal 'bytes=2-4', fields['x-script-range']
  # the first response, and the one from the cache
  key = Time.now.to_f
  %w[MISS HIT].each do |cache|
    _status, fields, _body = range_request(t, "/cached/asked?#{key}")
    t.assert_equal cache, fields['x-cache']
    t.assert_equal 'bytes=2-4', fields['x-range']
    t.assert_equal 'bytes=2-4', fields['x-script-range']
  end
end

# A Vary of the upstream names the headers of the client: the next request with
# the same ones gets the response from the cache.
t.assert('output filter range', 'a cached response for each Range, with Vary') do
  key = Time.now.to_f
  if_range = "If-Range: \"x\"\r\n"
  [RANGE, "Range: bytes=0-0\r\n", "#{RANGE}#{if_range}", '', if_range].each do |headers|
    %w[MISS HIT HIT].each do |cache|
      response = range_request(t, "/cached/varied?#{key}", headers)
      assert_whole t, UPPER, response
      t.assert_equal cache, response[1]['x-cache']
    end
  end
end

t.assert('output filter range', 'a response that nginx does not put into the cache or take from it') do
  key = Time.now.to_f
  %w[MISS MISS HIT].each do |cache|
    response = range_request(t, "/cached_uses/letters?key=#{key}")
    assert_whole t, UPPER, response
    t.assert_equal cache, response[1]['x-cache']
  end
  { '' => UPPER, 'inner/' => LETTERS.upcase + '?' }.each do |level, body|
    path = "/cached_bypass/#{level}letters?key=#{key}#{level}"
    [
      ['', '', 'MISS'], ['', '', 'HIT'], ['&bypass=1', '', 'BYPASS'], ['', "X-Bypass: 1\r\n", 'BYPASS'],
      ['&bypass=0', '', 'HIT']
    ].each do |args, headers, cache|
      response = range_request(t, path + args, RANGE + headers)
      assert_whole t, body, response
      t.assert_equal cache, response[1]['x-cache']
    end
  end
end

t.assert('output filter range', 'a location without a body filter') do
  assert_part t, range_request(t, '/no_filter/letters')
  response = range_request(t, '/header_filter/letters')
  assert_part t, response
  t.assert_equal 'ran', response[1]['x-header-filter']
  _status, _fields, body = range_request(t, '/no_filter/asked', "#{RANGE}If-Range: \"x\"\r\n")
  t.assert_equal 'range=bytes=2-4 if_range="x" first=1 last=2 given=', body
end

# proxy_set_header passes the header on: the filter runs on the part.
t.assert('output filter range', 'a Range that the configuration sends') do
  status, _fields, body = range_request(t, '/given/letters')
  t.assert_equal '206', status
  t.assert_equal 'CDE!', body
  assert_whole t, UPPER, range_request(t, '/given/letters', '')
end

# The configuration sends Range alone: the upstream has the If-Range of the
# client as well, and sends a part only when the client has the same version of
# the file.
t.assert('output filter range', 'If-Range with a Range that the configuration sends') do
  _status, fields, _body = range_request(t, '/no_filter/letters')
  t.assert_true fields['etag'].to_s != ''
  status, _fields, body = range_request(t, '/given/letters', "#{RANGE}If-Range: #{fields['etag']}\r\n")
  t.assert_equal '206', status
  t.assert_equal 'CDE!', body
  ["\"other\"", 'Thu, 01 Jan 1970 00:00:01 GMT'].each do |version|
    assert_whole t, UPPER, range_request(t, '/given/letters', "#{RANGE}If-Range: #{version}\r\n")
  end
end

# nginx uses a header that a script sets like one of the client.
t.assert('output filter range', 'a Range that a script sets') do
  assert_whole t, UPPER, range_request(t, '/script_range/letters', '')
  assert_whole t, UPPER, range_request(t, '/script_range/letters', "Range: bytes=0-0\r\n")
  assert_whole t, UPPER, range_request(t, '/script_range_again/letters', "Range: bytes=0-0\r\n")
end

# The headers of a call are those of the subrequest.
t.assert('output filter range', 'a Range in a call of sub_request') do
  _status, _fields, body = range_request(t, '/sub_request?to=/no_filter/letters', '')
  t.assert_equal '206 cde', body
  _status, _fields, body = range_request(t, '/sub_request?to=/buffered/letters', '')
  t.assert_equal "200 #{UPPER}", body
end

t.assert('output filter range', 'a response in parts') do
  [RANGE, "#{RANGE}If-Range: \"other\"\r\n", "Range: bytes=12-14\r\nIf-Range: \"other\"\r\n", ''].each do |headers|
    assert_whole t, UPPER, range_request(t, '/slice/letters', headers)
  end
end

t.assert('output filter range', 'an "if" block') do
  assert_whole t, UPPER, range_request(t, '/if/letters?filter=1')
  assert_part t, range_request(t, '/if/letters')
  assert_whole t, UPPER, range_request(t, '/outside_if/letters')
  assert_whole t, UPPER, range_request(t, '/outside_if/letters?match=1')
end

# A nested location takes the filter of the location around it.
t.assert('output filter range', 'an inherited filter') do
  assert_whole t, UPPER, range_request(t, '/outer/inner/letters')
end

t.assert('output filter range', 'try_files') do
  assert_whole t, 'RANGE= IF_RANGE= FIRST=1 LAST=2 GIVEN=!', range_request(t, '/try_files/')
end

t.assert('output filter range', 'a subrequest') do
  _status, _fields, body = range_request(t, '/page')
  t.assert_true body.include?(UPPER)
end

# X-Accel-Redirect and error_page: the location that answers counts.
t.assert('output filter range', 'a response of another location') do
  assert_whole t, UPPER, range_request(t, '/accel/from_no_filter?to=/buffered/letters')
  assert_whole t, UPPER, range_request(t, '/accel/from_filter?to=/buffered/letters')
  assert_part t, range_request(t, '/accel/from_filter?to=/no_filter/letters')
  assert_part_after_error = lambda do |path|
    _status, fields, body = range_request(t, path)
    t.assert_equal 'cde', body
    t.assert_equal 'bytes 2-4/27', fields['content-range']
  end
  assert_part_after_error.call('/down/named')
  assert_part_after_error.call('/down/no_filter')
  ['/down/filter', '/down/both'].each do |path|
    _status, fields, body = range_request(t, path)
    t.assert_equal UPPER, body
    t.assert_equal nil, fields['content-range']
  end
  _status, _fields, body = range_request(t, '/down/script', "#{RANGE}If-Range: \"x\"\r\n")
  t.assert_equal '["bytes=2-4", "\"x\"", "2"]', body
end

# The slice module of nginx starts with the part that has the first byte of the
# range. A response with another status than 200 has no range, and the client
# would get the end of the body only.
t.assert('output filter range', 'the status of a header filter for a response in parts') do
  ['Range: bytes=12-14', 'Range: bytes=25-'].each do |range|
    status, fields, body = range_request(t, '/slice_status_marked/marked', "#{range}\r\nX-Status: 403\r\n")
    t.assert_equal '416', status
    t.assert_equal 'bytes */27', fields['content-range']
    t.assert_equal nil, fields['x-part']
    t.assert_equal fields['content-length'], body.bytesize.to_s
    # the filter sets its status for the 416 as well
    status, fields, body = range_request(t, '/slice_status/letters', "#{range}\r\nX-Status: 403\r\n")
    t.assert_equal '403', status
    t.assert_equal fields['content-length'], body.bytesize.to_s
  end
end

t.assert('output filter range', 'the status of a header filter for the first part, and no status') do
  ['', "Range: bytes=3-14\r\n", "Range: bytes=-3\r\n"].each do |headers|
    status, _fields, body = range_request(t, '/slice_status/letters', "#{headers}X-Status: 403\r\n")
    t.assert_equal '403', status
    t.assert_equal LETTERS, body
  end
  status, fields, body = range_request(t, '/slice_status/letters', "Range: bytes=12-14\r\n")
  t.assert_equal '206', status
  t.assert_equal 'bytes 12-14/27', fields['content-range']
  t.assert_equal 'mno', body
end

t.report
