# The header of a response and the bytes that follow it agree when an mruby
# handler or output filter decides one of them: the client can read the
# response by the rules of HTTP/1.1, and the next response on the same
# connection starts right after it.
# Config: test/conf/conf.d/130-response-framing.conf (port 18300, upstreams
# on 18301 and 18319). Client: test/t/cases/_response_framing_client.rb.

t = SimpleTest.new "ngx_mruby test: the framing of responses"

# Sends the requests ([method, path, header lines]) and then GET /next on one
# connection, all at once. Returns how the connection ended, the milliseconds
# until then, the bytes that nginx sent, and the methods of the requests.
def framing_exchange(*requests)
  payload = requests.map { |method, path, headers|
    "#{method} #{path} HTTP/1.1\r\nHost: localhost\r\n#{headers}\r\n"
  }.join
  payload += "GET /next HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
  out = `ruby #{suite_path('test/t/cases/_response_framing_client.rb')} #{payload.unpack('H*')[0]}`.chomp
  status, ms, hex = out.split(':', 3)
  [status, ms.to_i, [hex.to_s].pack('H*'), requests.map { |r| r[0] } + ['GET']]
end

# Splits what nginx sent into the responses to the methods, by the rules of
# HTTP/1.1. Returns [status line, header fields (names in lower case), body]
# for each response, and the bytes after the last one.
def framing_split(raw, methods)
  rest = raw
  responses = methods.map do |method|
    head, after = rest.split("\r\n\r\n", 2)
    after = after.to_s
    lines = head.to_s.split("\r\n")
    fields = {}
    lines[1..-1].to_a.each do |line|
      name, value = line.split(':', 2)
      fields[name.downcase] = value.to_s.strip
    end
    code = lines[0].to_s.split(' ')[1]
    body = ''
    if method == 'HEAD' || code == '204' || code == '304'
      rest = after
    elsif fields['transfer-encoding'] == 'chunked'
      loop do
        size, after = after.split("\r\n", 2)
        size = size.to_s.to_i(16)
        after = after.to_s
        body += after.byteslice(0, size).to_s
        after = after.byteslice(size + 2, after.bytesize).to_s
        break if size == 0
      end
      rest = after
    elsif fields['content-length']
      length = fields['content-length'].to_i
      body = after.byteslice(0, length).to_s
      rest = after.byteslice(length, after.bytesize).to_s
    else
      body = after
      rest = ''
    end
    [lines[0], fields, body]
  end
  [responses, rest]
end

# One request, then GET /next. The connection stays open for the second
# request, whose response starts right after the first one and is complete.
# Returns the first response.
def framing_first(t, method, path, headers = '')
  status, _ms, raw, methods = framing_exchange([method, path, headers])
  responses, rest = framing_split(raw, methods)
  first, second = responses
  t.assert_equal 'EOF', status
  t.assert_equal 'HTTP/1.1 200 OK', second[0]
  t.assert_equal 'next response', second[2]
  t.assert_equal '', rest
  first
end

FRAMING_UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ\n!"

# A body filter makes a new body, and nginx cuts no range out of the old one:
# the client gets the whole new body with 200, as it does when nginx does not
# support ranges for a resource.
['/range/static', '/range/cached'].each do |path|
  ['bytes=0-0', 'bytes=0-0,2-2', 'bytes=-3', 'bytes=900-'].each do |range|
    t.assert('response framing', "#{path} through a body filter, with Range: #{range}") do
      line, fields, body = framing_first(t, 'GET', path, "Range: #{range}\r\n")
      t.assert_equal 'HTTP/1.1 200 OK', line
      t.assert_equal FRAMING_UPPER.bytesize.to_s, fields['content-length']
      t.assert_equal nil, fields['content-range']
      t.assert_equal nil, fields['accept-ranges']
      t.assert_equal FRAMING_UPPER, body
    end
  end

  t.assert('response framing', "#{path} through a body filter, without Range") do
    line, fields, body = framing_first(t, 'GET', path)
    t.assert_equal 'HTTP/1.1 200 OK', line
    t.assert_equal FRAMING_UPPER.bytesize.to_s, fields['content-length']
    t.assert_equal nil, fields['accept-ranges']
    t.assert_equal FRAMING_UPPER, body
  end
end

t.assert('response framing', 'a range through a header filter alone') do
  line, fields, body = framing_first(t, 'GET', '/range/header_filter', "Range: bytes=2-4\r\n")
  t.assert_equal 'HTTP/1.1 206 Partial Content', line
  t.assert_equal 'bytes 2-4/27', fields['content-range']
  t.assert_equal '3', fields['content-length']
  t.assert_equal 'ran', fields['x-header-filter']
  t.assert_equal 'cde', body
end

t.report
