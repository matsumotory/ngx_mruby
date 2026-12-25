# Nginx::Headers_out Content-Length in a configuration without an mruby output
# filter. test/t/cases/_workers.rb starts that nginx, sends each request and
# GET /next on one connection, and prints what nginx sent.
# Config: test/conf/workers/content_length.conf (port 18302). The other rules
# are in test/t/cases/content_length.rb. workers_nginx is in
# test/t/cases/_prelude.rb.

t = SimpleTest.new "ngx_mruby test: Nginx::Headers_out Content-Length without an output filter"

CONTENT_LENGTH_RUN = workers_nginx('content_length')

# [status line, header fields (names in lower case), the rest]
def content_length_head(raw)
  head, rest = raw.split("\r\n\r\n", 2)
  lines = head.to_s.split("\r\n")
  fields = {}
  lines[1..-1].to_a.each do |line|
    name, value = line.split(':', 2)
    fields[name.downcase] = value.to_s.strip
  end
  [lines[0], fields, rest.to_s]
end

[
  ['/short', '10', nil, '0123456789'],
  ['/long', '10', nil, '0123456789'],
  ['/proxied', '10', nil, '0123456789'],
  ['/delete', nil, 'chunked', "a\r\n0123456789\r\n0\r\n\r\n"],
].each do |path, length, encoding, body|
  t.assert('Content-Length without an output filter', path) do
    hex = (CONTENT_LENGTH_RUN["exchange #{path}"] || [])[0]
    line, fields, rest = content_length_head([hex.to_s].pack('H*'))
    t.assert_equal 'HTTP/1.1 200 OK', line
    t.assert_equal length, fields['content-length']
    t.assert_equal encoding, fields['transfer-encoding']
    # the bytes of the body, and the next response right after them
    t.assert_equal body, rest.byteslice(0, body.bytesize)
    line, fields, rest = content_length_head(rest.byteslice(body.bytesize, rest.bytesize).to_s)
    t.assert_equal 'HTTP/1.1 200 OK', line
    t.assert_equal 'next response', rest
  end
end

t.assert('Content-Length without an output filter', 'the run of the second nginx') do
  t.assert_equal nil, CONTENT_LENGTH_RUN['error']
  t.assert_equal nil, CONTENT_LENGTH_RUN['sanitizer']
  t.assert_equal ['0'], CONTENT_LENGTH_RUN['error_lines']
  t.assert_equal ['master exited 0; 1 of 1 workers ended'], CONTENT_LENGTH_RUN['exit']
end

t.report
