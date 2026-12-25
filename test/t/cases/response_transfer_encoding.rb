# Nginx::Headers_out#[]= with Transfer-Encoding: nginx frames the response, by a
# Content-Length or in chunks, and sends the line for what it does. A value of a
# script is not sent next to it, and raises nothing, so that a script can give
# the headers of another response to this one.
# The nginx is that of test/t/cases/_response_transfer_encoding.rb (ports 18370
# and 18371).

t = SimpleTest.new "ngx_mruby test: Transfer-Encoding assigned with Headers_out#[]="

r = {}
`ruby #{suite_path("test/t/cases/_response_transfer_encoding.rb")}`.split("\n").each do |line|
  key, value = line.split('=', 2)
  r[key] = value
end
puts r.inspect if r['error'] || r['sanitizer']

{
  'output' => ['the output of a content handler', 'Content-Length: 5|hello'],
  'output_http10' => ['the same for a client of HTTP/1.0', 'Content-Length: 5|hello'],
  'spelling' => ['the name in other cases, after the output', 'Content-Length: 5|hello'],
  'array' => ['an Array', 'Content-Length: 5|hello'],
  'copied' => ['the headers of another response', 'Content-Length: 5, X-Copied: 1|hello'],
  'phase' => ['a rewrite handler, before nginx sends a file', 'Content-Length: 5|hello'],
  'file' => ['a header filter on a file', 'Content-Length: 5|hello'],
  'unknown_length' => ['a header filter on a response that nginx sends in chunks',
                       "Transfer-Encoding: chunked|5\r\nhello\r\n0\r\n\r\n"],
  'unknown_length_http10' => ['the same for a client of HTTP/1.0', '|hello'],
}.each do |key, (what, expected)|
  t.assert('response transfer encoding - what the client receives', what) do
    t.assert_equal expected.inspect, r[key]
  end
end

t.assert('response transfer encoding - the header is not in Headers_out') do
  t.assert_equal 'Content-Length: 12|[nil, false]'.inspect, r['read']
end

t.assert('response transfer encoding', 'nginx stays until it is stopped') do
  t.assert_equal nil, r['error']
  t.assert_equal nil, r['sanitizer']
  t.assert_equal 'exited 0', r['exit']
end

t.report
