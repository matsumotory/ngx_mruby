# Nginx::Headers_in#[]= with Content-Length and Transfer-Encoding: an upstream
# gets the lines that nginx writes for the body that it sends, and no line of
# the script. nginx keeps the length and the framing of the body that it reads,
# so a script cannot change them there.
# The nginx and the upstream are those of
# test/t/cases/_request_length_headers.rb (ports 18370 and 18371).

t = SimpleTest.new "ngx_mruby test: Content-Length and Transfer-Encoding assigned with Headers_in#[]="

r = {}
`ruby #{suite_path("test/t/cases/_request_length_headers.rb")}`.split("\n").each do |line|
  key, value = line.split('=', 2)
  r[key] = value
end
puts r.inspect if r['error'] || r['sanitizer']

{
  'copy_length' => ['every header of the client assigned again', 'Content-Length: 5|hello'],
  'copy_chunked' => ['every header of the client assigned again, a body in chunks', 'Content-Length: 5|hello'],
  'copy_chunked_unbuffered' => ['the same with proxy_request_buffering off', 'Transfer-Encoding: chunked|hello'],
  'copy_none' => ['every header of a request without a body', '|'],
  'length_none' => ['Content-Length for a request without a body', '|'],
  'length_body' => ['another Content-Length', 'Content-Length: 5|hello'],
  'length_chunked' => ['Content-Length for a body in chunks', 'Content-Length: 5|hello'],
  'length_array' => ['an Array for Content-Length', 'Content-Length: 5|hello'],
  'encoding_none' => ['Transfer-Encoding for a request without a body', '|'],
  'encoding_body' => ['Transfer-Encoding for a body with a Content-Length', 'Content-Length: 5|hello'],
  'spelling_none' => ['other spellings of the names, without a body', '|'],
  'spelling_body' => ['other spellings of the names', 'Content-Length: 5|hello'],
  'deleted_body' => ['Content-Length after a delete', 'Content-Length: 5|hello'],
  'deleted_chunked' => ['Transfer-Encoding and Content-Length after a delete', 'Content-Length: 5|hello'],
  'subrequest_none' => ['Content-Length in the location of a subrequest', '|'],
  'subrequest_body' => ['both names in the location of a subrequest, for a client that sent a body', '|'],
}.each do |key, (what, expected)|
  t.assert('request length headers - what an upstream receives', what) do
    t.assert_equal expected.inspect, r[key]
  end
end

t.assert('request length headers - what the script and nginx have', 'the client sent neither header') do
  t.assert_equal '[nil, nil, nil, nil]'.inspect, r['read_none']
end

t.assert('request length headers - what the script and nginx have', 'the client sent Content-Length: 5') do
  t.assert_equal '["5", nil, "5", "5"]'.inspect, r['read_body']
end

t.assert('request length headers - what the script and nginx have', 'nil removes the header') do
  t.assert_equal 'nil'.inspect, r['read_nil']
end

t.assert('request length headers', 'nginx stays until it is stopped') do
  t.assert_equal nil, r['error']
  t.assert_equal nil, r['sanitizer']
  t.assert_equal 'exited 0', r['exit']
end

t.report
