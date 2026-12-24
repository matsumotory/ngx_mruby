# Variables whose values come from the length of the client's body, and
# Nginx::Async::HTTP.sub_request, whose request has no body. The client's request
# and the subrequest share the variables, as with every subrequest of nginx: what
# the location of the subrequest sets is what the client's request has
# afterwards, whether the client sent a body or not. "set" and the scripts of the
# subrequest read the length of the client, and what its location sends to an
# upstream has none.
# The nginx and the upstream are those of
# test/t/cases/_subrequest_length_variables.rb (ports 18370 and 18371).

t = SimpleTest.new "ngx_mruby test: variables of the length of the body and sub_request"

def subrequest_length_variables(arguments)
  r = {}
  `ruby test/t/cases/_subrequest_length_variables.rb #{arguments}`.split("\n").each do |line|
    key, value = line.split('=', 2)
    r[key] = value
  end
  puts r.inspect if r['error'] || r['sanitizer']
  r
end

r = subrequest_length_variables('')

body = '["5", "", "yes", "5", "5"]'
chunked = '["", "chunked", "no", "", ""]'
none = '["", "", "no", "", ""]'
{
  'variables_body' => ['the client sent Content-Length', "[#{body}, #{body}, \"5\"]"],
  'variables_chunked' => ['the client sent a body in chunks', "[#{chunked}, #{chunked}, \"none\"]"],
  'variables_none' => ['the client sent no body', "[#{none}, #{none}, \"none\"]"],
  'variables_moved' => ['the subrequest goes to another location', "[#{body}, #{body}, \"5\"]"],
  'variables_mapped' => ['the subrequest uses the map first', "[#{body}, #{body}, \"5\"]"],
  'variables_map_handler' => ['a handler of the subrequest uses the map first', "[#{body}, #{body}, \"5\"]"],
}.each do |key, (what, expected)|
  t.assert("sub_request length variables - the client's request has the same before and after", what) do
    t.assert_equal expected, r[key]
  end
end

{
  'proxied_server' => ['set and if of the server block', 'Content-Length: 5, X-Has-Body: yes|hello'],
  'proxied_location' => ['the same set in both locations', 'Content-Length: 5|hello'],
  'proxied_location_server' => ['the same set of a variable of the server block', 'Content-Length: 5|hello'],
  'proxied_map' => ['a map', 'Content-Length: 5|hello'],
  'proxied_handler' => ['a handler and mruby_set of the server block', 'Content-Length: 5, X-Ruby: 5|hello'],
}.each do |key, (what, expected)|
  t.assert("sub_request length variables - the client's request goes on with its body and its length", what) do
    t.assert_equal expected, r[key]
  end
end

{
  'subrequest_server' => ['set and if of the server block', 'X-Length: 5, X-Has-Body: yes|'],
  'subrequest_location' => ['set of the location', 'X-Length: 5, X-Now: []|'],
  'subrequest_map' => ['maps that the request has used before', 'X-Length: 5, X-Mapped: none|'],
  'subrequest_map_chunked' => ['the same, and the client sent a body in chunks', 'X-Length: none, X-Mapped: none|'],
  'subrequest_map_kept' => ['a map keeps the value of its first use', 'X-Set: one-5,one-5, X-Mapped: three-,three-|'],
}.each do |key, (what, expected)|
  t.assert('sub_request length variables - the upstream of the subrequest gets no length', what) do
    t.assert_equal expected, r[key]
  end
end

# [$content_length, $http_content_length, $http_transfer_encoding, a map, the
# two headers, and the names of all headers]
{
  'reads_body' => ['the client sent Content-Length',
                   '["5", "5", nil, "5", "5", nil, ["Host", "Connection", "Content-Length"]]'],
  'reads_chunked' => ['the client sent a body in chunks',
                      '[nil, nil, "chunked", "none", nil, "chunked", ["Host", "Connection", "Transfer-Encoding"]]'],
  'reads_none' => ['the client sent no body', '[nil, nil, nil, "none", nil, nil, ["Host", "Connection"]]'],
  'reads_removed' => ['the handler removes the header',
                      '[["5", "5", "5", 3], nil, nil, nil, ["Host", "Connection", "X-Added"]]'],
}.each do |key, (what, expected)|
  t.assert('sub_request length variables - a handler of the subrequest reads the length of the client', what) do
    t.assert_equal expected, r[key]
  end
end

{
  'gets_body' => ['set and a handler of the location', '["subrequest", "subrequest"]'],
  'gets_none' => ['the same without a body', '["subrequest", "subrequest"]'],
  'gets_upstream' => ['the location passes the length to its upstream', '["subrequest", "alice"]'],
  'gets_directives' => ['set uses the length', '["length 5", "subrequest"]'],
  'gets_handler' => ['the handler uses the length', '["subrequest", "length 5"]'],
  'gets_map_handler' => ['the handler uses a map of the length', '["subrequest", "mapped 5"]'],
  'gets_after_handler' => ['a handler uses the length before set runs', '["subrequest", "length 5"]'],
  'gets_map_kept' => ['a map keeps the value of its first use', '["one-5,one-5", "one-5"]'],
}.each do |key, (what, expected)|
  t.assert("sub_request length variables - what the client's request gets of the subrequest's variables", what) do
    t.assert_equal expected, r[key]
  end
end

# [the length that the handler of the server block has assigned, before and
# after the subrequest, and the variables that the subrequest sets]
s = subrequest_length_variables('scripts')
{
  'scripts_body' => ['the client sent Content-Length', '["5", "5", "subrequest", "subrequest"]'],
  'scripts_none' => ['the client sent no body', '["", "", "subrequest", "subrequest"]'],
}.each do |key, (what, expected)|
  t.assert('sub_request length variables - only scripts use the length', what) do
    t.assert_equal expected, s[key]
  end
end

# The answer of the check does not depend on the body that the client sends,
# except for the two checks that have a limit for it.
c = subrequest_length_variables('checks')
{
  'clear' => ['a handler sets the variable, and the server block uses the length', false],
  'clear_set' => ['set gives the variable, and the server block uses the length', false],
  'mark' => ['a handler that has read the length marks a request', false],
  'user' => ['a handler that has read the length sets the variable', false],
  'set_length' => ['set and if of the location, with a limit for the body', true],
  'service' => ['a header filter sets the variable, and the location passes the length on', false],
  'handler_length' => ['a handler with a limit for the body', true],
}.each do |check, (what, limit)|
  t.assert('sub_request length variables - a location that answers a check with a variable', what) do
    {
      'none' => 'X-User: alice|',
      'body' => 'X-User: alice, Content-Length: 5|hello',
      'empty' => 'X-User: alice, Content-Length: 0|',
      'chunked' => 'X-User: alice, Content-Length: 5|hello',
      'long' => limit ? '403' : 'X-User: alice, Content-Length: 12|hello, world',
    }.each do |body, allowed|
      t.assert_equal [body, allowed, '403'], [body, c["#{check}_#{body}_good"], c["#{check}_#{body}_bad"]]
    end
  end
end

t.assert('sub_request length variables', 'nginx stays until it is stopped') do
  [r, s, c].each do |run|
    t.assert_equal nil, run['error']
    t.assert_equal nil, run['sanitizer']
    t.assert_equal 'exited 0', run['exit']
  end
end

t.report
