# Variables whose values come from the length of the client's body, and
# Nginx::Async::HTTP.sub_request, whose request has no body: nginx runs the
# directives of the server block again for the subrequest. The client's request
# keeps the values of its own body, and the subrequest has those of a request
# without one. Other variables that the subrequest sets reach the client's
# request.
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
  'subrequest_server' => ['set and if of the server block', 'X-Has-Body: no|'],
  'subrequest_location' => ['set of the location', '|'],
}.each do |key, (what, expected)|
  t.assert('sub_request length variables - the subrequest goes on without a length', what) do
    t.assert_equal expected, r[key]
  end
end

{
  'gets_body' => ['set and a handler of the location', '["subrequest", "subrequest"]'],
  'gets_none' => ['the same without a body', '["subrequest", "subrequest"]'],
  'gets_upstream' => ['the location passes the length to its upstream', '["subrequest", "alice"]'],
  'gets_directives' => ['set uses the length', '["client", "subrequest"]'],
  'gets_handler' => ['the handler uses the length', '["subrequest", "client"]'],
  'gets_map_handler' => ['the handler uses a map of the length', '["subrequest", "client"]'],
  'gets_after_handler' => ['a handler uses the length before set runs', '["subrequest", "client"]'],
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

t.assert('sub_request length variables', 'nginx stays until it is stopped') do
  [r, s].each do |run|
    t.assert_equal nil, run['error']
    t.assert_equal nil, run['sanitizer']
    t.assert_equal 'exited 0', run['exit']
  end
end

t.report
