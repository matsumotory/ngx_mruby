# The locations /redirect and /redirect/internal/dynamic/path of
# example/nginx.conf: a client names one of the targets of the example, or a
# page of /static/, and nothing else. /vars and /headers answer with values of
# the client, as plain text.
# The nginx is that of test/t/cases/_example_conf.rb (port 18370).

t = SimpleTest.new "ngx_mruby test: the locations of example/nginx.conf"

r = {}
`ruby test/t/cases/_example_conf.rb`.split("\n").each do |line|
  key, value = line.split('=', 2)
  r[key] = value
end
puts r.inspect if r['error'] || r['sanitizer']

DEFAULT = '301|http://www.yahoo.co.jp|'
{
  'redirect_path' => ['/redirect with the name of a path', '200||version => '],
  'redirect_url' => ['/redirect with the name of a URL', '302|http://nginx.org/|'],
  'redirect_none' => ['/redirect without a name', DEFAULT],
  'redirect_other_name' => ['/redirect with a name that is not in the table', DEFAULT],
  'redirect_url_of_client' => ['/redirect with a URL', DEFAULT],
  'redirect_path_of_client' => ['/redirect with a path', DEFAULT],
  'redirect_url_parameter' => ['/redirect with the parameter url', DEFAULT],
  'dynamic_name' => ['/redirect/internal/dynamic/path with the name of a page', '200||the static file'],
  'dynamic_none' => ['/redirect/internal/dynamic/path without a name', '404||'],
  'dynamic_empty' => ['/redirect/internal/dynamic/path with an empty name', '404||'],
  'dynamic_missing' => ['/redirect/internal/dynamic/path with the name of no page', '404||'],
  'dynamic_parent' => ['/redirect/internal/dynamic/path with ../', '404||'],
  'dynamic_slash' => ['/redirect/internal/dynamic/path with a slash', '404||'],
  'dynamic_dot' => ['/redirect/internal/dynamic/path with a dot', '404||'],
  'dynamic_encoded' => ['/redirect/internal/dynamic/path with an escaped character', '404||'],
}.each do |key, (what, expected)|
  t.assert('example configuration', what) do
    t.assert_equal expected, r[key]
  end
end

{
  'vars_uri' => ['/vars with markup in the path', '200|text/plain|uri => /vars/<b>x</b>'],
  'vars_argument' => ['/vars with markup in an argument', '200|text/plain|version => %3Cb%3E'],
  'vars_header' => ['/vars with markup in a header', '200|text/plain|user_agent => <b>x</b>'],
  'headers' => ['/headers with markup in a header', '200|text/plain|headers: {"Host"=>"localhost", "X-Note"=>"<b>x</b>"}'],
}.each do |key, (what, expected)|
  t.assert('example configuration - values of the client as plain text', what) do
    t.assert_equal expected, r[key]
  end
end

t.assert('example configuration', 'nginx stays until it is stopped') do
  t.assert_equal nil, r['error']
  t.assert_equal nil, r['sanitizer']
  t.assert_equal 'exited 0', r['exit']
end

t.report
