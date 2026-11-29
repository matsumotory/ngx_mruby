# Nginx.redirect checks the length of its target before it compares the target
# with the scheme prefixes http://, https:// and $scheme.
# Config: test/conf/conf.d/97-redirect-prefix-length.conf (port 18201).
#
# ngx_mruby copies the redirect target into a buffer of exactly its length,
# without a terminating NUL. Before the fix, a target shorter than a prefix
# whose bytes matched the start of the prefix (for example "http:") was
# compared past the end of that copy. With -DNGX_DEBUG_PALLOC that copy is a
# malloc of its length, so AddressSanitizer reports the read; this case drives
# those targets. The bytes read never appear in the response: a target that
# starts with a prefix is an external redirect, and a target that starts with
# none of them is an internal one.

t = SimpleTest.new "ngx_mruby test: Nginx.redirect checks the target length before the scheme prefix"

REDIRECT_PREFIX_PORT = 18201

# Returns the status line, the response headers (names in lowercase) and the
# body of GET /redirect?v=<key>.
def redirect_prefix_get(key)
  _, raw = tcp_client(REDIRECT_PREFIX_PORT, "GET /redirect?v=#{key} HTTP/1.0\r\nHost: localhost\r\n\r\n")
  head, body = raw.split("\r\n\r\n", 2)
  lines = head.to_s.split("\r\n")
  headers = {}
  lines[1..-1].to_a.each do |line|
    name, value = line.split(':', 2)
    headers[name.downcase] = value.to_s.strip
  end
  [lines[0].to_s, headers, body.to_s]
end

# A target that starts with none of the scheme prefixes is an internal redirect.
# It lands on the location that echoes the request URI, which is the target
# itself: the bytes past the end of the copy do not turn it into an external one.
{
  'h'           => 'h',
  'http'        => 'http',
  'http_colon'  => 'http:',
  'http_slash'  => 'http:/',
  'https_colon' => 'https:',
  'https_slash' => 'https:/',
  'dollar'      => '$',
  'dollar_part' => '$schem',
}.each do |key, value|
  t.assert('redirect prefix length', "a target that starts with no scheme prefix (#{value.inspect}) is an internal redirect") do
    line, headers, body = redirect_prefix_get(key)
    t.assert_equal 'HTTP/1.1 200 OK', line
    t.assert_nil headers['location']
    t.assert_equal "landed: #{value}", body
  end
end

# An empty target makes no redirect; the content handler of the location
# answers instead.
t.assert('redirect prefix length', 'an empty target makes no redirect') do
  line, headers, body = redirect_prefix_get('empty')
  t.assert_equal 'HTTP/1.1 200 OK', line
  t.assert_nil headers['location']
  t.assert_equal 'no redirect', body
end

# A target at the exact length of a scheme prefix is an external redirect, with
# the prefix as the Location.
{
  'http_exact'   => 'http://',
  'https_exact'  => 'https://',
  'scheme_exact' => '$scheme',
}.each do |key, value|
  t.assert('redirect prefix length', "a target at the exact length of a scheme prefix (#{value.inspect}) is an external redirect") do
    line, headers, _ = redirect_prefix_get(key)
    t.assert_equal 'HTTP/1.1 302 Moved Temporarily', line
    t.assert_equal value, headers['location']
  end
end

# A full URL that starts with a scheme prefix is an external redirect, as
# before.
t.assert('redirect prefix length', 'a full URL is an external redirect') do
  line, headers, _ = redirect_prefix_get('url')
  t.assert_equal 'HTTP/1.1 302 Moved Temporarily', line
  t.assert_equal 'http://example.test/full', headers['location']
end

# A path that does not start with a scheme prefix is an internal redirect, as
# before.
t.assert('redirect prefix length', 'a path is an internal redirect') do
  line, headers, body = redirect_prefix_get('path')
  t.assert_equal 'HTTP/1.1 200 OK', line
  t.assert_nil headers['location']
  t.assert_equal 'internal ok', body
end

t.report
