# Request values set from Ruby and a CR, an LF or a NUL. Config:
# test/conf/conf.d/56-request-value-control-chars.conf (ports 18293, 18295).
#
# Rejected with ArgumentError, which the handler rescues:
# - Nginx::Request#args= (/args_crlf, /args_nul), #method= (/method_crlf) and
#   #unparsed_uri= (/unparsed_uri_crlf), #uri= with a NUL (/uri_nul; a CR or an
#   LF is accepted, see below), Nginx.redirect with an external URL
#   (/redirect_crlf, whose response carries no extra header from the value),
#   and the sub_request query (/sub_query_crlf);
# - a NUL in the path of a local redirect (/c56_redir_nul) and in the location
#   of a sub_request (/c56_sub_nul);
# - an assignment to $args through Nginx::Var, both the method_missing form
#   (/var_args_crlf, /var_args_nul) and Nginx::Var#set (/var_args_set_crlf).
# A rejected assignment leaves the original value in place: args=
# (/args_unchanged), method= (/method_unchanged), unparsed_uri=
# (/unparsed_uri_unchanged), uri= (/uri_unchanged_nul) and the $args variable
# (/var_args_unchanged).
#
# Accepted:
# - a clean value: args= (/args_clean), method= (/method_clean), the external
#   redirect (/redirect_clean) sets the Location header, the clean sub_request
#   query (/sub_query_clean) reaches the subrequest, and a clean $args through
#   Nginx::Var (/var_args_clean);
# - a general Nginx::Var assignment with a CR and an LF (/var_general_crlf);
# - request_line= (/request_line_crlf) and protocol= (/protocol_crlf) do not
#   raise, and with a proxied upstream (/c56_proto_proxy, /c56_reqline_proxy)
#   the control characters do not reach the upstream request line;
# - uri= with a CR or an LF (/uri_crlf) does not raise and keeps the value (a
#   NUL is rejected, see above); with a proxied upstream (/c56_uri, with and
#   without a percent-encoded byte in the client URI) a CR or an LF is sent
#   escaped as %0D%0A, and r.uri = r.uri keeps a decoded %0A escaped
#   (/c56_uri_echo);
# - a local redirect (/c56_redir_local) and a sub_request location
#   (/c56_sub_arg) become internal requests, which nginx escapes before it
#   sends them to the upstream.
#
# mruby_set $args writes r->args: a clean value is stored without a wait
# (/c56_set_args_clean). A value with a CR and an LF is rejected: without a
# wait the request goes on without arguments (/c56_set_args_crlf, and on a
# proxied location /c56_set_args_crlf_up), and after a wait the request gets 500
# (/c56_set_args_sleep_crlf); the next request is answered (/c56_after).
# The recorder on 18295 answers with the X-Second header and the URI it
# received, so a proxied case shows what reached the upstream request line.

t = SimpleTest.new "ngx_mruby test: request values reject CR, LF and NUL"

# One HTTP/1.0 request on its own connection. Returns the connection status,
# the status line, the header lines (an Array of [name, value], names in lower
# case) and the body.
def request_value_get(path)
  status, raw = tcp_client(18293, "GET #{path} HTTP/1.0\r\nHost: localhost\r\n\r\n")
  head, body = raw.to_s.split("\r\n\r\n", 2)
  lines = head.to_s.split("\r\n")
  status_line = lines.shift.to_s
  fields = lines.map do |line|
    name, value = line.split(':', 2)
    [name.to_s.downcase, value.to_s.strip]
  end
  [status, status_line, fields, body.to_s]
end

t.assert('request value control chars - args= with CR and LF raises', 'GET /args_crlf on 18293') do
  status, _, _, body = request_value_get('/args_crlf')
  t.assert_equal 'EOF', status
  t.assert_equal 'rejected', body
end

t.assert('request value control chars - args= with NUL raises', 'GET /args_nul on 18293') do
  status, _, _, body = request_value_get('/args_nul')
  t.assert_equal 'EOF', status
  t.assert_equal 'rejected', body
end

t.assert('request value control chars - args= with a clean value is accepted', 'GET /args_clean on 18293') do
  status, status_line, _, body = request_value_get('/args_clean')
  t.assert_equal 'EOF', status
  t.assert_equal 'HTTP/1.1 200 OK', status_line
  t.assert_equal 'accepted', body
end

t.assert('request value control chars - method= with CR and LF raises', 'GET /method_crlf on 18293') do
  status, _, _, body = request_value_get('/method_crlf')
  t.assert_equal 'EOF', status
  t.assert_equal 'rejected', body
end

t.assert('request value control chars - method= with a clean value is accepted', 'GET /method_clean on 18293') do
  status, _, _, body = request_value_get('/method_clean')
  t.assert_equal 'EOF', status
  t.assert_equal 'accepted', body
end

t.assert('request value control chars - unparsed_uri= with CR and LF raises', 'GET /unparsed_uri_crlf on 18293') do
  status, _, _, body = request_value_get('/unparsed_uri_crlf')
  t.assert_equal 'EOF', status
  t.assert_equal 'rejected', body
end

t.assert('request value control chars - uri= with CR and LF is accepted', 'GET /uri_crlf on 18293') do
  status, _, _, body = request_value_get('/uri_crlf')
  t.assert_equal 'EOF', status
  t.assert_equal 'accepted', body
end

t.assert('request value control chars - uri= with NUL raises', 'GET /uri_nul on 18293') do
  status, _, _, body = request_value_get('/uri_nul')
  t.assert_equal 'EOF', status
  t.assert_equal 'rejected', body
end

t.assert('request value control chars - a rejected uri= leaves the URI unchanged', 'GET /uri_unchanged_nul on 18293') do
  status, _, _, body = request_value_get('/uri_unchanged_nul')
  t.assert_equal 'EOF', status
  t.assert_equal '/uri_unchanged_nul', body
end

t.assert('request value control chars - request_line= with CR and LF is accepted', 'GET /request_line_crlf on 18293') do
  status, _, _, body = request_value_get('/request_line_crlf')
  t.assert_equal 'EOF', status
  t.assert_equal 'accepted', body
end

t.assert('request value control chars - protocol= with CR and LF is accepted', 'GET /protocol_crlf on 18293') do
  status, _, _, body = request_value_get('/protocol_crlf')
  t.assert_equal 'EOF', status
  t.assert_equal 'accepted', body
end

t.assert('request value control chars - redirect external URL with CR and LF raises', 'GET /redirect_crlf on 18293') do
  status, _, fields, body = request_value_get('/redirect_crlf')
  t.assert_equal 'EOF', status
  t.assert_equal 'rejected', body
  # No extra header from the value appears in the response.
  t.assert_equal [], fields.select { |n, _| n == 'x-second' }
end

t.assert('request value control chars - a clean external redirect sets Location', 'GET /redirect_clean on 18293') do
  status, status_line, fields, _ = request_value_get('/redirect_clean')
  t.assert_equal 'EOF', status
  t.assert_equal 'HTTP/1.1 302 Moved Temporarily', status_line
  t.assert_equal ['http://example.com/clean'], fields.select { |n, _| n == 'location' }.map { |_, v| v }
end

t.assert('request value control chars - sub_request query with CR and LF raises', 'GET /sub_query_crlf on 18293') do
  status, _, _, body = request_value_get('/sub_query_crlf')
  t.assert_equal 'EOF', status
  t.assert_equal 'rejected', body
end

t.assert('request value control chars - a clean sub_request query reaches the subrequest', 'GET /sub_query_clean on 18293') do
  status, status_line, _, body = request_value_get('/sub_query_clean')
  t.assert_equal 'EOF', status
  t.assert_equal 'HTTP/1.1 200 OK', status_line
  t.assert_equal 'args=[a=1&b=2]', body
end

# A rejected assignment leaves the original value in place, so the handler
# reports it unchanged. The client sends ?keep=1.
t.assert('request value control chars - a rejected args= leaves the arguments unchanged', 'GET /args_unchanged?keep=1 on 18293') do
  status, _, _, body = request_value_get('/args_unchanged?keep=1')
  t.assert_equal 'EOF', status
  t.assert_equal 'keep=1', body
end

t.assert('request value control chars - a rejected method= leaves the method unchanged', 'GET /method_unchanged on 18293') do
  status, _, _, body = request_value_get('/method_unchanged')
  t.assert_equal 'EOF', status
  t.assert_equal 'GET', body
end

t.assert('request value control chars - a rejected unparsed_uri= leaves the unparsed URI unchanged', 'GET /unparsed_uri_unchanged on 18293') do
  status, _, _, body = request_value_get('/unparsed_uri_unchanged')
  t.assert_equal 'EOF', status
  t.assert_equal '/unparsed_uri_unchanged', body
end

# An assignment to $args through Nginx::Var writes the same field as
# Nginx::Request#args=, so it rejects a CR, an LF or a NUL the same way.
t.assert('request value control chars - Nginx::Var args= with CR and LF raises', 'GET /var_args_crlf on 18293') do
  status, _, _, body = request_value_get('/var_args_crlf')
  t.assert_equal 'EOF', status
  t.assert_equal 'rejected', body
end

t.assert('request value control chars - Nginx::Var#set args with CR and LF raises', 'GET /var_args_set_crlf on 18293') do
  status, _, _, body = request_value_get('/var_args_set_crlf')
  t.assert_equal 'EOF', status
  t.assert_equal 'rejected', body
end

t.assert('request value control chars - Nginx::Var args= with NUL raises', 'GET /var_args_nul on 18293') do
  status, _, _, body = request_value_get('/var_args_nul')
  t.assert_equal 'EOF', status
  t.assert_equal 'rejected', body
end

t.assert('request value control chars - Nginx::Var args= with a clean value is kept', 'GET /var_args_clean on 18293') do
  status, status_line, _, body = request_value_get('/var_args_clean')
  t.assert_equal 'EOF', status
  t.assert_equal 'HTTP/1.1 200 OK', status_line
  t.assert_equal 'a=1&b=2', body
end

t.assert('request value control chars - a rejected Nginx::Var args= leaves the arguments unchanged', 'GET /var_args_unchanged?keep=1 on 18293') do
  status, _, _, body = request_value_get('/var_args_unchanged?keep=1')
  t.assert_equal 'EOF', status
  t.assert_equal 'keep=1', body
end

# A general variable (not $args) may hold a CR or an LF, as nginx's own set
# directive stores one, so it is not rejected.
t.assert('request value control chars - a general Nginx::Var assignment with CR and LF is accepted', 'GET /var_general_crlf on 18293') do
  status, _, _, body = request_value_get('/var_general_crlf')
  t.assert_equal 'EOF', status
  t.assert_equal 'accepted', body
end

# The recorder on 18295 answers with "xsec=[<X-Second>]|ru=[<request_uri>]".
# Returns [the X-Second value it received, the request URI it received].
# No regexp: the master cases run under an mruby build that has no Regexp.
def recorder_field(body, pre)
  i = body.index(pre)
  return nil unless i
  i += pre.length
  j = body.index(']', i)
  return nil unless j
  body[i...j]
end

def recorder_fields(body)
  [recorder_field(body, 'xsec=['), recorder_field(body, 'ru=[')]
end

# uri= set in the rewrite phase reaches a proxied upstream. The client's URI
# here has no percent-encoded byte. A CR or an LF in the value is sent escaped
# (the request is marked quoted), so the upstream receives one request whose URI
# holds %0D%0A and no X-Second header.
t.assert('request value control chars - uri= with CR and LF is escaped to the upstream (no percent in client URI)', 'GET /c56_uri/x on 18293') do
  status, status_line, _, body = request_value_get('/c56_uri/x')
  t.assert_equal 'EOF', status
  t.assert_equal 'HTTP/1.1 200 OK', status_line
  xsec, ru = recorder_fields(body)
  t.assert_equal '', xsec
  t.assert_true ru.to_s.include?('%0D%0A')
end

# The client's URI already has a percent-encoded byte, so the request is marked
# quoted independently of the fix; the value is escaped either way.
t.assert('request value control chars - uri= with CR and LF is escaped to the upstream (percent in client URI)', 'GET /c56_uri/x%20y on 18293') do
  status, status_line, _, body = request_value_get('/c56_uri/x%20y')
  t.assert_equal 'EOF', status
  t.assert_equal 'HTTP/1.1 200 OK', status_line
  xsec, ru = recorder_fields(body)
  t.assert_equal '', xsec
  t.assert_true ru.to_s.include?('%0D%0A')
end

# r.uri = r.uri keeps a decoded LF (the client sent %0A): the upstream receives
# it escaped as %0A, neither as a bare LF nor dropped.
t.assert('request value control chars - r.uri = r.uri keeps a decoded LF, escaped to the upstream', 'GET /c56_uri_echo/a%0Ab on 18293') do
  status, status_line, _, body = request_value_get('/c56_uri_echo/a%0Ab')
  t.assert_equal 'EOF', status
  t.assert_equal 'HTTP/1.1 200 OK', status_line
  xsec, ru = recorder_fields(body)
  t.assert_equal '', xsec
  t.assert_true ru.to_s.include?('%0A')
end

# A local Nginx.redirect to a proxied location: the target is an internal
# request, which nginx escapes, so a CR or an LF in the local URI does not
# reach the upstream request line unescaped.
t.assert('request value control chars - a local redirect with CR and LF is escaped to the upstream', 'GET /c56_redir_local on 18293') do
  status, status_line, _, body = request_value_get('/c56_redir_local')
  t.assert_equal 'EOF', status
  t.assert_equal 'HTTP/1.1 200 OK', status_line
  xsec, ru = recorder_fields(body)
  t.assert_equal '', xsec
  t.assert_true ru.to_s.include?('%0D%0A')
end

# The location of a sub_request to a proxied location: the subrequest is an
# internal request, which nginx escapes.
t.assert('request value control chars - a sub_request location with CR and LF is escaped to the upstream', 'GET /c56_sub_arg on 18293') do
  status, status_line, _, body = request_value_get('/c56_sub_arg')
  t.assert_equal 'EOF', status
  t.assert_equal 'HTTP/1.1 200 OK', status_line
  xsec, ru = recorder_fields(body)
  t.assert_equal '', xsec
  t.assert_true ru.to_s.include?('%0D%0A')
end

# The path of a local redirect and of a sub_request holds no NUL, as that of
# Nginx::Request#uri= does not.
[
  ['a local redirect with NUL raises', '/c56_redir_nul', 'rejected'],
  ['a local redirect without NUL reaches its path', '/c56_redir_no_nul', 'path=/c56_path/a'],
  ['a sub_request location with NUL raises', '/c56_sub_nul', 'rejected'],
  ['a sub_request location without NUL reaches its path', '/c56_sub_no_nul', 'path=/c56_path/a'],
].each do |what, path, expected|
  t.assert("request value control chars - #{what}", "GET #{path} on 18293") do
    status, status_line, _, body = request_value_get(path)
    t.assert_equal 'EOF', status
    t.assert_equal 'HTTP/1.1 200 OK', status_line
    t.assert_equal expected, body
  end
end

# protocol= and request_line= with a CR or an LF do not reach the upstream
# request line: the proxy module builds its own, so the recorder sees no
# X-Second header.
t.assert('request value control chars - protocol= with CR and LF does not reach the upstream', 'GET /c56_proto_proxy on 18293') do
  status, status_line, _, body = request_value_get('/c56_proto_proxy')
  t.assert_equal 'EOF', status
  t.assert_equal 'HTTP/1.1 200 OK', status_line
  xsec, _ = recorder_fields(body)
  t.assert_equal '', xsec
end

t.assert('request value control chars - request_line= with CR and LF does not reach the upstream', 'GET /c56_reqline_proxy on 18293') do
  status, status_line, _, body = request_value_get('/c56_reqline_proxy')
  t.assert_equal 'EOF', status
  t.assert_equal 'HTTP/1.1 200 OK', status_line
  xsec, _ = recorder_fields(body)
  t.assert_equal '', xsec
end

# mruby_set $args: the handler runs in the rewrite phase and its result becomes
# r->args. A clean value is stored without a wait. A clean value after
# Nginx::Async.sleep ends the request without a response on 2.x (see
# var_value_to_s.rb), so it is not checked here.
t.assert('request value control chars - mruby_set $args with a clean value, no wait', 'GET /c56_set_args_clean on 18293') do
  status, status_line, _, body = request_value_get('/c56_set_args_clean')
  t.assert_equal 'EOF', status
  t.assert_equal 'HTTP/1.1 200 OK', status_line
  t.assert_equal 'read="set=1&b=2"', body
end

# A CR and an LF in the value of mruby_set $args are rejected. Without a wait,
# ngx_mruby logs the exception and stores the empty result in r->args, so the
# client's query (?keep=1) is gone and the content handler reads nil.
t.assert('request value control chars - mruby_set $args with CR and LF, no wait, is not stored', 'GET /c56_set_args_crlf?keep=1 on 18293') do
  status, status_line, _, body = request_value_get('/c56_set_args_crlf?keep=1')
  t.assert_equal 'EOF', status
  t.assert_equal 'HTTP/1.1 200 OK', status_line
  t.assert_equal 'read=nil', body
end

# The same rejected value on a proxied location, with a client query. The
# upstream receives /rec/ with no arguments, so the client's ?keep=1 is gone
# too, and no X-Second header reached the upstream.
t.assert('request value control chars - a rejected mruby_set $args does not reach the upstream', 'GET /c56_set_args_crlf_up?keep=1 on 18293') do
  status, status_line, _, body = request_value_get('/c56_set_args_crlf_up?keep=1')
  t.assert_equal 'EOF', status
  t.assert_equal 'HTTP/1.1 200 OK', status_line
  xsec, ru = recorder_fields(body)
  t.assert_equal '', xsec
  t.assert_equal '/rec/', ru
end

# After Nginx::Async.sleep, the rejected value makes the request get 500.
t.assert('request value control chars - mruby_set $args with CR and LF, after a wait, gets 500', 'GET /c56_set_args_sleep_crlf on 18293') do
  status, status_line, = request_value_get('/c56_set_args_sleep_crlf')
  t.assert_equal 'EOF', status
  t.assert_true status_line.include?('500')
end

# The next request is answered after a rejected mruby_set $args above.
t.assert('request value control chars - the next request is answered after a rejected mruby_set $args', 'GET /c56_after on 18293') do
  status, status_line, _, after = request_value_get('/c56_after')
  t.assert_equal 'EOF', status
  t.assert_equal 'HTTP/1.1 200 OK', status_line
  t.assert_equal 'after-ok', after
end

t.report
