# Nginx::Headers_in#[]= and Nginx::Headers_out#[]= reject a header name or a
# header value that holds a CR, an LF or a NUL. Config:
# test/conf/conf.d/76-header-control-chars.conf (port 18290).
#
# - a value with a CR and an LF (/out_crlf), a value with a NUL (/out_nul), a
#   name with a CR and an LF (/out_name_crlf) and a Headers_in value with a CR
#   and an LF (/in_crlf) each raise ArgumentError, which the handler rescues;
# - the response of /out_crlf carries no extra header from the value;
# - content_type= with a CR and an LF (/ct_crlf) raises and adds no extra
#   header, and a clean content type (/ct_clean) is kept;
# - an array whose later element has a CR and an LF (/out_array_bad) raises and
#   leaves the existing header of that name unchanged;
# - a clean value (/out_clean) is accepted and sent once.

t = SimpleTest.new "ngx_mruby test: Headers []= rejects CR, LF and NUL"

# One HTTP/1.0 request on its own connection. Returns the connection status,
# the status line, the header lines (an Array of [name, value], names in lower
# case) and the body.
def header_control_chars_get(path)
  status, raw = tcp_client(18290, "GET #{path} HTTP/1.0\r\nHost: localhost\r\n\r\n")
  head, body = raw.to_s.split("\r\n\r\n", 2)
  lines = head.to_s.split("\r\n")
  status_line = lines.shift.to_s
  fields = lines.map do |line|
    name, value = line.split(':', 2)
    [name.to_s.downcase, value.to_s.strip]
  end
  [status, status_line, fields, body.to_s]
end

t.assert('header control chars - Headers_out#[]= value with CR and LF raises', 'GET /out_crlf on 18290') do
  status, status_line, fields, body = header_control_chars_get('/out_crlf')
  t.assert_equal 'EOF', status
  t.assert_equal 'HTTP/1.1 200 OK', status_line
  t.assert_equal 'rejected', body
  # No extra header from the value appears in the response.
  t.assert_equal [], fields.select { |n, _| n == 'x-second' }
end

t.assert('header control chars - Headers_out#[]= value with NUL raises', 'GET /out_nul on 18290') do
  status, _, _, body = header_control_chars_get('/out_nul')
  t.assert_equal 'EOF', status
  t.assert_equal 'rejected', body
end

t.assert('header control chars - Headers_out#[]= name with CR and LF raises', 'GET /out_name_crlf on 18290') do
  status, _, fields, body = header_control_chars_get('/out_name_crlf')
  t.assert_equal 'EOF', status
  t.assert_equal 'rejected', body
  t.assert_equal [], fields.select { |n, _| n == 'x-second' }
end

t.assert('header control chars - Headers_in#[]= value with CR and LF raises', 'GET /in_crlf on 18290') do
  status, _, _, body = header_control_chars_get('/in_crlf')
  t.assert_equal 'EOF', status
  t.assert_equal 'rejected', body
end

t.assert('header control chars - a clean value is accepted and sent once', 'GET /out_clean on 18290') do
  status, status_line, fields, body = header_control_chars_get('/out_clean')
  t.assert_equal 'EOF', status
  t.assert_equal 'HTTP/1.1 200 OK', status_line
  t.assert_equal 'accepted', body
  t.assert_equal ['clean-value'], fields.select { |n, _| n == 'x-test' }.map { |_, v| v }
end

t.assert('header control chars - content_type= value with CR and LF raises', 'GET /ct_crlf on 18290') do
  status, _, fields, body = header_control_chars_get('/ct_crlf')
  t.assert_equal 'EOF', status
  t.assert_equal 'rejected', body
  t.assert_equal [], fields.select { |n, _| n == 'x-second' }
end

t.assert('header control chars - content_type= with a clean value is kept', 'GET /ct_clean on 18290') do
  status, status_line, fields, body = header_control_chars_get('/ct_clean')
  t.assert_equal 'EOF', status
  t.assert_equal 'HTTP/1.1 200 OK', status_line
  t.assert_equal 'accepted', body
  t.assert_equal ['application/x-clean-type'], fields.select { |n, _| n == 'content-type' }.map { |_, v| v }
end

t.assert('header control chars - a bad array value leaves the existing header unchanged', 'GET /out_array_bad on 18290') do
  status, _, fields, body = header_control_chars_get('/out_array_bad')
  t.assert_equal 'EOF', status
  t.assert_equal 'rejected', body
  t.assert_equal [], fields.select { |n, _| n == 'x-second' }
  t.assert_equal ['orig'], fields.select { |n, _| n == 'x-multi' }.map { |_, v| v }
end

t.report
