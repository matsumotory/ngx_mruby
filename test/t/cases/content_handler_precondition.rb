t = SimpleTest.new "ngx_mruby test: content handler with a precondition header (test/conf/conf.d/57-content-handler-precondition.conf)"

PRECOND_PORT = 18280

# A content handler can meet a header filter stage that makes the response
# before the handler's body goes out. The response must be that one alone,
# framed as nginx's own static response is: the body holds exactly the
# Content-Length the page declares, with no bytes after it, and the handler's
# own body does not appear.

IF_UNMODIFIED = "If-Unmodified-Since: Mon, 01 Jan 1990 00:00:00 GMT"
IF_MATCH = "If-Match: \"precond-no-such-etag\""

# Sends one request with Connection: close, so nginx ends the response with a
# close and tcp_client returns every byte it sent. Returns the status line,
# the Content-Length the response declares (or nil), and the body bytes.
precond_request = lambda do |path, header, method|
  req = "#{method} #{path} HTTP/1.1\r\nHost: t\r\n"
  req += "#{header}\r\n" unless header.empty?
  req += "Connection: close\r\n\r\n"
  connection, bytes = tcp_client(PRECOND_PORT, req)
  raise "the connection stays open: #{connection}" unless connection == "EOF"
  head, body = bytes.split("\r\n\r\n", 2)
  head = head.to_s
  body = body.to_s
  status = head.split("\r\n", 2)[0].to_s
  content_length = nil
  head.split("\r\n").each do |line|
    name, value = line.split(":", 2)
    if name && value && name.strip.downcase == "content-length"
      content_length = value.strip.to_i
    end
  end
  [status, content_length, body]
end

[["/rputs", "HELLO_RPUTS_BODY_ZZZ"],
 ["/echo", "HELLO_ECHO_BODY_ZZZ"],
 ["/async", "HELLO_ASYNC_BODY_ZZZ"],
 ["/subrequest", "HELLO_SUBREQUEST_BODY_ZZZ"],
 ["/rewrite_subrequest", "HELLO_SUBREQUEST_BODY_ZZZ"],
 ["/access_subrequest", "HELLO_SUBREQUEST_BODY_ZZZ"],
 ["/limit_rate", "HELLO_LIMIT_RATE_BODY_ZZZ"],
 ["/empty_limit_rate", "HELLO_LIMIT_RATE_BODY_ZZZ"],
 ["/access_limit_rate", "HELLO_LIMIT_RATE_BODY_ZZZ"],
 ["/error_page", "HELLO_ERROR_PAGE_BODY_ZZZ"],
 ["/error_page_200", "HELLO_ERROR_PAGE_BODY_ZZZ"]].each do |path, marker|
  [["a precondition header", IF_UNMODIFIED],
   ["another precondition header", IF_MATCH]].each do |cond_name, header|
    t.assert('content handler precondition', "#{path} with #{cond_name}: 412 only, no trailing body") do
      status, content_length, body = precond_request.call(path, header, "GET")
      t.assert_true status.include?("412"), "status line: #{status}"
      t.assert_true !content_length.nil?, "response has no Content-Length"
      t.assert_equal content_length, body.bytesize
      t.assert_true !body.include?(marker), "handler body present in the response (#{body.bytesize} bytes)"
    end
  end
end

# The same response from nginx's own static file and "return" handler, for the
# framing comparison. These pass before and after the module change.
[["/precond_static.txt", "a precondition header", IF_UNMODIFIED],
 ["/precond_static.txt", "another precondition header", IF_MATCH],
 ["/ret", "a precondition header", IF_UNMODIFIED],
 ["/ret", "another precondition header", IF_MATCH]].each do |path, cond_name, header|
  t.assert('content handler precondition', "#{path} with #{cond_name}: 412 only (reference)") do
    status, content_length, body = precond_request.call(path, header, "GET")
    t.assert_true status.include?("412"), "status line: #{status}"
    t.assert_true !content_length.nil?, "response has no Content-Length"
    t.assert_equal content_length, body.bytesize
  end
end

# Without a precondition header the handler's own 200 and body arrive.
# Nginx.echo adds a trailing newline to its argument; Nginx.rputs does not.
[["/rputs", "HELLO_RPUTS_BODY_ZZZ"],
 ["/echo", "HELLO_ECHO_BODY_ZZZ\n"],
 ["/async", "HELLO_ASYNC_BODY_ZZZ"],
 ["/subrequest", "HELLO_SUBREQUEST_BODY_ZZZ"],
 ["/rewrite_subrequest", "HELLO_SUBREQUEST_BODY_ZZZ"],
 ["/access_subrequest", "HELLO_SUBREQUEST_BODY_ZZZ"],
 ["/limit_rate", "HELLO_LIMIT_RATE_BODY_ZZZ"],
 ["/empty_limit_rate", ""],
 ["/access_limit_rate", "HELLO_LIMIT_RATE_BODY_ZZZ"]].each do |path, expected_body|
  t.assert('content handler precondition', "#{path} without a precondition: 200 and the body") do
    status, _content_length, body = precond_request.call(path, "", "GET")
    t.assert_true status.include?("200"), "status line: #{status}"
    t.assert_equal expected_body, body
  end
end

# Over TLS, the connection ends with a close_notify alert, which tells the
# client that the response is complete; openssl s_client prints "closed" when
# it receives the alert. The server is that of
# test/conf/conf.d/70-module-and-request.conf.
["static", "content", "async", "subrequest", "rewrite", "access"].each do |name|
  t.assert('content handler precondition', "/precondition/#{name} over TLS: 412 only, and close_notify at the end") do
    request = "GET /precondition/#{name} HTTP/1.1\\r\\nHost: localhost\\r\\n#{IF_MATCH}\\r\\nConnection: close\\r\\n\\r\\n"
    out = `printf '#{request}' | openssl s_client -connect 127.0.0.1:18156 -servername localhost -ign_eof 2>/dev/null`
    t.assert_true out.include?("HTTP/1.1 412 "), "no 412 in the output"
    t.assert_true !out.include?("HELLO_TLS_BODY_ZZZ"), "handler body present in the response"
    t.assert_equal "closed", out.split("\n").last.to_s.strip
  end
end

# A HEAD request receives the headers and no body.
t.assert('content handler precondition', "HEAD /rputs with a precondition header: headers only") do
  status, _content_length, body = precond_request.call("/rputs", IF_UNMODIFIED, "HEAD")
  t.assert_true status.include?("412"), "status line: #{status}"
  t.assert_equal 0, body.bytesize
end

# A header filter stage can also refuse the response before a header goes out:
# /hf_file drives the header filter to return an error from send_header. The
# handler's body must not then reach the client. The whole response is
# inspected, because a body sent with no header would arrive with no header
# line at all.
hf_file = html_path("_precond_hf.rb")
hf_bak = hf_file + ".bak"
File.rename(hf_file, hf_bak) rescue nil
t.assert('content handler precondition', "/hf_file: header filter file unreadable, no headerless body") do
  _status, raw = tcp_client(PRECOND_PORT, "GET /hf_file HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
  raw = raw.to_s
  t.assert_true !raw.include?("HFFILEBODYZZZ"), "handler body reached the client without a header (#{raw.bytesize} bytes)"
  t.assert_true !raw.start_with?("HTTP/1.1 200"), "status line: #{raw.split("\r\n", 2)[0]}"
end
File.rename(hf_bak, hf_file) rescue nil

t.report
